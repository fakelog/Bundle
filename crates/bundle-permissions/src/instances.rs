//! Private, cooperative supervisor leases. Byte zero is a transient stop
//! request; bytes >= 3 identify the supervisor's original snapshot fd.
//! Neither side sends a signal to the peer. Locks are per process and inode.
use bundle_core::Result;
use std::{
    ffi::{CString, OsStr},
    fs::{File, Metadata, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::Path,
};

mod control_socket;
pub use control_socket::{LiveControlServer, exchange_live};
mod tree_peer;
#[doc(hidden)]
pub use tree_peer::TreePeerProof;

const DIR: &str = ".instances-v1";

pub fn uid() -> u32 {
    // SAFETY: identity query.
    unsafe { libc::geteuid() }
}

pub fn open_at(dir: &File, path: &OsStr, flags: i32) -> io::Result<File> {
    let name = CString::new(path.as_bytes())?;
    // SAFETY: the path is NUL-terminated; all callers omit O_CREAT.
    let raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: openat returned a fresh owned descriptor.
        Ok(unsafe { File::from_raw_fd(raw) })
    }
}

fn check_dir(file: &File) -> Result<()> {
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o077 != 0 {
        return Err("invalid private instance directory".into());
    }
    Ok(())
}

/// Pin the profile used for a read-only report. Do not create it.
pub fn open_profile(path: &Path) -> Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    check_dir(&dir)?;
    Ok(dir)
}

pub fn open_dir(profile: &File) -> Result<Option<File>> {
    check_dir(profile)?;
    let dir = match open_at(
        profile,
        OsStr::new(DIR),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    ) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_dir(&dir)?;
    Ok(Some(dir))
}

/// Nonprovisioning native profile custody for files-v1 management. This
/// branch must not fall back to the legacy instance-discovery spelling.
pub struct NativeProfileView(crate::withdraw::NativeDocumentChain);
impl NativeProfileView {
    pub fn passive(digest: &[u8; 32]) -> Result<Self> {
        let view = Self(crate::withdraw::NativeDocumentChain::passive(digest)?);
        view.current()?;
        Ok(view)
    }
    pub fn current(&self) -> Result<()> {
        self.0.held_current()
    }
    pub fn profile(&self) -> Option<&File> {
        self.0.profile_fd()
    }
}

pub fn open_live_dir(profile: &File) -> Result<Option<File>> {
    check_dir(profile)?;
    match control_socket::protected_child(
        profile,
        OsStr::new(DIR),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    ) {
        Ok(dir) => {
            check_dir(&dir)?;
            Ok(Some(dir))
        }
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub fn pin_live_lease(dir: &File, name: &OsStr) -> Result<File> {
    if !lease_name(name) {
        return Err("invalid live lease name".into());
    }
    control_socket::protected_child(dir, name, libc::O_PATH | libc::O_NOFOLLOW)
}

pub fn check_file(file: &File) -> Result<Metadata> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != uid()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
        || m.len() != 0
    {
        return Err("invalid private supervisor lease".into());
    }
    Ok(m)
}

pub fn lease_name(name: &OsStr) -> bool {
    name.as_bytes()
        .strip_prefix(b"lease-")
        .is_some_and(|tail| tail.len() == 16 && tail.iter().all(u8::is_ascii_alphanumeric))
}

fn record(file: &File, command: i32, start: i64, len: i64) -> io::Result<libc::flock> {
    let mut lock = libc::flock {
        l_type: libc::F_WRLCK as _,
        l_whence: libc::SEEK_SET as _,
        l_start: start,
        l_len: len,
        l_pid: 0,
    };
    // SAFETY: the live fd and flock pointer are valid.
    if unsafe { libc::fcntl(file.as_raw_fd(), command, &mut lock) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Owner {
    pub pid: i32,
    pub offset: RawFd,
}

fn owner(file: &File, start: i64, len: i64) -> Result<Option<Owner>> {
    let lock = record(file, libc::F_GETLK, start, len)?;
    if i32::from(lock.l_type) == libc::F_UNLCK {
        return Ok(None);
    }
    // SAFETY: getpid has no preconditions.
    if i32::from(lock.l_type) != libc::F_WRLCK
        || i32::from(lock.l_whence) != libc::SEEK_SET
        || lock.l_len != 1
        || lock.l_pid <= 1
        || lock.l_pid == unsafe { libc::getpid() }
        || (start == 0 && lock.l_start != 0)
        || (start == 3 && lock.l_start < 3)
    {
        return Err("unexpected supervisor lock record".into());
    }
    Ok(Some(Owner {
        pid: lock.l_pid,
        offset: RawFd::try_from(lock.l_start)?,
    }))
}

pub fn supervisor(file: &File) -> Result<Option<Owner>> {
    owner(file, 3, 0)
}

/// Nonblocking request; only hold it on the same verified, already open inode.
/// POSIX close-any-fd semantics prohibit opening/closing that inode elsewhere
/// in this process while a request is active.
pub fn request_stop(file: &File) -> io::Result<()> {
    record(file, libc::F_SETLK, 0, 1).map(|_| ())
}

/// A kernel-pinned peer in our host PID namespace. No path from a lease file
/// is trusted; the PID comes only from a validated kernel lock.
pub struct Peer {
    pub pidfd: File,
    proc: File,
    pid: i32,
}

impl Peer {
    pub fn open(pid: i32) -> Result<Self> {
        // SAFETY: pidfd_open returns an owned fd for the supplied kernel PID.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let pidfd = unsafe { File::from_raw_fd(raw as i32) };
        let proc = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(format!("/proc/{pid}"))?;
        let peer = Self { pidfd, proc, pid };
        peer.validate()?;
        Ok(peer)
    }

    pub fn exited(&self) -> io::Result<bool> {
        let mut p = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a single live pollfd; zero timeout.
        let result = unsafe { libc::poll(&mut p, 1, 0) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else if result == 0 {
            Ok(false)
        } else if p.revents & libc::POLLIN != 0 {
            Ok(true)
        } else {
            Err(io::Error::other("could not observe pidfd"))
        }
    }

    pub fn validate(&self) -> Result<()> {
        let uid = uid();
        if uid == 0 || self.exited()? || self.proc.metadata()?.uid() != uid {
            return Err("peer is not a live supervisor of this user".into());
        }
        let status = open_at(
            &self.proc,
            OsStr::new("status"),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )?;
        let mut raw = String::new();
        status.take(65537).read_to_string(&mut raw)?;
        if raw.len() > 65536 {
            return Err("peer status too large".into());
        }
        let line = raw
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .ok_or("missing peer UIDs")?;
        let uids: Vec<_> = line
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<std::result::Result<_, _>>()?;
        if uids.as_slice() != [uid; 4] {
            return Err("peer credentials differ".into());
        }
        let ns = open_at(&self.proc, OsStr::new("ns/pid"), libc::O_PATH)?.metadata()?;
        let own = std::fs::metadata("/proc/self/ns/pid")?;
        if ns.dev() != own.dev() || ns.ino() != own.ino() || self.exited()? {
            return Err("peer is not in this PID namespace".into());
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn tree_proof(&self, fd: RawFd) -> Result<TreePeerProof> {
        TreePeerProof::prepare(self, fd)
    }

    pub fn snapshot(&self, fd: RawFd) -> Result<File> {
        if fd < 3 {
            return Err("invalid snapshot descriptor".into());
        }
        let pin = open_at(&self.proc, OsStr::new(&format!("fd/{fd}")), libc::O_PATH)?;
        let info = open_at(
            &self.proc,
            OsStr::new(&format!("fdinfo/{fd}")),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )?;
        let mut raw = String::new();
        info.take(65537).read_to_string(&mut raw)?;
        if raw.len() > 65536 {
            return Err("snapshot fdinfo too large".into());
        }
        let flags = raw
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .ok_or("missing snapshot flags")?;
        if u32::from_str_radix(flags.trim(), 8)? & libc::O_CLOEXEC as u32 == 0 {
            return Err("snapshot descriptor is inherited".into());
        }
        Ok(pin)
    }

    pub fn executable(&self) -> Result<File> {
        Ok(open_at(&self.proc, OsStr::new("exe"), libc::O_PATH)?)
    }
}

/// This object never reopens the lease inode, so closing some other File
/// cannot release the supervisor's POSIX record lock. Keep the pinned dir
/// alive until TempFile has removed its name.
pub struct SupervisorLease {
    file: tempfile::NamedTempFile,
    _dir: File,
}

impl SupervisorLease {
    pub fn register(profile: &File, snapshot: &File) -> Result<Self> {
        Self::register_impl(profile, snapshot, false)
    }
    pub fn register_live(profile: &File, snapshot: &File) -> Result<Self> {
        Self::register_impl(profile, snapshot, true)
    }
    fn register_impl(profile: &File, snapshot: &File, strict: bool) -> Result<Self> {
        let raw = snapshot.as_raw_fd();
        // SAFETY: F_GETFD queries a live fd.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if raw < 3 || flags < 0 || flags & libc::FD_CLOEXEC == 0 || uid() == 0 {
            return Err("expected non-inherited supervisor snapshot fd".into());
        }
        check_dir(profile)?;
        // SAFETY: fixed NUL-terminated child name and live private dir fd.
        if unsafe { libc::mkdirat(profile.as_raw_fd(), c".instances-v1".as_ptr(), 0o700) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
        let dir = if strict {
            open_live_dir(profile)?
        } else {
            open_dir(profile)?
        }
        .ok_or("instance directory disappeared")?;
        let file = tempfile::Builder::new()
            .prefix("lease-")
            .rand_bytes(16)
            .tempfile_in(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
        check_file(file.as_file())?;
        // SAFETY: F_GETFD queries the newly opened tempfile descriptor.
        let flags = unsafe { libc::fcntl(file.as_file().as_raw_fd(), libc::F_GETFD) };
        if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
            return Err("expected close-on-exec lease fd".into());
        }
        record(file.as_file(), libc::F_SETLK, i64::from(raw), 1)?;
        Ok(Self { file, _dir: dir })
    }

    /// A transient request made by a live same-user host process. An
    /// unexpected requester is not treated as a request to stop.
    pub fn stop_requested(&self) -> Result<bool> {
        let file = self.file.as_file();
        let Some(request) = owner(file, 0, 1)? else {
            return Ok(false);
        };
        check_file(file)?;
        let peer = Peer::open(request.pid);
        // If the requester died before we finished checking, the withdrawn
        // kernel request must neither stop the child nor disable future ones.
        if owner(file, 0, 1)? != Some(request) {
            return Ok(false);
        }
        let peer = peer?;
        let valid = peer.validate();
        if owner(file, 0, 1)? != Some(request) || peer.exited()? {
            return Ok(false);
        }
        valid?;
        Ok(true)
    }
}

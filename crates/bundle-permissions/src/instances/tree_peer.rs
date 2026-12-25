//! Exact, tree-only host observation of the process that owns a kernel
//! supervisor lease. All target FDs are pinned before any stop lock. A
//! recheck uses the original descriptors and metadata-only statx of their
//! names, never opens/closes a substituted target inode.
use super::{Peer, uid};
use crate::system_profile::{Identity, Proc, read_link, require_proc};
use bundle_core::Result;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{Read, Seek},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::MetadataExt,
    },
};

const INVALID: &str = "tree-v1 supervisor proc custody unavailable";
const CHANGED: &str = "tree-v1 supervisor proc custody changed";

/// Literal proc leaf only: no alias, magic-link traversal, submount, or
/// compound path. O_PATH/NOFOLLOW can pin the final symlink itself.
fn literal(parent: &File, name: &CStr, flags: i32) -> Result<File> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(INVALID.into());
    }
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_XDEV
        | libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: live pinned parent, one NUL-terminated component, complete UAPI record.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat2 returned an owned fd.
    Ok(unsafe { File::from_raw_fd(raw as RawFd) })
}

fn named(parent: &File, name: &CStr, follow: bool) -> Result<Identity> {
    Ok(Identity::named(parent.as_raw_fd(), name, follow)?)
}

struct ProcDir {
    file: File,
    id: Identity,
}
impl ProcDir {
    fn open(parent: &File, name: &CStr, mount: u64) -> Result<Self> {
        let file = literal(parent, name, libc::O_PATH | libc::O_DIRECTORY)?;
        let id = require_proc(&file, Some(mount), libc::S_IFDIR)?;
        let this = Self { file, id };
        this.current(parent, name, mount)?;
        Ok(this)
    }

    fn current(&self, parent: &File, name: &CStr, mount: u64) -> Result<()> {
        if require_proc(&self.file, Some(mount), libc::S_IFDIR)? != self.id
            || named(parent, name, false)? != self.id
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

/// Retain the actual regular proc record read FD. All subsequent bounded
/// reads and named/type checks use it; no new data open during stop.
struct ProcRecord {
    file: File,
    id: Identity,
    name: CString,
}
impl ProcRecord {
    fn open(parent: &File, name: &CStr, mount: u64) -> Result<Self> {
        let observed = named(parent, name, false)?;
        if observed.mount != mount || observed.kind != libc::S_IFREG {
            return Err(INVALID.into());
        }
        let file = literal(parent, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let id = require_proc(&file, Some(mount), libc::S_IFREG)?;
        if observed != id {
            return Err(CHANGED.into());
        }
        let this = Self {
            file,
            id,
            name: name.to_owned(),
        };
        this.current(parent, mount)?;
        Ok(this)
    }

    fn current(&self, parent: &File, mount: u64) -> Result<()> {
        if require_proc(&self.file, Some(mount), libc::S_IFREG)? != self.id
            || named(parent, &self.name, false)? != self.id
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn read(&self, parent: &File, mount: u64) -> Result<String> {
        self.current(parent, mount)?;
        let mut file = &self.file;
        file.rewind()?;
        let mut raw = String::new();
        file.take(65_537).read_to_string(&mut raw)?;
        if raw.len() > 65_536 {
            return Err(INVALID.into());
        }
        self.current(parent, mount)?;
        Ok(raw)
    }
}

/// Pin the literal link on the genuine proc mount, then follow only that
/// verified kernel magic link once, before stop locks exist. At recheck use
/// statx following the current literal and compare to the retained target;
/// readlink bytes are identity evidence, never a path to open.
struct MagicPin {
    link: File,
    target: File,
    name: CString,
    link_id: Identity,
    target_id: Identity,
    text: Vec<u8>,
}
impl MagicPin {
    fn open(parent: &File, name: &CStr, mount: u64) -> Result<Self> {
        let link = literal(parent, name, libc::O_PATH)?;
        let link_id = require_proc(&link, Some(mount), libc::S_IFLNK)?;
        let text = read_link(&link)?;
        let target_id = named(parent, name, true)?;
        if named(parent, name, false)? != link_id {
            return Err(CHANGED.into());
        }
        // The one intentional kernel-magic-link traversal. No textual target
        // lookup, no compound path, and no data open.
        let target = crate::system_profile::open_at(parent.as_raw_fd(), name, libc::O_PATH)?;
        let this = Self {
            link,
            target,
            name: name.to_owned(),
            link_id,
            target_id,
            text,
        };
        this.current(parent, mount)?;
        Ok(this)
    }

    fn current(&self, parent: &File, mount: u64) -> Result<()> {
        if require_proc(&self.link, Some(mount), libc::S_IFLNK)? != self.link_id
            || named(parent, &self.name, false)? != self.link_id
            || named(parent, &self.name, true)? != self.target_id
            || Identity::read(&self.target)? != self.target_id
            || read_link(&self.link)? != self.text
            || named(parent, &self.name, false)? != self.link_id
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn field<'a>(raw: &'a str, prefix: &str) -> Result<&'a str> {
    let mut values = raw.lines().filter_map(|line| line.strip_prefix(prefix));
    let value = values.next().ok_or(INVALID)?.trim();
    if value.is_empty() || values.next().is_some() {
        return Err(INVALID.into());
    }
    Ok(value)
}

fn exact_pid(raw: &str, field_name: &str, pid: i32) -> Result<()> {
    if field(raw, field_name)?.parse::<i32>()? != pid {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn check_status(raw: &str, pid: i32) -> Result<()> {
    for name in ["Tgid:", "Pid:", "NStgid:", "NSpid:"] {
        exact_pid(raw, name, pid)?;
    }
    let uids = field(raw, "Uid:")?
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if uid() == 0 || uids.as_slice() != [uid(); 4] {
        return Err(CHANGED.into());
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct FdInfo {
    flags: u32,
    mount: u64,
    inode: u64,
}
impl FdInfo {
    fn read(raw: &str, target: Identity) -> Result<Self> {
        let this = Self {
            flags: u32::from_str_radix(field(raw, "flags:")?, 8)?,
            mount: field(raw, "mnt_id:")?.parse()?,
            inode: field(raw, "ino:")?.parse()?,
        };
        let flags = this.flags as i32;
        if flags & libc::O_CLOEXEC == 0
            || flags & libc::O_PATH != 0
            || !matches!(flags & libc::O_ACCMODE, libc::O_RDONLY | libc::O_RDWR)
            || this.mount != target.mount
            || this.inode != target.inode_pair().1
        {
            return Err(CHANGED.into());
        }
        Ok(this)
    }
}

fn regular(pin: &MagicPin) -> Result<()> {
    if pin.target_id.kind != libc::S_IFREG {
        return Err(INVALID.into());
    }
    Ok(())
}

/// All identities needed for the tree supervisor are retained under the same
/// genuine proc root as our own actual pidfd. Public hidden accessors lend
/// the original pinned source/executable for the runtime's separate digest,
/// full seals and executable verification. No authority from PID alone.
pub struct TreePeerProof {
    proc: Proc,
    pid: i32,
    peer: ProcDir,
    fd: ProcDir,
    fdinfo: ProcDir,
    status: ProcRecord,
    own_fd: ProcDir,
    own_fdinfo: ProcDir,
    own_ns: ProcDir,
    peer_ns: ProcDir,
    own_pid_ns: MagicPin,
    peer_pid_ns: MagicPin,
    pidfd_link: MagicPin,
    pidfd_info: ProcRecord,
    snapshot: MagicPin,
    snapshot_info: ProcRecord,
    info: FdInfo,
    exe: MagicPin,
    own_exe: MagicPin,
}

impl TreePeerProof {
    pub(super) fn prepare(peer: &Peer, fd: RawFd) -> Result<Self> {
        if fd < 3 || peer.pid <= 1 || peer.exited()? || uid() == 0 {
            return Err(INVALID.into());
        }
        let proc = Proc::open_profile_v2_host()?;
        proc.revalidate_proc()?;
        let (root, own, own_pid) = proc.peer_anchors();
        // SAFETY: getpid takes no arguments.
        if own_pid.to_bytes() != unsafe { libc::getpid() }.to_string().as_bytes() {
            return Err(INVALID.into());
        }
        let mount = proc.mount_id();
        let pid = CString::new(peer.pid.to_string())?;
        let actual = ProcDir::open(root, &pid, mount)?;
        if actual.id != Identity::read(&peer.proc)? {
            return Err(CHANGED.into());
        }
        let own_fd = ProcDir::open(own, c"fd", mount)?;
        let own_fdinfo = ProcDir::open(own, c"fdinfo", mount)?;
        let own_ns = ProcDir::open(own, c"ns", mount)?;
        let peer_ns = ProcDir::open(&actual.file, c"ns", mount)?;
        let own_pid_ns = MagicPin::open(&own_ns.file, c"pid", mount)?;
        let peer_pid_ns = MagicPin::open(&peer_ns.file, c"pid", mount)?;
        if !own_pid_ns.target_id.same_inode(peer_pid_ns.target_id) {
            return Err(CHANGED.into());
        }
        let pidfd_name = CString::new(peer.pidfd.as_raw_fd().to_string())?;
        let pidfd_link = MagicPin::open(&own_fd.file, &pidfd_name, mount)?;
        if pidfd_link.target_id != Identity::read(&peer.pidfd)? {
            return Err(CHANGED.into());
        }
        let pidfd_info = ProcRecord::open(&own_fdinfo.file, &pidfd_name, mount)?;
        let raw = pidfd_info.read(&own_fdinfo.file, mount)?;
        exact_pid(&raw, "Pid:", peer.pid)?;
        exact_pid(&raw, "NSpid:", peer.pid)?;
        let status = ProcRecord::open(&actual.file, c"status", mount)?;
        check_status(&status.read(&actual.file, mount)?, peer.pid)?;
        let fd_dir = ProcDir::open(&actual.file, c"fd", mount)?;
        let fdinfo = ProcDir::open(&actual.file, c"fdinfo", mount)?;
        let number = CString::new(fd.to_string())?;
        let snapshot = MagicPin::open(&fd_dir.file, &number, mount)?;
        regular(&snapshot)?;
        if snapshot.target.metadata()?.nlink() != 0 {
            return Err(INVALID.into());
        }
        let snapshot_info = ProcRecord::open(&fdinfo.file, &number, mount)?;
        let info = FdInfo::read(
            &snapshot_info.read(&fdinfo.file, mount)?,
            snapshot.target_id,
        )?;
        let exe = MagicPin::open(&actual.file, c"exe", mount)?;
        let own_exe = MagicPin::open(own, c"exe", mount)?;
        regular(&exe)?;
        regular(&own_exe)?;
        let this = Self {
            proc,
            pid: peer.pid,
            peer: actual,
            fd: fd_dir,
            fdinfo,
            status,
            own_fd,
            own_fdinfo,
            own_ns,
            peer_ns,
            own_pid_ns,
            peer_pid_ns,
            pidfd_link,
            pidfd_info,
            snapshot,
            snapshot_info,
            info,
            exe,
            own_exe,
        };
        this.current(peer)?;
        Ok(this)
    }

    /// No fresh target opens/duplicate descriptors here. The already held
    /// actual proc records supply the bounded identity fields; current
    /// literal statx names must still identify all retained original pins.
    pub fn current(&self, peer: &Peer) -> Result<()> {
        if peer.pid != self.pid || peer.exited()? {
            return Err(CHANGED.into());
        }
        self.proc.verify_named_anchors()?;
        let mount = self.proc.mount_id();
        let (root, own, _) = self.proc.peer_anchors();
        let pid = CString::new(self.pid.to_string())?;
        self.peer.current(root, &pid, mount)?;
        if self.peer.id != Identity::read(&peer.proc)? {
            return Err(CHANGED.into());
        }
        self.own_fd.current(own, c"fd", mount)?;
        self.own_fdinfo.current(own, c"fdinfo", mount)?;
        self.own_ns.current(own, c"ns", mount)?;
        self.peer_ns.current(&self.peer.file, c"ns", mount)?;
        self.own_pid_ns.current(&self.own_ns.file, mount)?;
        self.peer_pid_ns.current(&self.peer_ns.file, mount)?;
        if !self
            .own_pid_ns
            .target_id
            .same_inode(self.peer_pid_ns.target_id)
        {
            return Err(CHANGED.into());
        }
        if self.pidfd_link.name.to_bytes() != peer.pidfd.as_raw_fd().to_string().as_bytes()
            || self.pidfd_link.target_id != Identity::read(&peer.pidfd)?
        {
            return Err(CHANGED.into());
        }
        self.pidfd_link.current(&self.own_fd.file, mount)?;
        let raw = self.pidfd_info.read(&self.own_fdinfo.file, mount)?;
        exact_pid(&raw, "Pid:", self.pid)?;
        exact_pid(&raw, "NSpid:", self.pid)?;
        check_status(&self.status.read(&self.peer.file, mount)?, self.pid)?;
        self.fd.current(&self.peer.file, c"fd", mount)?;
        self.fdinfo.current(&self.peer.file, c"fdinfo", mount)?;
        self.snapshot.current(&self.fd.file, mount)?;
        let info = FdInfo::read(
            &self.snapshot_info.read(&self.fdinfo.file, mount)?,
            self.snapshot.target_id,
        )?;
        if info != self.info || self.snapshot.target.metadata()?.nlink() != 0 {
            return Err(CHANGED.into());
        }
        self.snapshot.current(&self.fd.file, mount)?;
        self.snapshot_info.current(&self.fdinfo.file, mount)?;
        self.fd.current(&self.peer.file, c"fd", mount)?;
        self.fdinfo.current(&self.peer.file, c"fdinfo", mount)?;
        self.exe.current(&self.peer.file, mount)?;
        self.own_exe.current(own, mount)?;
        self.own_fd.current(own, c"fd", mount)?;
        self.own_fdinfo.current(own, c"fdinfo", mount)?;
        self.pidfd_link.current(&self.own_fd.file, mount)?;
        self.pidfd_info.current(&self.own_fdinfo.file, mount)?;
        self.status.current(&self.peer.file, mount)?;
        self.own_pid_ns.current(&self.own_ns.file, mount)?;
        self.peer_pid_ns.current(&self.peer_ns.file, mount)?;
        self.own_ns.current(own, c"ns", mount)?;
        self.peer_ns.current(&self.peer.file, c"ns", mount)?;
        self.peer.current(root, &pid, mount)?;
        self.proc.verify_named_anchors()?;
        if peer.exited()? {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    pub fn snapshot(&self) -> &File {
        &self.snapshot.target
    }

    pub fn executable(&self) -> &File {
        &self.exe.target
    }

    pub fn current_cli_executable(&self) -> bool {
        self.exe.target_id.same_inode(self.own_exe.target_id)
    }
}

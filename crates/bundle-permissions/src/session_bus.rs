//! Authenticate the standard Linux per-user D-Bus pathname socket without
//! consulting a D-Bus address resolver or contacting a service. Native
//! consent and document operations use the same held O_PATH socket proof.
//! The local UID and administrator-controlled native mount layout are the
//! trust boundary; neither the daemon executable nor a hostile same-UID
//! process is authenticated by these metadata checks.
use super::system_profile::{
    DirStamp, FileStamp, Identity, Proc, User, directory, open_at, read_link, require_proc,
};
use bundle_core::Result as InternalResult;
use std::{
    env,
    ffi::{CStr, CString, OsString},
    fmt,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::PathBuf,
};

mod executable;
pub use executable::{PROXY_PATH, ProxyExecutableProof};

const PIN: libc::c_int = libc::O_PATH | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

#[derive(Clone, Copy, Debug)]
pub enum SessionBusError {
    Identity,
    Environment,
    Socket,
    Changed,
}

impl SessionBusError {
    pub fn diagnostic(self) -> (&'static str, &'static str) {
        match self {
            Self::Identity => (
                "session_bus_identity_unverified",
                "Cannot authenticate the current non-root session-bus identity.",
            ),
            Self::Environment => (
                "session_bus_environment_unsupported",
                "Expected the canonical local per-user session-bus environment.",
            ),
            Self::Socket => (
                "session_bus_socket_unverified",
                "Cannot authenticate the fixed per-user session-bus socket.",
            ),
            Self::Changed => (
                "session_bus_proof_changed",
                "The checked session-bus socket, identity or environment changed.",
            ),
        }
    }
}

impl fmt::Display for SessionBusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for SessionBusError {}

type Result<T> = std::result::Result<T, SessionBusError>;

fn invalid() -> io::Error {
    io::Error::other("unsafe local session bus")
}

/// Descend only a fixed single component relative to a held directory.
/// Explicit native mount boundaries are allowed at /run and /run/user/UID.
fn down(parent: &File, name: &CStr, flags: libc::c_int, cross_mount: bool) -> io::Result<File> {
    // SAFETY: open_how is the Linux UAPI record, zero initializes unused fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | PIN | libc::O_NOFOLLOW) as u64;
    how.resolve = SAFE
        | if cross_mount {
            0
        } else {
            libc::RESOLVE_NO_XDEV
        };
    // SAFETY: live dirfd and C string, correctly sized and initialized record.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat2 returns an owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

#[derive(PartialEq, Eq)]
struct SessionEnv {
    address: Option<OsString>,
    runtime: Option<OsString>,
    expected_guid: Option<String>,
}

impl SessionEnv {
    fn read(runtime: &str, literal_address: &str) -> Result<Self> {
        let runtime_env = env::var_os("XDG_RUNTIME_DIR");
        if runtime_env
            .as_deref()
            .is_some_and(|value| value.as_bytes() != runtime.as_bytes())
        {
            return Err(SessionBusError::Environment);
        }
        let address = env::var_os("DBUS_SESSION_BUS_ADDRESS");
        let expected_guid = match address.as_deref() {
            None => None,
            Some(raw) => {
                let suffix = raw
                    .as_bytes()
                    .strip_prefix(literal_address.as_bytes())
                    .ok_or(SessionBusError::Environment)?;
                if suffix.is_empty() {
                    None
                } else {
                    let guid = suffix
                        .strip_prefix(b",guid=")
                        .ok_or(SessionBusError::Environment)?;
                    if guid.len() != 32
                        || !guid
                            .iter()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                    {
                        return Err(SessionBusError::Environment);
                    }
                    Some(
                        std::str::from_utf8(guid)
                            .map_err(|_| SessionBusError::Environment)?
                            .to_owned(),
                    )
                }
            }
        };
        Ok(Self {
            address,
            runtime: runtime_env,
            expected_guid,
        })
    }
}

struct SocketChain {
    dirs: Vec<(File, DirStamp)>,
    socket: File,
    stamp: FileStamp,
}

impl SocketChain {
    fn open(uid: u32) -> InternalResult<Self> {
        let root = directory(libc::AT_FDCWD, c"/")?;
        let root_stamp = DirStamp::read(&root)?.require(0, false, None)?;
        let uid_name = CString::new(uid.to_string())?;
        let mut dirs = vec![(root, root_stamp)];
        for (name, owner, private, cross) in [
            (c"run", 0, false, true),
            (c"user", 0, false, false),
            (uid_name.as_c_str(), uid, true, true),
        ] {
            let (parent, before) = dirs.last().ok_or_else(invalid)?;
            let dir = down(parent, name, libc::O_DIRECTORY, cross)?;
            // DirStamp rejects a FUSE superblock for every held component.
            let stamp = DirStamp::read(&dir)?.require(
                owner,
                private,
                (!cross).then_some(before.id.mount),
            )?;
            dirs.push((dir, stamp));
        }
        let (parent, runtime) = dirs.last().ok_or_else(invalid)?;
        let socket = down(parent, c"bus", 0, false)?;
        let stamp = FileStamp::read(&socket)?;
        if stamp.id.kind != libc::S_IFSOCK
            || stamp.id.mount != runtime.id.mount
            || stamp.uid != uid
            || stamp.links != 1
        {
            return Err(invalid().into());
        }
        // Socket mode may permit peers to connect; only the UID-owned
        // private directory permits replacing the fixed filesystem entry.
        Ok(Self {
            dirs,
            socket,
            stamp,
        })
    }

    fn revalidate(&self, uid: u32) -> InternalResult<()> {
        let current = Self::open(uid)?;
        if current.dirs.len() != self.dirs.len() {
            return Err(invalid().into());
        }
        for ((old, saved), (new, now)) in self.dirs.iter().zip(&current.dirs) {
            if saved != now || DirStamp::read(old)? != *saved || DirStamp::read(new)? != *saved {
                return Err(invalid().into());
            }
        }
        if self.stamp != current.stamp
            || FileStamp::read(&self.socket)? != self.stamp
            || FileStamp::read(&current.socket)? != self.stamp
        {
            return Err(invalid().into());
        }
        Ok(())
    }
}

/// An actual numeric procfs magic link to the held filesystem socket,
/// not a pathname supplied by the environment. Every followed target is
/// opened O_PATH only; no attempt is made to open a socket for data here.
struct SocketLink {
    dir: File,
    dir_id: Identity,
    link: File,
    link_id: Identity,
}

impl SocketLink {
    fn open(proc: &Proc, chain: &SocketChain, path: &str) -> InternalResult<Self> {
        proc.revalidate_proc()?;
        let mount = Some(proc.mount_id());
        let dir = proc.fd_dir()?;
        let dir_id = require_proc(&dir, mount, libc::S_IFDIR)?;
        let name = CString::new(chain.socket.as_raw_fd().to_string())?;
        let link = proc.link(&dir, &name)?;
        let link_id = require_proc(&link, mount, libc::S_IFLNK)?;
        if read_link(&link)? != path.as_bytes() {
            return Err(invalid().into());
        }
        // Only this genuine kernel magic link is intentionally followed.
        let actual = open_at(dir.as_raw_fd(), &name, PIN)?;
        let again = proc.link(&dir, &name)?;
        if FileStamp::read(&actual)? != chain.stamp
            || FileStamp::read(&chain.socket)? != chain.stamp
            || require_proc(&again, mount, libc::S_IFLNK)? != link_id
            || read_link(&again)? != path.as_bytes()
            || read_link(&link)? != path.as_bytes()
            || require_proc(&proc.fd_dir()?, mount, libc::S_IFDIR)? != dir_id
        {
            return Err(invalid().into());
        }
        proc.revalidate_proc()?;
        Ok(Self {
            dir,
            dir_id,
            link,
            link_id,
        })
    }

    fn revalidate(&self, proc: &Proc, chain: &SocketChain, path: &str) -> InternalResult<()> {
        let fresh = Self::open(proc, chain, path)?;
        let mount = Some(proc.mount_id());
        if fresh.dir_id != self.dir_id
            || fresh.link_id != self.link_id
            || require_proc(&self.dir, mount, libc::S_IFDIR)? != self.dir_id
            || require_proc(&self.link, mount, libc::S_IFLNK)? != self.link_id
            || read_link(&self.link)? != path.as_bytes()
        {
            return Err(invalid().into());
        }
        Ok(())
    }
}

/// Verified metadata and pinned inode of the canonical local user bus.
/// Merely opening or revalidating this object does not connect. Keep it
/// alive when a transport uses the pin; no app-controlled FD or path is
/// accepted. This proof may also be used by a trusted sandbox setup.
pub struct SessionBusProof {
    user: User,
    environment: SessionEnv,
    runtime: String,
    socket_path: String,
    address: String,
    chain: SocketChain,
    proc: Proc,
    link: SocketLink,
}

impl SessionBusProof {
    pub fn open() -> Result<Self> {
        let user = User::read().map_err(|_| SessionBusError::Identity)?;
        let runtime = format!("/run/user/{}", user.uid);
        let socket_path = format!("{runtime}/bus");
        let address = format!("unix:path={socket_path}");
        let environment = SessionEnv::read(&runtime, &address)?;
        let proc = Proc::open().map_err(|_| SessionBusError::Identity)?;
        proc.full_maps().map_err(|_| SessionBusError::Identity)?;
        let chain = SocketChain::open(user.uid).map_err(|_| SessionBusError::Socket)?;
        let link =
            SocketLink::open(&proc, &chain, &socket_path).map_err(|_| SessionBusError::Socket)?;
        let proof = Self {
            user,
            environment,
            runtime,
            socket_path,
            address,
            chain,
            proc,
            link,
        };
        proof.recheck()?;
        Ok(proof)
    }

    /// Exact filesystem socket pin for trusted resource staging only.
    /// This is O_PATH, not a connected socket or service access.
    pub fn socket(&self) -> &File {
        &self.chain.socket
    }

    /// Canonical pathname selected from the actual UID, never from an
    /// arbitrary D-Bus address. Do not use this for a native connect fallback.
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub fn canonical_address(&self) -> &str {
        &self.address
    }

    pub fn expected_guid(&self) -> Option<&str> {
        self.environment.expected_guid.as_deref()
    }

    pub(crate) fn uid(&self) -> u32 {
        self.user.uid
    }

    /// Also checked on the thread making the native connection, in addition
    /// to the bounded filesystem proofs on a blocking worker.
    pub(crate) fn check_local(&self) -> Result<()> {
        if User::read().map_err(|_| SessionBusError::Changed)? != self.user
            || SessionEnv::read(&self.runtime, &self.address)
                .map_err(|_| SessionBusError::Changed)?
                != self.environment
        {
            return Err(SessionBusError::Changed);
        }
        Ok(())
    }

    /// Full metadata proof including bounded reads of genuine proc identity
    /// maps. No service connection, autolaunch, account file or NSS lookup.
    pub fn recheck(&self) -> Result<()> {
        self.recheck_metadata()?;
        self.proc
            .full_maps()
            .map_err(|_| SessionBusError::Changed)?;
        self.recheck_metadata()
    }

    /// Short metadata-only checkpoint for already established full proof.
    pub fn recheck_metadata(&self) -> Result<()> {
        self.check_local()?;
        self.chain
            .revalidate(self.user.uid)
            .map_err(|_| SessionBusError::Changed)?;
        self.link
            .revalidate(&self.proc, &self.chain, &self.socket_path)
            .map_err(|_| SessionBusError::Changed)?;
        self.check_local()
    }

    /// Linux AF_UNIX pathname connect follows this authenticated proc magic
    /// link to the checked socket inode (unix_find_bsd in net/unix/af_unix.c).
    /// The caller keeps the socket proof alive and checks it after connect;
    /// if the kernel refuses this route there is no raw pathname fallback.
    pub(crate) fn native_connect_path(&self) -> Result<PathBuf> {
        self.recheck()?;
        Ok(PathBuf::from(format!(
            "/proc/self/fd/{}",
            self.chain.socket.as_raw_fd()
        )))
    }
}

// The output endpoint is not the upstream bus. Only a fresh private child of
// the already authenticated runtime directory is allowed; no TMPDIR, HOME,
// arbitrary address, existing directory adoption or service connection.
struct OutputLink {
    proc_dir: File,
    proc_id: Identity,
    link: File,
    link_id: Identity,
}

impl OutputLink {
    fn open(proc: &Proc, file: &File, path: &str) -> InternalResult<Self> {
        proc.revalidate_proc()?;
        let identity = Identity::read(file)?;
        let mount = Some(proc.mount_id());
        let proc_dir = proc.fd_dir()?;
        let proc_id = require_proc(&proc_dir, mount, libc::S_IFDIR)?;
        let name = CString::new(file.as_raw_fd().to_string())?;
        let link = proc.link(&proc_dir, &name)?;
        let link_id = require_proc(&link, mount, libc::S_IFLNK)?;
        if read_link(&link)? != path.as_bytes() {
            return Err(invalid().into());
        }
        // Follow only this authenticated kernel FD magic link with O_PATH.
        let actual = open_at(proc_dir.as_raw_fd(), &name, PIN)?;
        let again = proc.link(&proc_dir, &name)?;
        if Identity::read(&actual)? != identity
            || Identity::read(file)? != identity
            || require_proc(&again, mount, libc::S_IFLNK)? != link_id
            || read_link(&again)? != path.as_bytes()
            || read_link(&link)? != path.as_bytes()
            || require_proc(&proc.fd_dir()?, mount, libc::S_IFDIR)? != proc_id
        {
            return Err(invalid().into());
        }
        proc.revalidate_proc()?;
        Ok(Self {
            proc_dir,
            proc_id,
            link,
            link_id,
        })
    }

    fn revalidate(&self, proc: &Proc, file: &File, path: &str) -> InternalResult<()> {
        let fresh = Self::open(proc, file, path)?;
        let mount = Some(proc.mount_id());
        if fresh.proc_id != self.proc_id
            || fresh.link_id != self.link_id
            || require_proc(&self.proc_dir, mount, libc::S_IFDIR)? != self.proc_id
            || require_proc(&self.link, mount, libc::S_IFLNK)? != self.link_id
            || read_link(&self.link)? != path.as_bytes()
        {
            return Err(invalid().into());
        }
        Ok(())
    }
}

fn setup_fd(file: File) -> InternalResult<File> {
    if file.as_raw_fd() >= 3 {
        return Ok(file);
    }
    // SAFETY: duplicate the live descriptor; successful F_DUPFD_CLOEXEC
    // returns a new independently owned descriptor outside stdio.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// A new private output directory on the verified session runtime mount.
/// Only trusted launcher code may pass its literal socket name to the proxy.
/// The application receives only a separately pinned endpoint for staging.
pub struct ProxyOutputDir {
    name: CString,
    path: String,
    socket_path: String,
    runtime_stamp: DirStamp,
    dir: File,
    stamp: DirStamp,
    link: OutputLink,
}

/// A verified proxy-owned filesystem endpoint. This is not a connected FD.
pub struct ProxyOutputSocket {
    file: File,
    stamp: FileStamp,
    link: OutputLink,
}

impl ProxyOutputSocket {
    pub fn socket(&self) -> &File {
        &self.file
    }
}

impl SessionBusProof {
    /// Allocate only beneath the held standard /run/user/UID directory.
    /// A collision is never adopted. Ambiguous creation errors leave the
    /// candidate untouched; no pathname-based cleanup or fallback is used.
    pub fn allocate_proxy_output(&self) -> InternalResult<ProxyOutputDir> {
        self.recheck()?;
        let (runtime, runtime_stamp) = self.chain.dirs.last().ok_or_else(invalid)?;
        for _ in 0..8 {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|_| "cannot allocate private proxy directory")?;
            let name_text = format!("bundle-bus-{:032x}", u128::from_be_bytes(random));
            let path = format!("{}/{}", self.runtime, name_text);
            let socket_path = format!("{path}/bus");
            // Linux AF_UNIX pathname socket sun_path[108] needs a final NUL.
            if socket_path.len() >= 108 {
                return Err(invalid().into());
            }
            let name = CString::new(name_text)?;
            // SAFETY: one fresh bounded name, pinned directory FD, explicit
            // private creation mode. Never reuse an existing entry.
            let rc =
                unsafe { libc::mkdirat(runtime.as_raw_fd(), name.as_ptr(), 0o700 as libc::mode_t) };
            if rc != 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error.into());
            }
            let dir = setup_fd(down(runtime, &name, libc::O_DIRECTORY, false)?)?;
            let stamp =
                DirStamp::read(&dir)?.require(self.user.uid, true, Some(runtime_stamp.id.mount))?;
            let link = OutputLink::open(&self.proc, &dir, &path)?;
            let result = ProxyOutputDir {
                name,
                path,
                socket_path,
                runtime_stamp: *runtime_stamp,
                dir,
                stamp,
                link,
            };
            result.recheck_empty(self)?;
            return Ok(result);
        }
        Err("cannot allocate unique private proxy output".into())
    }
}

impl ProxyOutputDir {
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    // Verify the original runtime ancestry even during cleanup, when the
    // upstream bus may have been restarted. The live bus's identity is not
    // authority for deleting output; compare only its securely opened dirs.
    // If any check fails (including an absent runtime/bus), preserve artifacts.
    fn current_directory(&self, proof: &SessionBusProof) -> InternalResult<()> {
        if User::read()? != proof.user {
            return Err(invalid().into());
        }
        let fresh = SocketChain::open(proof.user.uid)?;
        if fresh.dirs.len() != proof.chain.dirs.len() {
            return Err(invalid().into());
        }
        for ((old, before), (new, after)) in proof.chain.dirs.iter().zip(&fresh.dirs) {
            if before != after || DirStamp::read(old)? != *before || DirStamp::read(new)? != *before
            {
                return Err(invalid().into());
            }
        }
        let (runtime, runtime_stamp) = proof.chain.dirs.last().ok_or_else(invalid)?;
        if *runtime_stamp != self.runtime_stamp {
            return Err(invalid().into());
        }
        let dir = down(runtime, &self.name, libc::O_DIRECTORY, false)?;
        if DirStamp::read(&dir)? != self.stamp || DirStamp::read(&self.dir)? != self.stamp {
            return Err(invalid().into());
        }
        self.link.revalidate(&proof.proc, &self.dir, &self.path)?;
        Ok(())
    }

    fn current_socket(&self) -> InternalResult<Option<(File, FileStamp)>> {
        match down(&self.dir, c"bus", 0, false) {
            Ok(file) => {
                let stamp = FileStamp::read(&file)?;
                Ok(Some((file, stamp)))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Recheck a new output name before launching the child. An unexpected
    /// entry is never removed or replaced, even if it appears abandoned.
    pub fn recheck_empty(&self, proof: &SessionBusProof) -> InternalResult<()> {
        proof.recheck_metadata()?;
        self.current_directory(proof)?;
        if self.current_socket()?.is_some() || !self.is_empty()? {
            return Err(invalid().into());
        }
        self.current_directory(proof)?;
        proof.recheck_metadata()?;
        Ok(())
    }

    /// After the child's readiness byte, pin the exact filesystem socket.
    /// Merely observing it proves no upstream connection or authentication.
    pub fn pin_socket(&self, proof: &SessionBusProof) -> InternalResult<ProxyOutputSocket> {
        proof.recheck_metadata()?;
        self.current_directory(proof)?;
        let (file, stamp) = self.current_socket()?.ok_or_else(invalid)?;
        if stamp.id.kind != libc::S_IFSOCK
            || stamp.id.mount != self.stamp.id.mount
            || stamp.uid != proof.user.uid
            || stamp.links != 1
        {
            return Err(invalid().into());
        }
        let file = setup_fd(file)?;
        let link = OutputLink::open(&proof.proc, &file, &self.socket_path)?;
        let socket = ProxyOutputSocket { file, stamp, link };
        self.recheck_socket(proof, &socket)?;
        Ok(socket)
    }

    pub fn recheck_socket(
        &self,
        proof: &SessionBusProof,
        socket: &ProxyOutputSocket,
    ) -> InternalResult<()> {
        proof.recheck_metadata()?;
        self.current_directory(proof)?;
        let (_, stamp) = self.current_socket()?.ok_or_else(invalid)?;
        if stamp != socket.stamp || FileStamp::read(&socket.file)? != socket.stamp {
            return Err(invalid().into());
        }
        socket
            .link
            .revalidate(&proof.proc, &socket.file, &self.socket_path)?;
        if FileStamp::read(&socket.file)? != socket.stamp {
            return Err(invalid().into());
        }
        self.current_directory(proof)?;
        proof.recheck_metadata()?;
        Ok(())
    }

    fn is_empty(&self) -> InternalResult<bool> {
        // Inspect only this private directory via its own pinned FD. No
        // recursive deletion, host runtime listing or proc path traversal.
        let reader = open_at(
            self.dir.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        if DirStamp::read(&reader)? != self.stamp {
            return Err(invalid().into());
        }
        let mut buf = [0u8; 512];
        let mut seen = 0;
        loop {
            // SAFETY: a live directory descriptor and writable byte buffer.
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    reader.as_raw_fd(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            if n == 0 {
                break;
            }
            let end = n as usize;
            if end > buf.len() {
                return Err(invalid().into());
            }
            let mut offset = 0;
            while offset < end {
                // Linux dirent64: ino(8), off(8), reclen(2), type(1), name.
                if end - offset < 20 {
                    return Err(invalid().into());
                }
                let len = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
                if len < 20 || len > end - offset {
                    return Err(invalid().into());
                }
                let text = &buf[offset + 19..offset + len];
                let name = &text[..text.iter().position(|b| *b == 0).ok_or_else(invalid)?];
                if name != b"." && name != b".." {
                    return Ok(false);
                }
                seen += 1;
                if seen > 2 {
                    return Err(invalid().into());
                }
                offset += len;
            }
        }
        if DirStamp::read(&reader)? != self.stamp {
            return Err(invalid().into());
        }
        Ok(true)
    }

    /// Best-effort, nonrecursive cleanup only after the owner has confirmed
    /// its child has exited (or was definitely never started). No retry on
    /// ambiguous errors. The same-UID trust model does not make the separate
    /// identity observation and unlink atomic against a hostile local peer;
    /// observed unknown/replaced names are always left untouched.
    pub fn cleanup_after_exit(&self, proof: &SessionBusProof, socket: Option<&ProxyOutputSocket>) {
        let clean = || -> InternalResult<()> {
            proof.proc.revalidate_proc()?;
            proof.proc.full_maps()?;
            self.current_directory(proof)?;
            if let Some((_, current)) = self.current_socket()? {
                let Some(saved) = socket else {
                    return Err(invalid().into());
                };
                if current != saved.stamp || FileStamp::read(&saved.file)? != saved.stamp {
                    return Err(invalid().into());
                }
                saved
                    .link
                    .revalidate(&proof.proc, &saved.file, &self.socket_path)?;
                self.current_directory(proof)?;
                let (_, last) = self.current_socket()?.ok_or_else(invalid)?;
                if last != saved.stamp || FileStamp::read(&saved.file)? != saved.stamp {
                    return Err(invalid().into());
                }
                // SAFETY: one exact name within the pinned private directory;
                // no symlink following, no recursion, no retry on failure.
                if unsafe { libc::unlinkat(self.dir.as_raw_fd(), c"bus".as_ptr(), 0) } != 0 {
                    return Err(io::Error::last_os_error().into());
                }
            }
            // The socket may have been removed by the child itself. Never
            // remove any other entry. rmdir also atomically requires emptiness.
            if self.current_socket()?.is_some() || !self.is_empty()? {
                return Err(invalid().into());
            }
            self.current_directory(proof)?;
            let (runtime, _) = proof.chain.dirs.last().ok_or_else(invalid)?;
            // SAFETY: exact observed directory name under its pinned runtime
            // parent; AT_REMOVEDIR will not remove a nonempty directory or file.
            if unsafe {
                libc::unlinkat(runtime.as_raw_fd(), self.name.as_ptr(), libc::AT_REMOVEDIR)
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        };
        let _ = clean();
    }
}

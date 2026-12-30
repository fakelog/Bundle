//! Authenticate the standard Linux per-user D-Bus pathname socket without
//! consulting a D-Bus address resolver or contacting a service. Native
//! consent and document operations use the same held O_PATH socket proof.
//! The local UID and administrator-controlled native mount layout are the
//! trust boundary; neither the daemon executable nor a hostile same-UID
//! process is authenticated by these metadata checks.
use super::system_profile::{
    DirStamp, FileStamp, Identity, Proc, User, directory, guarded_proc_open_exact, open_at,
    read_link, require_proc,
};
use bundle_core::Result as InternalResult;
use std::{
    env,
    ffi::{CStr, CString, OsString},
    fmt,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::PathBuf,
};

mod executable;
pub(crate) use executable::PRIVATE_BUS_PATH;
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

/// A *negative* inode witness, never permission to access or to open a path.
/// All copies are pure metadata and cannot prolong the actual profile lease.
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LeaseExclusion(Identity);

impl LeaseExclusion {
    pub(crate) fn identity(self) -> Identity {
        self.0
    }
    pub(crate) fn from_profile(profile: &File) -> InternalResult<Self> {
        let stamp =
            DirStamp::read_profile_route(profile)?.launch_private(User::read()?.uid, None)?;
        Ok(Self(stamp.id))
    }

    /// Only an already acquired ordinary legacy launch Policy may supply
    /// this negative witness. No reopening, duplication, closing or fresh
    /// profile route resolution, and no change to existing document lanes.
    pub(super) fn from_legacy_consent_profile(policy: &super::Policy) -> InternalResult<Self> {
        if policy.host_administration
            || policy.system.is_some()
            || policy.profile_contract.requires_native_local()
            || policy.document_root.is_some()
            || policy.profile_parent.is_none()
        {
            return Err(invalid().into());
        }
        let profile = policy.profile.as_deref().ok_or_else(invalid)?;
        Ok(Self(Identity::legacy_consent_lease(profile)?))
    }

    /// Duplicate one already qualified, held staging descriptor. This cannot
    /// mint authority and cannot duplicate the directory owning our lease.
    #[doc(hidden)]
    pub fn duplicate_setup(self, file: &File) -> InternalResult<File> {
        let expected = Identity::read(file)?;
        if self.0.same_inode(expected) {
            return Err(invalid().into());
        }
        // SAFETY: borrow the live file, duplicate above stdio.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let (duplicate, actual) = self.classify(unsafe { File::from_raw_fd(fd) })?;
        if expected != actual || Identity::read(file)? != expected {
            return Err(invalid().into());
        }
        Ok(duplicate)
    }

    // For an independently opened/duplicated fd, even a failing stat may not
    // drop it: a close on a bind alias releases process-owned locks on Linux.
    fn classify(self, file: File) -> io::Result<(File, Identity)> {
        match Identity::read(&file) {
            Ok(id) if !self.0.same_inode(id) => Ok((file, id)),
            _ => {
                std::mem::forget(file);
                Err(invalid())
            }
        }
    }

    fn open(
        self,
        parent: RawFd,
        name: &CStr,
        kind: u32,
        operation: impl FnOnce() -> io::Result<File>,
    ) -> io::Result<File> {
        let before = Identity::named(parent, name, false)?;
        if before.kind != kind || self.0.same_inode(before) {
            return Err(invalid());
        }
        // Only a genuinely absent initial name can report ENOENT. Losing
        // an observed entry during opening or post-check is a changed route.
        let file = operation().map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                invalid()
            } else {
                e
            }
        })?;
        let (file, actual) = self.classify(file)?;
        if actual != before
            || Identity::named(parent, name, false).map_err(|_| invalid())? != before
        {
            return Err(invalid());
        }
        Ok(file)
    }
}

fn open_root(x: Option<LeaseExclusion>) -> io::Result<File> {
    let open = || directory(libc::AT_FDCWD, c"/");
    match x {
        Some(x) => x.open(libc::AT_FDCWD, c"/", libc::S_IFDIR, open),
        None => open(),
    }
}

fn open_proc(x: Option<LeaseExclusion>) -> InternalResult<Proc> {
    match x {
        Some(x) => Proc::open_for_launch(x.0),
        None => Proc::open(),
    }
}

fn dir_stamp(dir: &File, x: Option<LeaseExclusion>) -> InternalResult<DirStamp> {
    if x.is_some() {
        DirStamp::read_launch(dir)
    } else {
        DirStamp::read(dir)
    }
}

fn open_down(
    parent: &File,
    name: &CStr,
    flags: i32,
    cross_mount: bool,
    kind: u32,
    x: Option<LeaseExclusion>,
) -> io::Result<File> {
    let open = || down(parent, name, flags, cross_mount);
    match x {
        Some(x) => x.open(parent.as_raw_fd(), name, kind, open),
        None => open(),
    }
}

fn followed_target(
    proc_dir: &File,
    name: &CStr,
    flags: i32,
    expected: Identity,
    x: Option<LeaseExclusion>,
) -> InternalResult<File> {
    // Follow ONLY the caller's authenticated numeric kernel magic link.
    guarded_proc_open_exact(
        proc_dir.as_raw_fd(),
        name,
        flags,
        expected.kind,
        x.map(|x| x.0),
        Some(expected),
    )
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

// A strict host proof has no POSIX lease to exclude, but still proves the
// exact named entry and held native object before and after every open.
fn open_host_named(
    parent: RawFd,
    name: &CStr,
    kind: u32,
    operation: impl FnOnce() -> io::Result<File>,
) -> InternalResult<File> {
    let before = Identity::named(parent, name, false)?;
    if before.kind != kind {
        return Err(invalid().into());
    }
    let file = operation()?;
    if Identity::read(&file)? != before || Identity::named(parent, name, false)? != before {
        return Err(invalid().into());
    }
    Ok(file)
}

struct SocketChain {
    dirs: Vec<(File, DirStamp)>,
    socket: File,
    stamp: FileStamp,
}

impl SocketChain {
    fn open(uid: u32, x: Option<LeaseExclusion>, strict: bool) -> InternalResult<Self> {
        let root = if strict && x.is_none() {
            open_host_named(libc::AT_FDCWD, c"/", libc::S_IFDIR, || {
                directory(libc::AT_FDCWD, c"/")
            })?
        } else {
            open_root(x)?
        };
        let stamp = |file: &File| -> InternalResult<DirStamp> {
            if strict {
                DirStamp::read_profile_route(file)
            } else {
                dir_stamp(file, x)
            }
        };
        let child = |parent: &File, name: &CStr, flags, cross, kind| -> InternalResult<File> {
            if strict && x.is_none() {
                open_host_named(parent.as_raw_fd(), name, kind, || {
                    down(parent, name, flags, cross)
                })
            } else {
                Ok(open_down(parent, name, flags, cross, kind, x)?)
            }
        };
        let root_stamp = stamp(&root)?.require(0, false, None)?;
        let uid_name = CString::new(uid.to_string())?;
        let mut dirs = vec![(root, root_stamp)];
        for (name, owner, private, cross) in [
            (c"run", 0, false, true),
            (c"user", 0, false, false),
            (uid_name.as_c_str(), uid, true, true),
        ] {
            let (parent, before) = dirs.last().ok_or_else(invalid)?;
            let dir = child(parent, name, libc::O_DIRECTORY, cross, libc::S_IFDIR)?;
            // DirStamp rejects a FUSE superblock for every held component.
            let current =
                stamp(&dir)?.require(owner, private, (!cross).then_some(before.id.mount))?;
            dirs.push((dir, current));
        }
        let (parent, runtime) = dirs.last().ok_or_else(invalid)?;
        let socket = child(parent, c"bus", 0, false, libc::S_IFSOCK)?;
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

    // Re-establish the pathname edges without fresh opens in the final
    // publisher-guard checkpoint. Output cleanup may tolerate a *replaced*
    // valid bus socket, but still requires the authenticated directory route.
    fn named_dirs(&self, uid: u32) -> InternalResult<()> {
        let uid_name = CString::new(uid.to_string())?;
        let (root, stamp) = self.dirs.first().ok_or_else(invalid)?;
        if DirStamp::read_profile_route(root)? != *stamp
            || Identity::named(libc::AT_FDCWD, c"/", false)? != stamp.id
        {
            return Err(invalid().into());
        }
        for (pair, name) in self
            .dirs
            .windows(2)
            .zip([c"run", c"user", uid_name.as_c_str()])
        {
            let (parent, _) = &pair[0];
            let (dir, before) = &pair[1];
            if DirStamp::at(parent, name)? != Some(*before)
                || DirStamp::read_profile_route(dir)? != *before
            {
                return Err(invalid().into());
            }
        }
        Ok(())
    }

    fn named_socket(&self, uid: u32) -> InternalResult<()> {
        self.named_dirs(uid)?;
        let (runtime, _) = self.dirs.last().ok_or_else(invalid)?;
        if FileStamp::at(runtime, c"bus")? != Some(self.stamp)
            || FileStamp::read(&self.socket)? != self.stamp
        {
            return Err(invalid().into());
        }
        Ok(())
    }

    fn revalidate(&self, uid: u32) -> InternalResult<()> {
        let current = Self::open(uid, None, false)?;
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
    fn open(
        proc: &Proc,
        chain: &SocketChain,
        path: &str,
        x: Option<LeaseExclusion>,
    ) -> InternalResult<Self> {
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
        let actual = followed_target(&dir, &name, PIN, chain.stamp.id, x)?;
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
        let fresh = Self::open(proc, chain, path, None)?;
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
    exclusion: Option<LeaseExclusion>,
    strict_profile: bool,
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
        Self::open_with_exclusion(None)
    }

    #[doc(hidden)]
    pub fn open_with_exclusion(exclusion: Option<LeaseExclusion>) -> Result<Self> {
        Self::open_mode(exclusion, exclusion.is_some())
    }

    // Only the typed internal host-mode context selects this path. Legacy
    // and trusted host opener entrypoints preserve their existing proof.
    pub(super) fn open_profile_v2_host() -> Result<Self> {
        Self::open_mode(None, true)
    }

    fn open_mode(exclusion: Option<LeaseExclusion>, strict_profile: bool) -> Result<Self> {
        let user = User::read().map_err(|_| SessionBusError::Identity)?;
        let runtime = format!("/run/user/{}", user.uid);
        let socket_path = format!("{runtime}/bus");
        let address = format!("unix:path={socket_path}");
        let environment = SessionEnv::read(&runtime, &address)?;
        let proc = if strict_profile && exclusion.is_none() {
            Proc::open_profile_v2_host()
        } else {
            open_proc(exclusion)
        }
        .map_err(|_| SessionBusError::Identity)?;
        proc.full_maps().map_err(|_| SessionBusError::Identity)?;
        let chain = SocketChain::open(user.uid, exclusion, strict_profile)
            .map_err(|_| SessionBusError::Socket)?;
        let link = SocketLink::open(&proc, &chain, &socket_path, exclusion)
            .map_err(|_| SessionBusError::Socket)?;
        let proof = Self {
            exclusion,
            strict_profile,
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

    pub(super) fn exclusion(&self) -> Option<LeaseExclusion> {
        self.exclusion
    }

    pub(super) fn is_strict_profile(&self) -> bool {
        self.strict_profile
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

    /// Short final checkpoint for strict profile-v2 after the full proof.
    /// Neither native route nor proc anchors/target are freshly opened.
    /// No identity-map reads, service transport or pathname fallback.
    pub(super) fn recheck_held_metadata(&self) -> Result<()> {
        if !self.strict_profile {
            return Err(SessionBusError::Changed);
        }
        self.check_local()?;
        self.chain
            .named_socket(self.user.uid)
            .map_err(|_| SessionBusError::Changed)?;
        self.proc
            .verify_fd_target(
                &self.link.dir,
                &self.link.link,
                &self.chain.socket,
                self.socket_path.as_bytes(),
            )
            .map_err(|_| SessionBusError::Changed)?;
        self.check_local()
    }

    /// Metadata-only checkpoint for already established full proof. The
    /// legacy path intentionally retains its historical fresh validation.
    pub fn recheck_metadata(&self) -> Result<()> {
        if self.strict_profile {
            return self.recheck_held_metadata();
        }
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
    fn open(
        proc: &Proc,
        file: &File,
        path: &str,
        x: Option<LeaseExclusion>,
    ) -> InternalResult<Self> {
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
        let actual = followed_target(&proc_dir, &name, PIN, identity, x)?;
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

    fn revalidate(
        &self,
        proc: &Proc,
        file: &File,
        path: &str,
        x: Option<LeaseExclusion>,
    ) -> InternalResult<()> {
        if x.is_some() {
            return proc.verify_fd_target(&self.proc_dir, &self.link, file, path.as_bytes());
        }
        let fresh = Self::open(proc, file, path, None)?;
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

fn setup_fd(file: File, exclusion: Option<LeaseExclusion>) -> InternalResult<File> {
    let (file, expected) = match exclusion {
        Some(x) => {
            let (file, id) = x.classify(file)?;
            (file, Some(id))
        }
        None => (file, None),
    };
    if file.as_raw_fd() >= 3 {
        return Ok(file);
    }
    // SAFETY: duplicate the live descriptor; successful F_DUPFD_CLOEXEC
    // returns a new independently owned descriptor outside stdio.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let duplicate = unsafe { File::from_raw_fd(fd) };
    if let Some(x) = exclusion {
        let (duplicate, actual) = x.classify(duplicate)?;
        if Some(actual) != expected {
            return Err(invalid().into());
        }
        Ok(duplicate)
    } else {
        Ok(duplicate)
    }
}

/// A new private output directory on the verified session runtime mount.
/// Only trusted launcher code may pass its literal socket name to the proxy.
/// The application receives only a separately pinned endpoint for staging.
pub struct ProxyOutputDir {
    exclusion: Option<LeaseExclusion>,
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
            let dir = setup_fd(
                open_down(
                    runtime,
                    &name,
                    libc::O_DIRECTORY,
                    false,
                    libc::S_IFDIR,
                    self.exclusion,
                )?,
                self.exclusion,
            )?;
            let stamp = dir_stamp(&dir, self.exclusion)?.require(
                self.user.uid,
                true,
                Some(runtime_stamp.id.mount),
            )?;
            let link = OutputLink::open(&self.proc, &dir, &path, self.exclusion)?;
            let result = ProxyOutputDir {
                exclusion: self.exclusion,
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
        if self.exclusion != proof.exclusion {
            return Err(invalid().into());
        }
        if self.exclusion.is_some() {
            proof.chain.named_dirs(proof.user.uid)?;
            let (runtime, stamp) = proof.chain.dirs.last().ok_or_else(invalid)?;
            let bus = FileStamp::at(runtime, c"bus")?.ok_or_else(invalid)?;
            if *stamp != self.runtime_stamp
                || bus.id.kind != libc::S_IFSOCK
                || bus.id.mount != stamp.id.mount
                || bus.uid != proof.user.uid
                || bus.links != 1
                || DirStamp::read_launch(&self.dir)? != self.stamp
                || DirStamp::at(runtime, &self.name)? != Some(self.stamp)
            {
                return Err(invalid().into());
            }
            return self
                .link
                .revalidate(&proof.proc, &self.dir, &self.path, self.exclusion);
        }
        let fresh = SocketChain::open(proof.user.uid, None, false)?;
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
        self.link
            .revalidate(&proof.proc, &self.dir, &self.path, self.exclusion)?;
        Ok(())
    }

    fn current_socket(&self) -> InternalResult<Option<(File, FileStamp)>> {
        match open_down(&self.dir, c"bus", 0, false, libc::S_IFSOCK, self.exclusion) {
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
        if self.exclusion != proof.exclusion {
            return Err(invalid().into());
        }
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
        if self.exclusion != proof.exclusion {
            return Err(invalid().into());
        }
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
        let file = setup_fd(file, self.exclusion)?;
        let link = OutputLink::open(&proof.proc, &file, &self.socket_path, self.exclusion)?;
        let socket = ProxyOutputSocket { file, stamp, link };
        self.recheck_socket(proof, &socket)?;
        Ok(socket)
    }

    pub fn recheck_socket(
        &self,
        proof: &SessionBusProof,
        socket: &ProxyOutputSocket,
    ) -> InternalResult<()> {
        if self.exclusion != proof.exclusion {
            return Err(invalid().into());
        }
        proof.recheck_metadata()?;
        self.current_directory(proof)?;
        let stamp = if self.exclusion.is_some() {
            FileStamp::at(&self.dir, c"bus")?.ok_or_else(invalid)?
        } else {
            self.current_socket()?.ok_or_else(invalid)?.1
        };
        if stamp != socket.stamp || FileStamp::read(&socket.file)? != socket.stamp {
            return Err(invalid().into());
        }
        socket
            .link
            .revalidate(&proof.proc, &socket.file, &self.socket_path, self.exclusion)?;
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
        let open = || {
            open_at(
                self.dir.as_raw_fd(),
                c".",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        let reader = match self.exclusion {
            Some(x) => x.open(self.dir.as_raw_fd(), c".", libc::S_IFDIR, open)?,
            None => open()?,
        };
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
            if self.exclusion != proof.exclusion {
                return Err(invalid().into());
            }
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
                saved.link.revalidate(
                    &proof.proc,
                    &saved.file,
                    &self.socket_path,
                    self.exclusion,
                )?;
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

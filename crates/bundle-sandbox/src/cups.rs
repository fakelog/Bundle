//! Local CUPS v1. Only one fixed root-owned native Unix socket and a
//! synthetic local-account identity are exposed. No connection, NSS lookup,
//! host configuration, credentials, home lookup or environment is consulted.
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fmt,
    fs::{File, Permissions},
    io::{self, Read, Seek, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::{FileExt, MetadataExt, PermissionsExt},
    },
};

pub(super) const SOCKET_PATH: &str = "/run/cups/cups.sock";
const MAX_PASSWD: u64 = 1024 * 1024;
const MAX_PATH: usize = 4095;
const MAX_NAME: usize = 64;
const NSSWITCH: &[u8] = b"passwd: files\n";
const SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const FUSE_MAGIC: libc::c_long = 0x65735546;
const PIN: libc::c_int = libc::O_PATH | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
type Result<T> = std::result::Result<T, CupsError>;

#[derive(Clone, Copy, Debug)]
pub(super) enum CupsError {
    Identity,
    Socket,
    Account,
    Memory,
    Changed,
}
impl CupsError {
    pub(super) fn diagnostic(&self) -> (&'static str, &'static str) {
        match self {
            Self::Identity => (
                "cups_identity_unverified",
                "Cannot authenticate the current non-root printing identity.",
            ),
            Self::Socket => (
                "cups_socket_unavailable",
                "The fixed local CUPS socket is absent or unsafe.",
            ),
            Self::Account => (
                "cups_account_unverified",
                "Cannot authenticate a unique local non-root printing account.",
            ),
            Self::Memory => (
                "cups_identity_snapshot_unavailable",
                "Cannot seal the synthetic printing identity.",
            ),
            Self::Changed => (
                "cups_resources_changed",
                "The checked printing resources or identity changed before launch.",
            ),
        }
    }
}
impl fmt::Display for CupsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for CupsError {}

fn invalid() -> io::Error {
    io::Error::other("unsafe CUPS resource")
}
fn opened(fd: libc::c_long) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success from the opening syscall yields a newly owned FD.
    let file = unsafe { File::from_raw_fd(fd as RawFd) };
    if file.as_raw_fd() >= 3 {
        return Ok(file);
    }
    // Keep setup descriptors clear of the child's standard streams.
    let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if high < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful F_DUPFD_CLOEXEC returns another owned descriptor.
    Ok(unsafe { File::from_raw_fd(high) })
}
fn open_raw(parent: RawFd, name: &[u8], flags: libc::c_int) -> io::Result<File> {
    let name = CString::new(name)?;
    // SAFETY: name is NUL-terminated, parent is a live dirfd or AT_FDCWD;
    // none of these callers use creation flags requiring a mode argument.
    opened(unsafe { libc::openat(parent, name.as_ptr(), flags | libc::O_CLOEXEC) }.into())
}
fn down(parent: &File, name: &[u8], flags: libc::c_int, cross: bool) -> io::Result<File> {
    let name = CString::new(name)?;
    // SAFETY: open_how is the three-u64 Linux UAPI record; unused fields zero.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = SAFE | if cross { 0 } else { libc::RESOLVE_NO_XDEV };
    // SAFETY: dirfd, C string and correctly sized record remain live.
    opened(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    })
}
fn root() -> io::Result<File> {
    open_raw(
        libc::AT_FDCWD,
        b"/",
        PIN | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}
fn fs_kind(file: &File) -> io::Result<libc::c_long> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs writes the supplied record for the live descriptor.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded.
    Ok(unsafe { stat.assume_init() }.f_type as libc::c_long)
}
fn stat(file: &File, mask: u32) -> io::Result<libc::statx> {
    let mut result = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: empty path addresses the live pinned FD; statx fills the record.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            mask,
            result.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful statx on the initialized record.
    let result = unsafe { result.assume_init() };
    if result.stx_mask & mask != mask {
        return Err(invalid());
    }
    Ok(result)
}
const ID_MASK: u32 = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
const DIR_MASK: u32 = ID_MASK | libc::STATX_MODE | libc::STATX_UID | libc::STATX_GID;
const FILE_MASK: u32 =
    DIR_MASK | libc::STATX_NLINK | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_CTIME;
#[derive(Clone, Copy, Eq, PartialEq)]
struct Id {
    mount: u64,
    dev: (u32, u32),
    ino: u64,
    kind: u32,
}
impl Id {
    fn from(s: &libc::statx) -> Self {
        Self {
            mount: s.stx_mnt_id,
            dev: (s.stx_dev_major, s.stx_dev_minor),
            ino: s.stx_ino,
            kind: u32::from(s.stx_mode) & libc::S_IFMT,
        }
    }
    fn read(f: &File) -> io::Result<Self> {
        Ok(Self::from(&stat(f, ID_MASK)?))
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct DirStamp {
    id: Id,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl DirStamp {
    fn from(s: &libc::statx) -> Self {
        Self {
            id: Id::from(s),
            mode: u32::from(s.stx_mode),
            uid: s.stx_uid,
            gid: s.stx_gid,
        }
    }
    fn read(f: &File) -> io::Result<Self> {
        if fs_kind(f)? == FUSE_MAGIC {
            return Err(invalid());
        }
        Ok(Self::from(&stat(f, DIR_MASK)?))
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    metadata: DirStamp,
    links: u32,
    len: u64,
    mtime: (i64, u32),
    ctime: (i64, u32),
}
impl Stamp {
    fn read(f: &File) -> io::Result<Self> {
        if fs_kind(f)? == FUSE_MAGIC {
            return Err(invalid());
        }
        let s = stat(f, FILE_MASK)?;
        Ok(Self {
            metadata: DirStamp::from(&s),
            links: s.stx_nlink,
            len: s.stx_size,
            mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
            ctime: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
        })
    }
}

fn decimal(raw: &[u8], max: u32) -> Option<u32> {
    if raw.is_empty()
        || raw.len() > 10
        || (raw.len() > 1 && raw[0] == b'0')
        || !raw.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let number = std::str::from_utf8(raw).ok()?.parse::<u32>().ok()?;
    (number <= max).then_some(number)
}
fn link_text(link: &File) -> io::Result<Vec<u8>> {
    let mut path = vec![0; MAX_PATH + 1];
    // SAFETY: link is an O_PATH symlink descriptor, buffer is writable.
    let n = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            path.as_mut_ptr().cast(),
            path.len(),
        )
    };
    if n <= 0 || n as usize >= path.len() {
        return Err(invalid());
    }
    path.truncate(n as usize);
    Ok(path)
}
fn proc_id(file: &File, mount: Option<u64>, kind: u32) -> io::Result<Id> {
    let id = Id::read(file)?;
    if fs_kind(file)? != libc::PROC_SUPER_MAGIC as libc::c_long
        || id.kind != kind
        || mount.is_some_and(|m| m != id.mount)
    {
        return Err(invalid());
    }
    Ok(id)
}

/// Genuine procfs self/FD anchors. Permit an outer PID namespace's numeric
/// self target only after checking that the followed kernel self link and
/// numeric directory are the same pinned object.
struct Proc {
    anchors: Vec<(File, Id)>,
}
impl Proc {
    fn open() -> io::Result<Self> {
        let root = root()?;
        let rid = Id::read(&root)?;
        let proc = down(&root, b"proc", PIN | libc::O_DIRECTORY, true)?;
        let pid = proc_id(&proc, None, libc::S_IFDIR)?;
        let mount = Some(pid.mount);
        let slink = open_raw(proc.as_raw_fd(), b"self", PIN | libc::O_NOFOLLOW)?;
        let sid = proc_id(&slink, mount, libc::S_IFLNK)?;
        let numeric = link_text(&slink)?;
        if decimal(&numeric, i32::MAX as u32)
            .filter(|n| *n != 0)
            .is_none()
        {
            return Err(invalid());
        }
        let process = down(&proc, &numeric, PIN | libc::O_DIRECTORY, false)?;
        let process_id = proc_id(&process, mount, libc::S_IFDIR)?;
        let self_dir = open_raw(proc.as_raw_fd(), b"self", PIN | libc::O_DIRECTORY)?;
        let again = open_raw(proc.as_raw_fd(), b"self", PIN | libc::O_NOFOLLOW)?;
        if proc_id(&self_dir, mount, libc::S_IFDIR)? != process_id
            || proc_id(&again, mount, libc::S_IFLNK)? != sid
            || link_text(&again)? != numeric
            || link_text(&slink)? != numeric
        {
            return Err(invalid());
        }
        let fd_dir = down(&process, b"fd", PIN | libc::O_DIRECTORY, false)?;
        let fdid = proc_id(&fd_dir, mount, libc::S_IFDIR)?;
        Ok(Self {
            anchors: vec![
                (root, rid),
                (proc, pid),
                (slink, sid),
                (process, process_id),
                (fd_dir, fdid),
            ],
        })
    }
    fn check(&self) -> io::Result<()> {
        let fresh = Self::open()?;
        for ((file, id), (other, other_id)) in self.anchors.iter().zip(&fresh.anchors) {
            if id != other_id || Id::read(file)? != *id || Id::read(other)? != *id {
                return Err(invalid());
            }
        }
        Ok(())
    }
    fn maps(&self) -> io::Result<()> {
        self.check()?;
        let (process, id) = &self.anchors[3];
        for name in [b"uid_map".as_slice(), b"gid_map".as_slice()] {
            let map = down(process, name, libc::O_RDONLY | libc::O_NONBLOCK, false)?;
            proc_id(&map, Some(id.mount), libc::S_IFREG)?;
            let mut bytes = Vec::new();
            map.take(257).read_to_end(&mut bytes)?;
            if bytes.len() > 256
                || std::str::from_utf8(&bytes)
                    .map_err(|_| invalid())?
                    .split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    != ["0", "0", "4294967295"]
            {
                return Err(invalid());
            }
        }
        self.check()
    }
    fn link(&self, chain: &Chain) -> io::Result<(File, Id)> {
        let (fds, id) = &self.anchors[4];
        let name = chain.leaf.as_raw_fd().to_string();
        let link = open_raw(fds.as_raw_fd(), name.as_bytes(), PIN | libc::O_NOFOLLOW)?;
        let link_id = proc_id(&link, Some(id.mount), libc::S_IFLNK)?;
        if link_text(&link)? != chain.plan.path {
            return Err(invalid());
        }
        let actual = open_raw(fds.as_raw_fd(), name.as_bytes(), PIN)?;
        if Stamp::read(&actual)? != chain.stamp || Stamp::read(&chain.leaf)? != chain.stamp {
            return Err(invalid());
        }
        let again = open_raw(fds.as_raw_fd(), name.as_bytes(), PIN | libc::O_NOFOLLOW)?;
        if proc_id(&again, Some(id.mount), libc::S_IFLNK)? != link_id
            || link_text(&again)? != chain.plan.path
            || link_text(&link)? != chain.plan.path
        {
            return Err(invalid());
        }
        self.check()?;
        Ok((link, link_id))
    }
    fn read(&self, chain: &Chain, limit: u64) -> io::Result<Vec<u8>> {
        if chain.stamp.metadata.id.kind != libc::S_IFREG || chain.stamp.len > limit {
            return Err(invalid());
        }
        let (link, link_id) = self.link(chain)?;
        let (fds, _) = &self.anchors[4];
        let name = chain.leaf.as_raw_fd().to_string();
        // The source was checked regular via O_PATH and the genuine kernel
        // procfd link. Reopen that FD, never the original caller pathname.
        let file = open_raw(
            fds.as_raw_fd(),
            name.as_bytes(),
            libc::O_RDONLY | libc::O_NONBLOCK,
        )?;
        if Stamp::read(&file)? != chain.stamp {
            return Err(invalid());
        }
        let mut bytes = vec![0; chain.stamp.len as usize];
        file.read_exact_at(&mut bytes, 0)?;
        let (fresh, fresh_id) = self.link(chain)?;
        if fresh_id != link_id
            || link_text(&link)? != chain.plan.path
            || link_text(&fresh)? != chain.plan.path
            || Stamp::read(&file)? != chain.stamp
        {
            return Err(invalid());
        }
        Ok(bytes)
    }
}

fn root_owned_dir(stamp: DirStamp) -> bool {
    stamp.id.kind == libc::S_IFDIR && stamp.uid == 0 && stamp.mode & 0o022 == 0
}
#[derive(Clone)]
struct Step {
    name: Vec<u8>,
    cross: bool,
}
fn step(name: &[u8], cross: bool) -> Step {
    Step {
        name: name.to_vec(),
        cross,
    }
}
#[derive(Clone, Copy)]
enum Leaf {
    Socket,
    Passwd,
}
impl Leaf {
    fn valid(self, s: Stamp) -> bool {
        let m = s.metadata;
        if s.links != 1 || m.uid != 0 {
            return false;
        }
        match self {
            // A CUPS socket normally admits local non-root clients. Its mode
            // need not be private; it is the protected parent and inode owner
            // that identify this fixed endpoint. Never connect to inspect it.
            Self::Socket => m.id.kind == libc::S_IFSOCK,
            Self::Passwd => {
                m.id.kind == libc::S_IFREG
                    && m.mode & 0o7022 == 0
                    && (1..=MAX_PASSWD).contains(&s.len)
            }
        }
    }
}
#[derive(Clone)]
struct Plan {
    dirs: Vec<Step>,
    name: Vec<u8>,
    kind: Leaf,
    path: Vec<u8>,
}
impl Plan {
    fn new(dirs: Vec<Step>, name: &[u8], kind: Leaf) -> Self {
        let mut path = Vec::new();
        for part in dirs
            .iter()
            .map(|s| s.name.as_slice())
            .chain(std::iter::once(name))
        {
            path.push(b'/');
            path.extend_from_slice(part);
        }
        Self {
            dirs,
            name: name.to_vec(),
            kind,
            path,
        }
    }
}
fn open_dirs(steps: &[Step]) -> io::Result<Vec<(File, DirStamp)>> {
    let root = root()?;
    let meta = DirStamp::read(&root)?;
    if !root_owned_dir(meta) {
        return Err(invalid());
    }
    let mut dirs = vec![(root, meta)];
    for s in steps {
        let (parent, old) = dirs.last().ok_or_else(invalid)?;
        let dir = down(parent, &s.name, PIN | libc::O_DIRECTORY, s.cross)?;
        let stamp = DirStamp::read(&dir)?;
        if !root_owned_dir(stamp) || (!s.cross && stamp.id.mount != old.id.mount) {
            return Err(invalid());
        }
        dirs.push((dir, stamp));
    }
    Ok(dirs)
}
fn same_dirs(before: &[(File, DirStamp)], after: &[(File, DirStamp)]) -> io::Result<()> {
    if before.len() != after.len() {
        return Err(invalid());
    }
    for ((f, old), (g, new)) in before.iter().zip(after) {
        if old != new || DirStamp::read(f)? != *old || DirStamp::read(g)? != *old {
            return Err(invalid());
        }
    }
    Ok(())
}

struct Chain {
    plan: Plan,
    dirs: Vec<(File, DirStamp)>,
    leaf: File,
    stamp: Stamp,
}
impl Chain {
    fn open(plan: Plan) -> io::Result<Self> {
        let dirs = open_dirs(&plan.dirs)?;
        let (parent, old) = dirs.last().ok_or_else(invalid)?;
        // No final symlink, mount crossing or special-file data open.
        let leaf = down(parent, &plan.name, PIN, false)?;
        let stamp = Stamp::read(&leaf)?;
        if stamp.metadata.id.mount != old.id.mount || !plan.kind.valid(stamp) {
            return Err(invalid());
        }
        Ok(Self {
            plan,
            dirs,
            leaf,
            stamp,
        })
    }
    fn check(&self) -> io::Result<()> {
        let fresh = Self::open(self.plan.clone())?;
        same_dirs(&self.dirs, &fresh.dirs)?;
        if self.stamp != fresh.stamp
            || Stamp::read(&self.leaf)? != self.stamp
            || Stamp::read(&fresh.leaf)? != self.stamp
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct User {
    uid: u32,
    gid: u32,
}
impl User {
    fn read() -> io::Result<Self> {
        let (mut uid, mut euid, mut suid) = (0, 0, 0);
        let (mut gid, mut egid, mut sgid) = (0, 0, 0);
        // SAFETY: six live writable ID values.
        if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
            || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
            || uid == 0
            || uid != euid
            || uid != suid
            || gid != egid
            || gid != sgid
        {
            return Err(invalid());
        }
        Ok(Self { uid, gid })
    }
}

// Reuse the exact audited native-root chain and genuine procfd proof for
// other fixed local service sockets. This wrapper never enters the CUPS
// account/configuration projection. The caller supplies compile-time fixed
// /run components and maps the structural errors to its own scope messages.
#[derive(Clone, Copy, Debug)]
pub(super) enum NativeSocketError {
    Identity,
    Socket,
    Changed,
}

pub(super) struct NativeSocketProof {
    user: User,
    proc: Proc,
    socket: Chain,
}

impl NativeSocketProof {
    pub(super) fn open(
        uid: u32,
        gid: u32,
        directory: &'static [u8],
        leaf: &'static [u8],
        path: &'static str,
    ) -> std::result::Result<Self, NativeSocketError> {
        let user = User::read().map_err(|_| NativeSocketError::Identity)?;
        if user.uid != uid || user.gid != gid {
            return Err(NativeSocketError::Identity);
        }
        let proc = Proc::open().map_err(|_| NativeSocketError::Identity)?;
        proc.maps().map_err(|_| NativeSocketError::Identity)?;
        let literal_component = |name: &[u8]| {
            !name.is_empty()
                && name != b"."
                && name != b".."
                && !name.contains(&b'/')
                && !name.contains(&0)
        };
        if !literal_component(directory) || !literal_component(leaf) {
            return Err(NativeSocketError::Socket);
        }
        let plan = Plan::new(
            vec![step(b"run", true), step(directory, false)],
            leaf,
            Leaf::Socket,
        );
        if plan.path.as_slice() != path.as_bytes() {
            return Err(NativeSocketError::Socket);
        }
        let socket = Chain::open(plan).map_err(|_| NativeSocketError::Socket)?;
        let proof = Self { user, proc, socket };
        proof.recheck()?;
        Ok(proof)
    }

    pub(super) fn socket(&self) -> &File {
        &self.socket.leaf
    }

    /// Full bounded identity-map validation before the publisher guard.
    /// No socket connection or content read is ever performed here.
    pub(super) fn recheck(&self) -> std::result::Result<(), NativeSocketError> {
        self.proc.maps().map_err(|_| NativeSocketError::Changed)?;
        self.recheck_metadata()
    }

    /// Final short metadata/procfd link check against the same held O_PATH
    /// descriptor, not a new endpoint and not an account or service query.
    pub(super) fn recheck_metadata(&self) -> std::result::Result<(), NativeSocketError> {
        let check = || -> io::Result<()> {
            if User::read()? != self.user {
                return Err(invalid());
            }
            self.socket.check()?;
            self.proc.link(&self.socket)?;
            if User::read()? != self.user {
                return Err(invalid());
            }
            Ok(())
        };
        check().map_err(|_| NativeSocketError::Changed)
    }
}

struct Probe {
    user: User,
    proc: Proc,
    socket: Chain,
    account: Chain,
}
impl Probe {
    fn new(uid: u32, gid: u32) -> Result<Self> {
        let user = User::read().map_err(|_| CupsError::Identity)?;
        if user.uid != uid || user.gid != gid {
            return Err(CupsError::Identity);
        }
        let proc = Proc::open().map_err(|_| CupsError::Identity)?;
        proc.maps().map_err(|_| CupsError::Identity)?;
        let socket_plan = Plan::new(
            vec![step(b"run", true), step(b"cups", false)],
            b"cups.sock",
            Leaf::Socket,
        );
        // Keep the fixed resource proof and its sandbox-visible endpoint in
        // agreement even if one of their definitions is changed later.
        if socket_plan.path.as_slice() != SOCKET_PATH.as_bytes() {
            return Err(CupsError::Socket);
        }
        let socket = Chain::open(socket_plan).map_err(|_| CupsError::Socket)?;
        let account = Chain::open(Plan::new(vec![step(b"etc", true)], b"passwd", Leaf::Passwd))
            .map_err(|_| CupsError::Account)?;
        let probe = Self {
            user,
            proc,
            socket,
            account,
        };
        probe.metadata()?;
        Ok(probe)
    }
    /// No account contents or server interaction during metadata inspection.
    fn metadata(&self) -> Result<()> {
        let check = || -> io::Result<()> {
            if User::read()? != self.user {
                return Err(invalid());
            }
            self.proc.maps()?;
            self.socket.check()?;
            self.proc.link(&self.socket)?;
            self.account.check()?;
            self.proc.link(&self.account)?;
            if User::read()? != self.user {
                return Err(invalid());
            }
            Ok(())
        };
        check().map_err(|_| CupsError::Changed)
    }
}

/// Passive metadata only, not readiness. Does not open passwd for data, resolve a username,
/// read any client/server configuration or connect to CUPS.
pub(super) fn observe() -> Result<()> {
    let user = User::read().map_err(|_| CupsError::Identity)?;
    Probe::new(user.uid, user.gid).map(|_| ())
}

fn safe_username(name: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name != b"root"
        && (name[0].is_ascii_alphabetic() || name[0] == b'_')
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
}

/// Parse only the pinned local account file, never libc/NSS lookups or HOME.
/// Reject ambiguous selected identity and malformed/compat database entries.
fn unique_account(bytes: &[u8], user: User) -> io::Result<String> {
    if bytes.len() > MAX_PASSWD as usize || bytes.contains(&0) || bytes.contains(&b'\r') {
        return Err(invalid());
    }
    let mut selected = None;
    let mut names = std::collections::BTreeMap::new();
    // Empty/comment lines and a final row without LF do not change the
    // account identity. Compatibility/NIS rows and malformed noncomments do.
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let fields: Vec<_> = line.split(|&b| b == b':').collect();
        if fields.len() != 7
            || fields[0].is_empty()
            || fields[0].starts_with(b"+")
            || fields[0].starts_with(b"-")
        {
            return Err(invalid());
        }
        let uid = decimal(fields[2], u32::MAX - 1).ok_or_else(invalid)?;
        let gid = decimal(fields[3], u32::MAX - 1).ok_or_else(invalid)?;
        *names.entry(fields[0]).or_insert(0usize) += 1;
        if uid == user.uid
            && (gid != user.gid
                || !safe_username(fields[0])
                || selected.replace(fields[0]).is_some())
        {
            return Err(invalid());
        }
    }
    let name = selected.ok_or_else(invalid)?;
    if names.get(name) != Some(&1) {
        return Err(invalid());
    }
    Ok(std::str::from_utf8(name).map_err(|_| invalid())?.to_owned())
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn sealed(name: &std::ffi::CStr, bytes: &[u8]) -> io::Result<File> {
    // SAFETY: name is a fixed nonsensitive NUL-terminated label; only known
    // Linux memfd flags, no disk-backed fallback, CLOEXEC from creation.
    let mut file = opened(
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) }
            .into(),
    )?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.set_permissions(Permissions::from_mode(0o400))?;
    // SAFETY: live fresh descriptor and integer seal mask.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: read-only descriptor query.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & SEALS != SEALS || file.metadata()?.len() != bytes.len() as u64 {
        return Err(invalid());
    }
    let mut check = vec![0; bytes.len()];
    file.read_exact_at(&mut check, 0)?;
    if check != bytes {
        return Err(invalid());
    }
    file.rewind()?;
    Ok(file)
}
fn memfd_metadata(file: &File, uid: u32, len: usize) -> io::Result<()> {
    let m = file.metadata()?;
    // SAFETY: live descriptor, read-only seal/flag/offset checks.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    let offset = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) };
    if !m.is_file()
        || m.uid() != uid
        || m.nlink() != 0
        || m.mode() & 0o7777 != 0o400
        || m.len() != len as u64
        || seals < 0
        || seals & SEALS != SEALS
        || flags < 0
        || flags & libc::FD_CLOEXEC == 0
        || offset != 0
    {
        return Err(invalid());
    }
    Ok(())
}
fn distinct(a: &File, b: &File) -> io::Result<()> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
        return Err(invalid());
    }
    Ok(())
}

pub(super) struct Snapshot {
    probe: Probe,
    username: String,
    checksum: [u8; 32],
    passwd: File,
    passwd_len: usize,
    nsswitch: File,
}
impl Snapshot {
    pub(super) fn prepare(uid: u32, gid: u32) -> Result<Self> {
        let probe = Probe::new(uid, gid)?;
        let account_bytes = probe
            .proc
            .read(&probe.account, MAX_PASSWD)
            .map_err(|_| CupsError::Account)?;
        let username =
            unique_account(&account_bytes, probe.user).map_err(|_| CupsError::Account)?;
        let checksum = digest(&account_bytes);
        // Only the validated literal username and actual UID/GID enter the
        // private passwd view. No other field from /etc/passwd is copied.
        let passwd_bytes = format!("{username}:x:{uid}:{gid}::/home/app:/usr/bin/false\n");
        let passwd_len = passwd_bytes.len();
        let passwd = sealed(c"bundle-cups-passwd", passwd_bytes.as_bytes())
            .map_err(|_| CupsError::Memory)?;
        let nsswitch = sealed(c"bundle-cups-nsswitch", NSSWITCH).map_err(|_| CupsError::Memory)?;
        let snapshot = Self {
            probe,
            username,
            checksum,
            passwd,
            passwd_len,
            nsswitch,
        };
        snapshot.recheck()?;
        Ok(snapshot)
    }
    pub(super) fn socket(&self) -> &File {
        &self.probe.socket.leaf
    }
    pub(super) fn passwd(&self) -> &File {
        &self.passwd
    }
    pub(super) fn nsswitch(&self) -> &File {
        &self.nsswitch
    }
    pub(super) fn username(&self) -> &str {
        &self.username
    }
    /// Full bounded account reread outside the publisher guard. The socket
    /// is only checked by pinned metadata, never connected to or read.
    pub(super) fn recheck(&self) -> Result<()> {
        self.recheck_metadata()?;
        let bytes = self
            .probe
            .proc
            .read(&self.probe.account, MAX_PASSWD)
            .map_err(|_| CupsError::Changed)?;
        if digest(&bytes) != self.checksum
            || unique_account(&bytes, self.probe.user).map_err(|_| CupsError::Changed)?
                != self.username
        {
            return Err(CupsError::Changed);
        }
        self.recheck_metadata()
    }
    /// Short final recheck uses identity maps, exact resource pins and sealed
    /// memfd metadata only, with no account contents or NSS/server access.
    pub(super) fn recheck_metadata(&self) -> Result<()> {
        self.probe.metadata()?;
        let uid = self.probe.user.uid;
        memfd_metadata(&self.passwd, uid, self.passwd_len)
            .and_then(|()| memfd_metadata(&self.nsswitch, uid, NSSWITCH.len()))
            .and_then(|()| distinct(&self.passwd, &self.nsswitch))
            .map_err(|_| CupsError::Changed)
    }
}

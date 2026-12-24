//! Strict, local X11 v1. Never open an authority path for data before pinning
//! the exact regular inode. Only a single matching MIT cookie reaches the
//! sandbox, through a sealed memfd; never connect to a socket during probing.
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::{CString, OsString},
    fmt,
    fs::{File, Permissions},
    io::{self, Read, Seek, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt, PermissionsExt},
        },
    },
};

const MAX_AUTH: u64 = 64 * 1024;
const MAX_RECORDS: usize = 128;
const MAX_PASSWD: u64 = 1024 * 1024;
const MAX_PATH: usize = 4095;
const MAX_DEPTH: usize = 64;
const MAGIC: &[u8] = b"MIT-MAGIC-COOKIE-1";
const FAMILY_LOCAL: u16 = 256;
pub(super) const SANDBOX_HOSTNAME: &str = "bundle-x11";
const SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const FUSE_MAGIC: libc::c_long = 0x65735546;
const PIN: libc::c_int = libc::O_PATH | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

type Result<T> = std::result::Result<T, X11Error>;

#[derive(Clone, Copy, Debug)]
pub(super) enum X11Error {
    Identity,
    Display,
    Socket,
    AuthorityLocation,
    AuthorityHostname,
    AuthorityMetadata,
    Account,
    Cookie,
    Memory,
    Changed,
}
impl X11Error {
    pub(super) fn diagnostic(&self) -> (&'static str, &'static str) {
        match self {
            Self::Identity => (
                "x11_identity_unverified",
                "Cannot authenticate the current non-root X11 session identity.",
            ),
            Self::Display => (
                "x11_display_unsupported",
                "DISPLAY is not a supported canonical local X11 display.",
            ),
            Self::Socket => (
                "x11_socket_unavailable",
                "The local X11 filesystem socket is absent or unsafe.",
            ),
            Self::AuthorityLocation => (
                "x11_authority_location_unsupported",
                "Xauthority location is not supported by the local X11 policy.",
            ),
            Self::AuthorityHostname => (
                "x11_authority_hostname_unsupported",
                "XAUTHLOCALHOSTNAME must be unset or match the actual local hostname exactly.",
            ),
            Self::AuthorityMetadata => (
                "x11_authority_unavailable",
                "The selected Xauthority is absent or has unsafe metadata.",
            ),
            Self::Account => (
                "x11_account_unverified",
                "Cannot authenticate a unique local non-root account home.",
            ),
            Self::Cookie => (
                "x11_cookie_unavailable",
                "Cannot select exactly one supported local X11 authorization record.",
            ),
            Self::Memory => (
                "x11_authority_snapshot_unavailable",
                "Cannot seal the local X11 authorization snapshot.",
            ),
            Self::Changed => (
                "x11_session_changed",
                "The checked X11 session or resources changed before launch.",
            ),
        }
    }
}
impl fmt::Display for X11Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for X11Error {}

fn invalid() -> io::Error {
    io::Error::other("unsafe X11 resource")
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
fn components(raw: &[u8]) -> Option<Vec<Vec<u8>>> {
    if raw.len() > MAX_PATH || raw.contains(&0) {
        return None;
    }
    let pieces: Vec<_> = raw.strip_prefix(b"/")?.split(|&b| b == b'/').collect();
    if pieces.len() > MAX_DEPTH
        || pieces
            .iter()
            .any(|p| p.is_empty() || *p == b"." || *p == b".." || p.len() > 255)
    {
        return None;
    }
    Some(pieces.into_iter().map(|p| p.to_vec()).collect())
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

#[derive(Clone, Copy)]
enum Rule {
    Root,
    Sticky,
    Private(u32),
    Home(u32),
}
impl Rule {
    fn valid(self, stamp: DirStamp) -> bool {
        stamp.id.kind == libc::S_IFDIR
            && match self {
                Self::Root => stamp.uid == 0 && stamp.mode & 0o022 == 0,
                Self::Sticky => stamp.uid == 0 && stamp.mode & libc::S_ISVTX != 0,
                Self::Private(uid) => stamp.uid == uid && stamp.mode & 0o077 == 0,
                Self::Home(uid) => stamp.uid == uid && stamp.mode & 0o022 == 0,
            }
    }
}
#[derive(Clone)]
struct Step {
    name: Vec<u8>,
    rule: Rule,
    cross: bool,
}
fn step(name: &[u8], rule: Rule, cross: bool) -> Step {
    Step {
        name: name.to_vec(),
        rule,
        cross,
    }
}
#[derive(Clone, Copy)]
enum Leaf {
    Socket(u32),
    Authority(u32),
    Passwd,
}
impl Leaf {
    fn valid(self, s: Stamp) -> bool {
        let m = s.metadata;
        if s.links != 1 {
            return false;
        }
        match self {
            Self::Socket(uid) => m.id.kind == libc::S_IFSOCK && (m.uid == uid || m.uid == 0),
            Self::Authority(uid) => {
                m.id.kind == libc::S_IFREG
                    && m.uid == uid
                    && matches!(m.mode & 0o7777, 0o600 | 0o400)
                    && (1..=MAX_AUTH).contains(&s.len)
            }
            Self::Passwd => {
                m.id.kind == libc::S_IFREG
                    && m.uid == 0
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
    if !Rule::Root.valid(meta) {
        return Err(invalid());
    }
    let mut dirs = vec![(root, meta)];
    for s in steps {
        let (parent, old) = dirs.last().ok_or_else(invalid)?;
        let dir = down(parent, &s.name, PIN | libc::O_DIRECTORY, s.cross)?;
        let stamp = DirStamp::read(&dir)?;
        if !s.rule.valid(stamp) || (!s.cross && stamp.id.mount != old.id.mount) {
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
#[derive(Clone, Eq, PartialEq)]
struct Env {
    display: Option<OsString>,
    authority: Option<OsString>,
    authority_hostname: Option<OsString>,
    runtime: Option<OsString>,
    home: Option<OsString>,
}
impl Env {
    fn read() -> Self {
        Self {
            display: env::var_os("DISPLAY"),
            authority: env::var_os("XAUTHORITY"),
            authority_hostname: env::var_os("XAUTHLOCALHOSTNAME"),
            runtime: env::var_os("XDG_RUNTIME_DIR"),
            home: env::var_os("HOME"),
        }
    }
}
struct Display {
    number: String,
    normalized: String,
}
impl Display {
    fn read(raw: Option<&OsString>) -> Result<Self> {
        let raw = raw.ok_or(X11Error::Display)?.as_bytes();
        let tail = raw
            .strip_prefix(b":")
            .or_else(|| raw.strip_prefix(b"unix:"))
            .ok_or(X11Error::Display)?;
        let mut fields = tail.split(|&b| b == b'.');
        let number = decimal(fields.next().ok_or(X11Error::Display)?, 65535)
            .ok_or(X11Error::Display)?
            .to_string();
        let screen = match fields.next() {
            Some(s) => Some(decimal(s, 255).ok_or(X11Error::Display)?),
            None => None,
        };
        if fields.next().is_some() {
            return Err(X11Error::Display);
        }
        let normalized = match screen {
            Some(s) => format!("unix:{number}.{s}"),
            None => format!("unix:{number}"),
        };
        Ok(Self { number, normalized })
    }
}
fn hostname() -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; 256];
    // SAFETY: this buffer has the supplied writable capacity.
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let end = bytes.iter().position(|&b| b == 0).ok_or_else(invalid)?;
    if end == 0 {
        return Err(invalid());
    }
    bytes.truncate(end);
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
struct Account {
    passwd: Chain,
    checksum: [u8; 32],
    home_steps: Vec<Step>,
    home_dirs: Vec<(File, DirStamp)>,
}
impl Account {
    fn open(proc: &Proc, uid: u32, home: &[u8]) -> Result<Self> {
        let parts = components(home).ok_or(X11Error::Account)?;
        let passwd = Chain::open(Plan::new(
            vec![step(b"etc", Rule::Root, true)],
            b"passwd",
            Leaf::Passwd,
        ))
        .map_err(|_| X11Error::Account)?;
        let account_bytes = proc
            .read(&passwd, MAX_PASSWD)
            .map_err(|_| X11Error::Account)?;
        unique_home(&account_bytes, uid, home).map_err(|_| X11Error::Account)?;
        let checksum = digest(&account_bytes);
        let mut home_steps = Vec::new();
        for part in &parts[..parts.len() - 1] {
            home_steps.push(step(part, Rule::Root, true));
        }
        // The home must be user-owned, with trusted root ancestry, on the
        // same mount as its final root-owned parent. No alias or symlink.
        home_steps.push(step(
            parts.last().ok_or(X11Error::Account)?,
            Rule::Home(uid),
            false,
        ));
        let home_dirs = open_dirs(&home_steps).map_err(|_| X11Error::Account)?;
        Ok(Self {
            passwd,
            checksum,
            home_steps,
            home_dirs,
        })
    }
    fn metadata(&self, proc: &Proc) -> io::Result<()> {
        self.passwd.check()?;
        proc.link(&self.passwd)?;
        same_dirs(&self.home_dirs, &open_dirs(&self.home_steps)?)
    }
}
fn unique_home(bytes: &[u8], uid: u32, home: &[u8]) -> io::Result<()> {
    if bytes.contains(&0) || bytes.contains(&b'\r') {
        return Err(invalid());
    }
    let mut selected_name = None;
    let mut names = std::collections::BTreeMap::new();
    let mut home_count = 0;
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let fields: Vec<_> = line.split(|&b| b == b':').collect();
        // NIS +/- pseudo entries are not an exact local account record.
        if fields.len() != 7 || fields[0].is_empty() || matches!(fields[0][0], b'+' | b'-') {
            return Err(invalid());
        }
        let account_uid = decimal(fields[2], u32::MAX - 1).ok_or_else(invalid)?;
        decimal(fields[3], u32::MAX - 1).ok_or_else(invalid)?;
        *names.entry(fields[0]).or_insert(0usize) += 1;
        if fields[5] == home {
            home_count += 1;
        }
        if account_uid == uid {
            if fields[0] == b"root"
                || fields[5] != home
                || selected_name.replace(fields[0]).is_some()
            {
                return Err(invalid());
            }
        }
    }
    let name = selected_name.ok_or_else(invalid)?;
    if names.get(name) != Some(&1) || home_count != 1 {
        return Err(invalid());
    }
    Ok(())
}

struct Probe {
    user: User,
    env: Env,
    display: Display,
    host: Vec<u8>,
    proc: Proc,
    socket: Chain,
    authority: Chain,
    account: Account,
}
impl Probe {
    fn new(uid: u32) -> Result<Self> {
        let user = User::read().map_err(|_| X11Error::Identity)?;
        if user.uid != uid {
            return Err(X11Error::Identity);
        }
        let proc = Proc::open().map_err(|_| X11Error::Identity)?;
        proc.maps().map_err(|_| X11Error::Identity)?;
        let env = Env::read();
        let display = Display::read(env.display.as_ref())?;
        let host = hostname().map_err(|_| X11Error::Identity)?;
        // Do not reinterpret the Xauthority selector when a session asks
        // clients to use a different hostname. Capture the raw override in
        // the same environment witness rechecked immediately before spawn.
        if env
            .authority_hostname
            .as_ref()
            .is_some_and(|value| value.as_bytes() != host.as_slice())
        {
            return Err(X11Error::AuthorityHostname);
        }
        let socket = Chain::open(Plan::new(
            vec![
                step(b"tmp", Rule::Sticky, true),
                step(b".X11-unix", Rule::Sticky, false),
            ],
            format!("X{}", display.number).as_bytes(),
            Leaf::Socket(uid),
        ))
        .map_err(|_| X11Error::Socket)?;
        let runtime = format!("/run/user/{uid}");
        if env
            .runtime
            .as_ref()
            .is_some_and(|value| value.as_bytes() != runtime.as_bytes())
        {
            return Err(X11Error::AuthorityLocation);
        }
        let home = env.home.as_ref().ok_or(X11Error::Account)?.as_bytes();
        let account = Account::open(&proc, uid, home)?;
        let runtime_suffix = env
            .authority
            .as_ref()
            .and_then(|a| a.as_bytes().strip_prefix(runtime.as_bytes()))
            .and_then(|p| p.strip_prefix(b"/"));
        let authority = if runtime_suffix.is_some() {
            if env.runtime.as_ref().map(|v| v.as_bytes()) != Some(runtime.as_bytes()) {
                return Err(X11Error::AuthorityLocation);
            }
            let raw = env
                .authority
                .as_ref()
                .ok_or(X11Error::AuthorityLocation)?
                .as_bytes();
            let parts = components(raw).ok_or(X11Error::AuthorityLocation)?;
            if parts.len() < 4 {
                return Err(X11Error::AuthorityLocation);
            }
            let mut dirs = vec![
                step(b"run", Rule::Root, true),
                step(b"user", Rule::Root, true),
                step(&parts[2], Rule::Private(uid), true),
            ];
            for part in &parts[3..parts.len() - 1] {
                dirs.push(step(part, Rule::Private(uid), false));
            }
            let file = Chain::open(Plan::new(
                dirs,
                parts.last().ok_or(X11Error::AuthorityLocation)?,
                Leaf::Authority(uid),
            ))
            .map_err(|_| X11Error::AuthorityMetadata)?;
            file
        } else {
            // Explicit invalid XAUTHORITY never falls back to HOME; only
            // absence or an exact account-home filename enters this branch.
            let mut path = home.to_vec();
            path.extend_from_slice(b"/.Xauthority");
            if path.len() > MAX_PATH
                || env
                    .authority
                    .as_ref()
                    .is_some_and(|a| a.as_bytes() != path.as_slice())
            {
                return Err(X11Error::AuthorityLocation);
            }
            let file = Chain::open(Plan::new(
                account.home_steps.clone(),
                b".Xauthority",
                Leaf::Authority(uid),
            ))
            .map_err(|_| X11Error::AuthorityMetadata)?;
            same_dirs(&account.home_dirs, &file.dirs).map_err(|_| X11Error::Account)?;
            file
        };
        let result = Self {
            user,
            env,
            display,
            host,
            proc,
            socket,
            authority,
            account,
        };
        result.metadata()?;
        Ok(result)
    }
    /// Strictly metadata and public environment/identity, no cookie bytes or
    /// passwd contents. Reopen all protected names with O_PATH pins.
    fn metadata(&self) -> Result<()> {
        let check = || -> io::Result<()> {
            if User::read()? != self.user || Env::read() != self.env || hostname()? != self.host {
                return Err(invalid());
            }
            self.proc.maps()?;
            self.socket.check()?;
            self.authority.check()?;
            self.proc.link(&self.authority)?;
            self.account.metadata(&self.proc)?;
            if User::read()? != self.user || Env::read() != self.env || hostname()? != self.host {
                return Err(invalid());
            }
            Ok(())
        };
        check().map_err(|_| X11Error::Changed)
    }
}

/// Passive inspection never reads Xauthority or connects to a socket. The
/// account proof reads only the bounded, root-controlled local account database.
pub(super) fn observe() -> Result<()> {
    let user = User::read().map_err(|_| X11Error::Identity)?;
    Probe::new(user.uid).map(|_| ())
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (front, rest) = input.split_at_checked(n).ok_or(X11Error::Cookie)?;
    *input = rest;
    Ok(front)
}
fn short(input: &mut &[u8]) -> Result<u16> {
    let field = take(input, 2)?;
    Ok(u16::from_be_bytes([field[0], field[1]]))
}
fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = short(input)? as usize;
    take(input, len)
}
fn select_cookie(mut bytes: &[u8], hostname: &[u8], number: &[u8]) -> Result<[u8; 16]> {
    if bytes.len() > MAX_AUTH as usize {
        return Err(X11Error::Cookie);
    }
    let mut selected = None;
    let mut records = 0;
    while !bytes.is_empty() {
        records += 1;
        if records > MAX_RECORDS {
            return Err(X11Error::Cookie);
        }
        let family = short(&mut bytes)?;
        let address = field(&mut bytes)?;
        let display = field(&mut bytes)?;
        let auth = field(&mut bytes)?;
        let data = field(&mut bytes)?;
        // The complete framing of every record must be valid. A compositor
        // can include an additional wildcard record alongside an exact local
        // one; ignore it, never select it (or an empty display number).
        // No nonmatching record is transferred to the sandbox.
        if family == FAMILY_LOCAL
            && !display.is_empty()
            && address == hostname
            && display == number
            && auth == MAGIC
        {
            let cookie: [u8; 16] = data.try_into().map_err(|_| X11Error::Cookie)?;
            if selected.replace(cookie).is_some() {
                return Err(X11Error::Cookie);
            }
        }
    }
    selected.ok_or(X11Error::Cookie)
}
fn authority_memfd(number: &[u8], cookie: &[u8; 16]) -> io::Result<File> {
    let mut encoded = FAMILY_LOCAL.to_be_bytes().to_vec();
    for field in [
        SANDBOX_HOSTNAME.as_bytes(),
        number,
        MAGIC,
        cookie.as_slice(),
    ] {
        encoded.extend_from_slice(&(field.len() as u16).to_be_bytes());
        encoded.extend_from_slice(field);
    }
    // SAFETY: fixed NUL-terminated, non-sensitive name and defined flags.
    let mut file = opened(
        unsafe {
            libc::memfd_create(
                c"bundle-x11-authority".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        }
        .into(),
    )?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(&encoded)?;
    file.set_permissions(Permissions::from_mode(0o400))?;
    // SAFETY: live fresh descriptor, integer seal mask; no writable mappings.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: read-only query of the live descriptor's seals.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & SEALS != SEALS || file.metadata()?.len() != encoded.len() as u64 {
        return Err(invalid());
    }
    let mut check = vec![0; encoded.len()];
    file.read_exact_at(&mut check, 0)?;
    if check != encoded {
        return Err(invalid());
    }
    file.rewind()?;
    Ok(file)
}

fn authority_metadata(file: &File, uid: u32, number: &[u8]) -> io::Result<()> {
    let expected = 2 + 8 + SANDBOX_HOSTNAME.len() + number.len() + MAGIC.len() + 16;
    let m = file.metadata()?;
    // SAFETY: these are read-only descriptor/offset queries on a live memfd.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    let offset = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) };
    if !m.is_file()
        || m.uid() != uid
        || m.nlink() != 0
        || m.mode() & 0o7777 != 0o400
        || m.len() != expected as u64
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

pub(super) struct Snapshot {
    probe: Probe,
    checksum: [u8; 32],
    authority: File,
}
impl Snapshot {
    pub(super) fn prepare(uid: u32) -> Result<Self> {
        let probe = Probe::new(uid)?;
        let bytes = probe
            .proc
            .read(&probe.authority, MAX_AUTH)
            .map_err(|_| X11Error::AuthorityMetadata)?;
        let checksum = digest(&bytes);
        let cookie = select_cookie(&bytes, &probe.host, probe.display.number.as_bytes())?;
        let authority = authority_memfd(probe.display.number.as_bytes(), &cookie)
            .map_err(|_| X11Error::Memory)?;
        let snapshot = Self {
            probe,
            checksum,
            authority,
        };
        snapshot.recheck()?;
        Ok(snapshot)
    }
    pub(super) fn socket(&self) -> &File {
        &self.probe.socket.leaf
    }
    pub(super) fn authority(&self) -> &File {
        &self.authority
    }
    pub(super) fn number(&self) -> &str {
        &self.probe.display.number
    }
    pub(super) fn display(&self) -> &str {
        &self.probe.display.normalized
    }
    /// Long content reads only outside the publisher-policy guard. Verify the
    /// entire selected file without exposing any raw cookie or file contents.
    pub(super) fn recheck(&self) -> Result<()> {
        self.recheck_metadata()?;
        let bytes = self
            .probe
            .proc
            .read(&self.probe.authority, MAX_AUTH)
            .map_err(|_| X11Error::Changed)?;
        if digest(&bytes) != self.checksum {
            return Err(X11Error::Changed);
        }
        let bytes = self
            .probe
            .proc
            .read(&self.probe.account.passwd, MAX_PASSWD)
            .map_err(|_| X11Error::Changed)?;
        if digest(&bytes) != self.probe.account.checksum {
            return Err(X11Error::Changed);
        }
        self.recheck_metadata()
    }
    /// Final short recheck never reads account or Xauthority contents.
    pub(super) fn recheck_metadata(&self) -> Result<()> {
        self.probe.metadata()?;
        authority_metadata(
            &self.authority,
            self.probe.user.uid,
            self.probe.display.number.as_bytes(),
        )
        .map_err(|_| X11Error::Changed)
    }
}

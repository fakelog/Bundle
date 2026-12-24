//! Fixed protected FUSE helper qualification. A driver is selected by kind,
//! never PATH or package input. Keep all selected directory/link/file pins
//! and higher-priority absences, then stage the exact regular executable.
//! All runtime host opens preserve the caller's borrowed POSIX digest lease.
use crate::FuseKind;
use bundle_core::Result;
use std::{
    collections::BTreeSet,
    error::Error,
    ffi::{CStr, CString, OsStr},
    fmt,
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::FileExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
const FUSE_MAGIC: libc::c_long = 0x65735546;
const AUTOFS_MAGIC: libc::c_long = 0x0187;
const PROC_MAGIC: libc::c_long = libc::PROC_SUPER_MAGIC as libc::c_long;
const MAX_LINK: usize = 1024;
const MAX_LINKS: usize = 4;
const MAX_WITNESS: usize = 512;

#[derive(Debug)]
pub struct FuseDriverError {
    kind: &'static str,
    detail: &'static str,
}
type Check<T> = std::result::Result<T, FuseDriverError>;
impl FuseDriverError {
    pub fn kind(&self) -> &'static str {
        self.kind
    }
    pub fn detail(&self) -> &'static str {
        self.detail
    }
    fn missing(detail: &'static str) -> Self {
        Self {
            kind: "missing",
            detail,
        }
    }
    fn unsupported(detail: &'static str) -> Self {
        Self {
            kind: "unsupported",
            detail,
        }
    }
    fn unknown(detail: &'static str) -> Self {
        Self {
            kind: "unknown",
            detail,
        }
    }
}
impl fmt::Display for FuseDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FUSE driver: {}", self.detail)
    }
}
impl Error for FuseDriverError {}
impl From<io::Error> for FuseDriverError {
    fn from(_: io::Error) -> Self {
        Self::unknown("cannot authenticate fixed driver metadata")
    }
}
fn changed() -> FuseDriverError {
    FuseDriverError::unknown("fixed driver or its authority changed during observation")
}
fn bad_witness() -> FuseDriverError {
    FuseDriverError::unknown("invalid staged driver witness")
}
fn unsafe_dir() -> FuseDriverError {
    FuseDriverError::unsupported("expected protected real system driver directories")
}
fn unsafe_link() -> FuseDriverError {
    FuseDriverError::unsupported("unsupported fixed driver symlink or dangling target")
}
fn unsafe_file() -> FuseDriverError {
    FuseDriverError::unsupported(
        "expected a root-owned regular executable without set-id bits or group/other write access",
    )
}
fn proc_error() -> FuseDriverError {
    FuseDriverError::unknown("cannot authenticate current-task procfs driver descriptor")
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    size: i64,
    mt: i64,
    mt_ns: i64,
    ct: i64,
    ct_ns: i64,
}
impl Stamp {
    #[allow(clippy::unnecessary_cast)]
    fn from_raw(s: libc::stat) -> Self {
        Self {
            dev: s.st_dev as u64,
            ino: s.st_ino as u64,
            mode: s.st_mode as u32,
            uid: s.st_uid,
            gid: s.st_gid,
            links: s.st_nlink as u64,
            size: s.st_size as i64,
            mt: s.st_mtime as i64,
            mt_ns: s.st_mtime_nsec as i64,
            ct: s.st_ctime as i64,
            ct_ns: s.st_ctime_nsec as i64,
        }
    }
    fn fd(file: &File) -> io::Result<Self> {
        let mut raw = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: exact owned descriptor and valid stat buffer.
        if unsafe { libc::fstat(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::from_raw(unsafe { raw.assume_init() }))
    }
    // Direct syscall allowed by the existing driver seccomp filter. No
    // allocation, process name lookup or environment access in this hook.
    fn child_fd(file: &File) -> io::Result<Self> {
        let mut raw = MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::syscall(libc::SYS_fstat, file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::from_raw(unsafe { raw.assume_init() }))
    }
    fn at(parent: RawFd, name: &CStr, follow: bool) -> io::Result<Option<Self>> {
        let mut raw = MaybeUninit::<libc::stat>::uninit();
        let flags = libc::AT_NO_AUTOMOUNT | if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
        // SAFETY: one exact relative name (or the literal root), no data opening.
        if unsafe { libc::fstatat(parent, name.as_ptr(), raw.as_mut_ptr(), flags) } != 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error)
            };
        }
        Ok(Some(Self::from_raw(unsafe { raw.assume_init() })))
    }
    fn inode(self) -> (u64, u64) {
        (self.dev, self.ino)
    }
    fn kind(self) -> u32 {
        self.mode & libc::S_IFMT
    }
    fn identity(self, other: Self) -> bool {
        self.inode() == other.inode() && self.kind() == other.kind()
    }
    fn directory(self) -> bool {
        self.kind() == libc::S_IFDIR && self.mode & 0o022 == 0
    }
    fn host_dir(self) -> bool {
        self.directory() && self.uid == 0
    }
    fn host_link(self) -> bool {
        self.kind() == libc::S_IFLNK && self.uid == 0
    }
    fn executable(self) -> bool {
        self.kind() == libc::S_IFREG
            && self.mode & 0o6022 == 0
            && self.mode & 0o111 != 0
            && self.size >= 64
    }
    fn host_executable(self) -> bool {
        self.executable() && self.uid == 0
    }
    fn mapped_matches(self, mut actual: Self) -> bool {
        // Outer userns may map host numeric owner/group differently. All
        // other metadata of the exact staged executable must remain equal.
        actual.uid = self.uid;
        actual.gid = self.gid;
        actual == self
    }
    fn encode(self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.dev,
            self.ino,
            self.mode,
            self.uid,
            self.gid,
            self.links,
            self.size,
            self.mt,
            self.mt_ns,
            self.ct,
            self.ct_ns
        )
    }
    fn decode(raw: &str) -> Check<Self> {
        if raw.len() > 256 {
            return Err(bad_witness());
        }
        let mut fields = raw.split(':');
        let mut field = || fields.next().ok_or_else(bad_witness);
        let value = Self {
            dev: field()?.parse().map_err(|_| bad_witness())?,
            ino: field()?.parse().map_err(|_| bad_witness())?,
            mode: field()?.parse().map_err(|_| bad_witness())?,
            uid: field()?.parse().map_err(|_| bad_witness())?,
            gid: field()?.parse().map_err(|_| bad_witness())?,
            links: field()?.parse().map_err(|_| bad_witness())?,
            size: field()?.parse().map_err(|_| bad_witness())?,
            mt: field()?.parse().map_err(|_| bad_witness())?,
            mt_ns: field()?.parse().map_err(|_| bad_witness())?,
            ct: field()?.parse().map_err(|_| bad_witness())?,
            ct_ns: field()?.parse().map_err(|_| bad_witness())?,
        };
        if fields.next().is_some()
            || value.encode() != raw
            || !value.host_executable()
            || value.mode & !0o177777 != 0
            || !(0..1_000_000_000).contains(&value.mt_ns)
            || !(0..1_000_000_000).contains(&value.ct_ns)
        {
            return Err(bad_witness());
        }
        Ok(value)
    }
}

// Genuine proc directory/link metadata can change merely because another
// FD was opened. Compare its kernel inode/type on the constrained proc
// mount, plus exact link text separately; all native host/stage driver
// inodes (including regular data reopens) require the full stamp.
#[derive(Clone, Copy)]
enum Match {
    Exact,
    ProcIdentity,
}
impl Match {
    fn matches(self, a: Stamp, b: Stamp) -> bool {
        match self {
            Self::Exact => a == b,
            Self::ProcIdentity => a.identity(b),
        }
    }
}

#[derive(Clone, Copy)]
struct Lease<'a> {
    profile: Option<&'a File>,
    inode: Option<(u64, u64)>,
}
impl<'a> Lease<'a> {
    fn new(profile: Option<&'a File>) -> Check<Self> {
        let inode = if let Some(profile) = profile {
            let stamp = Stamp::fd(profile)?;
            if stamp.kind() != libc::S_IFDIR {
                return Err(changed());
            }
            Some(stamp.inode())
        } else {
            None
        };
        Ok(Self { profile, inode })
    }
    fn check(self) -> Check<()> {
        if let Some(profile) = self.profile {
            let now = Stamp::fd(profile)?;
            if Some(now.inode()) != self.inode || now.kind() != libc::S_IFDIR {
                return Err(changed());
            }
        }
        Ok(())
    }
    fn reject_alias(self, stamp: Stamp) -> Check<()> {
        self.check()?;
        if Some(stamp.inode()) == self.inode {
            return Err(changed());
        }
        Ok(())
    }
    // Immediately after any new open/dup, before any safe Drop/type check,
    // prove the descriptor is not the leased inode. If that is uncertain,
    // retain just that possible alias until process exit and fail closed.
    fn owned(self, raw: libc::c_long, expected: Stamp, compare: Match) -> Check<File> {
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(raw as RawFd) };
        let stamp = match Stamp::fd(&file) {
            Ok(stamp) if Some(stamp.inode()) != self.inode => stamp,
            _ => {
                if self.inode.is_some() {
                    std::mem::forget(file);
                }
                return Err(changed());
            }
        };
        if !compare.matches(stamp, expected) {
            return Err(changed());
        }
        self.check()?;
        // Only after immediate post-fstat lease exclusion is it safe to
        // inspect flags (or drop the descriptor on a failed flag check).
        let fd_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        if fd_flags < 0 || fd_flags & libc::FD_CLOEXEC == 0 {
            return Err(changed());
        }
        Ok(file)
    }
    fn duplicate(self, file: &File, expected: Stamp, compare: Match) -> Check<File> {
        let before = Stamp::fd(file)?;
        self.reject_alias(before)?;
        if !compare.matches(before, expected) {
            return Err(changed());
        }
        let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        let duplicate = self.owned(raw.into(), expected, compare)?;
        Ok(duplicate)
    }
    #[allow(clippy::too_many_arguments)] // Keep the exact pinned identity and resolution constraints explicit.
    fn open_expected(
        self,
        parent: RawFd,
        name: &CStr,
        flags: i32,
        expected: Stamp,
        follow: bool,
        resolution: Option<u64>,
        compare: Match,
    ) -> Check<File> {
        // Every opening operation freshly classifies the exact leaf and
        // rejects a stable lease alias, including authentic proc magic links.
        self.reject_alias(expected)?;
        let before = Stamp::at(parent, name, follow)?.ok_or_else(changed)?;
        self.reject_alias(before)?;
        if !compare.matches(before, expected) {
            return Err(changed());
        }
        let flags = flags | libc::O_CLOEXEC;
        let raw = if let Some(resolution) = resolution {
            let mut how: libc::open_how = unsafe { std::mem::zeroed() };
            how.flags = flags as u64;
            how.resolve = resolution;
            // SAFETY: initialized open_how and exact live relative component.
            unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    parent,
                    name.as_ptr(),
                    &how as *const libc::open_how,
                    std::mem::size_of_val(&how),
                )
            }
        } else {
            // Only fixed literal root/child or already authenticated exact
            // kernel proc link-follow; no create, truncate, or shell path.
            unsafe { libc::openat(parent, name.as_ptr(), flags) }.into()
        };
        let file = self.owned(raw, expected, compare)?;
        let file = if file.as_raw_fd() < 3 {
            self.duplicate(&file, expected, compare)?
        } else {
            file
        };
        if Stamp::at(parent, name, follow)?.is_none_or(|after| !compare.matches(after, expected)) {
            return Err(changed());
        }
        Ok(file)
    }
}
fn fs_kind(file: &File) -> Check<libc::c_long> {
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { raw.assume_init() }.f_type as libc::c_long)
}
fn native(fs: libc::c_long) -> Check<()> {
    if matches!(fs, FUSE_MAGIC | AUTOFS_MAGIC) {
        return Err(FuseDriverError::unsupported(
            "FUSE or inactive automount driver ancestry is unsupported",
        ));
    }
    Ok(())
}
fn read_link(file: &File) -> Check<Vec<u8>> {
    let mut bytes = vec![0; MAX_LINK];
    // SAFETY: empty path reads the actual pinned nofollow symlink, not a target.
    let n = unsafe {
        libc::readlinkat(
            file.as_raw_fd(),
            c"".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if n == 0 || n as usize >= bytes.len() {
        return Err(unsafe_link());
    }
    bytes.truncate(n as usize);
    Ok(bytes)
}
struct Pin {
    file: Arc<File>,
    stamp: Stamp,
    fs: libc::c_long,
    link: Option<Vec<u8>>,
    compare: Match,
}
impl Pin {
    fn open(
        lease: Lease<'_>,
        parent: RawFd,
        name: &CStr,
        stamp: Stamp,
        constrained: bool,
    ) -> Check<Self> {
        Self::open_matched(lease, parent, name, stamp, constrained, Match::Exact)
    }
    fn open_matched(
        lease: Lease<'_>,
        parent: RawFd,
        name: &CStr,
        stamp: Stamp,
        constrained: bool,
        compare: Match,
    ) -> Check<Self> {
        let file = lease.open_expected(
            parent,
            name,
            PIN,
            stamp,
            false,
            constrained.then_some(SAFE | libc::RESOLVE_NO_XDEV),
            compare,
        )?;
        // The raw opening result was post-fstat lease-checked before this.
        let fs = fs_kind(&file)?;
        native(fs)?;
        if matches!(compare, Match::ProcIdentity) && fs != PROC_MAGIC {
            return Err(proc_error());
        }
        let link = if stamp.kind() == libc::S_IFLNK {
            Some(read_link(&file)?)
        } else {
            None
        };
        let pin = Self {
            file: Arc::new(file),
            stamp,
            fs,
            link,
            compare,
        };
        pin.check_name(lease, parent, name)?;
        Ok(pin)
    }
    fn check_fd(&self) -> Check<()> {
        if !self.compare.matches(Stamp::fd(&self.file)?, self.stamp)
            || fs_kind(&self.file)? != self.fs
        {
            return Err(changed());
        }
        native(self.fs)?;
        if let Some(raw) = &self.link
            && read_link(&self.file)? != *raw
        {
            return Err(changed());
        }
        Ok(())
    }
    fn check_name(&self, lease: Lease<'_>, parent: RawFd, name: &CStr) -> Check<()> {
        lease.reject_alias(self.stamp)?;
        self.check_fd()?;
        if Stamp::at(parent, name, false)?.is_none_or(|now| !self.compare.matches(now, self.stamp))
        {
            return Err(changed());
        }
        Ok(())
    }
}
fn absent(parent: RawFd, name: &CStr) -> Check<()> {
    if Stamp::at(parent, name, false)?.is_some() || Stamp::at(parent, name, false)?.is_some() {
        return Err(changed());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Expected {
    Directory,
    DirectoryOrLink,
    ExecutableOrLink,
}
impl Expected {
    fn check(self, stamp: Stamp) -> Check<()> {
        match self {
            Self::Directory if stamp.host_dir() => Ok(()),
            Self::DirectoryOrLink if stamp.host_dir() || stamp.host_link() => Ok(()),
            Self::ExecutableOrLink if stamp.host_executable() || stamp.host_link() => Ok(()),
            Self::Directory | Self::DirectoryOrLink => Err(unsafe_dir()),
            Self::ExecutableOrLink => Err(unsafe_file()),
        }
    }
}
struct Node {
    parent: Option<usize>,
    name: CString,
    pin: Option<Pin>,
}
struct Tree<'a> {
    lease: Lease<'a>,
    nodes: Vec<Node>,
}
impl<'a> Tree<'a> {
    fn new(lease: Lease<'a>) -> Check<Self> {
        let stamp = Stamp::at(libc::AT_FDCWD, c"/", false)?.ok_or_else(unsafe_dir)?;
        Expected::Directory.check(stamp)?;
        let root = Pin::open(lease, libc::AT_FDCWD, c"/", stamp, false)?;
        Ok(Self {
            lease,
            nodes: vec![Node {
                parent: None,
                name: CString::new("/").map_err(|_| changed())?,
                pin: Some(root),
            }],
        })
    }
    fn pin(&self, index: usize) -> Check<&Pin> {
        self.nodes
            .get(index)
            .and_then(|node| node.pin.as_ref())
            .ok_or_else(changed)
    }
    fn parent_fd(&self, parent: Option<usize>) -> Check<RawFd> {
        match parent {
            None => Ok(libc::AT_FDCWD),
            Some(index) => {
                let pin = self.pin(index)?;
                pin.check_fd()?;
                if !pin.stamp.host_dir() {
                    return Err(unsafe_dir());
                }
                Ok(pin.file.as_raw_fd())
            }
        }
    }
    fn check_node(&self, index: usize) -> Check<()> {
        let node = self.nodes.get(index).ok_or_else(changed)?;
        let parent = self.parent_fd(node.parent)?;
        match &node.pin {
            Some(pin) => pin.check_name(self.lease, parent, &node.name),
            None => absent(parent, &node.name),
        }
    }
    fn observe(&mut self, parent: usize, name: &CStr, expected: Expected) -> Check<Option<usize>> {
        if let Some(index) = self
            .nodes
            .iter()
            .position(|node| node.parent == Some(parent) && node.name.as_c_str() == name)
        {
            self.check_node(index)?;
            if let Some(pin) = &self.nodes[index].pin {
                expected.check(pin.stamp)?;
                return Ok(Some(index));
            }
            return Ok(None);
        }
        let fd = self.parent_fd(Some(parent))?;
        let pin = match Stamp::at(fd, name, false)? {
            Some(stamp) => {
                expected.check(stamp)?;
                Some(Pin::open(self.lease, fd, name, stamp, false)?)
            }
            None => {
                absent(fd, name)?;
                None
            }
        };
        let index = self.nodes.len();
        let present = pin.is_some();
        self.nodes.push(Node {
            parent: Some(parent),
            name: name.to_owned(),
            pin,
        });
        Ok(present.then_some(index))
    }
    fn recheck(&self) -> Check<()> {
        self.lease.check()?;
        for index in 0..self.nodes.len() {
            self.check_node(index)?;
        }
        self.check_node(0)?;
        self.lease.check()
    }
    fn aliased_dir(
        &mut self,
        usr: usize,
        leaf: &CStr,
        target: &CStr,
        relative: &[u8],
        absolute: &[u8],
    ) -> Check<Option<usize>> {
        let Some(index) = self.observe(usr, leaf, Expected::DirectoryOrLink)? else {
            return Ok(None);
        };
        let pin = self.pin(index)?;
        if pin.stamp.host_dir() {
            return Ok(Some(index));
        }
        if pin.link.as_deref() != Some(relative) && pin.link.as_deref() != Some(absolute) {
            return Err(unsafe_link());
        }
        // Never traverse the symlink itself. Re-pin only the exact typed
        // real target under held /usr; missing target is a dangling alias.
        Ok(Some(
            self.observe(usr, target, Expected::Directory)?
                .ok_or_else(unsafe_link)?,
        ))
    }
    fn directory(&mut self, slot: Slot) -> Check<Option<usize>> {
        let Some(usr) = self.observe(0, c"usr", Expected::Directory)? else {
            return Ok(None);
        };
        match slot {
            Slot::Libexec => {
                let Some(libexec) =
                    self.aliased_dir(usr, c"libexec", c"lib", b"lib", b"/usr/lib")?
                else {
                    return Ok(None);
                };
                self.observe(libexec, c"bundle", Expected::Directory)
            }
            Slot::Bin => self.observe(usr, c"bin", Expected::Directory),
            Slot::Sbin => self.aliased_dir(usr, c"sbin", c"bin", b"bin", b"/usr/bin"),
            Slot::Local => {
                let Some(local) = self.observe(usr, c"local", Expected::Directory)? else {
                    return Ok(None);
                };
                self.observe(local, c"bin", Expected::Directory)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Slot {
    Libexec,
    Bin,
    Sbin,
    Local,
}
const SEARCH: [Slot; 4] = [Slot::Libexec, Slot::Bin, Slot::Sbin, Slot::Local];
impl Slot {
    fn path(self) -> &'static str {
        match self {
            Self::Libexec => "/usr/libexec/bundle",
            Self::Bin => "/usr/bin",
            Self::Sbin => "/usr/sbin",
            Self::Local => "/usr/local/bin",
        }
    }
}
fn leaf_name(kind: FuseKind) -> &'static CStr {
    match kind {
        FuseKind::Erofs => c"erofsfuse",
        FuseKind::Squashfs => c"squashfuse_ll",
        FuseKind::Dwarfs => c"dwarfs",
    }
}
fn basename(raw: &[u8]) -> Check<CString> {
    if raw.is_empty()
        || raw.len() > 255
        || raw[0] == b'.'
        || !raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(unsafe_link());
    }
    CString::new(raw).map_err(|_| unsafe_link())
}
fn link_target(current: Slot, raw: &[u8]) -> Check<(Slot, CString)> {
    if raw.starts_with(b"/") {
        for slot in SEARCH {
            let prefix = slot.path().as_bytes();
            if let Some(name) = raw
                .strip_prefix(prefix)
                .and_then(|tail| tail.strip_prefix(b"/"))
            {
                return Ok((slot, basename(name)?));
            }
        }
        Err(unsafe_link())
    } else {
        Ok((current, basename(raw)?))
    }
}
fn resolve<'a>(kind: FuseKind, lease: Lease<'a>) -> Check<(Tree<'a>, usize, PathBuf)> {
    let mut tree = Tree::new(lease)?;
    for slot in SEARCH {
        let Some(dir) = tree.directory(slot)? else {
            continue;
        };
        let Some(mut index) = tree.observe(dir, leaf_name(kind), Expected::ExecutableOrLink)?
        else {
            continue;
        };
        let mut slot = slot;
        let mut name = leaf_name(kind).to_owned();
        let mut visited = BTreeSet::new();
        loop {
            let pin = tree.pin(index)?;
            if pin.stamp.host_executable() {
                tree.recheck()?;
                let path = Path::new(slot.path()).join(OsStr::from_bytes(name.to_bytes()));
                return Ok((tree, index, path));
            }
            if visited.len() == MAX_LINKS || !visited.insert(pin.stamp.inode()) {
                return Err(unsafe_link());
            }
            let (target, next) = link_target(slot, pin.link.as_deref().ok_or_else(unsafe_link)?)?;
            let dir = tree.directory(target)?.ok_or_else(unsafe_link)?;
            index = tree
                .observe(dir, &next, Expected::ExecutableOrLink)?
                .ok_or_else(unsafe_link)?;
            slot = target;
            name = next;
        }
    }
    tree.recheck()?;
    Err(FuseDriverError::missing(
        "no fixed supported driver installation was found",
    ))
}

fn numeric(raw: &[u8]) -> Check<CString> {
    if raw.is_empty() || raw.len() > 10 || raw[0] == b'0' || !raw.iter().all(u8::is_ascii_digit) {
        return Err(proc_error());
    }
    let value = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|n| *n > 0);
    if value.is_none() {
        return Err(proc_error());
    }
    CString::new(raw).map_err(|_| proc_error())
}
fn proc_pin(lease: Lease<'_>, parent: &Pin, name: &CStr, kind: u32, dev: u64) -> Check<Pin> {
    let stamp = Stamp::at(parent.file.as_raw_fd(), name, false)?.ok_or_else(proc_error)?;
    if stamp.kind() != kind || stamp.dev != dev {
        return Err(proc_error());
    }
    // Every numeric descendant and nofollow symlink pin is anchored under
    // the genuine proc root and NO_XDEV. No new statx requirement.
    let pin = Pin::open_matched(
        lease,
        parent.file.as_raw_fd(),
        name,
        stamp,
        true,
        Match::ProcIdentity,
    )?;
    if pin.fs != PROC_MAGIC || pin.stamp.dev != dev {
        return Err(proc_error());
    }
    Ok(pin)
}
fn same_proc(a: &Pin, b: &Pin) -> bool {
    a.stamp.identity(b.stamp) && a.fs == b.fs && a.link == b.link
}
fn follow_task(lease: Lease<'_>, proc: &Pin, name: &CStr, target: &Pin) -> Check<()> {
    // Only the genuine already checked kernel self and thread-self links
    // with canonical relative numeric destinations. Confirm actual resolution
    // to the held task object before any numeric FD authority is used.
    let stamp = Stamp::fd(&target.file)?;
    if !stamp.identity(target.stamp)
        || stamp.kind() != libc::S_IFDIR
        || fs_kind(&target.file)? != PROC_MAGIC
    {
        return Err(proc_error());
    }
    let file = lease.open_expected(
        proc.file.as_raw_fd(),
        name,
        libc::O_PATH | libc::O_DIRECTORY,
        stamp,
        true,
        Some(libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_MAGICLINKS),
        Match::ProcIdentity,
    )?;
    if fs_kind(&file)? != PROC_MAGIC || !Stamp::fd(&file)?.identity(stamp) {
        return Err(proc_error());
    }
    Ok(())
}

// Authenticate the actual current task (whose kernel PID may be rendered
// in an outer PID namespace). The leader's numeric FD directory is recorded
// too for the single-thread staged helper's literal /proc/self/fd/N exec.
struct ProcProof<'a> {
    lease: Lease<'a>,
    staged: bool,
    root: Pin,
    proc: Pin,
    self_link: Pin,
    thread_link: Pin,
    process: Pin,
    tasks: Pin,
    thread: Pin,
    task_fds: Pin,
    leader_fds: Option<Pin>,
    pid: CString,
    tid: CString,
}
impl<'a> ProcProof<'a> {
    fn open(lease: Lease<'a>, staged: bool) -> Check<Self> {
        let proof = Self::snapshot(lease, staged)?;
        proof.check()?;
        Ok(proof)
    }
    fn snapshot(lease: Lease<'a>, staged: bool) -> Check<Self> {
        let root_stamp = Stamp::at(libc::AT_FDCWD, c"/", false)?.ok_or_else(proc_error)?;
        if !root_stamp.directory() || (!staged && !root_stamp.host_dir()) {
            return Err(proc_error());
        }
        let root = Pin::open(lease, libc::AT_FDCWD, c"/", root_stamp, false)?;
        let stamp = Stamp::at(root.file.as_raw_fd(), c"proc", false)?.ok_or_else(proc_error)?;
        if stamp.kind() != libc::S_IFDIR {
            return Err(proc_error());
        }
        let proc = Pin::open_matched(
            lease,
            root.file.as_raw_fd(),
            c"proc",
            stamp,
            false,
            Match::ProcIdentity,
        )?;
        if proc.fs != PROC_MAGIC {
            return Err(proc_error());
        }
        let dev = proc.stamp.dev;
        let self_link = proc_pin(lease, &proc, c"self", libc::S_IFLNK, dev)?;
        let thread_link = proc_pin(lease, &proc, c"thread-self", libc::S_IFLNK, dev)?;
        let pid = numeric(self_link.link.as_deref().ok_or_else(proc_error)?)?;
        let prefix = [pid.to_bytes(), b"/task/"].concat();
        let tid = numeric(
            thread_link
                .link
                .as_deref()
                .ok_or_else(proc_error)?
                .strip_prefix(prefix.as_slice())
                .ok_or_else(proc_error)?,
        )?;
        if staged && pid != tid {
            return Err(proc_error());
        }
        let process = proc_pin(lease, &proc, &pid, libc::S_IFDIR, dev)?;
        let tasks = proc_pin(lease, &process, c"task", libc::S_IFDIR, dev)?;
        let thread = proc_pin(lease, &tasks, &tid, libc::S_IFDIR, dev)?;
        let task_fds = proc_pin(lease, &thread, c"fd", libc::S_IFDIR, dev)?;
        // Host qualification uses its actual invoking task's FD table.
        // Only the single-thread stage needs the leader's literal self/fd.
        let leader_fds = if staged {
            Some(proc_pin(lease, &process, c"fd", libc::S_IFDIR, dev)?)
        } else {
            None
        };
        follow_task(lease, &proc, c"self", &process)?;
        follow_task(lease, &proc, c"thread-self", &thread)?;
        // Exact kernel-rendered links did not change between raw observation
        // and following to the numeric pinned task directories.
        if read_link(&self_link.file)? != pid.to_bytes()
            || read_link(&thread_link.file)? != [prefix.as_slice(), tid.to_bytes()].concat()
        {
            return Err(proc_error());
        }
        Ok(Self {
            lease,
            staged,
            root,
            proc,
            self_link,
            thread_link,
            process,
            tasks,
            thread,
            task_fds,
            leader_fds,
            pid,
            tid,
        })
    }
    fn check(&self) -> Check<()> {
        // Recreate the actual current task chain, not an old leader/task
        // name. Each new FD is again lease-checked; incidental proc dir
        // timestamps are not used as identity.
        let fresh = Self::snapshot(self.lease, self.staged)?;
        if fresh.pid != self.pid || fresh.tid != self.tid || fresh.root.stamp != self.root.stamp {
            return Err(proc_error());
        }
        for (old, new) in [
            (&self.proc, &fresh.proc),
            (&self.self_link, &fresh.self_link),
            (&self.thread_link, &fresh.thread_link),
            (&self.process, &fresh.process),
            (&self.tasks, &fresh.tasks),
            (&self.thread, &fresh.thread),
            (&self.task_fds, &fresh.task_fds),
        ] {
            if !same_proc(old, new)
                || !Stamp::fd(&old.file)?.identity(old.stamp)
                || fs_kind(&old.file)? != PROC_MAGIC
            {
                return Err(proc_error());
            }
            if let Some(raw) = &old.link
                && read_link(&old.file)? != *raw
            {
                return Err(proc_error());
            }
        }
        match (&self.leader_fds, &fresh.leader_fds) {
            (Some(old), Some(new))
                if same_proc(old, new)
                    && Stamp::fd(&old.file)?.identity(old.stamp)
                    && fs_kind(&old.file)? == PROC_MAGIC => {}
            (None, None) => {}
            _ => return Err(proc_error()),
        }
        self.root.check_name(self.lease, libc::AT_FDCWD, c"/")?;
        self.lease.check()
    }
    fn fd_dir(&self, leader: bool) -> Check<&Pin> {
        if leader {
            self.leader_fds.as_ref().ok_or_else(proc_error)
        } else {
            Ok(&self.task_fds)
        }
    }
    fn magic_pin(&self, target: &Pin, leader: bool) -> Check<(CString, Pin)> {
        self.check()?;
        target.check_fd()?;
        if target.stamp.kind() != libc::S_IFREG {
            return Err(proc_error());
        }
        let fds = self.fd_dir(leader)?;
        let name = CString::new(target.file.as_raw_fd().to_string()).map_err(|_| proc_error())?;
        // Direct nofollow pin of the numeric kernel FD symlink on this
        // authentic proc mount, not a caller's string or a generic path.
        let link = proc_pin(self.lease, fds, &name, libc::S_IFLNK, self.proc.stamp.dev)?;
        let raw = link.link.as_deref().ok_or_else(proc_error)?;
        if !raw.starts_with(b"/") || raw.ends_with(b" (deleted)") || raw.contains(&0) {
            return Err(proc_error());
        }
        // Exact O_PATH target proof first. This genuine numeric magic link
        // must cross to the regular driver mount; compare the retained inode
        // before opening, immediately after and against the original pin.
        let actual = self.lease.open_expected(
            fds.file.as_raw_fd(),
            &name,
            libc::O_PATH,
            target.stamp,
            true,
            None,
            Match::Exact,
        )?;
        if Stamp::fd(&actual)? != target.stamp || fs_kind(&actual)? != target.fs {
            return Err(proc_error());
        }
        link.check_name(self.lease, fds.file.as_raw_fd(), &name)?;
        target.check_fd()?;
        self.check()?;
        Ok((name, link))
    }
    fn reopen(&self, target: &Pin) -> Check<File> {
        // Data is reopened only from the already authenticated exact
        // regular descriptor. No O_RDONLY open of a mutable driver name.
        let (name, link) = self.magic_pin(target, false)?;
        link.check_name(self.lease, self.task_fds.file.as_raw_fd(), &name)?;
        let file = self.lease.open_expected(
            self.task_fds.file.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK,
            target.stamp,
            true,
            None,
            Match::Exact,
        )?;
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & libc::O_NONBLOCK == 0
            || flags & libc::O_PATH != 0
            || Stamp::fd(&file)? != target.stamp
            || fs_kind(&file)? != target.fs
        {
            return Err(proc_error());
        }
        link.check_name(self.lease, self.task_fds.file.as_raw_fd(), &name)?;
        target.check_fd()?;
        self.check()?;
        Ok(file)
    }
}

fn execute_access(file: &File) -> Check<()> {
    // Effective ACL and noexec access on the exact held O_PATH descriptor.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::X_OK,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        return Err(
            if matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) {
                FuseDriverError::unsupported(
                    "fixed driver is not executable by this effective caller",
                )
            } else {
                FuseDriverError::unknown("cannot confirm effective driver execute access")
            },
        );
    }
    Ok(())
}
fn no_capabilities(file: &File) -> Check<()> {
    // fgetxattr on the exact classified regular read descriptor. No value
    // inspection beyond existence, and only documented absent/unsupported
    // errno mean that there is no executable capability xattr to reject.
    let n = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if n >= 0 {
        return Err(FuseDriverError::unsupported(
            "file capabilities on a fixed FUSE driver are unsupported",
        ));
    }
    if !matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ENODATA) | Some(libc::ENOTSUP)
    ) {
        return Err(FuseDriverError::unknown(
            "cannot inspect fixed driver file capabilities",
        ));
    }
    Ok(())
}
fn elf_header(file: &File) -> Check<()> {
    if !cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        return Err(FuseDriverError::unsupported("unsupported sandbox host ABI"));
    }
    let mut header = [0u8; 64];
    let invalid =
        || FuseDriverError::unsupported("expected native x86_64 ELF64 driver executable header");
    match file.read_exact_at(&mut header, 0) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Err(invalid()),
        other => other?,
    }
    let word = |offset: usize| u16::from_le_bytes([header[offset], header[offset + 1]]);
    if header[..4] != *b"\x7fELF"
        || header[4] != 2
        || header[5] != 1
        || header[6] != 1
        || !matches!(word(16), 2 | 3)
        || word(18) != 62
        || header[20..24] != 1u32.to_le_bytes()
        || usize::from(word(52)) != header.len()
    {
        return Err(invalid());
    }
    Ok(())
}
fn qualify(pin: &Pin, proc: &ProcProof<'_>, staged: bool) -> Check<()> {
    pin.check_fd()?;
    if !pin.stamp.executable() {
        return Err(unsafe_file());
    }
    execute_access(&pin.file)?;
    let file = proc.reopen(pin)?;
    // fstatvfs on this authenticated regular read FD, not an O_PATH
    // descriptor with filesystem-specific support, proves the actual RO
    // staged mount both before and after the bounded qualification reads.
    if staged {
        read_only(&file)?;
    }
    no_capabilities(&file)?;
    elf_header(&file)?;
    if staged {
        read_only(&file)?;
    }
    if Stamp::fd(&file)? != pin.stamp || fs_kind(&file)? != pin.fs {
        return Err(changed());
    }
    pin.check_fd()?;
    // Reconfirm the actual source link and execute access after these two
    // narrowly bounded observations. No driver execution/version probe.
    proc.magic_pin(pin, false)?;
    execute_access(&pin.file)?;
    pin.check_fd()
}

pub(super) struct CheckedFuseDriver<'a> {
    kind: FuseKind,
    tree: Tree<'a>,
    index: usize,
    stamp: Stamp,
    path: PathBuf,
}
impl<'a> CheckedFuseDriver<'a> {
    pub(super) fn open(kind: FuseKind, profile: Option<&'a File>) -> Check<Self> {
        let lease = Lease::new(profile)?;
        let (tree, index, path) = resolve(kind, lease)?;
        let stamp = tree.pin(index)?.stamp;
        let proof = Self {
            kind,
            tree,
            index,
            stamp,
            path,
        };
        proof.full()?;
        Ok(proof)
    }
    pub(super) fn kind(&self) -> FuseKind {
        self.kind
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn encode(&self) -> String {
        // Exact selected stamp retained after qualification. Never expose a
        // path or any link/proc data in the stage control witness.
        format!("driver-v1;{};{}", self.kind.key(), self.stamp.encode())
    }
    fn full(&self) -> Check<()> {
        self.tree.recheck()?;
        let pin = self.tree.pin(self.index)?;
        if !pin.stamp.host_executable() || pin.stamp != self.stamp {
            return Err(unsafe_file());
        }
        // Current invoking task proof is built anew for every full host
        // check; a stored older TID never authorizes a later descriptor read.
        let proc = ProcProof::open(self.tree.lease, false)?;
        if proc.root.stamp != self.tree.pin(0)?.stamp {
            return Err(changed());
        }
        qualify(pin, &proc, false)?;
        self.tree.recheck()
    }
    pub(super) fn recheck(&self) -> Result<()> {
        Ok(self.full()?)
    }
    pub(super) fn mount_source(&self) -> Result<File> {
        self.tree.recheck()?;
        let pin = self.tree.pin(self.index)?;
        let setup = self
            .tree
            .lease
            .duplicate(&pin.file, self.stamp, Match::Exact)?;
        self.tree.recheck()?;
        Ok(setup)
    }
}
/// Passive fixed resolver and bounded metadata/header qualification only;
/// no driver execution, shell/PATH search or device access.
pub(super) fn passive_driver_path(kind: FuseKind) -> Check<PathBuf> {
    Ok(CheckedFuseDriver::open(kind, None)?.path().to_owned())
}

fn stage_witness(kind: FuseKind, raw: &str) -> Check<Stamp> {
    if raw.len() > MAX_WITNESS || !raw.is_ascii() {
        return Err(bad_witness());
    }
    let mut fields = raw.split(';');
    if fields.next() != Some("driver-v1") || fields.next() != Some(kind.key()) {
        return Err(bad_witness());
    }
    let stamp = Stamp::decode(fields.next().ok_or_else(bad_witness)?)?;
    if fields.next().is_some() || format!("driver-v1;{};{}", kind.key(), stamp.encode()) != raw {
        return Err(bad_witness());
    }
    Ok(stamp)
}
fn read_only(file: &File) -> Check<()> {
    let mut raw = MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { raw.assume_init() }.f_flag & libc::ST_RDONLY == 0 {
        return Err(FuseDriverError::unsupported(
            "staged FUSE driver must be on its exact read-only mount",
        ));
    }
    Ok(())
}

// All argv/program C strings and pointer storage are prepared in the parent.
// Keep argv[0] distinct from the authenticated numeric exec pathname. The
// final child hook uses fstat and direct execve only, never execvp/execveat
// or shell fallback under the existing driver seccomp policy.
struct ExecArgs {
    program: CString,
    _words: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}
// SAFETY: pointers reference only our immutable owned CString allocations
// or null, initialized before sharing; moving the holder does not move them.
unsafe impl Send for ExecArgs {}
unsafe impl Sync for ExecArgs {}
impl ExecArgs {
    fn new(cmd: &Command) -> Check<Self> {
        let program = CString::new(cmd.get_program().as_bytes()).map_err(|_| bad_witness())?;
        let words = std::iter::once(OsStr::new("/driver"))
            .chain(cmd.get_args())
            .map(|word| CString::new(word.as_bytes()).map_err(|_| bad_witness()))
            .collect::<Check<Vec<_>>>()?;
        let pointers = words
            .iter()
            .map(|word| word.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        Ok(Self {
            program,
            _words: words,
            pointers,
        })
    }
    fn exec(&self, file: &File, expected: Stamp) -> io::Result<()> {
        if Stamp::child_fd(file)? != expected {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        let env = [c"PATH=/usr/bin".as_ptr(), std::ptr::null()];
        // SAFETY: retained CLOEXEC driver pin and authenticated proc exec
        // path, immutable parent-allocated argv, explicit fixed environment.
        unsafe {
            libc::execve(self.program.as_ptr(), self.pointers.as_ptr(), env.as_ptr());
        }
        Err(io::Error::last_os_error())
    }
}

pub(super) struct StagedFuseDriver {
    pin: Pin,
    host: Stamp,
    proc: ProcProof<'static>,
}
impl StagedFuseDriver {
    pub(super) fn open(kind: FuseKind, raw: &str) -> Result<Self> {
        let host = stage_witness(kind, raw)?;
        let lease = Lease::new(None)?;
        let proc = ProcProof::open(lease, true)?;
        let stamp =
            Stamp::at(proc.root.file.as_raw_fd(), c"driver", false)?.ok_or_else(bad_witness)?;
        if !stamp.executable() || !host.mapped_matches(stamp) {
            return Err(bad_witness().into());
        }
        let pin = Pin::open(lease, proc.root.file.as_raw_fd(), c"driver", stamp, false)?;
        let result = Self { pin, host, proc };
        result.full()?;
        Ok(result)
    }
    fn full(&self) -> Check<()> {
        self.proc.check()?;
        self.pin
            .check_name(self.proc.lease, self.proc.root.file.as_raw_fd(), c"driver")?;
        if !self.pin.stamp.executable() || !self.host.mapped_matches(self.pin.stamp) {
            return Err(bad_witness());
        }
        qualify(&self.pin, &self.proc, true)?;
        // The child executes via literal /proc/self/fd/N. Independently
        // authenticate this leader-route FD link in the single-thread helper
        // (the current-task route was used for regular data qualification).
        self.proc.magic_pin(&self.pin, true)?;
        self.pin
            .check_name(self.proc.lease, self.proc.root.file.as_raw_fd(), c"driver")
    }
    fn program(&self) -> String {
        format!("/proc/self/fd/{}", self.pin.file.as_raw_fd())
    }
    pub(super) fn command(&self) -> Result<Command> {
        self.full()?;
        let mut command = Command::new(self.program());
        command.env_clear().env("PATH", "/usr/bin");
        Ok(command)
    }
    /// Last hook after the existing driver limits/filter and actual argv.
    /// No unexpected inherited environment or execvp/shell fallback survives.
    pub(super) fn seal_exec(&self, command: &mut Command) -> Result<()> {
        let program = self.program();
        if command.get_program() != OsStr::new(&program) || command.get_current_dir().is_some() {
            return Err(bad_witness().into());
        }
        let mut env = command.get_envs();
        if env.next() != Some((OsStr::new("PATH"), Some(OsStr::new("/usr/bin"))))
            || env.next().is_some()
        {
            return Err(bad_witness().into());
        }
        drop(env);
        self.full()?;
        let args = ExecArgs::new(command)?;
        let file = Arc::clone(&self.pin.file);
        let stamp = self.pin.stamp;
        // SAFETY: final hook captures immutable parent-built argv and exact
        // held executable FD; only raw fstat and direct execve in the child.
        unsafe {
            command.pre_exec(move || args.exec(&file, stamp));
        }
        Ok(())
    }
}

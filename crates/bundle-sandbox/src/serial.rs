//! Serial v1 only selects the exact ttyUSB/ttyACM character nodes approved
//! by the user. All host device access here is metadata via O_PATH; no device
//! is opened for data, connected, probed by ioctl or inferred from USB IDs.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fmt,
    fs::{self, File},
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    },
    path::Path,
};

const MAX_NODES: usize = 16;
const MAX_PATH: usize = 4095;
const MAX_DEPTH: usize = 96;
const MAX_MOUNTINFO: u64 = 8 * 1024 * 1024;
const MAX_UEVENT: u64 = 4096;
const MAX_PLAN: usize = 4096;
const FUSE_MAGIC: libc::c_long = 0x65735546;
const RAMFS_MAGIC: libc::c_long = 0x858458f6;
const PIN: libc::c_int = libc::O_PATH | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
type Result<T> = std::result::Result<T, SerialError>;

#[derive(Clone, Copy, Debug)]
pub(super) enum SerialError {
    Selection,
    DeviceRoot,
    Node,
    Sysfs,
    Changed,
    Stage,
}
impl SerialError {
    pub(super) fn diagnostic(&self) -> (&'static str, &'static str) {
        match self {
            Self::Selection => (
                "serial_selection_invalid",
                "Select one to sixteen exact supported serial nodes.",
            ),
            Self::DeviceRoot => (
                "serial_device_root_unverified",
                "Cannot authenticate the host device and sysfs roots.",
            ),
            Self::Node => (
                "serial_node_unavailable",
                "A selected serial node is absent or unsafe.",
            ),
            Self::Sysfs => (
                "serial_sysfs_unverified",
                "Cannot authenticate a selected serial node against the kernel tty class.",
            ),
            Self::Changed => (
                "serial_resources_changed",
                "The selected serial resources changed before launch.",
            ),
            Self::Stage => (
                "serial_stage_unverified",
                "The private staged serial-node set does not match the approved plan.",
            ),
        }
    }
}
impl fmt::Display for SerialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for SerialError {}

fn decimal(raw: &[u8], max: u64) -> Option<u64> {
    if raw.is_empty()
        || raw.len() > 20
        || (raw.len() > 1 && raw[0] == b'0')
        || !raw.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let value = std::str::from_utf8(raw).ok()?.parse::<u64>().ok()?;
    (value <= max).then_some(value)
}
fn invalid() -> io::Error {
    io::Error::other("unsafe serial resource")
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
    rdev: (u32, u32),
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
            rdev: (s.stx_rdev_major, s.stx_rdev_minor),
            len: s.stx_size,
            mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
            ctime: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
        })
    }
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
        if decimal(&numeric, i32::MAX as u64)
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
    fn mountinfo(&self) -> io::Result<Vec<u8>> {
        self.check()?;
        let (process, id) = &self.anchors[3];
        // The genuine kernel procfs file, with no symlink or subordinate
        // mount. No arbitrary host pathname is opened or scanned.
        let file = down(
            process,
            b"mountinfo",
            libc::O_RDONLY | libc::O_NONBLOCK,
            false,
        )?;
        proc_id(&file, Some(id.mount), libc::S_IFREG)?;
        let mut bytes = Vec::new();
        file.take(MAX_MOUNTINFO + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MOUNTINFO || !bytes.ends_with(b"\n") {
            return Err(invalid());
        }
        self.check()?;
        Ok(bytes)
    }
    /// Reopen only the already checked, pinned regular sysfs uevent file
    /// through its own authenticated kernel procfd magic link.
    fn uevent(&self, pin: &File, stamp: Stamp, path: &[u8]) -> io::Result<Vec<u8>> {
        self.check()?;
        if stamp.metadata.id.kind != libc::S_IFREG
            || Stamp::read(pin)? != stamp
            || fs_kind(pin)? != libc::SYSFS_MAGIC as libc::c_long
        {
            return Err(invalid());
        }
        let (fds, id) = &self.anchors[4];
        let name = pin.as_raw_fd().to_string();
        let link = open_raw(fds.as_raw_fd(), name.as_bytes(), PIN | libc::O_NOFOLLOW)?;
        let link_id = proc_id(&link, Some(id.mount), libc::S_IFLNK)?;
        if link_text(&link)? != path {
            return Err(invalid());
        }
        let actual = open_raw(fds.as_raw_fd(), name.as_bytes(), PIN)?;
        if Stamp::read(&actual)? != stamp {
            return Err(invalid());
        }
        let file = open_raw(
            fds.as_raw_fd(),
            name.as_bytes(),
            libc::O_RDONLY | libc::O_NONBLOCK,
        )?;
        if Stamp::read(&file)? != stamp {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        (&file).take(MAX_UEVENT + 1).read_to_end(&mut bytes)?;
        let again = open_raw(fds.as_raw_fd(), name.as_bytes(), PIN | libc::O_NOFOLLOW)?;
        if bytes.len() as u64 > MAX_UEVENT
            || proc_id(&again, Some(id.mount), libc::S_IFLNK)? != link_id
            || link_text(&again)? != path
            || link_text(&link)? != path
            || Stamp::read(&file)? != stamp
            || Stamp::read(pin)? != stamp
        {
            return Err(invalid());
        }
        self.check()?;
        Ok(bytes)
    }
}
fn root_owned_dir(stamp: DirStamp) -> bool {
    stamp.id.kind == libc::S_IFDIR && stamp.uid == 0 && stamp.mode & 0o022 == 0
}
fn devtmpfs_kind(file: &File) -> io::Result<bool> {
    Ok(matches!(fs_kind(file)?, libc::TMPFS_MAGIC | RAMFS_MAGIC))
}
fn same_dirs(before: &[(File, DirStamp)], after: &[(File, DirStamp)]) -> io::Result<()> {
    if before.len() != after.len() {
        return Err(invalid());
    }
    for ((f, a), (g, b)) in before.iter().zip(after) {
        if a != b || DirStamp::read(f)? != *a || DirStamp::read(g)? != *a {
            return Err(invalid());
        }
    }
    Ok(())
}
struct Roots {
    dirs: Vec<(File, DirStamp)>,
}
impl Roots {
    fn open() -> io::Result<Self> {
        let root = root()?;
        let rs = DirStamp::read(&root)?;
        let dev = down(&root, b"dev", PIN | libc::O_DIRECTORY, true)?;
        let ds = DirStamp::read(&dev)?;
        let sys = down(&root, b"sys", PIN | libc::O_DIRECTORY, true)?;
        let ss = DirStamp::read(&sys)?;
        if !root_owned_dir(rs)
            || !root_owned_dir(ds)
            || !root_owned_dir(ss)
            || !devtmpfs_kind(&dev)?
            || fs_kind(&sys)? != libc::SYSFS_MAGIC as libc::c_long
        {
            return Err(invalid());
        }
        Ok(Self {
            dirs: vec![(root, rs), (dev, ds), (sys, ss)],
        })
    }
    fn check(&self) -> io::Result<()> {
        same_dirs(&self.dirs, &Self::open()?.dirs)
    }
    fn dev(&self) -> &(File, DirStamp) {
        &self.dirs[1]
    }
    fn sys(&self) -> &(File, DirStamp) {
        &self.dirs[2]
    }
    fn mounts(&self, bytes: &[u8]) -> io::Result<()> {
        // Identify these precise pinned mount IDs, including the actual
        // filesystem coordinate root and device major/minor, not the source
        // label or a coincidental tmpfs superblock. Do not use unrelated rows.
        let required = [
            (self.dev().1.id, b"/dev".as_slice(), b"devtmpfs".as_slice()),
            (self.sys().1.id, b"/sys".as_slice(), b"sysfs".as_slice()),
        ];
        let mut matched = [false, false];
        let mut ids = BTreeSet::new();
        for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let fields: Vec<_> = line.split(|&b| b == b' ').collect();
            if fields.len() < 10 {
                return Err(invalid());
            }
            let mid = decimal(fields[0], u64::MAX).ok_or_else(invalid)?;
            if !ids.insert(mid) {
                return Err(invalid());
            }
            for (i, (id, point, kind)) in required.iter().enumerate() {
                if mid != id.mount {
                    continue;
                }
                let dash = fields.iter().position(|f| *f == b"-").ok_or_else(invalid)?;
                let tuple = format!("{}:{}", id.dev.0, id.dev.1);
                if matched[i]
                    || dash < 6
                    || dash + 3 >= fields.len()
                    || fields[2] != tuple.as_bytes()
                    || fields[3] != b"/"
                    || fields[4] != *point
                    || (i == 0
                        && fields[5]
                            .split(|&b| b == b',')
                            .any(|option| option == b"nodev"))
                    || fields[dash + 1] != *kind
                {
                    return Err(invalid());
                }
                matched[i] = true;
            }
        }
        if matched != [true, true] {
            return Err(invalid());
        }
        Ok(())
    }
}
struct Host {
    roots: Roots,
    proc: Proc,
}
impl Host {
    fn open() -> io::Result<Self> {
        let h = Self {
            roots: Roots::open()?,
            proc: Proc::open()?,
        };
        h.full()?;
        Ok(h)
    }
    fn metadata(&self) -> io::Result<()> {
        self.roots.check()?;
        self.proc.check()
    }
    fn full(&self) -> io::Result<()> {
        self.metadata()?;
        self.roots.mounts(&self.proc.mountinfo()?)?;
        self.metadata()
    }
}

fn raw_components(path: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    if path.len() > MAX_PATH || path.contains(&0) {
        return Err(invalid());
    }
    let bits: Vec<_> = path.split(|&b| b == b'/').collect();
    if bits.is_empty()
        || bits.len() > MAX_DEPTH
        || bits.iter().any(|b| b.is_empty() || b.len() > 255)
    {
        return Err(invalid());
    }
    Ok(bits.into_iter().map(|b| b.to_vec()).collect())
}
fn normalize_relative(base: &[Vec<u8>], link: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    // Kernel relative links ascend first, then descend. Reject cancelled
    // components within the descend segment rather than treating arbitrary
    // aliases or symlinks as their lexical normal form.
    if link.starts_with(b"/") {
        return Err(invalid());
    }
    let mut path = base.to_vec();
    let mut descending = false;
    for p in raw_components(link)? {
        match p.as_slice() {
            b".." if !descending => {
                path.pop().ok_or_else(invalid)?;
            }
            b".." | b"." => return Err(invalid()),
            _ => {
                descending = true;
                path.push(p);
            }
        }
        if path.len() > MAX_DEPTH {
            return Err(invalid());
        }
    }
    Ok(path)
}
fn normalize(base: &[Vec<u8>], link: &[u8], name: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    // The device/class index links must normalize under the genuine devices
    // tree, ending in the exact selected tty leaf; never follow aliases.
    let path = normalize_relative(base, link)?;
    if path.len() < 2
        || path.first().map(Vec::as_slice) != Some(b"devices".as_slice())
        || path.last().map(Vec::as_slice) != Some(name)
    {
        return Err(invalid());
    }
    Ok(path)
}
fn sys_dirs(sys: &(File, DirStamp), parts: &[Vec<u8>]) -> io::Result<Vec<(File, DirStamp)>> {
    let mut out: Vec<(File, DirStamp)> = Vec::new();
    for part in parts {
        let parent = out.last().map(|p| &p.0).unwrap_or(&sys.0);
        let dir = down(parent, part, PIN | libc::O_DIRECTORY, false)?;
        let s = DirStamp::read(&dir)?;
        if s.id.mount != sys.1.id.mount
            || fs_kind(&dir)? != libc::SYSFS_MAGIC as libc::c_long
            || !root_owned_dir(s)
        {
            return Err(invalid());
        }
        out.push((dir, s));
    }
    Ok(out)
}
struct KernelLink {
    parents: Vec<Vec<u8>>,
    name: Vec<u8>,
    tty: Vec<u8>,
    parent_pins: Vec<(File, DirStamp)>,
    link: File,
    stamp: Stamp,
    text: Vec<u8>,
    target: Vec<Vec<u8>>,
    target_pins: Vec<(File, DirStamp)>,
}
impl KernelLink {
    fn open(
        sys: &(File, DirStamp),
        parents: Vec<Vec<u8>>,
        name: Vec<u8>,
        tty: &[u8],
    ) -> io::Result<Self> {
        let parent_pins = sys_dirs(sys, &parents)?;
        let parent = &parent_pins.last().ok_or_else(invalid)?.0;
        // O_PATH|O_NOFOLLOW with NO_SYMLINKS is the deliberate final-link
        // pin exception; never follow it through the filesystem resolver.
        let link = down(parent, &name, PIN | libc::O_NOFOLLOW, false)?;
        let stamp = Stamp::read(&link)?;
        if stamp.metadata.id.kind != libc::S_IFLNK
            || stamp.metadata.id.mount != sys.1.id.mount
            || stamp.metadata.uid != 0
            || fs_kind(&link)? != libc::SYSFS_MAGIC as libc::c_long
        {
            return Err(invalid());
        }
        let text = link_text(&link)?;
        let target = normalize(&parents, &text, tty)?;
        let target_pins = sys_dirs(sys, &target)?;
        Ok(Self {
            parents,
            name,
            tty: tty.to_vec(),
            parent_pins,
            link,
            stamp,
            text,
            target,
            target_pins,
        })
    }
    fn target_dir(&self) -> io::Result<&(File, DirStamp)> {
        self.target_pins.last().ok_or_else(invalid)
    }
    fn check(&self, sys: &(File, DirStamp)) -> io::Result<()> {
        let fresh = Self::open(sys, self.parents.clone(), self.name.clone(), &self.tty)?;
        same_dirs(&self.parent_pins, &fresh.parent_pins)?;
        same_dirs(&self.target_pins, &fresh.target_pins)?;
        if self.stamp != fresh.stamp
            || self.text != fresh.text
            || self.target != fresh.target
            || Stamp::read(&self.link)? != self.stamp
            || link_text(&self.link)? != self.text
        {
            return Err(invalid());
        }
        Ok(())
    }
}
/// The selected target's kernel subsystem link must refer precisely to the
/// same genuine /sys/class/tty directory that supplied its class index.
/// Only this link is inspected; no other sysfs attributes are queried.
struct Subsystem {
    link: File,
    stamp: Stamp,
    text: Vec<u8>,
    class_dirs: Vec<(File, DirStamp)>,
}
impl Subsystem {
    fn open(sys: &(File, DirStamp), target: &KernelLink, class: &KernelLink) -> io::Result<Self> {
        let dir = &target.target_dir()?.0;
        let link = down(dir, b"subsystem", PIN | libc::O_NOFOLLOW, false)?;
        let stamp = Stamp::read(&link)?;
        if stamp.metadata.id.kind != libc::S_IFLNK
            || stamp.metadata.id.mount != sys.1.id.mount
            || stamp.metadata.uid != 0
            || fs_kind(&link)? != libc::SYSFS_MAGIC as libc::c_long
        {
            return Err(invalid());
        }
        let text = link_text(&link)?;
        let path = normalize_relative(&target.target, &text)?;
        if path != [b"class".to_vec(), b"tty".to_vec()] {
            return Err(invalid());
        }
        let class_dirs = sys_dirs(sys, &path)?;
        same_dirs(&class_dirs, &class.parent_pins)?;
        Ok(Self {
            link,
            stamp,
            text,
            class_dirs,
        })
    }
    fn check(
        &self,
        sys: &(File, DirStamp),
        target: &KernelLink,
        class: &KernelLink,
    ) -> io::Result<()> {
        let fresh = Self::open(sys, target, class)?;
        same_dirs(&self.class_dirs, &fresh.class_dirs)?;
        if self.stamp != fresh.stamp
            || self.text != fresh.text
            || Stamp::read(&self.link)? != self.stamp
            || link_text(&self.link)? != self.text
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn uevent_pin(dir: &File, sys_mount: u64) -> io::Result<(File, Stamp)> {
    let file = down(dir, b"uevent", PIN, false)?;
    let stamp = Stamp::read(&file)?;
    if stamp.metadata.id.kind != libc::S_IFREG
        || stamp.metadata.id.mount != sys_mount
        || stamp.metadata.uid != 0
        || stamp.metadata.mode & 0o022 != 0
        || stamp.links != 1
        || stamp.len > MAX_UEVENT
        || fs_kind(&file)? != libc::SYSFS_MAGIC as libc::c_long
    {
        return Err(invalid());
    }
    Ok((file, stamp))
}
fn uevent_matches(bytes: &[u8], name: &[u8], major: u32, minor: u32) -> io::Result<()> {
    if bytes.len() as u64 > MAX_UEVENT || bytes.contains(&0) || bytes.contains(&b'\r') {
        return Err(invalid());
    }
    let mut fields = [false; 3];
    for line in bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        let separator = line.iter().position(|b| *b == b'=').ok_or_else(invalid)?;
        let key = &line[..separator];
        let value = &line[separator + 1..];
        let (index, ok) = match key {
            b"DEVNAME" => (0, value == name),
            b"MAJOR" => (1, decimal(value, u32::MAX as u64) == Some(u64::from(major))),
            b"MINOR" => (2, decimal(value, u32::MAX as u64) == Some(u64::from(minor))),
            _ => continue,
        };
        if fields[index] || !ok {
            return Err(invalid());
        }
        fields[index] = true;
    }
    if fields != [true; 3] {
        return Err(invalid());
    }
    Ok(())
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

struct Node {
    path: String,
    name: Vec<u8>,
    major: u32,
    minor: u32,
    file: File,
    stamp: Stamp,
    metadata: fs::Metadata,
    char_link: KernelLink,
    class_link: KernelLink,
    subsystem: Subsystem,
    uevent: File,
    uevent_stamp: Stamp,
    uevent_path: Vec<u8>,
    uevent_hash: [u8; 32],
}
fn dev_node(
    dev: &(File, DirStamp),
    name: &[u8],
    major: u32,
    minor: u32,
) -> io::Result<(File, Stamp, fs::Metadata)> {
    let file = down(&dev.0, name, PIN, false)?;
    let s = Stamp::read(&file)?;
    let meta = file.metadata()?;
    if s.metadata.id.kind != libc::S_IFCHR
        || s.metadata.id.mount != dev.1.id.mount
        || s.rdev != (major, minor)
        || s.links != 1
        || !devtmpfs_kind(&file)?
        || !meta.file_type().is_char_device()
        || meta.ino() != s.metadata.id.ino
        || (libc::major(meta.dev()), libc::minor(meta.dev())) != s.metadata.id.dev
        || (libc::major(meta.rdev()), libc::minor(meta.rdev())) != (major, minor)
        || Stamp::read(&file)? != s
    {
        return Err(invalid());
    }
    Ok((file, s, meta))
}
impl Node {
    fn open(host: &Host, path: &str) -> Result<Self> {
        let (major, minor) = bundle_core::serial_node(path).ok_or(SerialError::Selection)?;
        let name = path
            .strip_prefix("/dev/")
            .ok_or(SerialError::Selection)?
            .as_bytes()
            .to_vec();
        let (file, stamp, metadata) =
            dev_node(host.roots.dev(), &name, major, minor).map_err(|_| SerialError::Node)?;
        let sys = host.roots.sys();
        let char_link = KernelLink::open(
            sys,
            vec![b"dev".to_vec(), b"char".to_vec()],
            format!("{major}:{minor}").into_bytes(),
            &name,
        )
        .map_err(|_| SerialError::Sysfs)?;
        let class_link = KernelLink::open(
            sys,
            vec![b"class".to_vec(), b"tty".to_vec()],
            name.clone(),
            &name,
        )
        .map_err(|_| SerialError::Sysfs)?;
        let target = char_link.target_dir().map_err(|_| SerialError::Sysfs)?;
        if target.1.id
            != class_link
                .target_dir()
                .map_err(|_| SerialError::Sysfs)?
                .1
                .id
        {
            return Err(SerialError::Sysfs);
        }
        let subsystem =
            Subsystem::open(sys, &char_link, &class_link).map_err(|_| SerialError::Sysfs)?;
        let (uevent, uevent_stamp) =
            uevent_pin(&target.0, sys.1.id.mount).map_err(|_| SerialError::Sysfs)?;
        let mut uevent_path = b"/sys".to_vec();
        for part in &char_link.target {
            uevent_path.push(b'/');
            uevent_path.extend_from_slice(part);
        }
        uevent_path.extend_from_slice(b"/uevent");
        let bytes = host
            .proc
            .uevent(&uevent, uevent_stamp, &uevent_path)
            .map_err(|_| SerialError::Sysfs)?;
        uevent_matches(&bytes, &name, major, minor).map_err(|_| SerialError::Sysfs)?;
        let node = Self {
            path: path.to_owned(),
            name,
            major,
            minor,
            file,
            stamp,
            metadata,
            char_link,
            class_link,
            subsystem,
            uevent,
            uevent_stamp,
            uevent_path,
            uevent_hash: digest(&bytes),
        };
        node.check_metadata(host)
            .map_err(|_| SerialError::Changed)?;
        Ok(node)
    }
    fn check_metadata(&self, host: &Host) -> io::Result<()> {
        let (_, s, _) = dev_node(host.roots.dev(), &self.name, self.major, self.minor)?;
        if s != self.stamp || Stamp::read(&self.file)? != self.stamp {
            return Err(invalid());
        }
        let sys = host.roots.sys();
        self.char_link.check(sys)?;
        self.class_link.check(sys)?;
        self.subsystem
            .check(sys, &self.char_link, &self.class_link)?;
        let target = self.char_link.target_dir()?;
        if target.1.id != self.class_link.target_dir()?.1.id {
            return Err(invalid());
        }
        let (_, stamp) = uevent_pin(&target.0, sys.1.id.mount)?;
        if stamp != self.uevent_stamp || Stamp::read(&self.uevent)? != self.uevent_stamp {
            return Err(invalid());
        }
        Ok(())
    }
    fn check_full(&self, host: &Host) -> io::Result<()> {
        self.check_metadata(host)?;
        let bytes = host
            .proc
            .uevent(&self.uevent, self.uevent_stamp, &self.uevent_path)?;
        uevent_matches(&bytes, &self.name, self.major, self.minor)?;
        if digest(&bytes) != self.uevent_hash {
            return Err(invalid());
        }
        self.check_metadata(host)
    }
}

pub(super) struct Selection {
    host: Host,
    nodes: Vec<Node>,
}
impl Selection {
    pub(super) fn open(paths: &BTreeSet<String>) -> Result<Self> {
        if !(1..=MAX_NODES).contains(&paths.len())
            || paths.iter().any(|p| bundle_core::serial_node(p).is_none())
        {
            return Err(SerialError::Selection);
        }
        let host = Host::open().map_err(|_| SerialError::DeviceRoot)?;
        let mut nodes = Vec::new();
        for path in paths {
            nodes.push(Node::open(&host, path)?);
        }
        let result = Self { host, nodes };
        result.recheck()?;
        Ok(result)
    }
    pub(super) fn nodes(&self) -> impl Iterator<Item = (&str, &File, &fs::Metadata)> {
        self.nodes
            .iter()
            .map(|n| (n.path.as_str(), &n.file, &n.metadata))
    }
    pub(super) fn plan(&self) -> String {
        let mut plan = String::from("serial-v1");
        for n in &self.nodes {
            plan.push_str(&format!(
                ";{},{},{},{},{}",
                n.path.strip_prefix("/dev/").expect("validated serial path"),
                n.metadata.dev(),
                n.metadata.ino(),
                n.major,
                n.minor
            ));
        }
        plan
    }
    pub(super) fn recheck(&self) -> Result<()> {
        let check = || -> io::Result<()> {
            self.host.full()?;
            for n in &self.nodes {
                n.check_full(&self.host)?;
            }
            self.host.full()
        };
        check().map_err(|_| SerialError::Changed)
    }
    pub(super) fn recheck_metadata(&self) -> Result<()> {
        let check = || -> io::Result<()> {
            self.host.metadata()?;
            for n in &self.nodes {
                n.check_metadata(&self.host)?;
            }
            self.host.metadata()
        };
        check().map_err(|_| SerialError::Changed)
    }
}

/// Explicit inventory only: try the 512 canonical names, never enumerate
/// arbitrary host devices. Each successful candidate has the same witness as
/// a launch selection. Drop the pins after each observation; no identities or
/// attributes are returned, and launch never calls this routine.
pub(super) fn candidates() -> Vec<String> {
    let Ok(host) = Host::open() else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for prefix in ["ttyACM", "ttyUSB"] {
        for n in 0..=255 {
            let path = format!("/dev/{prefix}{n}");
            if let Ok(node) = Node::open(&host, &path)
                && node.check_full(&host).is_ok()
            {
                result.push(path);
            }
        }
    }
    if host.full().is_err() {
        return Vec::new();
    }
    result.sort_unstable();
    result
}

struct Expected {
    name: String,
    dev: u64,
    ino: u64,
    major: u32,
    minor: u32,
}
fn expected(plan: &str) -> io::Result<Vec<Expected>> {
    if plan.len() > MAX_PLAN {
        return Err(invalid());
    }
    let mut entries = plan.split(';');
    if entries.next() != Some("serial-v1") {
        return Err(invalid());
    }
    let mut out: Vec<Expected> = Vec::new();
    for entry in entries {
        if out.len() == MAX_NODES {
            return Err(invalid());
        }
        let fields: Vec<_> = entry.split(',').collect();
        if fields.len() != 5 {
            return Err(invalid());
        }
        let (major, minor) =
            bundle_core::serial_node(&format!("/dev/{}", fields[0])).ok_or_else(invalid)?;
        if decimal(fields[3].as_bytes(), u32::MAX as u64) != Some(u64::from(major))
            || decimal(fields[4].as_bytes(), u32::MAX as u64) != Some(u64::from(minor))
        {
            return Err(invalid());
        }
        if out.last().is_some_and(|old| old.name.as_str() >= fields[0]) {
            return Err(invalid());
        }
        out.push(Expected {
            name: fields[0].to_owned(),
            dev: decimal(fields[1].as_bytes(), u64::MAX).ok_or_else(invalid)?,
            ino: decimal(fields[2].as_bytes(), u64::MAX)
                .filter(|n| *n != 0)
                .ok_or_else(invalid)?,
            major,
            minor,
        });
    }
    if out.is_empty() {
        return Err(invalid());
    }
    Ok(out)
}
fn stage_root(path: &Path) -> io::Result<File> {
    let raw = path
        .as_os_str()
        .as_bytes()
        .strip_prefix(b"/")
        .ok_or_else(invalid)?;
    let parts = raw_components(raw)?;
    let mut dir = root()?;
    for p in parts {
        if p == b"." || p == b".." {
            return Err(invalid());
        }
        dir = down(&dir, &p, PIN | libc::O_DIRECTORY, true)?;
    }
    Ok(dir)
}
fn stage_entries(dir: &File, names: &BTreeSet<Vec<u8>>) -> io::Result<()> {
    // Only enumerate the dedicated private staging directory, never host
    // /dev. Use a live dirfd and bounded getdents64 records, independent of
    // path aliases or a procfs reopen.
    let reader = open_raw(
        dir.as_raw_fd(),
        b".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    if Id::read(dir)? != Id::read(&reader)? {
        return Err(invalid());
    }
    let mut found = BTreeSet::new();
    let mut count = 0;
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: reader is a live directory FD; this byte buffer is writable.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                reader.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            break;
        }
        let mut offset = 0;
        let end = n as usize;
        if end > buf.len() {
            return Err(invalid());
        }
        while offset < end {
            // Linux linux_dirent64: ino(8), off(8), reclen(2), type(1), name.
            if end - offset < 20 {
                return Err(invalid());
            }
            let len = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
            if len < 20 || len > end - offset {
                return Err(invalid());
            }
            count += 1;
            if count > MAX_NODES + 2 {
                return Err(invalid());
            }
            let text = &buf[offset + 19..offset + len];
            let name = &text[..text.iter().position(|b| *b == 0).ok_or_else(invalid)?];
            if name != b"."
                && name != b".."
                && (!names.contains(name) || !found.insert(name.to_vec()))
            {
                return Err(invalid());
            }
            offset += len;
        }
    }
    if &found != names || Id::read(dir)? != Id::read(&reader)? {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn verify_staged(plan: &str, root: &Path) -> Result<()> {
    let check = || -> io::Result<()> {
        let expected = expected(plan)?;
        let stage = stage_root(root)?;
        let names: BTreeSet<_> = expected
            .iter()
            .map(|e| e.name.as_bytes().to_vec())
            .collect();
        stage_entries(&stage, &names)?;
        let mut pins = Vec::new();
        for e in &expected {
            // Bind mounts of each exact device intentionally cross a mount
            // here. No symlink or ordinary-data opening is used.
            let file = down(&stage, e.name.as_bytes(), PIN, true)?;
            let m = file.metadata()?;
            if !m.file_type().is_char_device()
                || m.dev() != e.dev
                || m.ino() != e.ino
                || (libc::major(m.rdev()), libc::minor(m.rdev())) != (e.major, e.minor)
                || !devtmpfs_kind(&file)?
            {
                return Err(invalid());
            }
            pins.push(file);
        }
        stage_entries(&stage, &names)?;
        if Id::read(&stage)? != Id::read(&stage_root(root)?)? {
            return Err(invalid());
        }
        for (file, e) in pins.iter().zip(expected) {
            let again = down(&stage, e.name.as_bytes(), PIN, true)?;
            if Id::read(file)? != Id::read(&again)? {
                return Err(invalid());
            }
        }
        Ok(())
    };
    check().map_err(|_| SerialError::Stage)
}

/// Capture the original descriptor without I/O or even filesystem queries.
/// This may be done before the package type is known; qualification happens
/// only in a typed serial launch, and no unqualified duplicate is forwarded.
pub(super) fn capture_fd(fd: RawFd) -> Option<File> {
    // SAFETY: duplicate an existing FD or fail, never reopen its pathname.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return None;
    }
    Some(unsafe { File::from_raw_fd(duplicate) })
}

/// A genuine devpts slave may carry a host-only warning to the caller's
/// terminal. It is never forwarded as an application descriptor; arbitrary
/// character devices (especially real serial ports), sockets and console
/// aliases are not warning sinks. No ioctl or pathname reopen is needed.
pub(super) fn safe_warning_tty(fd: RawFd) -> Option<File> {
    let file = capture_fd(fd)?;
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let fdflags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    let m = file.metadata().ok()?;
    if flags < 0
        || fdflags < 0
        || fdflags & libc::FD_CLOEXEC == 0
        || flags & libc::O_PATH != 0
        || !matches!(flags & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
        || !m.file_type().is_char_device()
        || !matches!(libc::major(m.rdev()), 136..=143)
        || fs_kind(&file).ok()? != 0x1cd1
    // DEVPTS_SUPER_MAGIC
    {
        return None;
    }
    Some(file)
}

/// Duplicate already-open output only. Never use isatty/ioctl or perform an
/// I/O open, even when the inherited descriptor is a character device.
/// Conservative ordinary filesystem allowlist; unknown sinks are nulled by
/// the caller rather than forwarding device or pseudo-file authority.
pub(super) fn safe_output(fd: RawFd) -> Option<File> {
    let file = capture_fd(fd)?;
    // SAFETY: read-only flag queries on the live duplicate.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let fdflags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || fdflags < 0
        || fdflags & libc::FD_CLOEXEC == 0
        || flags & libc::O_PATH != 0
        || !matches!(flags & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
    {
        return None;
    }
    let m = file.metadata().ok()?;
    if !m.is_file() && !m.file_type().is_fifo() {
        return None;
    }
    let kind = fs_kind(&file).ok()?;
    // Linux filesystem magic values: ext*, XFS, Btrfs, F2FS, overlayfs,
    // tmpfs, ramfs, FAT/exFAT, ZFS, plus pipefs for named/anonymous pipes.
    // Unknown/pseudo/FUSE/network filesystems are not forwarded in v1.
    let ordinary = matches!(
        kind,
        0xef53
            | 0x58465342
            | 0x9123683e
            | 0xf2f52010
            | 0x794c7630
            | 0x01021994
            | RAMFS_MAGIC
            | 0x4d44
            | 0x2011bab0
            | 0x2fc12fc1
    );
    if m.is_file() {
        if !ordinary {
            return None;
        }
        // fcntl seal query neither reads nor writes the file. Sealed outputs
        // cannot receive writes despite a writable access-mode flag.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        if seals >= 0 && seals & (libc::F_SEAL_WRITE | libc::F_SEAL_FUTURE_WRITE) != 0 {
            return None;
        }
    } else if m.file_type().is_fifo() {
        if !ordinary && kind != 0x50495045 {
            return None;
        }
    } else {
        return None;
    }
    Some(file)
}

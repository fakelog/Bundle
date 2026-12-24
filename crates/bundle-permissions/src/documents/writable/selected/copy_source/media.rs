//! One-file copy from an already mounted, narrow native FAT/exFAT route.
//! No device enumeration, mounting, live export, or source content before
//! independent host chooser acceptance. The actual current worker's procfs
//! task/mount namespace is authenticated afresh in every metadata/read phase.
use super::super::{Location, down};
use super::{
    CHANGED, CHUNK, CopySnapshot, INVALID, Inode, MAX_BYTES, SEALS, anonymous, fd_access, fs_kind,
    observed_seals, pick_media_one, safe_basename, validate_path, within,
};
use crate::{
    managed_data_home,
    system_profile::{FileStamp, User, open_at, read_link},
};
use bundle_core::Result;
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, OsString},
    fs::{File, Permissions},
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{FileExt, MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(60);
const MAX_MOUNTINFO: usize = 8 * 1024 * 1024;
const MAX_MOUNTS: usize = 8192;
const MAX_PASSWD: usize = 1024 * 1024;
const NSFS: libc::c_long = 0x6e736673;
const FAT: libc::c_long = 0x4d44;
const EXFAT: libc::c_long = 0x2011bab0;
const PROC: libc::c_long = libc::PROC_SUPER_MAGIC as libc::c_long;
const AUTOMOUNT: u64 = 0x1000; // Linux STATX_ATTR_AUTOMOUNT.
const PATH_MAX: usize = 4096;
const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const UNSAFE: &str = "unsafe or unavailable mounted FAT/exFAT copy source";

fn invalid_io() -> io::Error {
    io::Error::other(UNSAFE)
}
fn account_name(raw: &[u8]) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw[0] != b'-'
        && raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
/// Lexical only. No username lookup, automount, file observation or I/O.
pub(crate) fn validate_media_path(path: &Path) -> Result<()> {
    validate_path(path)?;
    let raw = path.as_os_str().as_bytes();
    let parts: Vec<_> = raw
        .strip_prefix(b"/")
        .ok_or(INVALID)?
        .split(|b| *b == b'/')
        .collect();
    if !(5..=64).contains(&parts.len())
        || parts[0] != b"run"
        || parts[1] != b"media"
        || !account_name(parts[2])
    {
        return Err(UNSAFE.into());
    }
    Ok(())
}

// AT_NO_AUTOMOUNT and explicit mountpoint attribute refusal are required
// even for the first observed directory. All subsequent opens compare this
// exact kernel mount/inode/owner/mode before and after, including lease alias.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Mark {
    loc: Location,
    uid: u32,
    gid: u32,
    mode: u32,
}
impl Mark {
    fn at(parent: RawFd, name: &CStr, flags: i32, follow: bool) -> io::Result<Self> {
        let mut raw = MaybeUninit::<libc::statx>::zeroed();
        let mask = libc::STATX_TYPE
            | libc::STATX_MODE
            | libc::STATX_UID
            | libc::STATX_GID
            | libc::STATX_INO
            | libc::STATX_MNT_ID;
        let flags =
            flags | libc::AT_NO_AUTOMOUNT | if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
        // SAFETY: live parent and initialized stat record; no data open.
        if unsafe { libc::statx(parent, name.as_ptr(), flags, mask, raw.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = unsafe { raw.assume_init() };
        if raw.stx_mask & mask != mask || raw.stx_attributes & AUTOMOUNT != 0 {
            return Err(invalid_io());
        }
        Ok(Self {
            loc: Location {
                inode: (
                    libc::makedev(raw.stx_dev_major, raw.stx_dev_minor),
                    raw.stx_ino,
                ),
                mount: raw.stx_mnt_id,
                kind: u32::from(raw.stx_mode) & libc::S_IFMT,
            },
            uid: raw.stx_uid,
            gid: raw.stx_gid,
            mode: u32::from(raw.stx_mode),
        })
    }
    fn path(path: &Path) -> io::Result<Self> {
        let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid_io())?;
        Self::at(libc::AT_FDCWD, &name, 0, false)
    }
    fn fd(file: &File) -> io::Result<Self> {
        Self::at(file.as_raw_fd(), c"", libc::AT_EMPTY_PATH, false)
    }
    fn dir_owner(self, uid: u32) -> Result<()> {
        if self.loc.kind != libc::S_IFDIR || self.uid != uid || self.mode & (0o6000 | 0o022) != 0 {
            return Err(UNSAFE.into());
        }
        Ok(())
    }
}
fn checked_open(file: File, expected: Mark, profile: Inode) -> Result<File> {
    let mark = match Mark::fd(&file) {
        Ok(mark) if mark.loc.inode != profile => mark,
        _ => {
            // A raced or unclassifiable descriptor might be another handle
            // on the caller's POSIX lease inode. Do not close it in-process.
            std::mem::forget(file);
            return Err(CHANGED.into());
        }
    };
    if mark != expected {
        return Err(CHANGED.into());
    }
    Ok(file)
}
struct Pin {
    file: File,
    mark: Mark,
    fs: libc::c_long,
}
impl Pin {
    fn root(profile: Inode) -> Result<Self> {
        let mark = Mark::path(Path::new("/"))?;
        mark.dir_owner(0)?;
        if mark.loc.inode == profile {
            return Err(UNSAFE.into());
        }
        let file = checked_open(
            open_at(libc::AT_FDCWD, c"/", PIN | libc::O_DIRECTORY)?,
            mark,
            profile,
        )?;
        let result = Self {
            fs: fs_kind(&file)?,
            file,
            mark,
        };
        result.check_root()?;
        Ok(result)
    }
    fn child(parent: &Pin, name: &CStr, kind: u32, cross: bool, profile: Inode) -> Result<Self> {
        let mark = Mark::at(parent.file.as_raw_fd(), name, 0, false)?;
        Self::child_expected(parent, name, kind, cross, profile, mark)
    }
    fn child_expected(
        parent: &Pin,
        name: &CStr,
        kind: u32,
        cross: bool,
        profile: Inode,
        expected: Mark,
    ) -> Result<Self> {
        // In particular at an approved mount crossing, do not adopt a new
        // pre-open mark after its topology/ownership proof was evaluated.
        let mark = Mark::at(parent.file.as_raw_fd(), name, 0, false)?;
        if mark != expected
            || mark.loc.kind != kind
            || mark.loc.inode == profile
            || (!cross && mark.loc.mount != parent.mark.loc.mount)
        {
            return Err(UNSAFE.into());
        }
        let flags = PIN
            | if kind == libc::S_IFDIR {
                libc::O_DIRECTORY
            } else {
                0
            };
        let file = checked_open(down(&parent.file, name, flags, cross)?, mark, profile)?;
        let result = Self {
            fs: fs_kind(&file)?,
            file,
            mark,
        };
        result.check(parent, name)?;
        Ok(result)
    }
    fn check_fd(&self) -> Result<()> {
        if Mark::fd(&self.file)? != self.mark || fs_kind(&self.file)? != self.fs {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn check_root(&self) -> Result<()> {
        self.check_fd()?;
        if Mark::path(Path::new("/"))? != self.mark {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn check(&self, parent: &Pin, name: &CStr) -> Result<()> {
        self.check_fd()?;
        if Mark::at(parent.file.as_raw_fd(), name, 0, false)? != self.mark {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn proc(&self, mount: u64) -> Result<()> {
        self.check_fd()?;
        if self.fs != PROC || self.mark.loc.mount != mount {
            return Err(UNSAFE.into());
        }
        Ok(())
    }
}
fn canonical_decimal(raw: &[u8]) -> Result<u64> {
    if raw.is_empty()
        || raw.len() > 20
        || (raw.len() > 1 && raw[0] == b'0')
        || !raw.iter().all(u8::is_ascii_digit)
    {
        return Err(UNSAFE.into());
    }
    Ok(std::str::from_utf8(raw)?.parse()?)
}
fn pid(raw: &[u8]) -> Result<CString> {
    let value = canonical_decimal(raw)?;
    if value == 0 || value > i32::MAX as u64 {
        return Err(INVALID.into());
    }
    Ok(CString::new(raw)?)
}
fn namespace_number(raw: &[u8]) -> Result<u64> {
    let inner = raw
        .strip_prefix(b"mnt:[")
        .and_then(|r| r.strip_suffix(b"]"))
        .ok_or(INVALID)?;
    let n = canonical_decimal(inner)?;
    if n == 0 {
        return Err(INVALID.into());
    }
    Ok(n)
}

// A fresh proof of the actual current worker, not a saved PID/TID string.
// The kernel's genuine self and thread-self links are compared with numeric
// directory pins, including when procfs exposes an outer PID namespace.
struct Worker {
    profile: Inode,
    user: User,
    root: Pin,
    proc: Pin,
    self_link: Pin,
    thread_link: Pin,
    pid: CString,
    tid: CString,
    process: Pin,
    tasks: Pin,
    thread: Pin,
    fds: Pin,
    ns: Pin,
    ns_link: Pin,
    ns_raw: Vec<u8>,
    namespace: Pin,
}
impl Worker {
    fn open(user: User, profile: Inode) -> Result<Self> {
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        let root = Pin::root(profile)?;
        native_kind(root.fs)?;
        let proc = Pin::child(&root, c"proc", libc::S_IFDIR, true, profile)?;
        let mount = proc.mark.loc.mount;
        proc.proc(mount)?;
        let self_link = Pin::child(&proc, c"self", libc::S_IFLNK, false, profile)?;
        let thread_link = Pin::child(&proc, c"thread-self", libc::S_IFLNK, false, profile)?;
        self_link.proc(mount)?;
        thread_link.proc(mount)?;
        let pid = pid(&read_link(&self_link.file)?)?;
        let raw = read_link(&thread_link.file)?;
        let prefix = [pid.to_bytes(), b"/task/"].concat();
        let tid = self::pid(raw.strip_prefix(prefix.as_slice()).ok_or(INVALID)?)?;
        let process = Pin::child(&proc, &pid, libc::S_IFDIR, false, profile)?;
        let tasks = Pin::child(&process, c"task", libc::S_IFDIR, false, profile)?;
        let thread = Pin::child(&tasks, &tid, libc::S_IFDIR, false, profile)?;
        let fds = Pin::child(&thread, c"fd", libc::S_IFDIR, false, profile)?;
        let ns = Pin::child(&thread, c"ns", libc::S_IFDIR, false, profile)?;
        for p in [&process, &tasks, &thread, &fds, &ns] {
            p.proc(mount)?;
        }
        let ns_link = Pin::child(&ns, c"mnt", libc::S_IFLNK, false, profile)?;
        ns_link.proc(mount)?;
        let ns_raw = read_link(&ns_link.file)?;
        let number = namespace_number(&ns_raw)?;
        // Follow only the authenticated kernel namespace link, not a caller
        // pathname. The followed namespace object is real NSFS, held alive.
        let mark = Mark::at(ns.file.as_raw_fd(), c"mnt", 0, true)?;
        if mark.loc.kind != libc::S_IFREG || mark.loc.inode.1 != number || mark.loc.inode == profile
        {
            return Err(UNSAFE.into());
        }
        let file = checked_open(
            open_at(ns.file.as_raw_fd(), c"mnt", libc::O_RDONLY)?,
            mark,
            profile,
        )?;
        let namespace = Pin {
            fs: fs_kind(&file)?,
            file,
            mark,
        };
        if namespace.fs != NSFS {
            return Err(UNSAFE.into());
        }
        let worker = Self {
            profile,
            user,
            root,
            proc,
            self_link,
            thread_link,
            pid,
            tid,
            process,
            tasks,
            thread,
            fds,
            ns,
            ns_link,
            ns_raw,
            namespace,
        };
        worker.check()?;
        worker.full_maps()?;
        Ok(worker)
    }
    fn check(&self) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        self.root.check_root()?;
        self.proc.check(&self.root, c"proc")?;
        let mount = self.proc.mark.loc.mount;
        for (pin, parent, name) in [
            (&self.self_link, &self.proc, c"self"),
            (&self.thread_link, &self.proc, c"thread-self"),
            (&self.process, &self.proc, self.pid.as_c_str()),
            (&self.tasks, &self.process, c"task"),
            (&self.thread, &self.tasks, self.tid.as_c_str()),
            (&self.fds, &self.thread, c"fd"),
            (&self.ns, &self.thread, c"ns"),
            (&self.ns_link, &self.ns, c"mnt"),
        ] {
            pin.check(parent, name)?;
            pin.proc(mount)?;
        }
        let expected_thread = [self.pid.to_bytes(), b"/task/", self.tid.to_bytes()].concat();
        if read_link(&self.self_link.file)? != self.pid.to_bytes()
            || read_link(&self.thread_link.file)? != expected_thread
            || Mark::at(self.proc.file.as_raw_fd(), c"self", 0, true)? != self.process.mark
            || Mark::at(self.proc.file.as_raw_fd(), c"thread-self", 0, true)? != self.thread.mark
            || read_link(&self.ns_link.file)? != self.ns_raw
            || Mark::at(self.ns.file.as_raw_fd(), c"mnt", 0, true)? != self.namespace.mark
        {
            return Err(CHANGED.into());
        }
        self.namespace.check_fd()?;
        if self.namespace.fs != NSFS
            || namespace_number(&self.ns_raw)? != self.namespace.mark.loc.inode.1
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn reopen(
        &self,
        pin: &File,
        stamp: FileStamp,
        flags: i32,
        expected_path: Option<&Path>,
    ) -> Result<File> {
        self.check()?;
        let mark = Mark::fd(pin)?;
        if mark.loc.kind != libc::S_IFREG
            || mark.loc.inode == self.profile
            || FileStamp::read(pin)? != stamp
        {
            return Err(CHANGED.into());
        }
        let name = CString::new(pin.as_raw_fd().to_string())?;
        let link = Pin::child(&self.fds, &name, libc::S_IFLNK, false, self.profile)?;
        link.proc(self.proc.mark.loc.mount)?;
        let raw = read_link(&link.file)?;
        if expected_path.is_some_and(|path| raw != path.as_os_str().as_bytes())
            || Mark::at(self.fds.file.as_raw_fd(), &name, 0, true)? != mark
        {
            return Err(CHANGED.into());
        }
        // Actual current worker numeric procfd link to the already pinned
        // exact classified regular inode. Never reopen a mutable source name.
        let file = checked_open(
            open_at(self.fds.file.as_raw_fd(), &name, flags | libc::O_NONBLOCK)?,
            mark,
            self.profile,
        )?;
        if FileStamp::read(&file)? != stamp
            || FileStamp::read(pin)? != stamp
            || Mark::at(self.fds.file.as_raw_fd(), &name, 0, true)? != mark
            || read_link(&link.file)? != raw
        {
            return Err(CHANGED.into());
        }
        link.check(&self.fds, &name)?;
        self.check()?;
        Ok(file)
    }
    fn read_proc(&self, name: &CStr, max: usize) -> Result<Vec<u8>> {
        let pin = Pin::child(&self.thread, name, libc::S_IFREG, false, self.profile)?;
        pin.proc(self.proc.mark.loc.mount)?;
        let stamp = FileStamp::read(&pin.file)?;
        let file = self.reopen(&pin.file, stamp, libc::O_RDONLY, None)?;
        let mut bytes = Vec::new();
        (&file).take((max + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > max
            || FileStamp::read(&file)? != stamp
            || FileStamp::read(&pin.file)? != stamp
        {
            return Err(CHANGED.into());
        }
        pin.check(&self.thread, name)?;
        self.check()?;
        Ok(bytes)
    }
    fn full_maps(&self) -> Result<()> {
        for name in [c"uid_map", c"gid_map"] {
            let data = self.read_proc(name, 256)?;
            if std::str::from_utf8(&data)?
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                != ["0", "0", "4294967295"]
            {
                return Err(UNSAFE.into());
            }
        }
        self.check()
    }
    fn topology(&self) -> Result<Topology> {
        self.check()?;
        let raw = self.read_proc(c"mountinfo", MAX_MOUNTINFO)?;
        self.check()?;
        Topology::parse(raw)
    }
}

// Strict bounded bytewise mountinfo decoder. Kernel pathname escaping is
// exactly octal space/tab/newline/backslash, not general octal or lossy UTF-8.
fn decode_mount(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            let escape = raw.get(i..i + 4).ok_or(INVALID)?;
            out.push(match escape {
                b"\\040" => b' ',
                b"\\011" => b'\t',
                b"\\012" => b'\n',
                b"\\134" => b'\\',
                _ => return Err(INVALID.into()),
            });
            i += 4;
        } else {
            if raw[i] < b' ' || raw[i] == 0x7f {
                return Err(INVALID.into());
            }
            out.push(raw[i]);
            i += 1;
        }
    }
    Ok(out)
}
fn absolute_parts(raw: &[u8], max_parts: usize) -> Result<Vec<&[u8]>> {
    if raw.len() > PATH_MAX || !raw.starts_with(b"/") || raw.contains(&0) {
        return Err(INVALID.into());
    }
    if raw == b"/" {
        return Ok(Vec::new());
    }
    let parts: Vec<_> = raw[1..].split(|b| *b == b'/').collect();
    if parts.len() > max_parts
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 255 || *p == b"." || *p == b"..")
    {
        return Err(INVALID.into());
    }
    Ok(parts)
}
fn mount_path(raw: &[u8]) -> Result<PathBuf> {
    let decoded = decode_mount(raw)?;
    absolute_parts(&decoded, 128)?;
    Ok(PathBuf::from(OsString::from_vec(decoded)))
}
fn device(raw: &[u8]) -> Result<u64> {
    let mut parts = raw.split(|b| *b == b':');
    let major: u32 = canonical_decimal(parts.next().ok_or(INVALID)?)?.try_into()?;
    let minor: u32 = canonical_decimal(parts.next().ok_or(INVALID)?)?.try_into()?;
    if parts.next().is_some() {
        return Err(INVALID.into());
    }
    let dev = libc::makedev(major, minor);
    if libc::major(dev) != major || libc::minor(dev) != minor {
        return Err(INVALID.into());
    }
    Ok(dev)
}
fn options(raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut list = Vec::new();
    for part in raw.split(|b| *b == b',') {
        if part.is_empty() || list.len() >= 512 {
            return Err(INVALID.into());
        }
        list.push(decode_mount(part)?);
    }
    Ok(list)
}
fn exactly_ro_rw(opts: &[Vec<u8>]) -> bool {
    opts.iter()
        .filter(|p| p.as_slice() == b"ro" || p.as_slice() == b"rw")
        .count()
        == 1
}
struct MountRow {
    id: u64,
    parent: u64,
    dev: u64,
    root: PathBuf,
    target: PathBuf,
    kind: String,
    opts: Vec<Vec<u8>>,
    super_opts: Vec<Vec<u8>>,
}
struct Topology {
    raw: Vec<u8>,
    rows: Vec<MountRow>,
}
impl Topology {
    fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_MOUNTINFO || !raw.ends_with(b"\n") {
            return Err(INVALID.into());
        }
        let mut ids = BTreeSet::new();
        let mut rows = Vec::new();
        for line in raw[..raw.len() - 1].split(|b| *b == b'\n') {
            if line.is_empty() || line.len() > 64 * 1024 || rows.len() >= MAX_MOUNTS {
                return Err(INVALID.into());
            }
            let f: Vec<_> = line.split(|b| *b == b' ').collect();
            if f.len() < 10 || f.len() > 512 || f.iter().any(|p| p.is_empty()) {
                return Err(INVALID.into());
            }
            let dash = f.iter().position(|p| *p == b"-").ok_or(INVALID)?;
            if dash < 6 || dash + 4 != f.len() || f.iter().filter(|p| **p == b"-").count() != 1 {
                return Err(INVALID.into());
            }
            let id = canonical_decimal(f[0])?;
            let parent = canonical_decimal(f[1])?;
            if id == 0 || parent == 0 || !ids.insert(id) {
                return Err(INVALID.into());
            }
            let kind = std::str::from_utf8(f[dash + 1])?;
            if kind.len() > 64
                || !kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(INVALID.into());
            }
            // Validate bounded source escaping without treating source name as
            // a physical device identity or opening it.
            decode_mount(f[dash + 2])?;
            rows.push(MountRow {
                id,
                parent,
                dev: device(f[2])?,
                root: mount_path(f[3])?,
                target: mount_path(f[4])?,
                kind: kind.to_owned(),
                opts: options(f[5])?,
                super_opts: options(f[dash + 3])?,
            });
        }
        Ok(Self { raw, rows })
    }
    fn no_autofs(&self, path: &Path) -> Result<()> {
        if self
            .rows
            .iter()
            .any(|row| row.kind == "autofs" && path.starts_with(&row.target))
        {
            return Err(UNSAFE.into());
        }
        Ok(())
    }
    // Before a path step, find the single visible deepest covering mount
    // in the already authenticated topology. Refuse shadowed/autofs or
    // unsupported pseudo/network/FUSE routes before touching their names.
    fn covering(&self, path: &Path, media: bool) -> Result<&MountRow> {
        self.no_autofs(path)?;
        let mut found: Option<&MountRow> = None;
        for row in self.rows.iter().filter(|row| path.starts_with(&row.target)) {
            if found
                .is_none_or(|old| row.target.components().count() > old.target.components().count())
            {
                found = Some(row);
            }
        }
        let row = found.ok_or(UNSAFE)?;
        if self.rows.iter().filter(|r| r.target == row.target).count() != 1
            || !(native_name(&row.kind) || (media && matches!(row.kind.as_str(), "vfat" | "exfat")))
        {
            return Err(UNSAFE.into());
        }
        Ok(row)
    }
    fn route_mark(
        &self,
        mark: Mark,
        parent: Mark,
        path: &Path,
        media: bool,
        allow_cross: bool,
    ) -> Result<&MountRow> {
        let covered = self.covering(path, media)?;
        let row = self.row(mark, path)?;
        if covered.id != row.id {
            return Err(CHANGED.into());
        }
        if mark.loc.mount != parent.loc.mount {
            if !allow_cross || row.parent != parent.loc.mount || row.target != path {
                return Err(UNSAFE.into());
            }
            self.shadow_free(path, Some(row.id))?;
        } else {
            self.shadow_free(path, None)?;
        }
        Ok(row)
    }
    fn row(&self, mark: Mark, path: &Path) -> Result<&MountRow> {
        self.no_autofs(path)?;
        let row = self
            .rows
            .iter()
            .find(|row| row.id == mark.loc.mount)
            .ok_or(UNSAFE)?;
        if row.dev != mark.loc.inode.0 || !path.starts_with(&row.target) {
            return Err(CHANGED.into());
        }
        Ok(row)
    }
    fn native_dir(&self, pin: &Pin, path: &Path, uid: u32) -> Result<()> {
        pin.mark.dir_owner(uid)?;
        native_kind(pin.fs)?;
        let row = self.row(pin.mark, path)?;
        if !native_type(&row.kind, pin.fs) {
            return Err(UNSAFE.into());
        }
        pin.check_fd()
    }
    fn shadow_free(&self, path: &Path, allowed: Option<u64>) -> Result<()> {
        let mut count = 0usize;
        for row in self.rows.iter().filter(|row| row.target == path) {
            count += 1;
            if Some(row.id) != allowed || count > 1 {
                return Err(UNSAFE.into());
            }
        }
        if count != (if allowed.is_some() { 1 } else { 0 }) {
            return Err(UNSAFE.into());
        }
        Ok(())
    }
    fn volume_record(&self, mark: Mark, account: &Pin, path: &Path) -> Result<&MountRow> {
        let row = self.row(mark, path)?;
        let unique = |opts: &[Vec<u8>]| {
            let mut keys = BTreeSet::new();
            opts.iter().all(|option| {
                keys.insert(
                    option
                        .split(|b| *b == b'=')
                        .next()
                        .unwrap_or_default()
                        .to_vec(),
                )
            })
        };
        if row.id == account.mark.loc.mount
            || row.parent != account.mark.loc.mount
            || row.target != path
            || row.root != Path::new("/")
            || !matches!(row.kind.as_str(), "vfat" | "exfat")
            || row.opts.iter().filter(|p| p.as_slice() == b"nodev").count() != 1
            || row
                .opts
                .iter()
                .filter(|p| p.as_slice() == b"nosuid")
                .count()
                != 1
            || row
                .opts
                .iter()
                .any(|p| matches!(p.as_slice(), b"dev" | b"suid"))
            || !exactly_ro_rw(&row.opts)
            || !exactly_ro_rw(&row.super_opts)
            || !unique(&row.opts)
            || !unique(&row.super_opts)
            || self.rows.iter().any(|other| {
                other.id != row.id && (other.dev == row.dev || other.target.starts_with(path))
            })
        {
            return Err(UNSAFE.into());
        }
        self.shadow_free(path, Some(row.id))?;
        Ok(row)
    }
    fn volume(&self, pin: &Pin, account: &Pin, path: &Path) -> Result<()> {
        let row = self.volume_record(pin.mark, account, path)?;
        if !matches!(
            (row.kind.as_str(), pin.fs),
            ("vfat", FAT) | ("exfat", EXFAT)
        ) {
            return Err(UNSAFE.into());
        }
        pin.check_fd()
    }
}
fn native_name(kind: &str) -> bool {
    matches!(
        kind,
        "ext2" | "ext3" | "ext4" | "btrfs" | "xfs" | "f2fs" | "tmpfs"
    )
}
fn native_kind(kind: libc::c_long) -> Result<()> {
    if !matches!(
        kind,
        super::EXT | super::BTRFS | super::XFS | super::F2FS | super::TMPFS
    ) {
        return Err(UNSAFE.into());
    }
    Ok(())
}
fn native_type(kind: &str, magic: libc::c_long) -> bool {
    matches!(
        (kind, magic),
        ("ext2" | "ext3" | "ext4", super::EXT)
            | ("btrfs", super::BTRFS)
            | ("xfs", super::XFS)
            | ("f2fs", super::F2FS)
            | ("tmpfs", super::TMPFS)
    )
}

// Literal protected local passwd, not NSS, USER, LOGNAME or HOME. Retain
// the exact root /etc and regular passwd pins and bytes, and re-read only
// that bounded same account record proof in each current worker.
struct Account {
    etc: Pin,
    passwd: Pin,
    stamp: FileStamp,
    bytes: Vec<u8>,
    name: String,
    home: PathBuf,
}
fn local_account(bytes: &[u8], user: User) -> Result<(String, PathBuf)> {
    if bytes.contains(&0) || bytes.contains(&b'\r') {
        return Err(UNSAFE.into());
    }
    let mut names = BTreeSet::new();
    let mut selected = None;
    for line in bytes.split(|b| *b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let fields: Vec<_> = line.split(|b| *b == b':').collect();
        if fields.len() != 7
            || fields[0].is_empty()
            || fields[0].len() > 255
            || matches!(fields[0][0], b'+' | b'-')
            || fields[0].iter().any(|b| *b < 0x21 || *b == 0x7f)
            || !names.insert(fields[0])
            || names.len() > 16384
        {
            return Err(UNSAFE.into());
        }
        let uid: u32 = canonical_decimal(fields[2])?.try_into()?;
        let gid: u32 = canonical_decimal(fields[3])?.try_into()?;
        if uid == user.uid {
            if selected.is_some() || gid != user.gid || !account_name(fields[0]) {
                return Err(UNSAFE.into());
            }
            let parts = absolute_parts(fields[5], 64)?;
            if parts.is_empty() {
                return Err(UNSAFE.into());
            }
            selected = Some((
                std::str::from_utf8(fields[0])?.to_owned(),
                PathBuf::from(OsString::from_vec(fields[5].to_vec())),
            ));
        }
    }
    selected.ok_or(UNSAFE.into())
}
impl Account {
    fn open(worker: &Worker, topology: &Topology) -> Result<Self> {
        topology.native_dir(&worker.root, Path::new("/"), 0)?;
        let path = Path::new("/etc");
        topology.covering(path, false)?;
        let before = Mark::at(worker.root.file.as_raw_fd(), c"etc", 0, false)?;
        before.dir_owner(0)?;
        topology.route_mark(before, worker.root.mark, path, false, true)?;
        let etc = Pin::child_expected(
            &worker.root,
            c"etc",
            libc::S_IFDIR,
            true,
            worker.profile,
            before,
        )?;
        topology.native_dir(&etc, path, 0)?;
        topology.route_mark(etc.mark, worker.root.mark, path, false, true)?;
        topology.covering(Path::new("/etc/passwd"), false)?;
        let passwd = Pin::child(&etc, c"passwd", libc::S_IFREG, false, worker.profile)?;
        let stamp = FileStamp::read(&passwd.file)?;
        let bytes = Self::read_bytes(worker, &etc, &passwd, stamp)?;
        let (name, home) = local_account(&bytes, worker.user)?;
        Ok(Self {
            etc,
            passwd,
            stamp,
            bytes,
            name,
            home,
        })
    }
    fn read_bytes(worker: &Worker, etc: &Pin, passwd: &Pin, stamp: FileStamp) -> Result<Vec<u8>> {
        passwd.check(etc, c"passwd")?;
        let meta = passwd.file.metadata()?;
        if passwd.mark.uid != 0
            || passwd.mark.mode & (0o022 | 0o6000) != 0
            || passwd.mark.loc.mount != etc.mark.loc.mount
            || passwd.fs != etc.fs
            || !meta.is_file()
            || meta.nlink() != 1
            || meta.len() > MAX_PASSWD as u64
            || FileStamp::read(&passwd.file)? != stamp
            || FileStamp::at(&etc.file, c"passwd")? != Some(stamp)
        {
            return Err(UNSAFE.into());
        }
        let file = worker.reopen(&passwd.file, stamp, libc::O_RDONLY, None)?;
        let mut bytes = vec![0u8; meta.len() as usize];
        file.read_exact_at(&mut bytes, 0)?;
        if FileStamp::read(&file)? != stamp
            || FileStamp::read(&passwd.file)? != stamp
            || FileStamp::at(&etc.file, c"passwd")? != Some(stamp)
        {
            return Err(CHANGED.into());
        }
        passwd.check(etc, c"passwd")?;
        Ok(bytes)
    }
    fn check(&self, worker: &Worker, topology: &Topology) -> Result<()> {
        topology.covering(Path::new("/etc/passwd"), false)?;
        self.etc.check(&worker.root, c"etc")?;
        topology.native_dir(&self.etc, Path::new("/etc"), 0)?;
        topology.route_mark(
            self.etc.mark,
            worker.root.mark,
            Path::new("/etc"),
            false,
            true,
        )?;
        let bytes = Self::read_bytes(worker, &self.etc, &self.passwd, self.stamp)?;
        if bytes != self.bytes
            || local_account(&bytes, worker.user)? != (self.name.clone(), self.home.clone())
        {
            return Err(CHANGED.into());
        }
        self.etc.check(&worker.root, c"etc")
    }
}

// Exclusions use metadata-only normalized prefix walks with genuine ENOENT.
/// Same authenticated literal local account as media selection. Reuse
/// its actual held passwd and mount-namespace proof for leased HOME walks.
/// A detached worker receives only negative inode metadata and disjoint
/// source pins; no digest-profile descriptor is contained in this proof.
pub(crate) struct LocalHomeProof {
    account: Account,
    namespace: Pin,
    profile: Inode,
    user: User,
}
impl LocalHomeProof {
    pub(crate) fn open(user: User, profile: Inode) -> Result<Self> {
        let worker = Worker::open(user, profile)?;
        let topology = worker.topology()?;
        let account = Account::open(&worker, &topology)?;
        let mark = worker.namespace.mark;
        if mark.loc.inode == profile || Mark::fd(&worker.namespace.file)? != mark {
            return Err(CHANGED.into());
        }
        let namespace = Pin {
            file: checked_open(worker.namespace.file.try_clone()?, mark, profile)?,
            mark,
            fs: NSFS,
        };
        let proof = Self {
            account,
            namespace,
            profile,
            user,
        };
        proof.check()?;
        Ok(proof)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.account.home
    }
    pub(crate) fn check_home(&self, file: &File) -> Result<()> {
        let worker = Worker::open(self.user, self.profile)?;
        self.namespace.check_fd()?;
        if worker.namespace.mark != self.namespace.mark || worker.namespace.fs != NSFS {
            return Err(CHANGED.into());
        }
        let topology = worker.topology()?;
        self.account.check(&worker, &topology)?;
        let mark = Mark::fd(file)?;
        mark.dir_owner(self.user.uid)?;
        if mark.loc.inode == self.profile {
            return Err(CHANGED.into());
        }
        let fs = fs_kind(file)?;
        native_kind(fs)?;
        let row = topology.covering(self.path(), false)?;
        if row.id != mark.loc.mount || row.dev != mark.loc.inode.0 || !native_type(&row.kind, fs) {
            return Err(UNSAFE.into());
        }
        if Mark::fd(file)? != mark || fs_kind(file)? != fs {
            return Err(CHANGED.into());
        }
        worker.check()
    }
    pub(crate) fn check(&self) -> Result<()> {
        let worker = Worker::open(self.user, self.profile)?;
        self.namespace.check_fd()?;
        if worker.namespace.mark != self.namespace.mark || worker.namespace.fs != NSFS {
            return Err(CHANGED.into());
        }
        let topology = worker.topology()?;
        self.account.check(&worker, &topology)?;
        worker.check()
    }
}
pub(crate) fn live_mountinfo(user: User, profile: Inode, max: usize) -> Result<Vec<u8>> {
    let worker = Worker::open(user, profile)?;
    let data = worker.read_proc(c"mountinfo", max)?;
    // Authenticate all parsed rows, including duplicate IDs/escaping.
    Topology::parse(data.clone())?;
    worker.check()?;
    Ok(data)
}

// Never call canonicalize through potentially automatic mounts, symlinks
// or arbitrary XDG routes; such aliases are ambiguous and fail closed.
// There is no open/close of a digest alias even if it is an excluded root.
#[derive(Eq, PartialEq)]
struct Protected {
    path: PathBuf,
    existing: Vec<Mark>,
}
impl Protected {
    fn read(path: &Path, topology: &Topology, profile: Inode, deadline: Instant) -> Result<Self> {
        let parts = absolute_parts(path.as_os_str().as_bytes(), 128)?;
        let root = Pin::root(profile)?;
        topology.native_dir(&root, Path::new("/"), 0)?;
        topology.shadow_free(Path::new("/"), Some(root.mark.loc.mount))?;
        let mut existing = vec![root.mark];
        // Only intermediate ancestors necessary to observe a relative name
        // are pinned. Never open the final existing protected anchor. At a
        // missing child its parent was already pinned safely to establish
        // actual ENOENT without an unchecked absolute lookup.
        let mut pins = vec![(CString::new("/")?, PathBuf::from("/"), root)];
        let mut terminal: Option<(CString, PathBuf, Option<Mark>)> = None;
        for (index, part) in parts.iter().enumerate() {
            within(deadline)?;
            let (_, previous_path, parent) = pins.last().ok_or(INVALID)?;
            let name = CString::new(*part)?;
            let prefix = previous_path.join(OsString::from_vec(part.to_vec()));
            let covering = topology.covering(&prefix, true)?;
            match Mark::at(parent.file.as_raw_fd(), &name, 0, false) {
                Ok(mark) => {
                    if mark.loc.kind != libc::S_IFDIR {
                        return Err(UNSAFE.into());
                    }
                    let row = topology.route_mark(mark, parent.mark, &prefix, true, true)?;
                    existing.push(mark);
                    if index + 1 == parts.len() {
                        terminal = Some((name, prefix, Some(mark)));
                        break;
                    }
                    // Metadata may identify the leased digest as a final
                    // protected root, but never traverse/open that inode.
                    if mark.loc.inode == profile {
                        return Err(UNSAFE.into());
                    }
                    let cross = mark.loc.mount != parent.mark.loc.mount;
                    let pin =
                        Pin::child_expected(parent, &name, libc::S_IFDIR, cross, profile, mark)?;
                    if !native_type(&row.kind, pin.fs)
                        && !matches!(
                            (row.kind.as_str(), pin.fs),
                            ("vfat", FAT) | ("exfat", EXFAT)
                        )
                    {
                        return Err(UNSAFE.into());
                    }
                    pins.push((name, prefix, pin));
                }
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound && covering.target != prefix =>
                {
                    terminal = Some((name, prefix, None));
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        // Revalidate the held and named complete ancestry plus the final
        // unopen classified terminal (or genuine ENOENT), twice. All opened
        // pins were pre/post proved distinct from the leased profile inode.
        for _ in 0..2 {
            within(deadline)?;
            pins[0].2.check_root()?;
            for pair in pins.windows(2) {
                let parent = &pair[0].2;
                let (name, path, pin) = &pair[1];
                topology.covering(path, true)?;
                pin.check(parent, name)?;
                topology.route_mark(pin.mark, parent.mark, path, true, true)?;
            }
            if let Some((name, path, expected)) = &terminal {
                let covering = topology.covering(path, true)?;
                let parent = &pins.last().ok_or(INVALID)?.2;
                match Mark::at(parent.file.as_raw_fd(), name, 0, false) {
                    Ok(mark) if Some(mark) == *expected => {
                        topology.route_mark(mark, parent.mark, path, true, true)?;
                    }
                    Err(error)
                        if expected.is_none()
                            && error.kind() == io::ErrorKind::NotFound
                            && covering.target != *path => {}
                    _ => return Err(CHANGED.into()),
                }
            }
        }
        Ok(Self {
            path: path.to_owned(),
            existing,
        })
    }
    fn excludes(&self, selected: &Path, volume_dev: u64) -> Result<()> {
        if selected.starts_with(&self.path)
            || self.path.starts_with(selected)
            || self
                .existing
                .iter()
                .any(|mark| mark.loc.inode.0 == volume_dev)
        {
            return Err(UNSAFE.into());
        }
        Ok(())
    }
}
fn protected_paths(
    home: &Path,
    state_root: &Path,
    store_home: &Path,
    topology: &Topology,
    profile: Inode,
    deadline: Instant,
) -> Result<Vec<Protected>> {
    let paths = BTreeSet::from([
        home.to_owned(),
        state_root.to_owned(),
        store_home.to_owned(),
        store_home.join("bundle-store"),
        home.join(".local/state"),
        home.join(".local/state/bundle"),
        home.join(".local/share"),
        home.join(".local/share/bundle-store"),
    ]);
    paths
        .into_iter()
        .map(|path| Protected::read(&path, topology, profile, deadline))
        .collect()
}

struct NamedDir {
    name: CString,
    path: PathBuf,
    pin: Pin,
}
const VOLUME_INDEX: usize = 4; // /, run, media, actual account, volume.
fn check_dir(topology: &Topology, dirs: &[NamedDir], i: usize, user: User) -> Result<()> {
    let current = &dirs[i];
    topology.no_autofs(&current.path)?;
    if i == 0 {
        current.pin.check_root()?;
        topology.native_dir(&current.pin, &current.path, 0)?;
        let row = topology.row(current.pin.mark, &current.path)?;
        if row.target != current.path {
            return Err(UNSAFE.into());
        }
        topology.shadow_free(&current.path, Some(row.id))?;
        return Ok(());
    }
    let parent = &dirs[i - 1].pin;
    current.pin.check(parent, &current.name)?;
    if i == 1 {
        topology.native_dir(&current.pin, &current.path, 0)?;
        let crossed = current.pin.mark.loc.mount != parent.mark.loc.mount;
        if crossed {
            let row = topology.row(current.pin.mark, &current.path)?;
            if row.target != current.path || row.parent != parent.mark.loc.mount {
                return Err(UNSAFE.into());
            }
        }
        topology.shadow_free(&current.path, crossed.then_some(current.pin.mark.loc.mount))?;
    } else if i < VOLUME_INDEX {
        topology.native_dir(&current.pin, &current.path, 0)?;
        if current.pin.mark.loc.mount != parent.mark.loc.mount {
            return Err(UNSAFE.into());
        }
        topology.shadow_free(&current.path, None)?;
    } else if i == VOLUME_INDEX {
        current.pin.mark.dir_owner(user.uid)?;
        topology.volume(&current.pin, parent, &current.path)?;
    } else {
        let volume = &dirs[VOLUME_INDEX].pin;
        current.pin.mark.dir_owner(user.uid)?;
        if current.pin.mark.loc.mount != volume.mark.loc.mount || current.pin.fs != volume.fs {
            return Err(UNSAFE.into());
        }
        topology.shadow_free(&current.path, None)?;
    }
    Ok(())
}
fn source_dirs(
    path: &Path,
    worker: &Worker,
    topology: &Topology,
    account: &Account,
    protected: &[Protected],
    deadline: Instant,
) -> Result<(Vec<NamedDir>, CString)> {
    let raw = path.as_os_str().as_bytes();
    let parts = absolute_parts(raw, 64)?;
    if parts.len() < 5 || parts[2] != account.name.as_bytes() {
        return Err(UNSAFE.into());
    }
    let leaf = CString::new(*parts.last().ok_or(INVALID)?)?;
    let mut dirs = vec![NamedDir {
        name: CString::new("/")?,
        path: PathBuf::from("/"),
        pin: Pin::root(worker.profile)?,
    }];
    check_dir(topology, &dirs, 0, worker.user)?;
    for part in &parts[..parts.len() - 1] {
        within(deadline)?;
        let i = dirs.len();
        let previous = dirs.last().ok_or(INVALID)?;
        let name = CString::new(*part)?;
        let current = previous.path.join(OsString::from_vec(part.to_vec()));
        topology.covering(&current, i >= VOLUME_INDEX)?;
        let cross = i == 1 || i == VOLUME_INDEX;
        // At the sole selected-volume boundary prove an existing distinct
        // mount and exact topology/dev exclusions *before* the crossing.
        let before = Mark::at(previous.pin.file.as_raw_fd(), &name, 0, false)?;
        if i == VOLUME_INDEX {
            before.dir_owner(worker.user.uid)?;
            topology.volume_record(before, &previous.pin, &current)?;
            if before.loc.inode.0 == worker.profile.0 {
                return Err(UNSAFE.into());
            }
            for excluded in protected {
                excluded.excludes(path, before.loc.inode.0)?;
            }
        } else {
            before.dir_owner(if i < VOLUME_INDEX { 0 } else { worker.user.uid })?;
            topology.route_mark(
                before,
                previous.pin.mark,
                &current,
                i >= VOLUME_INDEX,
                cross,
            )?;
        }
        let pin = Pin::child_expected(
            &previous.pin,
            &name,
            libc::S_IFDIR,
            cross,
            worker.profile,
            before,
        )?;
        if pin.mark != before {
            return Err(CHANGED.into());
        }
        dirs.push(NamedDir {
            name,
            path: current,
            pin,
        });
        check_dir(topology, &dirs, i, worker.user)?;
    }
    Ok((dirs, leaf))
}
fn checked_source(source: &Pin, volume: &Pin, user: User) -> Result<(FileStamp, u64)> {
    let stamp = FileStamp::read(&source.file)?;
    let meta = source.file.metadata()?;
    if !meta.is_file()
        || source.mark.uid != user.uid
        || source.mark.mode & (0o6000 | 0o022) != 0
        || meta.nlink() != 1
        || meta.len() > MAX_BYTES
        || source.mark.loc.mount != volume.mark.loc.mount
        || source.fs != volume.fs
        || FileStamp::read(&source.file)? != stamp
    {
        return Err(UNSAFE.into());
    }
    // FAT/exFAT project mode bits for ordinary files. Synthetic execute is
    // allowed here only, never by the existing local-HOME copy lane.
    source.check_fd()?;
    Ok((stamp, meta.len()))
}

/// Private typed media proof; source descriptors, namespace descriptor,
/// topology bytes and paths never leave it. Only a seal can produce the
/// existing anonymous CopySnapshot capability after explicit consent.
pub(crate) struct MediaCopySource {
    path: PathBuf,
    basename: String,
    user: User,
    profile: Inode,
    ctx: crate::bus::Context,
    namespace: File,
    namespace_mark: Mark,
    topology: Vec<u8>,
    account: Account,
    state_root: PathBuf,
    store_home: PathBuf,
    protected: Vec<Protected>,
    dirs: Vec<NamedDir>,
    leaf: CString,
    source: Pin,
    stamp: FileStamp,
    length: u64,
}
impl MediaCopySource {
    pub(crate) fn prepare(
        path: PathBuf,
        state_root: PathBuf,
        profile: Inode,
        user: User,
        ctx: crate::bus::Context,
    ) -> Result<Self> {
        if ctx.lease_inode().is_some_and(|lease| lease != profile)
            || (ctx.is_profile_v2() && ctx.lease_inode() != Some(profile))
        {
            return Err(CHANGED.into());
        }
        let deadline = Instant::now() + LIMIT;
        validate_media_path(&path)?;
        let worker = Worker::open(user, profile)?;
        let topology = worker.topology()?;
        let account = Account::open(&worker, &topology)?;
        let store_home = managed_data_home()?;
        let protected = protected_paths(
            &account.home,
            &state_root,
            &store_home,
            &topology,
            profile,
            deadline,
        )?;
        let (dirs, leaf) = source_dirs(&path, &worker, &topology, &account, &protected, deadline)?;
        let parent = &dirs.last().ok_or(INVALID)?.pin;
        topology.no_autofs(&path)?;
        topology.shadow_free(&path, None)?;
        let source = Pin::child(parent, &leaf, libc::S_IFREG, false, profile)?;
        let (stamp, length) = checked_source(&source, &dirs[VOLUME_INDEX].pin, user)?;
        if FileStamp::at(&parent.file, &leaf)? != Some(stamp) {
            return Err(CHANGED.into());
        }
        let basename = safe_basename(&path)?.to_owned();
        let namespace_mark = worker.namespace.mark;
        if namespace_mark.loc.inode == profile
            || Mark::fd(&worker.namespace.file)? != namespace_mark
        {
            return Err(CHANGED.into());
        }
        let namespace = checked_open(worker.namespace.file.try_clone()?, namespace_mark, profile)?;
        let proof = Self {
            path,
            basename,
            user,
            profile,
            ctx,
            namespace,
            namespace_mark,
            topology: topology.raw,
            account,
            state_root,
            store_home,
            protected,
            dirs,
            leaf,
            source,
            stamp,
            length,
        };
        proof.check_with_worker(&worker, deadline)?;
        Ok(proof)
    }

    /// Only exact raw picker equality and same user. No alternate path
    /// metadata or source content is opened after a mismatching response.
    /// The separate metadata worker subsequently reauthenticates its own
    /// actual current namespace against the originally retained namespace.
    pub(crate) async fn confirm(self, label: &str, ctx: crate::bus::Context) -> Result<Self> {
        if ctx != self.ctx {
            return Err(CHANGED.into());
        }
        let parent = self.path.parent().ok_or(INVALID)?;
        let (path, user) =
            pick_media_one(label, self.profile, Some(parent), Some(self.user), ctx).await?;
        if path.as_os_str().as_bytes() != self.path.as_os_str().as_bytes() || user != self.user {
            return Err(CHANGED.into());
        }
        Ok(self)
    }
    pub(crate) fn recheck_proposed(self) -> Result<Self> {
        self.check(Instant::now() + LIMIT)?;
        Ok(self)
    }

    fn check(&self, deadline: Instant) -> Result<Worker> {
        within(deadline)?;
        let worker = Worker::open(self.user, self.profile)?;
        self.check_with_worker(&worker, deadline)?;
        Ok(worker)
    }
    fn source_link(&self, worker: &Worker) -> Result<()> {
        // Metadata only: prove the authentic current task fd link to the
        // exact retained O_PATH file and literal selected path, without
        // opening a data-capable descriptor or following another pathname.
        let name = CString::new(self.source.file.as_raw_fd().to_string())?;
        let link = Pin::child(&worker.fds, &name, libc::S_IFLNK, false, self.profile)?;
        link.proc(worker.proc.mark.loc.mount)?;
        if read_link(&link.file)? != self.path.as_os_str().as_bytes()
            || Mark::at(worker.fds.file.as_raw_fd(), &name, 0, true)? != self.source.mark
            || FileStamp::read(&self.source.file)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        link.check(&worker.fds, &name)?;
        if read_link(&link.file)? != self.path.as_os_str().as_bytes() {
            return Err(CHANGED.into());
        }
        worker.check()
    }
    fn check_with_worker(&self, worker: &Worker, deadline: Instant) -> Result<()> {
        within(deadline)?;
        worker.check()?;
        if worker.user != self.user
            || worker.profile != self.profile
            || worker.namespace.mark != self.namespace_mark
            || worker.namespace.fs != NSFS
            || Mark::fd(&self.namespace)? != self.namespace_mark
            || fs_kind(&self.namespace)? != NSFS
            || managed_data_home()? != self.store_home
        {
            return Err(CHANGED.into());
        }
        let topology = worker.topology()?;
        if topology.raw != self.topology {
            return Err(CHANGED.into());
        }
        self.account.check(worker, &topology)?;
        if protected_paths(
            &self.account.home,
            &self.state_root,
            &self.store_home,
            &topology,
            self.profile,
            deadline,
        )? != self.protected
        {
            return Err(CHANGED.into());
        }
        let volume = &self.dirs[VOLUME_INDEX].pin;
        if volume.mark.loc.inode.0 == self.profile.0 {
            return Err(UNSAFE.into());
        }
        for excluded in &self.protected {
            excluded.excludes(&self.path, volume.mark.loc.inode.0)?;
        }
        for i in 0..self.dirs.len() {
            within(deadline)?;
            check_dir(&topology, &self.dirs, i, self.user)?;
        }
        let parent = &self.dirs.last().ok_or(INVALID)?.pin;
        topology.no_autofs(&self.path)?;
        topology.shadow_free(&self.path, None)?;
        self.source.check(parent, &self.leaf)?;
        if checked_source(&self.source, volume, self.user)? != (self.stamp, self.length)
            || FileStamp::at(&parent.file, &self.leaf)? != Some(self.stamp)
        {
            return Err(CHANGED.into());
        }
        fd_access(&self.source.file, libc::R_OK)?;
        if FileStamp::read(&self.source.file)? != self.stamp {
            return Err(CHANGED.into());
        }
        self.source_link(worker)?;
        // Repeat exact account/protected route checks after the source
        // observations. These metadata/identity reads never open source data.
        self.account.check(worker, &topology)?;
        if managed_data_home()? != self.store_home
            || protected_paths(
                &self.account.home,
                &self.state_root,
                &self.store_home,
                &topology,
                self.profile,
                deadline,
            )? != self.protected
        {
            return Err(CHANGED.into());
        }
        worker.full_maps()?;
        within(deadline)?;
        if worker.topology()?.raw != self.topology {
            return Err(CHANGED.into());
        }
        self.source.check(parent, &self.leaf)?;
        if FileStamp::at(&parent.file, &self.leaf)? != Some(self.stamp) {
            return Err(CHANGED.into());
        }
        within(deadline)
    }
    fn check_input(&self, input: &File) -> Result<()> {
        let flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & libc::O_NOATIME == 0
            || flags & libc::O_NONBLOCK == 0
            || flags & libc::O_PATH != 0
            || fd_flags < 0
            || fd_flags & libc::FD_CLOEXEC == 0
            || Mark::fd(input)? != self.source.mark
            || FileStamp::read(input)? != self.stamp
            || fs_kind(input)? != self.source.fs
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// Called only after the caller's consent/trust recheck. No O_NOATIME
    /// fallback, no physical-device check, no live source/portal export. Two
    /// complete bounded passes reduce coarse FAT timestamp ambiguity; this
    /// is not a transactional snapshot against a hostile concurrent writer.
    pub(crate) fn seal(self, deadline: Instant) -> Result<CopySnapshot> {
        let worker = self.check(deadline)?;
        fd_access(&self.source.file, libc::R_OK)?;
        self.check_with_worker(&worker, deadline)?;
        let input = worker.reopen(
            &self.source.file,
            self.stamp,
            libc::O_RDONLY | libc::O_NOATIME,
            Some(&self.path),
        )?;
        self.check_input(&input)?;
        self.check_with_worker(&worker, deadline)?;
        within(deadline)?;
        let memfd = anonymous()?;
        let mut buffer = vec![0u8; CHUNK];
        let mut compare = vec![0u8; CHUNK];
        let mut offset = 0u64;
        while offset < self.length {
            within(deadline)?;
            self.check_input(&input)?;
            let len = (self.length - offset).min(CHUNK as u64) as usize;
            if input.read_at(&mut buffer[..len], offset)? != len {
                return Err(CHANGED.into());
            }
            within(deadline)?;
            memfd.write_all_at(&buffer[..len], offset)?;
            offset += len as u64;
        }
        self.check_input(&input)?;
        self.check_with_worker(&worker, deadline)?;
        offset = 0;
        while offset < self.length {
            within(deadline)?;
            self.check_input(&input)?;
            let len = (self.length - offset).min(CHUNK as u64) as usize;
            if input.read_at(&mut buffer[..len], offset)? != len
                || memfd.read_at(&mut compare[..len], offset)? != len
                || buffer[..len] != compare[..len]
            {
                return Err(CHANGED.into());
            }
            within(deadline)?;
            offset += len as u64;
        }
        self.check_input(&input)?;
        self.check_with_worker(&worker, deadline)?;
        self.check_input(&input)?;
        within(deadline)?;
        memfd.set_permissions(Permissions::from_mode(0o400))?;
        // SAFETY: fresh anonymous exact snapshot, no mappings, fixed seals.
        if unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let seal_mask = observed_seals(&memfd)?;
        let stamp = FileStamp::read(&memfd)?;
        let snapshot = CopySnapshot {
            file: memfd,
            basename: self.basename.clone(),
            stamp,
            seal_mask,
            user: self.user,
            length: self.length,
        };
        // No original descriptors, raw source names, namespace or mount
        // topology survive into the application receipt.
        drop(input);
        drop(worker);
        drop(self);
        within(deadline)?;
        snapshot.revalidate()?;
        Ok(snapshot)
    }
}

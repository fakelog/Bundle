//! Host-side compare-and-replace state for one optional typed serial scope.
//! The token is an observation, not a grant or publisher credential. Listing
//! never provisions a profile, lock, revision or publisher pin. Mutation
//! helpers borrow the existing profile FD: opening and closing an additional
//! descriptor for that inode could release a process-owned snapshot lease.
pub(crate) mod launch_leaf;
pub(crate) mod native_profile;

use crate::{
    Policy,
    device_grants::DeviceGrantMode,
    digest_key,
    system_profile::{Proc, User, directory, open_at, read_link, require_proc},
};
use bundle_core::{Manifest, Result, serial_node, validate_id};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{File, Permissions},
    io::{self, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

const INVALID: &str = "serial permission state is invalid or unavailable";
const CHANGED: &str = "serial permission state changed; refresh the selection";
const TRUST: &str = "existing exact trusted serial publisher required";
const CHOICES: &CStr = c"permission-choices.lock";
const HEADER: &str = "BUNDLE-DEVICE-PATHS-v1\n";
const RECORD_MAX: usize = 64 * 1024;
const NONCE_BYTES: usize = 32;
const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_SYMLINKS;
const FUSE_MAGIC: libc::c_long = 0x65735546;
const DIR_MASK: u32 = libc::STATX_MNT_ID
    | libc::STATX_INO
    | libc::STATX_TYPE
    | libc::STATX_MODE
    | libc::STATX_UID
    | libc::STATX_GID;
const FILE_MASK: u32 =
    DIR_MASK | libc::STATX_NLINK | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_CTIME;

pub struct SerialObservation {
    pub mode: DeviceGrantMode,
    pub token: String,
}

fn invalid() -> io::Error {
    io::Error::other(INVALID)
}
fn changed() -> io::Error {
    io::Error::other(CHANGED)
}
fn scope(key: &str) -> Result<()> {
    let name = key.strip_prefix("device=").ok_or(INVALID)?;
    if !(1..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(INVALID.into());
    }
    Ok(())
}
fn names(key: &str) -> Result<[CString; 4]> {
    scope(key)?;
    Ok([
        CString::new(key)?,
        CString::new(format!("decided-{key}"))?,
        CString::new(format!("retry-{key}"))?,
        CString::new(format!("serial-revision-{key}"))?,
    ])
}
fn stat(parent: RawFd, name: &CStr, flags: i32, mask: u32) -> io::Result<libc::statx> {
    let mut s = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: live pathname/descriptor and correctly sized initialized record.
    if unsafe { libc::statx(parent, name.as_ptr(), flags, mask, s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful statx initialized the record.
    let s = unsafe { s.assume_init() };
    if s.stx_mask & mask != mask {
        return Err(invalid());
    }
    Ok(s)
}
fn fd_stat(file: &File, mask: u32) -> io::Result<libc::statx> {
    stat(
        file.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        mask,
    )
}
fn at_stat(parent: RawFd, name: &CStr, mask: u32) -> io::Result<Option<libc::statx>> {
    // Observe the name without activating an automount at its terminal
    // leaf. Compare that unopened entry to the already held authority.
    match stat(
        parent,
        name,
        libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        mask,
    ) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn native(file: &File) -> io::Result<()> {
    let mut s = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs fills this record for the live descriptor.
    if unsafe { libc::fstatfs(file.as_raw_fd(), s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs.
    if unsafe { s.assume_init() }.f_type as libc::c_long == FUSE_MAGIC {
        return Err(invalid());
    }
    Ok(())
}
fn down(parent: &File, name: &CStr, flags: i32, cross: bool) -> io::Result<File> {
    // SAFETY: open_how is the initialized extensible Linux UAPI record.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = SAFE | if cross { 0 } else { libc::RESOLVE_NO_XDEV };
    // SAFETY: live dirfd, terminated single name and sized UAPI record.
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
    // SAFETY: successful syscall returned a newly owned FD.
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DirMark {
    dev: (u32, u32),
    ino: u64,
    mount: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl DirMark {
    fn from(s: &libc::statx) -> Self {
        Self {
            dev: (s.stx_dev_major, s.stx_dev_minor),
            ino: s.stx_ino,
            mount: s.stx_mnt_id,
            mode: u32::from(s.stx_mode),
            uid: s.stx_uid,
            gid: s.stx_gid,
        }
    }
    fn read(file: &File) -> io::Result<Self> {
        native(file)?;
        Ok(Self::from(&fd_stat(file, DIR_MASK)?))
    }
    fn at(parent: RawFd, name: &CStr) -> io::Result<Option<Self>> {
        Ok(at_stat(parent, name, DIR_MASK)?.as_ref().map(Self::from))
    }
    fn kind(self) -> u32 {
        self.mode & libc::S_IFMT
    }
    fn same_inode(self, other: Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }
    fn secure(
        self,
        user: u32,
        private: bool,
        mount: Option<u64>,
        only_owner: bool,
    ) -> io::Result<Self> {
        if self.kind() != libc::S_IFDIR
            || (self.uid != user && (only_owner || self.uid != 0))
            || self.mode & 0o022 != 0
            || (private && self.mode & 0o7777 != 0o700)
            || mount.is_some_and(|m| m != self.mount)
        {
            return Err(invalid());
        }
        Ok(self)
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct FileMark {
    id: DirMark,
    links: u32,
    bytes: u64,
    mtime: (i64, u32),
    ctime: (i64, u32),
}
impl FileMark {
    fn from(s: &libc::statx) -> Self {
        Self {
            id: DirMark::from(s),
            links: s.stx_nlink,
            bytes: s.stx_size,
            mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
            ctime: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
        }
    }
    fn read(file: &File) -> io::Result<Self> {
        native(file)?;
        Ok(Self::from(&fd_stat(file, FILE_MASK)?))
    }
    fn at(parent: &File, name: &CStr) -> io::Result<Option<Self>> {
        Ok(at_stat(parent.as_raw_fd(), name, FILE_MASK)?
            .as_ref()
            .map(Self::from))
    }
    fn regular(self, uid: u32, mount: u64, limit: usize) -> io::Result<Self> {
        if self.id.kind() != libc::S_IFREG
            || self.id.uid != uid
            || self.id.mount != mount
            || self.id.mode & 0o7777 != 0o600
            || self.links != 1
            || self.bytes > limit as u64
        {
            return Err(invalid());
        }
        Ok(self)
    }
}

/// The selected literal state route, every secure ancestor, and exact bundle
/// plus publishers directory. Directory identity does not include incidental
/// mtime/ctime changes. During CAS compare, avoid even an aliased profile
/// inode when opening these ancestors.
struct Roots {
    path: PathBuf,
    names: Vec<CString>,
    dirs: Vec<(File, DirMark)>,
    user: User,
    with_publishers: bool,
}
impl Roots {
    fn open(user: User, avoid: Option<DirMark>, with_publishers: bool) -> Result<Self> {
        let path = Policy::state_home()?;
        let raw = path
            .as_os_str()
            .as_bytes()
            .strip_prefix(b"/")
            .ok_or(INVALID)?;
        let parts = crate::protected_paths::components(raw, false)?;
        let state_len = parts.len();
        let mut names: Vec<CString> = parts
            .iter()
            .map(|p| CString::new(p.as_os_str().as_bytes()))
            .collect::<std::result::Result<_, _>>()?;
        names.push(CString::new("bundle")?);
        if with_publishers {
            names.push(CString::new("publishers")?);
        }
        let root_named = DirMark::at(libc::AT_FDCWD, c"/")?.ok_or_else(invalid)?;
        if avoid.is_some_and(|p| p.same_inode(root_named)) {
            return Err(INVALID.into());
        }
        let root = directory(libc::AT_FDCWD, c"/")?;
        let mark = DirMark::read(&root)?.secure(0, false, None, true)?;
        if mark != root_named {
            return Err(CHANGED.into());
        }
        let mut dirs = vec![(root, mark)];
        for (i, name) in names.iter().enumerate() {
            let (parent, before) = dirs.last().ok_or_else(invalid)?;
            let named = DirMark::at(parent.as_raw_fd(), name)?.ok_or_else(invalid)?;
            // A lease-holding process must not open and close this inode even
            // if an administrator configured an unusual alias as state home.
            if avoid.is_some_and(|p| p.same_inode(named)) {
                return Err(INVALID.into());
            }
            let below_state = i >= state_len;
            let owner_required = i + 1 >= state_len;
            let dir = down(parent, name, PIN | libc::O_DIRECTORY, !below_state)?;
            let observed = DirMark::read(&dir)?.secure(
                user.uid,
                below_state,
                below_state.then_some(before.mount),
                owner_required,
            )?;
            if named != observed {
                return Err(CHANGED.into());
            }
            dirs.push((dir, observed));
        }
        let roots = Self {
            path,
            names,
            dirs,
            user,
            with_publishers,
        };
        roots.current()?;
        Ok(roots)
    }
    fn bundle(&self) -> &(File, DirMark) {
        &self.dirs[self.dirs.len() - if self.with_publishers { 2 } else { 1 }]
    }
    fn publishers(&self) -> &(File, DirMark) {
        assert!(
            self.with_publishers,
            "publisher proof requested without publishers"
        );
        self.dirs.last().expect("publisher dir pinned")
    }
    fn current(&self) -> Result<()> {
        if Policy::state_home()?.as_os_str().as_bytes() != self.path.as_os_str().as_bytes()
            || User::read()? != self.user
        {
            return Err(CHANGED.into());
        }
        if DirMark::at(libc::AT_FDCWD, c"/")? != Some(self.dirs[0].1)
            || DirMark::read(&self.dirs[0].0)? != self.dirs[0].1
        {
            return Err(CHANGED.into());
        }
        for (i, name) in self.names.iter().enumerate() {
            let (parent, _) = &self.dirs[i];
            let (file, mark) = &self.dirs[i + 1];
            if DirMark::at(parent.as_raw_fd(), name)? != Some(*mark)
                || DirMark::read(file)? != *mark
            {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
    fn publisher_guard(&self) -> Result<File> {
        self.current()?;
        let (dir, mark) = self.publishers();
        let guard = open_at(
            dir.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        if DirMark::read(&guard)? != *mark {
            return Err(CHANGED.into());
        }
        guard
            .try_lock_shared()
            .map_err(|_| "serial publisher policy busy or unavailable")?;
        self.current()?;
        Ok(guard)
    }
    fn check_guard(&self, guard: &File) -> Result<()> {
        if DirMark::read(guard)? != self.publishers().1 {
            return Err(CHANGED.into());
        }
        self.current()
    }
}

/// Authenticate an actual numeric procfs link, following it with statx only
/// for identity observation. In particular, never open another FD for a
/// digest-directory inode: closing it can drop an existing snapshot lease.
fn profile_link(proc: &Proc, file: &File, mark: DirMark, path: Option<&Path>) -> Result<()> {
    proc.revalidate_proc()?;
    let mount = Some(proc.mount_id());
    let dir = proc.fd_dir()?;
    let dir_id = require_proc(&dir, mount, libc::S_IFDIR)?;
    let name = CString::new(file.as_raw_fd().to_string())?;
    let link = proc.link(&dir, &name)?;
    let id = require_proc(&link, mount, libc::S_IFLNK)?;
    let text = read_link(&link)?;
    if !text.starts_with(b"/")
        || text.contains(&0)
        || text.ends_with(b" (deleted)")
        || path.is_some_and(|p| p.as_os_str().as_bytes() != text)
    {
        return Err(CHANGED.into());
    }
    let target = DirMark::from(&stat(dir.as_raw_fd(), &name, 0, DIR_MASK)?);
    let again = proc.link(&dir, &name)?;
    let held = DirMark::read(file)?;
    if target != mark
        || held != mark
        || require_proc(&again, mount, libc::S_IFLNK)? != id
        || read_link(&link)? != text
        || read_link(&again)? != text
        || require_proc(&proc.fd_dir()?, mount, libc::S_IFDIR)? != dir_id
    {
        return Err(CHANGED.into());
    }
    proc.revalidate_proc()
}
/// Authenticate the supplied already-held private profile FD without opening
/// a second descriptor of its inode. The caller independently verifies its
/// named parent chain/lock; this helper neither creates nor requires trust.
pub(super) fn authenticate_profile_fd(dir: &File) -> Result<()> {
    let check = || -> Result<()> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let mark = DirMark::read(dir)?.secure(user.uid, true, None, true)?;
        profile_link(&proc, dir, mark, None)?;
        if User::read()? != user || DirMark::read(dir)? != mark {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check().map_err(|_| CHANGED.into())
}

fn legacy_private(mark: DirMark, uid: u32, mount: Option<u64>) -> Result<DirMark> {
    if mark.kind() != libc::S_IFDIR
        || mark.uid != uid
        || mark.mode & 0o077 != 0
        || mount.is_some_and(|m| m != mark.mount)
    {
        return Err(INVALID.into());
    }
    Ok(mark)
}
/// Reducing-only proof of an already-held native private profile. No raw
/// ancestor/publisher requirement is imposed here (the caller independently
/// proves its canonical current root and choices lock). No profile reopen.
pub(super) fn authenticate_reduction_fd(dir: &File) -> Result<()> {
    let check = || -> Result<()> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let mark = legacy_private(DirMark::read(dir)?, user.uid, None)?;
        profile_link(&proc, dir, mark, None)?;
        if User::read()? != user || DirMark::read(dir)? != mark {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check().map_err(|_| CHANGED.into())
}

fn reopen_regular(proc: &Proc, pin: &File, mark: FileMark, flags: i32) -> Result<File> {
    if mark.id.kind() != libc::S_IFREG {
        return Err(INVALID.into());
    }
    proc.revalidate_proc()?;
    let mount = Some(proc.mount_id());
    let dir = proc.fd_dir()?;
    let dir_id = require_proc(&dir, mount, libc::S_IFDIR)?;
    let name = CString::new(pin.as_raw_fd().to_string())?;
    let link = proc.link(&dir, &name)?;
    let id = require_proc(&link, mount, libc::S_IFLNK)?;
    let text = read_link(&link)?;
    // Metadata-only magic link following before opening a regular pin.
    if FileMark::from(&stat(dir.as_raw_fd(), &name, 0, FILE_MASK)?) != mark
        || FileMark::read(pin)? != mark
    {
        return Err(CHANGED.into());
    }
    let file = open_at(dir.as_raw_fd(), &name, flags | libc::O_NONBLOCK)?;
    let again = proc.link(&dir, &name)?;
    if FileMark::read(&file)? != mark
        || FileMark::read(pin)? != mark
        || require_proc(&again, mount, libc::S_IFLNK)? != id
        || read_link(&again)? != text
        || read_link(&link)? != text
        || require_proc(&proc.fd_dir()?, mount, libc::S_IFDIR)? != dir_id
    {
        return Err(CHANGED.into());
    }
    proc.revalidate_proc()?;
    Ok(file)
}
struct Record {
    pin: File,
    mark: FileMark,
    bytes: Vec<u8>,
}
fn record(
    proc: &Proc,
    parent: &File,
    name: &CStr,
    uid: u32,
    mount: u64,
    limit: usize,
) -> Result<Option<Record>> {
    let pin = match down(parent, name, PIN, false) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if FileMark::at(parent, name)?.is_some() {
                return Err(CHANGED.into());
            }
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    let mark = FileMark::read(&pin)?.regular(uid, mount, limit)?;
    let file = reopen_regular(proc, &pin, mark, libc::O_RDONLY)?;
    let mut bytes = vec![0; mark.bytes as usize];
    file.read_exact_at(&mut bytes, 0)?;
    if FileMark::read(&file)? != mark
        || FileMark::read(&pin)? != mark
        || FileMark::at(parent, name)? != Some(mark)
    {
        return Err(CHANGED.into());
    }
    Ok(Some(Record { pin, mark, bytes }))
}
fn confirm(parent: &File, name: &CStr, saved: Option<&Record>) -> Result<()> {
    if FileMark::at(parent, name)? != saved.map(|r| r.mark) {
        return Err(CHANGED.into());
    }
    if let Some(r) = saved
        && FileMark::read(&r.pin)? != r.mark
    {
        return Err(CHANGED.into());
    }
    Ok(())
}
fn same_record(a: Option<&Record>, b: Option<&Record>) -> Result<()> {
    match (a, b) {
        (None, None) => Ok(()),
        (Some(a), Some(b))
            if a.mark == b.mark
                && a.bytes == b.bytes
                && FileMark::read(&a.pin)? == a.mark
                && FileMark::read(&b.pin)? == b.mark =>
        {
            Ok(())
        }
        _ => Err(CHANGED.into()),
    }
}
fn publisher_pin(proc: &Proc, roots: &Roots, id: &CStr, publisher: &[u8; 32]) -> Result<Record> {
    let (dir, mark) = roots.publishers();
    let r = record(proc, dir, id, roots.user.uid, mark.mount, 32)?.ok_or(TRUST)?;
    if r.bytes.as_slice() != publisher {
        return Err(TRUST.into());
    }
    Ok(r)
}
fn verify_publisher(
    proc: &Proc,
    roots: &Roots,
    id: &CStr,
    publisher: &[u8; 32],
    before: &Record,
    guard: &File,
) -> Result<()> {
    roots.check_guard(guard)?;
    let after = publisher_pin(proc, roots, id, publisher)?;
    same_record(Some(before), Some(&after))?;
    confirm(&roots.publishers().0, id, Some(before))?;
    roots.check_guard(guard)
}

/// Read-only trust proof for a verified typed serial build. Never consult
/// unsigned policy, create a publisher directory or open an untyped leaf.
pub fn check_trusted_publisher(id: &str, publisher: &[u8; 32]) -> Result<()> {
    let check = || -> Result<()> {
        validate_id(id)?;
        let id = CString::new(id)?;
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let roots = Roots::open(user, None, true)?;
        let guard = roots.publisher_guard()?;
        let pin = publisher_pin(&proc, &roots, &id, publisher)?;
        verify_publisher(&proc, &roots, &id, publisher, &pin, &guard)
    };
    check().map_err(|_| TRUST.into())
}

struct Profile {
    file: File,
    mark: DirMark,
}
fn optional_profile(roots: &Roots, digest: &CStr) -> Result<Option<Profile>> {
    let (root, mark) = roots.bundle();
    let Some(named) = DirMark::at(root.as_raw_fd(), digest)? else {
        return Ok(None);
    };
    named.secure(roots.user.uid, true, Some(mark.mount), true)?;
    // Never alias any held authority ancestor. A reduction-only context
    // intentionally has no publishers directory, so do not assume one.
    if roots
        .dirs
        .iter()
        .any(|(_, ancestor)| named.same_inode(*ancestor))
    {
        return Err(INVALID.into());
    }
    let file = down(root, digest, PIN | libc::O_DIRECTORY, false)?;
    let current = DirMark::read(&file)?;
    if current != named {
        return Err(CHANGED.into());
    }
    Ok(Some(Profile {
        file,
        mark: current,
    }))
}
fn confirm_profile(roots: &Roots, digest: &CStr, profile: Option<(&File, DirMark)>) -> Result<()> {
    if DirMark::at(roots.bundle().0.as_raw_fd(), digest)? != profile.map(|(_, mark)| mark) {
        return Err(CHANGED.into());
    }
    if let Some((file, mark)) = profile
        && DirMark::read(file)? != mark
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

struct State {
    entries: [Option<Record>; 4],
    mode: DeviceGrantMode,
}
fn typed_mode(entries: &[Option<Record>; 4]) -> Result<DeviceGrantMode> {
    typed_mode_bytes(
        entries
            .each_ref()
            .map(|entry| entry.as_ref().map(|r| r.bytes.as_slice())),
    )
}
fn typed_mode_bytes(entries: [Option<&[u8]>; 4]) -> Result<DeviceGrantMode> {
    // Empty broad markers and retry eligibility have no meaning for this
    // optional typed scope. Do not reinterpret malformed legacy state.
    if entries[1].is_some_and(|r| !r.is_empty())
        || entries[2].is_some()
        || entries[3].is_some_and(|r| r.len() != NONCE_BYTES)
    {
        return Err(INVALID.into());
    }
    let Some(grant) = entries[0] else {
        return Ok(DeviceGrantMode::None);
    };
    if entries[1].is_none() {
        return Err(INVALID.into());
    }
    let text = std::str::from_utf8(grant)?
        .strip_prefix(HEADER)
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(INVALID)?;
    let mut paths = BTreeSet::new();
    for path in text.split('\n') {
        if serial_node(path).is_none() || !paths.insert(path.to_owned()) || paths.len() > 16 {
            return Err(INVALID.into());
        }
    }
    if paths.is_empty() {
        return Err(INVALID.into());
    }
    let mut encoded = HEADER.as_bytes().to_vec();
    for path in &paths {
        encoded.extend_from_slice(path.as_bytes());
        encoded.push(b'\n');
    }
    if encoded.as_slice() != grant {
        return Err(INVALID.into());
    }
    Ok(DeviceGrantMode::SelectedPaths(paths))
}
fn read_entries(
    proc: &Proc,
    profile: Option<(&File, DirMark)>,
    names: &[CString; 4],
    uid: u32,
) -> Result<[Option<Record>; 4]> {
    let mut entries: [Option<Record>; 4] = [None, None, None, None];
    if let Some((dir, mark)) = profile {
        for (i, name) in names.iter().enumerate() {
            entries[i] = record(
                proc,
                dir,
                name,
                uid,
                mark.mount,
                [RECORD_MAX, 0, 0, NONCE_BYTES][i],
            )?;
        }
    }
    Ok(entries)
}

impl State {
    fn read(
        proc: &Proc,
        profile: Option<(&File, DirMark)>,
        names: &[CString; 4],
        uid: u32,
    ) -> Result<Self> {
        let entries = read_entries(proc, profile, names, uid)?;
        let mode = typed_mode(&entries)?;
        Ok(Self { entries, mode })
    }
    fn empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }
    fn same(&self, other: &Self) -> Result<()> {
        if self.mode != other.mode {
            return Err(CHANGED.into());
        }
        for (a, b) in self.entries.iter().zip(&other.entries) {
            same_record(a.as_ref(), b.as_ref())?;
        }
        Ok(())
    }
    fn confirm(&self, profile: Option<(&File, DirMark)>, names: &[CString; 4]) -> Result<()> {
        if let Some((file, _)) = profile {
            for (name, entry) in names.iter().zip(&self.entries) {
                confirm(file, name, entry.as_ref())?;
            }
        } else if !self.empty() {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn repair_mode(entries: &[Option<Record>; 4]) -> Result<DeviceGrantMode> {
    repair_mode_bytes(
        entries
            .each_ref()
            .map(|entry| entry.as_ref().map(|r| r.bytes.as_slice())),
    )
}
fn repair_mode_bytes(entries: [Option<&[u8]>; 4]) -> Result<DeviceGrantMode> {
    // Only the explicit direct repair path understands a valid old zero-byte
    // broad marker. It still requires strict private empty decision/retry
    // entries (retry implies a prior decision) and a valid revision if present.
    // No noncanonical selected record or malformed decision becomes effective.
    if entries[0].is_some_and(|r| r.is_empty()) {
        if entries[1].is_some_and(|r| !r.is_empty())
            || entries[2].is_some_and(|r| !r.is_empty())
            || (entries[2].is_some() && entries[1].is_none())
            || entries[3].is_some_and(|r| r.len() != NONCE_BYTES)
        {
            return Err(INVALID.into());
        }
        return Ok(DeviceGrantMode::AllMatching);
    }
    typed_mode_bytes(entries)
}

/// Read-only validation before a direct typed grant repair. The caller owns
/// choices and has authenticated the current exact publisher/profile. Every
/// record is classified by same-mount native O_PATH before any byte read.
pub(super) fn validate_repair_state(dir: &File, key: &str, allow_legacy_broad: bool) -> Result<()> {
    let check = || -> Result<()> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let mark = DirMark::read(dir)?.secure(user.uid, true, None, true)?;
        profile_link(&proc, dir, mark, None)?;
        let names = names(key)?;
        let first = read_entries(&proc, Some((dir, mark)), &names, user.uid)?;
        let second = read_entries(&proc, Some((dir, mark)), &names, user.uid)?;
        let interpret: fn(&[Option<Record>; 4]) -> Result<DeviceGrantMode> = if allow_legacy_broad {
            repair_mode
        } else {
            typed_mode
        };
        if interpret(&first)? != interpret(&second)? {
            return Err(CHANGED.into());
        }
        for ((a, b), name) in first.iter().zip(&second).zip(&names) {
            same_record(a.as_ref(), b.as_ref())?;
            confirm(dir, name, b.as_ref())?;
        }
        profile_link(&proc, dir, mark, None)?;
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check().map_err(|_| INVALID.into())
}

/// Confirm the result of a typed grant using the strict anchored typed
/// reader, never the legacy pathname reader. The independent revision must
/// also be present and valid; it does not authorize any effective scope.
pub(super) fn confirm_selected(dir: &File, key: &str, paths: &BTreeSet<String>) -> Result<()> {
    let check = || -> Result<()> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let mark = DirMark::read(dir)?.secure(user.uid, true, None, true)?;
        profile_link(&proc, dir, mark, None)?;
        let names = names(key)?;
        let view = Some((dir, mark));
        let first = State::read(&proc, view, &names, user.uid)?;
        let second = State::read(&proc, view, &names, user.uid)?;
        first.same(&second)?;
        second.confirm(view, &names)?;
        if second.mode != DeviceGrantMode::SelectedPaths(paths.clone())
            || second.entries[3].is_none()
        {
            return Err(CHANGED.into());
        }
        profile_link(&proc, dir, mark, None)?;
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check().map_err(|_| CHANGED.into())
}

/// Persist the typed scope's denial/decision marker through the original
/// held directory FD. Existing markers remain untouched and must already be
/// exact, private zero-byte regular files. Absence uses one exclusive create;
/// a concurrent appearance, nested mount, symlink or malformed marker fails
/// closed rather than being repaired or opened for data by name.
pub(super) fn persist_serial_tombstone(dir: &File, key: &str) -> Result<()> {
    let persist = || -> Result<()> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let parent = legacy_private(DirMark::read(dir)?, user.uid, None)?;
        profile_link(&proc, dir, parent, None)?;
        let name = names(key)?[1].clone();
        let previous = record(&proc, dir, &name, user.uid, parent.mount, 0)?;
        let file = if let Some(ref record) = previous {
            reopen_regular(&proc, &record.pin, record.mark, libc::O_RDWR)?
        } else {
            if FileMark::at(dir, &name)?.is_some() {
                return Err(CHANGED.into());
            }
            let file = open_at(
                dir.as_raw_fd(),
                &name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )?;
            file.set_permissions(Permissions::from_mode(0o600))?;
            file
        };
        let stamp = FileMark::read(&file)?.regular(user.uid, parent.mount, 0)?;
        if previous.as_ref().is_some_and(|r| r.mark != stamp)
            || FileMark::at(dir, &name)? != Some(stamp)
        {
            return Err(CHANGED.into());
        }
        file.sync_all()?;
        dir.sync_all()?;
        let current = record(&proc, dir, &name, user.uid, parent.mount, 0)?.ok_or_else(changed)?;
        if current.mark != stamp || FileMark::read(&file)? != stamp {
            return Err(CHANGED.into());
        }
        confirm(dir, &name, Some(&current))?;
        profile_link(&proc, dir, parent, None)?;
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    persist().map_err(|_| "serial decision marker durability not confirmed".into())
}

struct Hash(Sha256);
impl Hash {
    fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }
    fn u64(&mut self, x: u64) {
        self.field(&x.to_be_bytes());
    }
    fn dir(&mut self, m: DirMark) {
        for n in [
            u64::from(m.dev.0),
            u64::from(m.dev.1),
            m.ino,
            m.mount,
            u64::from(m.mode),
            u64::from(m.uid),
            u64::from(m.gid),
        ] {
            self.u64(n);
        }
    }
    fn file(&mut self, m: FileMark) {
        self.dir(m.id);
        self.u64(u64::from(m.links));
        self.u64(m.bytes);
        self.field(&m.mtime.0.to_be_bytes());
        self.u64(u64::from(m.mtime.1));
        self.field(&m.ctime.0.to_be_bytes());
        self.u64(u64::from(m.ctime.1));
    }
    fn record(&mut self, r: Option<&Record>) {
        match r {
            None => self.field(b"absent"),
            Some(r) => {
                self.field(b"present");
                self.file(r.mark);
                self.field(&r.bytes);
            }
        }
    }
    fn finish(self) -> String {
        format!("{:x}", self.0.finalize())
    }
}
#[allow(clippy::too_many_arguments)] // Bind every identity and state witness explicitly into the CAS token.
fn token(
    roots: &Roots,
    id: &str,
    digest: &[u8; 32],
    publisher: &[u8; 32],
    key: &str,
    pin: &Record,
    profile: Option<DirMark>,
    choices: Option<FileMark>,
    state: &State,
) -> Result<String> {
    let mut h = Hash(Sha256::new());
    h.field(b"BUNDLE-SERIAL-CAS-v1");
    h.field(id.as_bytes());
    h.field(digest);
    h.field(publisher);
    h.field(key.as_bytes());
    h.u64(u64::from(roots.user.uid));
    h.u64(u64::from(roots.user.gid));
    h.field(roots.path.as_os_str().as_bytes());
    h.u64(roots.dirs.len() as u64);
    for (_, mark) in &roots.dirs {
        h.dir(*mark);
    }
    h.record(Some(pin));
    // The exact absent state can be provisioned by an authorized first grant,
    // so normalize missing vs already-created *genuinely empty* profile and
    // choices inode only after both observations confirmed all four absent.
    if state.empty() {
        h.field(b"semantic-empty");
    } else {
        h.field(b"populated");
        h.dir(profile.ok_or(INVALID)?);
        h.file(choices.ok_or(INVALID)?);
    }
    h.field(state.mode.as_str().as_bytes());
    for entry in &state.entries {
        h.record(entry.as_ref());
    }
    Ok(h.finish())
}
fn valid_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Observe the verified signed build while holding the existing publisher
/// shared lock then a nonblocking shared choices lock if present. No state
/// file, directory or lock is created by listing; an unknown observation
/// returns an error rather than granting authority or issuing a token.
pub fn observe(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: &[u8; 32],
    key: &str,
) -> Result<SerialObservation> {
    if manifest.profile_contract().requires_native_local() {
        return native_profile::observe(digest, manifest, publisher, key)?
            .ok_or_else(|| INVALID.into());
    }
    let inspect = || -> Result<SerialObservation> {
        manifest.validate()?;
        scope(key)?;
        if !manifest.devices().any(|(name, selector, required)| {
            format!("device={name}") == key && selector.is_serial() && !required
        }) {
            return Err(INVALID.into());
        }
        let id = CString::new(manifest.id.as_str())?;
        let digest_name = CString::new(digest_key(digest))?;
        let names = names(key)?;
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let roots = Roots::open(user, None, true)?;
        let publisher_guard = roots.publisher_guard()?;
        let pin = publisher_pin(&proc, &roots, &id, publisher)?;
        let profile = optional_profile(&roots, &digest_name)?;
        let view = profile.as_ref().map(|p| (&p.file, p.mark));
        if let Some((file, mark)) = view {
            profile_link(
                &proc,
                file,
                mark,
                Some(&roots.path.join("bundle").join(digest_key(digest))),
            )?;
        }
        let choice = match view {
            Some((file, mark)) => record(&proc, file, CHOICES, user.uid, mark.mount, 0)?,
            None => None,
        };
        let _choices_guard = if let Some(choice) = &choice {
            let guard = reopen_regular(&proc, &choice.pin, choice.mark, libc::O_RDONLY)?;
            guard
                .try_lock_shared()
                .map_err(|_| "serial permission choices busy")?;
            Some(guard)
        } else {
            None
        };
        if let Some((file, _)) = view {
            confirm(file, CHOICES, choice.as_ref())?;
        }
        let first = State::read(&proc, view, &names, user.uid)?;
        let second = State::read(&proc, view, &names, user.uid)?;
        first.same(&second)?;
        second.confirm(view, &names)?;
        if !second.empty() && choice.is_none() {
            return Err(INVALID.into());
        }
        if let Some((file, _)) = view {
            confirm(file, CHOICES, choice.as_ref())?;
        }
        confirm_profile(&roots, &digest_name, view)?;
        verify_publisher(&proc, &roots, &id, publisher, &pin, &publisher_guard)?;
        proc.revalidate_proc()?;
        roots.current()?;
        let token = token(
            &roots,
            &manifest.id,
            digest,
            publisher,
            key,
            &pin,
            view.map(|(_, m)| m),
            choice.as_ref().map(|r| r.mark),
            &second,
        )?;
        Ok(SerialObservation {
            mode: second.mode,
            token,
        })
    };
    inspect().map_err(|_| INVALID.into())
}

/// Host-management mutation context. The original borrowed Policy profile
/// is used throughout; even path confirmation is fd-relative statx, not
/// another opened descriptor for that directory inode.
struct PolicyContext<'a> {
    user: User,
    proc: Proc,
    roots: Roots,
    profile: &'a File,
    mark: DirMark,
    parent: &'a File,
    digest_name: CString,
    path: PathBuf,
}
impl<'a> PolicyContext<'a> {
    fn open(policy: &'a Policy, with_publishers: bool) -> Result<Self> {
        let profile = policy.profile.as_deref().ok_or(INVALID)?;
        let parent = policy.profile_parent.as_deref().ok_or(INVALID)?;
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let mark = DirMark::read(profile)?.secure(user.uid, true, None, true)?;
        let roots = Roots::open(user, Some(mark), with_publishers)?;
        if DirMark::read(parent)? != roots.bundle().1
            || mark.mount != roots.bundle().1.mount
            || mark.same_inode(roots.bundle().1)
        {
            return Err(CHANGED.into());
        }
        let digest = digest_key(&policy.digest);
        let digest_name = CString::new(digest.as_str())?;
        let path = roots.path.join("bundle").join(digest);
        if policy.base.as_os_str().as_bytes() != path.as_os_str().as_bytes() {
            return Err(CHANGED.into());
        }
        let context = Self {
            user,
            proc,
            roots,
            profile,
            mark,
            parent,
            digest_name,
            path,
        };
        context.current()?;
        Ok(context)
    }
    fn current(&self) -> Result<()> {
        self.roots.current()?;
        if DirMark::read(self.parent)? != self.roots.bundle().1 || User::read()? != self.user {
            return Err(CHANGED.into());
        }
        confirm_profile(
            &self.roots,
            &self.digest_name,
            Some((self.profile, self.mark)),
        )?;
        profile_link(&self.proc, self.profile, self.mark, Some(&self.path))
    }
    fn choices(&self, choices: &File) -> Result<FileMark> {
        let mark = FileMark::read(choices)?.regular(self.user.uid, self.mark.mount, 0)?;
        if FileMark::at(self.profile, CHOICES)? != Some(mark) {
            return Err(CHANGED.into());
        }
        Ok(mark)
    }
}
fn policy_scope(policy: &Policy, key: &str) -> Result<()> {
    scope(key)?;
    validate_id(&policy.app_id)?;
    if !policy.serial_devices.contains(key) || policy.required.iter().any(|k| k == key) {
        return Err(INVALID.into());
    }
    Ok(())
}

/// Actual typed host mutation only. Existing choices must be a classified
/// private regular zero-byte file before any data FD is opened. Creating an
/// absent lock is exclusive, never adopting a concurrent creation.
pub(super) fn lock_choices(policy: &Policy) -> Result<File> {
    let lock = || -> Result<File> {
        let context = PolicyContext::open(policy, false)?;
        let existing = record(
            &context.proc,
            context.profile,
            CHOICES,
            context.user.uid,
            context.mark.mount,
            0,
        )?;
        let file = if let Some(ref record) = existing {
            reopen_regular(&context.proc, &record.pin, record.mark, libc::O_RDWR)?
        } else {
            if FileMark::at(context.profile, CHOICES)?.is_some() {
                return Err(CHANGED.into());
            }
            let file = open_at(
                context.profile.as_raw_fd(),
                CHOICES,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )?;
            file.set_permissions(Permissions::from_mode(0o600))?;
            context.choices(&file)?;
            file.sync_all()?;
            context.profile.sync_all()?;
            file
        };
        file.try_lock()
            .map_err(|_| "serial permission choices busy")?;
        if let Some(ref previous) = existing
            && FileMark::read(&file)? != previous.mark
        {
            return Err(CHANGED.into());
        }
        context.choices(&file)?;
        context.current()?;
        Ok(file)
    };
    lock().map_err(|_| CHANGED.into())
}

/// Mutation owns choices first. Try the existing exact publisher lock only;
/// never wait in the reverse order or create trust state through this route.
pub(super) fn lock_trusted_publisher(
    policy: &Policy,
    key: &str,
    publisher: &[u8; 32],
    choices: &File,
) -> Result<File> {
    let lock = || -> Result<File> {
        policy_scope(policy, key)?;
        let context = PolicyContext::open(policy, true)?;
        let choice = context.choices(choices)?;
        let guard = context.roots.publisher_guard()?;
        let id = CString::new(policy.app_id.as_str())?;
        let pin = publisher_pin(&context.proc, &context.roots, &id, publisher)?;
        verify_publisher(&context.proc, &context.roots, &id, publisher, &pin, &guard)?;
        if context.choices(choices)? != choice {
            return Err(CHANGED.into());
        }
        context.current()?;
        Ok(guard)
    };
    lock().map_err(|_| TRUST.into())
}

/// Existing exact locks are supplied by the actual mutation. This proof is
/// independent of the marker state so direct CLI repair of a legacy broad
/// record remains possible without weakening typed launch interpretation.
pub(super) fn validate_locked_publisher(
    policy: &Policy,
    key: &str,
    publisher: &[u8; 32],
    publisher_guard: &File,
    choices_guard: &File,
) -> Result<()> {
    let check = || -> Result<()> {
        policy_scope(policy, key)?;
        let context = PolicyContext::open(policy, true)?;
        let choice = context.choices(choices_guard)?;
        context.roots.check_guard(publisher_guard)?;
        let id = CString::new(policy.app_id.as_str())?;
        let pin = publisher_pin(&context.proc, &context.roots, &id, publisher)?;
        verify_publisher(
            &context.proc,
            &context.roots,
            &id,
            publisher,
            &pin,
            publisher_guard,
        )?;
        if context.choices(choices_guard)? != choice {
            return Err(CHANGED.into());
        }
        context.current()
    };
    check().map_err(|_| TRUST.into())
}

/// Compare against the exact token under the already held publisher and
/// exclusive choices guards. No re-lock, extra profile FD or marker mutation.
pub(super) fn compare_locked(
    policy: &Policy,
    key: &str,
    publisher: &[u8; 32],
    expected: &str,
    publisher_guard: &File,
    choices_guard: &File,
) -> Result<()> {
    let check = || -> Result<()> {
        policy_scope(policy, key)?;
        if !valid_token(expected) {
            return Err(INVALID.into());
        }
        let context = PolicyContext::open(policy, true)?;
        let choice = context.choices(choices_guard)?;
        context.roots.check_guard(publisher_guard)?;
        let id = CString::new(policy.app_id.as_str())?;
        let pin = publisher_pin(&context.proc, &context.roots, &id, publisher)?;
        let names = names(key)?;
        let view = Some((context.profile, context.mark));
        let first = State::read(&context.proc, view, &names, context.user.uid)?;
        let second = State::read(&context.proc, view, &names, context.user.uid)?;
        first.same(&second)?;
        second.confirm(view, &names)?;
        verify_publisher(
            &context.proc,
            &context.roots,
            &id,
            publisher,
            &pin,
            publisher_guard,
        )?;
        if context.choices(choices_guard)? != choice {
            return Err(CHANGED.into());
        }
        context.current()?;
        let observed = token(
            &context.roots,
            &policy.app_id,
            &policy.digest,
            publisher,
            key,
            &pin,
            Some(context.mark),
            Some(choice),
            &second,
        )?;
        if observed != expected {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check().map_err(|_| CHANGED.into())
}

/// Advance the non-authority revision before every explicit typed selection
/// or withdrawal (including a no-op). Caller owns choices and supplies the
/// original profile FD. A failed revision update never grants anything;
/// revokers must still reduce rights and report that failure separately.
pub(super) fn bump_revision(dir: &File, key: &str) -> Result<()> {
    let bump = || -> Result<()> {
        let name = names(key)?[3].clone();
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let parent = DirMark::read(dir)?.secure(user.uid, true, None, true)?;
        profile_link(&proc, dir, parent, None)?;
        let old = record(&proc, dir, &name, user.uid, parent.mount, NONCE_BYTES)?;
        if old.as_ref().is_some_and(|r| r.bytes.len() != NONCE_BYTES) {
            return Err(INVALID.into());
        }
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| INVALID)?;
        if old.as_ref().is_some_and(|r| r.bytes.as_slice() == nonce) {
            return Err(INVALID.into());
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| INVALID)?;
        let staged = CString::new(format!(
            ".bundle-serial-revision-{:032x}",
            u128::from_be_bytes(random)
        ))?;
        // Unique private sibling; never adopt an existing name. There is no
        // destructor that could unlink the staged name after an ambiguous
        // rename syscall. Unknown artifacts are retained for inspection.
        let mut file = open_at(
            dir.as_raw_fd(),
            &staged,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        let initial = FileMark::read(&file)?.regular(user.uid, parent.mount, NONCE_BYTES)?;
        if initial.bytes != 0 || FileMark::at(dir, &staged)? != Some(initial) {
            return Err(CHANGED.into());
        }
        file.write_all(&nonce)?;
        file.sync_all()?;
        let written = FileMark::read(&file)?.regular(user.uid, parent.mount, NONCE_BYTES)?;
        let mut check = [0u8; NONCE_BYTES];
        file.read_exact_at(&mut check, 0)?;
        if written.bytes != NONCE_BYTES as u64
            || check != nonce
            || FileMark::read(&file)? != written
            || FileMark::at(dir, &staged)? != Some(written)
        {
            return Err(CHANGED.into());
        }
        let current = record(&proc, dir, &name, user.uid, parent.mount, NONCE_BYTES)?;
        same_record(old.as_ref(), current.as_ref())?;
        confirm(dir, &name, old.as_ref())?;
        profile_link(&proc, dir, parent, None)?;
        if DirMark::read(dir)? != parent || FileMark::at(dir, &staged)? != Some(written) {
            return Err(CHANGED.into());
        }
        let flags = if old.is_none() {
            libc::RENAME_NOREPLACE
        } else {
            0
        };
        // SAFETY: same held directory, two NUL-terminated single names. One
        // atomic publication attempt; no replacing fallback or retry.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                staged.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let published =
            record(&proc, dir, &name, user.uid, parent.mount, NONCE_BYTES)?.ok_or_else(changed)?;
        // rename may update ctime; compare the held new inode's current stamp.
        if published.mark != FileMark::read(&file)?
            || published.bytes.as_slice() != nonce
            || FileMark::at(dir, &staged)?.is_some()
        {
            return Err(CHANGED.into());
        }
        dir.sync_all()?;
        let final_record = record(&proc, dir, &name, user.uid, parent.mount, NONCE_BYTES)?;
        same_record(Some(&published), final_record.as_ref())?;
        if DirMark::read(dir)? != parent {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    bump().map_err(|_| {
        "serial choice revision durability not confirmed; inspect current permissions".into()
    })
}

// Separate host-management reduction route. It never provides a grant/CAS
// fallback. The strict route may provision only the exact absent digest
// under an already verified state/bundle root; the old canonical route is
// reducing-only, and must have both an existing profile and existing lock.
fn read_directory(pin: &File, mark: DirMark) -> Result<File> {
    let file = open_at(
        pin.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    if DirMark::read(&file)? != mark || DirMark::read(pin)? != mark {
        return Err(CHANGED.into());
    }
    Ok(file)
}
fn reduction_policy(
    digest: &[u8; 32],
    manifest: &Manifest,
    path: PathBuf,
    profile: File,
    parent: File,
) -> Policy {
    // Host management has no POSIX snapshot lease yet. Store the one usable
    // directory FD for every subsequent lock/publication/withdrawal.
    let mut policy = Policy::from_profile(path, digest, manifest);
    policy.profile = Some(std::sync::Arc::new(profile));
    policy.profile_parent = Some(std::sync::Arc::new(parent));
    policy
}
fn canonical_state(configured: &Path, avoid: Option<DirMark>) -> Result<(PathBuf, File, DirMark)> {
    // Only legacy reduction may resolve the old configured alias. Prove
    // the resulting canonical route literally, including every ancestor;
    // no foreign mutable directory or userspace filesystem is authority.
    // A root-owned sticky shared ancestor (e.g. /tmp) is the narrow legacy
    // exception. The final state directory is owned by the target UID and
    // not writable by group or others.
    let user = User::read()?;
    let real = configured.canonicalize()?;
    let raw = real
        .as_os_str()
        .as_bytes()
        .strip_prefix(b"/")
        .ok_or(INVALID)?;
    let parts = crate::protected_paths::components(raw, false)?;
    let root_named = DirMark::at(libc::AT_FDCWD, c"/")?.ok_or_else(invalid)?;
    if avoid.is_some_and(|p| p.same_inode(root_named)) {
        return Err(CHANGED.into());
    }
    let root = directory(libc::AT_FDCWD, c"/")?;
    let root_mark = DirMark::read(&root)?.secure(0, false, None, true)?;
    if root_mark != root_named {
        return Err(CHANGED.into());
    }
    let mut dirs = vec![(root, root_mark)];
    let mut names = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let name = CString::new(part.as_os_str().as_bytes())?;
        let (parent, _) = dirs.last().ok_or_else(invalid)?;
        let named = DirMark::at(parent.as_raw_fd(), &name)?.ok_or_else(invalid)?;
        if avoid.is_some_and(|p| p.same_inode(named)) {
            return Err(CHANGED.into());
        }
        // Separate administrator-managed mounts up to the state root are
        // allowed. DirMark::read rejects FUSE for every pinned component.
        let dir = down(parent, &name, PIN | libc::O_DIRECTORY, true)?;
        let mark = DirMark::read(&dir)?;
        let final_state = i + 1 == parts.len();
        let sticky_root_ancestor = !final_state && mark.uid == 0 && mark.mode & libc::S_ISVTX != 0;
        if mark != named
            || mark.kind() != libc::S_IFDIR
            || (final_state && mark.uid != user.uid)
            || (!final_state && mark.uid != user.uid && mark.uid != 0)
            || (mark.mode & 0o022 != 0 && !sticky_root_ancestor)
        {
            return Err(INVALID.into());
        }
        names.push(name);
        dirs.push((dir, mark));
    }
    if configured.canonicalize()?.as_os_str().as_bytes() != real.as_os_str().as_bytes()
        || User::read()? != user
        || DirMark::at(libc::AT_FDCWD, c"/")? != Some(root_mark)
        || DirMark::read(&dirs[0].0)? != root_mark
    {
        return Err(CHANGED.into());
    }
    for (i, name) in names.iter().enumerate() {
        let (parent, _) = &dirs[i];
        let (file, mark) = &dirs[i + 1];
        if DirMark::at(parent.as_raw_fd(), name)? != Some(*mark) || DirMark::read(file)? != *mark {
            return Err(CHANGED.into());
        }
    }
    let (dir, mark) = dirs.pop().ok_or_else(invalid)?;
    Ok((real, dir, mark))
}
fn strict_reduction_policy(
    digest: &[u8; 32],
    manifest: &Manifest,
    roots: &Roots,
) -> Result<Policy> {
    let user = roots.user;
    let digest_text = digest_key(digest);
    let name = CString::new(digest_text.as_str())?;
    let (parent, parent_mark) = roots.bundle();
    let parent_fd = read_directory(parent, *parent_mark)?;
    roots.current()?;
    let mut created = false;
    let target = match optional_profile(roots, &name)? {
        Some(profile) => profile,
        None => {
            confirm_profile(roots, &name, None)?;
            // SAFETY: explicit host revoke, exact checked digest name under
            // an existing secure pinned bundle root, fresh private mkdirat.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700 as libc::mode_t) }
                != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            created = true;
            optional_profile(roots, &name)?.ok_or_else(changed)?
        }
    };
    let profile = read_directory(&target.file, target.mark)?;
    confirm_profile(roots, &name, Some((&profile, target.mark)))?;
    if created {
        parent_fd.sync_all()?;
    }
    let path = roots.path.join("bundle").join(digest_text);
    let policy = reduction_policy(digest, manifest, path, profile, parent_fd);
    if User::read()? != user {
        return Err(CHANGED.into());
    }
    let _ = PolicyContext::open(&policy, false)?;
    Ok(policy)
}
fn legacy_reduction_policy(digest: &[u8; 32], manifest: &Manifest, user: User) -> Result<Policy> {
    let configured = Policy::state_home()?;
    let (real, state, state_mark) = canonical_state(&configured, None)?;
    let parent_pin = down(&state, c"bundle", PIN | libc::O_DIRECTORY, false)?;
    let parent_mark = legacy_private(
        DirMark::read(&parent_pin)?,
        user.uid,
        Some(state_mark.mount),
    )?;
    let parent = read_directory(&parent_pin, parent_mark)?;
    let digest_text = digest_key(digest);
    let name = CString::new(digest_text.as_str())?;
    let profile_pin = down(&parent, &name, PIN | libc::O_DIRECTORY, false)?;
    let profile_mark = legacy_private(
        DirMark::read(&profile_pin)?,
        user.uid,
        Some(parent_mark.mount),
    )?;
    if profile_mark.same_inode(parent_mark) || profile_mark.same_inode(state_mark) {
        return Err(INVALID.into());
    }
    let profile = read_directory(&profile_pin, profile_mark)?;
    let policy = reduction_policy(
        digest,
        manifest,
        real.join("bundle").join(digest_text),
        profile,
        parent,
    );
    let _ = LegacyReduction::open(&policy)?;
    Ok(policy)
}

/// Return (policy, legacy_reducing_only). No creation on an unsupported raw
/// route, absent bundle root, or legacy canonical route. On a strict secure
/// existing root only an explicit withdrawal may create its exact digest.
pub(super) fn open_reduction_policy(
    digest: &[u8; 32],
    manifest: &Manifest,
) -> Result<(Policy, bool)> {
    let open = || -> Result<(Policy, bool)> {
        manifest.validate()?;
        if !manifest
            .devices()
            .any(|(_, selector, required)| selector.is_serial() && !required)
        {
            return Err(INVALID.into());
        }
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        match Roots::open(user, None, false) {
            Ok(roots) => {
                // Also preserve a genuinely existing legacy private profile
                // with a mode other than exactly 0700, even under a strict
                // root. Never fall back from absence, creation failure, a
                // symlink, group/other access or a different profile mount.
                let (root, root_mark) = roots.bundle();
                let name = CString::new(digest_key(digest))?;
                if let Some(mark) = DirMark::at(root.as_raw_fd(), &name)?
                    && mark.mode & 0o7777 != 0o700
                    && legacy_private(mark, user.uid, Some(root_mark.mount)).is_ok()
                    && !mark.same_inode(*root_mark)
                {
                    let policy = legacy_reduction_policy(digest, manifest, user)?;
                    if DirMark::read(policy.profile.as_deref().ok_or(INVALID)?)? != mark
                        || DirMark::read(policy.profile_parent.as_deref().ok_or(INVALID)?)?
                            != *root_mark
                    {
                        return Err(CHANGED.into());
                    }
                    roots.current()?;
                    return Ok((policy, true));
                }
                Ok((strict_reduction_policy(digest, manifest, &roots)?, false))
            }
            Err(_) => Ok((legacy_reduction_policy(digest, manifest, user)?, true)),
        }
    };
    open().map_err(|_| "cannot open a safe existing serial withdrawal profile".into())
}

/// The legacy route relaxes only the configured path's ancestor spelling or
/// shared/sticky ancestors. The actual existing bundle/profile, mount links,
/// owner, private mode, regular choices lock and genuine procfd remain strict.
/// There is no publisher requirement and no provisioning capability here.
struct LegacyReduction<'a> {
    user: User,
    proc: Proc,
    configured: PathBuf,
    real: PathBuf,
    state: File,
    state_mark: DirMark,
    parent: &'a File,
    parent_mark: DirMark,
    profile: &'a File,
    profile_mark: DirMark,
    name: CString,
    path: PathBuf,
}
impl<'a> LegacyReduction<'a> {
    fn open(policy: &'a Policy) -> Result<Self> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let parent = policy.profile_parent.as_deref().ok_or(INVALID)?;
        let profile = policy.profile.as_deref().ok_or(INVALID)?;
        let profile_mark = legacy_private(DirMark::read(profile)?, user.uid, None)?;
        let configured = Policy::state_home()?;
        let (real, state, state_mark) = canonical_state(&configured, Some(profile_mark))?;
        let parent_mark = legacy_private(DirMark::read(parent)?, user.uid, Some(state_mark.mount))?;
        if profile_mark.mount != parent_mark.mount
            || profile_mark.same_inode(parent_mark)
            || profile_mark.same_inode(state_mark)
        {
            return Err(INVALID.into());
        }
        let digest = digest_key(&policy.digest);
        let name = CString::new(digest.as_str())?;
        let path = real.join("bundle").join(digest);
        if policy.base.as_os_str().as_bytes() != path.as_os_str().as_bytes() {
            return Err(CHANGED.into());
        }
        let context = Self {
            user,
            proc,
            configured,
            real,
            state,
            state_mark,
            parent,
            parent_mark,
            profile,
            profile_mark,
            name,
            path,
        };
        context.current()?;
        Ok(context)
    }
    fn current(&self) -> Result<()> {
        if User::read()? != self.user
            || Policy::state_home()?.as_os_str().as_bytes()
                != self.configured.as_os_str().as_bytes()
        {
            return Err(CHANGED.into());
        }
        let (real, _, state_mark) = canonical_state(&self.configured, Some(self.profile_mark))?;
        if real.as_os_str().as_bytes() != self.real.as_os_str().as_bytes()
            || state_mark != self.state_mark
            || DirMark::read(&self.state)? != self.state_mark
        {
            return Err(CHANGED.into());
        }
        if DirMark::at(self.state.as_raw_fd(), c"bundle")? != Some(self.parent_mark)
            || DirMark::read(self.parent)? != self.parent_mark
            || DirMark::at(self.parent.as_raw_fd(), &self.name)? != Some(self.profile_mark)
            || DirMark::read(self.profile)? != self.profile_mark
        {
            return Err(CHANGED.into());
        }
        profile_link(
            &self.proc,
            self.profile,
            self.profile_mark,
            Some(&self.path),
        )
    }
    fn choices(&self, choices: &File) -> Result<FileMark> {
        let mark = FileMark::read(choices)?.regular(self.user.uid, self.profile_mark.mount, 0)?;
        if FileMark::at(self.profile, CHOICES)? != Some(mark) {
            return Err(CHANGED.into());
        }
        Ok(mark)
    }
}

/// Legacy canonical reduction only. Do not create a lock or adopt a changed
/// name; take nonblocking exclusive ownership of the existing checked lock.
pub(super) fn lock_reduction_choices(policy: &Policy) -> Result<File> {
    let lock = || -> Result<File> {
        let ctx = LegacyReduction::open(policy)?;
        let record = record(
            &ctx.proc,
            ctx.profile,
            CHOICES,
            ctx.user.uid,
            ctx.profile_mark.mount,
            0,
        )?
        .ok_or_else(invalid)?;
        let file = reopen_regular(&ctx.proc, &record.pin, record.mark, libc::O_RDWR)?;
        file.try_lock()
            .map_err(|_| "serial permission choices busy")?;
        if ctx.choices(&file)? != record.mark {
            return Err(CHANGED.into());
        }
        confirm(ctx.profile, CHOICES, Some(&record))?;
        ctx.current()?;
        Ok(file)
    };
    lock().map_err(|_| CHANGED.into())
}
pub(super) fn validate_reduction_locked(
    policy: &Policy,
    choices: &File,
    legacy: bool,
) -> Result<()> {
    let check = || -> Result<()> {
        if legacy {
            let ctx = LegacyReduction::open(policy)?;
            let mark = ctx.choices(choices)?;
            ctx.current()?;
            if ctx.choices(choices)? != mark {
                return Err(CHANGED.into());
            }
        } else {
            // A strict root must stay strict. Never downgrade the final
            // checkpoint to the permissive legacy alias/ancestor route.
            let ctx = PolicyContext::open(policy, false)?;
            let mark = ctx.choices(choices)?;
            ctx.current()?;
            if ctx.choices(choices)? != mark {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    };
    check().map_err(|_| CHANGED.into())
}

/// Recheck the already-owned revoke-all choices FD against the exact
/// private native held profile. This is metadata-only and does not open
/// another profile or choice FD, create a lock, or require publisher trust.
pub(super) fn authenticate_reduction_choice(dir: &File, choices: &File) -> Result<()> {
    let check = || -> Result<()> {
        authenticate_reduction_fd(dir)?;
        let user = User::read()?;
        let profile = legacy_private(DirMark::read(dir)?, user.uid, None)?;
        let mark = FileMark::read(choices)?.regular(user.uid, profile.mount, 0)?;
        if FileMark::at(dir, CHOICES)? != Some(mark) {
            return Err(CHANGED.into());
        }
        authenticate_reduction_fd(dir)?;
        if User::read()? != user
            || DirMark::read(dir)? != profile
            || FileMark::read(choices)? != mark
            || FileMark::at(dir, CHOICES)? != Some(mark)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check().map_err(|_| CHANGED.into())
}

/// Typed access-only observation during withdrawal. Revision is deliberately
/// excluded: it is a nonauthority transaction witness, never a source of
/// access or a precondition for reducing an actual grant.
pub(super) fn observe_serial_access(
    dir: Option<&File>,
    key: &str,
) -> Result<(DeviceGrantMode, bool)> {
    let inspect = || -> Result<(DeviceGrantMode, bool)> {
        let names = names(key)?;
        let Some(dir) = dir else {
            return Ok((DeviceGrantMode::None, false));
        };
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let mark = legacy_private(DirMark::read(dir)?, user.uid, None)?;
        profile_link(&proc, dir, mark, None)?;
        let capture = || -> Result<[Option<Record>; 4]> {
            let mut entries = [None, None, None, None];
            for (i, name) in names[..3].iter().enumerate() {
                entries[i] = record(
                    &proc,
                    dir,
                    name,
                    user.uid,
                    mark.mount,
                    [RECORD_MAX, 0, 0][i],
                )?;
            }
            Ok(entries)
        };
        let first = capture()?;
        let second = capture()?;
        let mode = typed_mode(&second)?;
        if typed_mode(&first)? != mode {
            return Err(CHANGED.into());
        }
        for ((a, b), name) in first[..3].iter().zip(&second[..3]).zip(&names[..3]) {
            same_record(a.as_ref(), b.as_ref())?;
            confirm(dir, name, b.as_ref())?;
        }
        profile_link(&proc, dir, mark, None)?;
        Ok((mode, second[1].is_some()))
    };
    inspect().map_err(|_| INVALID.into())
}
fn unlink_exact(dir: &File, name: &CStr) -> Result<()> {
    // SAFETY: the exact validated single name and held private profile FD.
    // unlinkat(flags=0) never follows a symlink or removes a directory.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error.into());
        }
    }
    Ok(())
}

/// Reduce actual access by exact names even if the nonauthority revision or
/// decision persistence fails. No grant/retry contents are opened, parsed or
/// interpreted here. Report uncertainty on *any* failed durability/proof step.
/// The caller holds the exact current choices guard, never publisher trust.
pub(super) fn withdraw_serial(dir: &File, key: &str) -> Result<()> {
    let withdrawal = || -> Result<()> {
        let names = names(key)?;
        authenticate_reduction_fd(dir)?;
        let tombstone = persist_serial_tombstone(dir, key);
        // A failed tombstone does not authorize a grant to survive. Recheck
        // actual profile authority, then independently unlink both names.
        authenticate_reduction_fd(dir)?;
        let retry = unlink_exact(dir, &names[2]);
        let grant = unlink_exact(dir, &names[0]);
        let durable = dir.sync_all();
        let verify = || -> Result<()> {
            authenticate_reduction_fd(dir)?;
            if FileMark::at(dir, &names[0])?.is_some() || FileMark::at(dir, &names[2])?.is_some() {
                return Err(CHANGED.into());
            }
            let user = User::read()?;
            let proc = Proc::open()?;
            proc.full_maps()?;
            let mark = legacy_private(DirMark::read(dir)?, user.uid, None)?;
            let decided =
                record(&proc, dir, &names[1], user.uid, mark.mount, 0)?.ok_or_else(changed)?;
            confirm(dir, &names[1], Some(&decided))?;
            profile_link(&proc, dir, mark, None)
        };
        let checked = verify();
        // All four attempts above have executed before any error propagates.
        tombstone?;
        retry?;
        grant?;
        durable?;
        checked
    };
    withdrawal()
        .map_err(|_| "serial withdrawal not fully confirmed; inspect saved permissions".into())
}

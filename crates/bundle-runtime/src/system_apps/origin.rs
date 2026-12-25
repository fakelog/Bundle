//! The system-app route is an assertion about the kernel's actual executable
//! and administrator-owned files, not argv[0], a caller-chosen path or XDG.
//! No symlink traversal is allowed in either administrator-owned path. Only
//! the authenticated procfs self/exe magic links are deliberately followed.
mod inventory;
use super::policy::MAX_POLICY_BYTES;
use bundle_core::{Result, validate_id};
pub(crate) use inventory::reopen_anonymous_inspection_snapshot;
pub(super) use inventory::{
    ObservedSlot, SlotFailure, list_slots, open_observed_slot, validate_slot_id,
};
pub use inventory::{SlotList, SlotRow};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, OpenOptionsExt},
        },
    },
    path::Path,
};

const SLOT_PREFIX: &[u8] = b"/usr/lib/bundle/system-apps/";
const MAX_LINK: usize = 64 * 1024;
const NAME_MAX: usize = 255;
const UNSAFE: &str = "cannot authenticate system application origin";
const CHANGED: &str = "system application origin or policy changed";
// Linux uapi/linux/magic.h: kernel FUSE superblock type (also fuseblk).
const FUSE_SUPER_MAGIC: libc::c_long = 0x65735546;

// Ownership/mode returned by a userspace filesystem can be chosen by its
// server. Never treat such metadata as administrator authority. Inspect the
// actual pinned security-path FD, not a textual mount name or its pathname.
fn reject_fuse(file: &File) -> Result<()> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes this record for the live file descriptor.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded.
    if unsafe { info.assume_init() }.f_type as libc::c_long == FUSE_SUPER_MAGIC {
        return Err("system application authority paths cannot be backed by FUSE".into());
    }
    Ok(())
}

fn open_at(parent: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: a live directory FD (or AT_FDCWD) and a NUL-terminated path.
    // No creation flags are used by any caller, so no mode argument is needed.
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory(parent: libc::c_int, name: &CStr) -> io::Result<File> {
    open_at(
        parent,
        name,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}

fn read_link(link: &File) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; MAX_LINK];
    // SAFETY: link is an O_PATH descriptor for a symlink, an empty pathname
    // requests that very symlink; bytes has the supplied writable capacity.
    let n = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 || n as usize >= bytes.len() {
        return Err(io::Error::other(UNSAFE));
    }
    bytes.truncate(n as usize);
    Ok(bytes)
}

fn stat(file: &File, mask: libc::c_uint) -> Result<libc::statx> {
    let mut info = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: AT_EMPTY_PATH selects the live FD, and statx writes this
    // correctly sized Linux record on success. No pathname is followed.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            mask,
            info.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the syscall succeeded; the buffer was initialized before it.
    let info = unsafe { info.assume_init() };
    if info.stx_mask & mask != mask {
        return Err(UNSAFE.into());
    }
    Ok(info)
}

const IDENTITY_MASK: libc::c_uint = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_TYPE;
const MODE_MASK: libc::c_uint =
    IDENTITY_MASK | libc::STATX_MODE | libc::STATX_UID | libc::STATX_GID;
const STAMP_MASK: libc::c_uint =
    MODE_MASK | libc::STATX_NLINK | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_CTIME;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    mount: u64,
    dev: (u32, u32),
    ino: u64,
    kind: u32,
}
impl Identity {
    fn from_stat(info: &libc::statx) -> Self {
        Self {
            mount: info.stx_mnt_id,
            dev: (info.stx_dev_major, info.stx_dev_minor),
            ino: info.stx_ino,
            kind: u32::from(info.stx_mode) & libc::S_IFMT,
        }
    }
    fn read(file: &File) -> Result<Self> {
        Ok(Self::from_stat(&stat(file, IDENTITY_MASK)?))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    identity: Identity,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u32,
    bytes: u64,
    mtime: (i64, u32),
    ctime: (i64, u32),
}
impl Stamp {
    fn read(file: &File) -> Result<Self> {
        reject_fuse(file)?;
        let info = stat(file, STAMP_MASK)?;
        Ok(Self {
            identity: Identity::from_stat(&info),
            uid: info.stx_uid,
            gid: info.stx_gid,
            mode: u32::from(info.stx_mode),
            links: info.stx_nlink,
            bytes: info.stx_size,
            mtime: (info.stx_mtime.tv_sec, info.stx_mtime.tv_nsec),
            ctime: (info.stx_ctime.tv_sec, info.stx_ctime.tv_nsec),
        })
    }
    fn trusted_leaf(self) -> Result<()> {
        if self.identity.kind != libc::S_IFREG
            || self.uid != 0
            || self.links != 1
            || self.mode & (0o022 | libc::S_ISUID | libc::S_ISGID) != 0
        {
            return Err(UNSAFE.into());
        }
        Ok(())
    }
}

fn require_proc(file: &File, mount: Option<u64>, kind: u32) -> Result<Identity> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the supplied record for this live FD.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded.
    let info = unsafe { info.assume_init() };
    let identity = Identity::read(file)?;
    if info.f_type as libc::c_long != libc::PROC_SUPER_MAGIC as libc::c_long
        || identity.kind != kind
        || mount.is_some_and(|mount| mount != identity.mount)
    {
        return Err(UNSAFE.into());
    }
    Ok(identity)
}

fn same_anchors(before: &[(File, Identity)], after: &[(File, Identity)]) -> Result<()> {
    if before.len() != after.len() {
        return Err(CHANGED.into());
    }
    for ((pinned, id), (opened, new_id)) in before.iter().zip(after) {
        if id != new_id || Identity::read(pinned)? != *id || Identity::read(opened)? != *id {
            return Err(CHANGED.into());
        }
    }
    Ok(())
}

/// Pin the kernel's actual self directory. The PID rendered by this proc
/// instance may be an outer-namespace PID rather than getpid() in this process.
/// Accept only the canonical decimal target of the authenticated proc self
/// link, and compare the numeric directory with the self link followed.
fn proc_anchors() -> Result<Vec<(File, Identity)>> {
    let root = directory(libc::AT_FDCWD, c"/")?;
    let root_id = Identity::read(&root)?;
    let proc = directory(root.as_raw_fd(), c"proc")?;
    let proc_id = require_proc(&proc, None, libc::S_IFDIR)?;
    let mount = Some(proc_id.mount);
    let self_link = open_at(proc.as_raw_fd(), c"self", libc::O_PATH | libc::O_NOFOLLOW)?;
    let self_id = require_proc(&self_link, mount, libc::S_IFLNK)?;
    let pid = read_link(&self_link)?;
    if pid.len() > 10
        || pid.first() == Some(&b'0')
        || !pid.iter().all(u8::is_ascii_digit)
        || std::str::from_utf8(&pid)?
            .parse::<libc::pid_t>()
            .ok()
            .filter(|pid| *pid > 0)
            .is_none()
    {
        return Err(UNSAFE.into());
    }
    let pid_name = CString::new(pid.as_slice())?;
    let process = directory(proc.as_raw_fd(), &pid_name)?;
    let process_id = require_proc(&process, mount, libc::S_IFDIR)?;
    // Deliberately follow the verified proc self symlink, but only to compare
    // with the same mount and pinned process directory selected above.
    let self_dir = open_at(proc.as_raw_fd(), c"self", libc::O_PATH | libc::O_DIRECTORY)?;
    let again = open_at(proc.as_raw_fd(), c"self", libc::O_PATH | libc::O_NOFOLLOW)?;
    if require_proc(&self_dir, mount, libc::S_IFDIR)? != process_id
        || require_proc(&again, mount, libc::S_IFLNK)? != self_id
        || read_link(&again)? != pid
        || read_link(&self_link)? != pid
    {
        return Err(UNSAFE.into());
    }
    Ok(vec![
        (root, root_id),
        (proc, proc_id),
        (self_link, self_id),
        (process, process_id),
    ])
}

/// Reopen the exact O_PATH pin for data access, never the original leaf name.
/// An administrator can replace the slot/policy between validation and open;
/// even a special-file replacement must not receive an I/O open by name.
fn reopen_pin(pin: &File, stamp: Stamp) -> Result<File> {
    let anchors = proc_anchors()?;
    let (process, process_id) = &anchors[3];
    let mount = Some(process_id.mount);
    let fd_dir = directory(process.as_raw_fd(), c"fd")?;
    let dir_id = require_proc(&fd_dir, mount, libc::S_IFDIR)?;
    let name = CString::new(pin.as_raw_fd().to_string())?;
    let link = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let link_id = require_proc(&link, mount, libc::S_IFLNK)?;
    let path = read_link(&link)?;
    // The numeric entry in the actual process's procfs FD directory is a
    // kernel magic link to the live descriptor. Only this link is followed.
    let file = open_at(fd_dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let again = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let current_dir = directory(process.as_raw_fd(), c"fd")?;
    if require_proc(&current_dir, mount, libc::S_IFDIR)? != dir_id
        || require_proc(&again, mount, libc::S_IFLNK)? != link_id
        || read_link(&again)? != path
        || read_link(&link)? != path
        || Stamp::read(pin)? != stamp
        || Stamp::read(&file)? != stamp
    {
        return Err(CHANGED.into());
    }
    same_anchors(&anchors, &proc_anchors()?)?;
    Ok(file)
}

struct ProcPin {
    // These handles keep the actual path components and magic links pinned;
    // a bind mount of a fake file over one of them cannot pass mount equality.
    anchors: Vec<(File, Identity)>,
    actual: File,
    path: Vec<u8>,
}

impl ProcPin {
    fn open(executable: &File) -> Result<Self> {
        let mut anchors = proc_anchors()?;
        let (process, process_id) = &anchors[3];
        let mount = Some(process_id.mount);
        let exe_link = open_at(process.as_raw_fd(), c"exe", libc::O_PATH | libc::O_NOFOLLOW)?;
        let exe_id = require_proc(&exe_link, mount, libc::S_IFLNK)?;
        let path = read_link(&exe_link)?;
        if !path.starts_with(b"/") || path.contains(&0) {
            return Err(UNSAFE.into());
        }
        // Deliberately follow this *authenticated procfs* magic link. Using
        // O_PATH here avoids opening an arbitrary pathname as executable data.
        let actual = open_at(process.as_raw_fd(), c"exe", libc::O_PATH)?;
        let again = open_at(process.as_raw_fd(), c"exe", libc::O_PATH | libc::O_NOFOLLOW)?;
        if require_proc(&again, mount, libc::S_IFLNK)? != exe_id
            || read_link(&again)? != path
            || read_link(&exe_link)? != path
            || Identity::read(&actual)? != Identity::read(executable)?
        {
            return Err(UNSAFE.into());
        }
        same_anchors(&anchors, &proc_anchors()?)?;
        anchors.push((exe_link, exe_id));
        Ok(Self {
            anchors,
            actual,
            path,
        })
    }

    fn same(&self, fresh: &Self) -> Result<()> {
        if self.path != fresh.path
            || self.anchors.len() != fresh.anchors.len()
            || Identity::read(&self.actual)? != Identity::read(&fresh.actual)?
        {
            return Err(CHANGED.into());
        }
        same_anchors(&self.anchors, &fresh.anchors)
    }

    fn full_identity_map(&self, name: &CStr) -> Result<()> {
        full_identity_map(&self.anchors, name)
    }

    fn user(&self) -> Result<User> {
        let user = User::read()?;
        self.full_identity_map(c"uid_map")?;
        self.full_identity_map(c"gid_map")?;
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        Ok(user)
    }
}

fn full_identity_map(anchors: &[(File, Identity)], name: &CStr) -> Result<()> {
    let (process, id) = &anchors[3];
    let file = open_at(
        process.as_raw_fd(),
        name,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW,
    )?;
    require_proc(&file, Some(id.mount), libc::S_IFREG)?;
    let mut bytes = Vec::new();
    file.take(257).read_to_end(&mut bytes)?;
    if bytes.len() > 256
        || std::str::from_utf8(&bytes)?
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            != ["0", "0", "4294967295"]
    {
        return Err("system application requires full identity UID and GID maps".into());
    }
    Ok(())
}

/// A diagnostic input FD is NOT the executable of this process. Authenticate
/// its own procfs magic link and pin the observed object; never use argv[0]
/// or /proc/self/exe to infer a system slot for the supplied file.
struct InputPin {
    anchors: Vec<(File, Identity)>,
    actual: File,
    path: Vec<u8>,
}

impl InputPin {
    fn open(input: &File) -> Result<Self> {
        let mut anchors = proc_anchors()?;
        let (process, process_id) = &anchors[3];
        let mount = Some(process_id.mount);
        let fd_dir = directory(process.as_raw_fd(), c"fd")?;
        let dir_id = require_proc(&fd_dir, mount, libc::S_IFDIR)?;
        let name = CString::new(input.as_raw_fd().to_string())?;
        let link = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
        let link_id = require_proc(&link, mount, libc::S_IFLNK)?;
        let path = read_link(&link)?;
        if !path.starts_with(b"/") || path.contains(&0) {
            return Err(UNSAFE.into());
        }
        // Only follow the authenticated numeric procfd link with O_PATH.
        let actual = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH)?;
        let identity = Identity::read(&actual)?;
        let again = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
        let current_dir = directory(process.as_raw_fd(), c"fd")?;
        if identity.kind != libc::S_IFREG
            || identity != Identity::read(input)?
            || require_proc(&current_dir, mount, libc::S_IFDIR)? != dir_id
            || require_proc(&again, mount, libc::S_IFLNK)? != link_id
            || read_link(&again)? != path
            || read_link(&link)? != path
        {
            return Err(CHANGED.into());
        }
        same_anchors(&anchors, &proc_anchors()?)?;
        anchors.push((fd_dir, dir_id));
        anchors.push((link, link_id));
        Ok(Self {
            anchors,
            actual,
            path,
        })
    }

    fn same(&self, fresh: &Self) -> Result<()> {
        if self.path != fresh.path
            || Identity::read(&self.actual)? != Identity::read(&fresh.actual)?
        {
            return Err(CHANGED.into());
        }
        same_anchors(&self.anchors, &fresh.anchors)
    }

    fn full_maps(&self) -> Result<()> {
        full_identity_map(&self.anchors, c"uid_map")?;
        full_identity_map(&self.anchors, c"gid_map")
    }

    fn reopen(&self, pin: &File) -> Result<File> {
        let (dir, _) = &self.anchors[4];
        let name = CString::new(pin.as_raw_fd().to_string())?;
        // This is the actual numeric link in the authenticated procfd
        // directory, with the original regular O_PATH descriptor still held.
        let file = open_at(dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        self.same(&Self::open(pin)?)?;
        let reopened = Self::open(&file)?;
        if self.path != reopened.path
            || Identity::read(&self.actual)? != Identity::read(&reopened.actual)?
            || Identity::read(&self.actual)? != Identity::read(&file)?
        {
            return Err(CHANGED.into());
        }
        // The two descriptor links differ in number; the authenticated proc
        // root/self/process and fd-directory pins must still be identical.
        same_anchors(&self.anchors[..5], &reopened.anchors[..5])?;
        Ok(file)
    }
}

/// CLI-only safe input opening. Classify a regular O_PATH pin before any
/// data open; do not follow an unverified /proc/self/fd pathname.
pub(crate) fn open_inspection_input(path: &Path) -> Result<File> {
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "cannot open bundle input")?;
    reopen_inspection_input(&pin)
}

/// Reopen the already pinned regular input, with the same authenticated
/// numeric procfd proof. Tree supervisor executable verification must not
/// select another pathname or follow an unauthenticated proc alias.
pub(crate) fn reopen_inspection_input(pin: &File) -> Result<File> {
    let input = InputPin::open(pin).map_err(|_| "cannot authenticate regular bundle input")?;
    input
        .reopen(pin)
        .map_err(|_| "cannot safely read authenticated bundle input".into())
}

/// Candidate inputs are explicit ordinary files, not a lookup service.
/// Resolve the exact validated raw path beneath the real root or cwd, without
/// following either ordinary symlinks or procfs-style magic links. Hold the
/// resulting O_PATH inode across authentication and the eventual data open.
pub(super) fn open_candidate_input(path: &Path) -> Result<File> {
    open_candidate_input_with(path, false)
}

/// Service input must satisfy native regular-file classification before
/// any data reopen. Keep the older ordinary/system-app contract unchanged.
pub(super) fn open_service_candidate_input(path: &Path) -> Result<File> {
    open_candidate_input_with(path, true)
}

fn open_candidate_input_with(path: &Path, service: bool) -> Result<File> {
    let raw = path.as_os_str().as_bytes();
    const INVALID: &str = "invalid explicit candidate input path";
    if raw.is_empty() || raw.len() >= libc::PATH_MAX as usize || raw.contains(&0) {
        return Err(INVALID.into());
    }
    let (base, relative) = if let Some(relative) = raw.strip_prefix(b"/") {
        (c"/", relative)
    } else {
        (c".", raw.strip_prefix(b"./").unwrap_or(raw))
    };
    // Path::components normalizes repeated separators and dot components;
    // check raw bytes instead so malformed requests never select another file.
    if relative.split(|&byte| byte == b'/').any(|component| {
        component.is_empty()
            || component == b"."
            || component == b".."
            || component.len() > NAME_MAX
    }) {
        return Err(INVALID.into());
    }
    let name = CString::new(relative)?;
    let anchor = directory(libc::AT_FDCWD, base)?;
    let anchor_id = Identity::read(&anchor)?;
    // SAFETY: open_how is the Linux UAPI record of three u64 fields; all-zero
    // is its empty state (no flags, creation mode or resolution restrictions).
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: anchor is a live directory FD, name is a NUL-terminated relative
    // pathname and how points to the correctly sized, initialized UAPI record.
    // No fallback is used when this kernel cannot enforce the restrictions.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            anchor.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err("cannot resolve explicit candidate input safely".into());
    }
    // SAFETY: a successful openat2 returns a fresh owned file descriptor.
    let pin = unsafe { File::from_raw_fd(fd as libc::c_int) };
    if service {
        bundle_format::service::require_native_regular_input(&pin)?;
    }
    let stamp = Stamp::read(&pin)?;
    if stamp.identity.kind != libc::S_IFREG || stamp.links == 0 {
        return Err("candidate input must be a named regular file".into());
    }
    let input = InputPin::open(&pin)?;
    if Stamp::read(&pin)? != stamp || Stamp::read(&input.actual)? != stamp {
        return Err(CHANGED.into());
    }
    if service {
        // The original and independently authenticated actual O_PATH pins
        // must both qualify before reopening either for content.
        bundle_format::service::require_native_regular_input(&pin)?;
        bundle_format::service::require_native_regular_input(&input.actual)?;
    }
    // Reopen only the authenticated procfs FD link, never the caller's path.
    let file = input.reopen(&pin)?;
    if service {
        bundle_format::service::require_native_regular_input(&file)?;
    }
    if Stamp::read(&file)? != stamp
        || Stamp::read(&pin)? != stamp
        || Identity::read(&anchor)? != anchor_id
        || Identity::read(&directory(libc::AT_FDCWD, base)?)? != anchor_id
    {
        return Err(CHANGED.into());
    }
    Ok(file)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct User {
    uid: libc::uid_t,
    gid: libc::gid_t,
}
impl User {
    fn read() -> Result<Self> {
        let (mut uid, mut euid, mut suid) = (0, 0, 0);
        let (mut gid, mut egid, mut sgid) = (0, 0, 0);
        // SAFETY: all six argument pointers refer to writable uid/gid values.
        if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
            || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if uid == 0 || uid != euid || uid != suid || gid != egid || gid != sgid {
            return Err(
                "system application requires an unprivileged unchanged user identity".into(),
            );
        }
        Ok(Self { uid, gid })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DirectoryStamp {
    id: Identity,
    uid: u32,
    gid: u32,
    mode: u32,
}
impl DirectoryStamp {
    fn read(file: &File) -> Result<Self> {
        reject_fuse(file)?;
        let info = stat(file, MODE_MASK)?;
        let stamp = Self {
            id: Identity::from_stat(&info),
            uid: info.stx_uid,
            gid: info.stx_gid,
            mode: u32::from(info.stx_mode),
        };
        if stamp.id.kind != libc::S_IFDIR || stamp.uid != 0 || stamp.mode & 0o022 != 0 {
            return Err(UNSAFE.into());
        }
        Ok(stamp)
    }
}

// Private stable witness framing for the conditional required-right retry.
// Only the final digest leaves this module; do not mix in proc/PID/FD
// identity, raw paths, or process-dependent values. The caller binds the
// exact requested app ID, artifact and policy hashes independently.
struct RetryWitness(Sha256);
impl RetryWitness {
    fn new(domain: &[u8]) -> Self {
        let mut hash = Self(Sha256::new());
        hash.field(domain);
        hash
    }
    fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }
    fn u32(&mut self, value: u32) {
        self.field(&value.to_be_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.field(&value.to_be_bytes());
    }
    fn i64(&mut self, value: i64) {
        self.field(&value.to_be_bytes());
    }
    fn identity(&mut self, identity: Identity) {
        self.u64(identity.mount);
        self.u32(identity.dev.0);
        self.u32(identity.dev.1);
        self.u64(identity.ino);
        self.u32(identity.kind);
    }
    fn directory(&mut self, stamp: DirectoryStamp) {
        self.identity(stamp.id);
        self.u32(stamp.uid);
        self.u32(stamp.gid);
        self.u32(stamp.mode);
    }
    fn file(&mut self, stamp: Stamp) {
        self.identity(stamp.identity);
        self.u32(stamp.uid);
        self.u32(stamp.gid);
        self.u32(stamp.mode);
        self.u32(stamp.links);
        self.u64(stamp.bytes);
        self.i64(stamp.mtime.0);
        self.u32(stamp.mtime.1);
        self.i64(stamp.ctime.0);
        self.u32(stamp.ctime.1);
    }
    fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

fn no_caps(file: &File) -> Result<()> {
    // SAFETY: the file FD is open, the xattr name is NUL-terminated and size 0
    // requests only the attribute size; any present attribute is disallowed.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size >= 0 {
        return Err("system application file capabilities are forbidden".into());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
        return Err(error.into());
    }
    Ok(())
}

fn executable_access(file: &File) -> Result<()> {
    // SAFETY: faccessat2 checks X_OK on the pinned FD with effective IDs;
    // no pathname traversal or mutating operation is involved.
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
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    Slot,
    Policy,
}
impl Kind {
    fn dirs(self) -> &'static [&'static CStr] {
        match self {
            Self::Slot => &[c"usr", c"lib", c"bundle", c"system-apps"],
            Self::Policy => &[c"etc", c"bundle", c"system-apps"],
        }
    }
    fn suffix(self) -> &'static str {
        match self {
            Self::Slot => ".bundle",
            Self::Policy => ".json",
        }
    }
}

fn checked_id(id: &str) -> Result<()> {
    validate_id(id)?;
    if id.len() + Kind::Slot.suffix().len() > NAME_MAX
        || id.len() + Kind::Policy.suffix().len() > NAME_MAX
    {
        return Err("system application ID is too long for its slot or policy name".into());
    }
    Ok(())
}

struct RootLeaf {
    directories: Vec<(File, DirectoryStamp)>,
    file: File,
    stamp: Stamp,
    kind: Kind,
}

impl RootLeaf {
    // Use only the exact held leaf and the ordered verified directory
    // stamps. The fixed path kind and framed count disambiguate chains
    // without adding pathname strings to the witness.
    fn append_retry_witness(&self, hash: &mut RetryWitness) {
        hash.field(match self.kind {
            Kind::Slot => b"slot",
            Kind::Policy => b"policy",
        });
        hash.u64(self.directories.len() as u64);
        for (_, stamp) in &self.directories {
            hash.directory(*stamp);
        }
        hash.file(self.stamp);
    }

    fn open(id: &str, kind: Kind) -> Result<Self> {
        checked_id(id)?;
        let mut directories = Vec::new();
        let mut current = directory(libc::AT_FDCWD, c"/")?;
        for name in kind.dirs() {
            let stamp = DirectoryStamp::read(&current)?;
            let next = directory(current.as_raw_fd(), name)?;
            directories.push((current, stamp));
            current = next;
        }
        let dir_stamp = DirectoryStamp::read(&current)?;
        let name = CString::new(format!("{id}{}", kind.suffix()))?;
        // Check type and ownership on an O_PATH pin before opening any data.
        // No symlink is followed and no special file is opened for I/O.
        let pin = open_at(current.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
        let stamp = Stamp::read(&pin)?;
        stamp.trusted_leaf()?;
        let file = reopen_pin(&pin, stamp)?;
        no_caps(&file)?;
        if matches!(kind, Kind::Slot) {
            executable_access(&file)?;
        }
        if Stamp::read(&file)? != stamp {
            return Err(CHANGED.into());
        }
        directories.push((current, dir_stamp));
        Ok(Self {
            directories,
            file,
            stamp,
            kind,
        })
    }

    fn current(&self) -> Result<()> {
        for (dir, stamp) in &self.directories {
            if DirectoryStamp::read(dir)? != *stamp {
                return Err(CHANGED.into());
            }
        }
        if Stamp::read(&self.file)? != self.stamp {
            return Err(CHANGED.into());
        }
        no_caps(&self.file)?;
        if matches!(self.kind, Kind::Slot) {
            executable_access(&self.file)?;
        }
        if Stamp::read(&self.file)? != self.stamp {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// The final spawn checkpoint must not read policy bytes or perform a
    /// fresh I/O open of either leaf while the publisher guard is held.
    /// Reopen only the fixed path components with O_PATH, compare the pinned
    /// chain and leaf stamp, and confirm caps/access on the original read FD.
    fn revalidate_metadata(&self, id: &str) -> Result<()> {
        checked_id(id)?;
        self.current()?;
        let root = directory(libc::AT_FDCWD, c"/")?;
        let mut chain = vec![root];
        if self.directories.len() != self.kind.dirs().len() + 1 {
            return Err(CHANGED.into());
        }
        for (index, name) in self.kind.dirs().iter().enumerate() {
            let current = &chain[index];
            if DirectoryStamp::read(current)? != self.directories[index].1 {
                return Err(CHANGED.into());
            }
            let next = directory(current.as_raw_fd(), name)?;
            chain.push(next);
        }
        let parent = chain.last().ok_or(CHANGED)?;
        if DirectoryStamp::read(parent)? != self.directories[chain.len() - 1].1 {
            return Err(CHANGED.into());
        }
        let name = CString::new(format!("{id}{}", self.kind.suffix()))?;
        let leaf = open_at(parent.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
        if Stamp::read(&leaf)? != self.stamp {
            return Err(CHANGED.into());
        }
        for (current, (_, stamp)) in chain.iter().zip(&self.directories) {
            if DirectoryStamp::read(current)? != *stamp {
                return Err(CHANGED.into());
            }
        }
        self.current()
    }

    fn revalidate(&self, id: &str) -> Result<()> {
        self.current()?;
        let fresh = Self::open(id, self.kind)?;
        if self.stamp != fresh.stamp || self.directories.len() != fresh.directories.len() {
            return Err(CHANGED.into());
        }
        for ((_, before), (_, after)) in self.directories.iter().zip(&fresh.directories) {
            if before != after {
                return Err(CHANGED.into());
            }
        }
        fresh.current()?;
        self.current()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum InputKind {
    Outside,
    Unknown,
    Malformed,
    Reserved,
}

/// Read-only diagnostic witness. It cannot be used as an Origin or Admission
/// and does not assert that a future execution will use this slot/runtime.
pub(crate) struct InspectionInput {
    pub(super) kind: InputKind,
    pub(super) id: Option<String>,
    pub(super) issue: Option<&'static str>,
    input: Option<InputPin>,
    slot: Option<RootLeaf>,
}

impl InspectionInput {
    pub(super) fn prepare(file: &File) -> Self {
        let Ok(input) = InputPin::open(file) else {
            return Self {
                kind: InputKind::Unknown,
                id: None,
                issue: Some("system_input_location_unverified"),
                input: None,
                slot: None,
            };
        };
        let path = input.path.as_slice();
        let leaf = path.strip_prefix(SLOT_PREFIX);
        if leaf.is_none()
            && path != b"/usr/lib/bundle/system-apps"
            && path != b"/usr/lib/bundle/system-apps (deleted)"
        {
            return Self {
                kind: InputKind::Outside,
                id: None,
                issue: None,
                input: Some(input),
                slot: None,
            };
        }
        let id = leaf
            .and_then(|leaf| std::str::from_utf8(leaf).ok())
            .and_then(|leaf| leaf.strip_suffix(Kind::Slot.suffix()))
            .filter(|id| checked_id(id).is_ok())
            .map(str::to_owned);
        let Some(id) = id else {
            return Self {
                kind: InputKind::Malformed,
                id: None,
                issue: Some("system_reserved_target_malformed"),
                input: Some(input),
                slot: None,
            };
        };
        let mut observation = Self {
            kind: InputKind::Reserved,
            id: Some(id.clone()),
            issue: None,
            input: Some(input),
            slot: None,
        };
        let input = observation.input.as_ref().expect("classified input");
        if input.full_maps().is_err() {
            observation.issue = Some("system_inspector_identity_maps_unverified");
            return observation;
        }
        match RootLeaf::open(&id, Kind::Slot) {
            Ok(slot) => {
                if Stamp::read(file).ok() == Some(slot.stamp)
                    && Stamp::read(&input.actual).ok() == Some(slot.stamp)
                {
                    observation.slot = Some(slot);
                    if observation.revalidate(file).is_err() {
                        observation.slot = None;
                        observation.issue = Some("system_slot_observation_changed");
                    }
                } else {
                    observation.issue = Some("system_slot_input_mismatch");
                }
            }
            Err(error) => {
                observation.issue = Some(
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                    {
                        "system_slot_missing"
                    } else {
                        "system_slot_unavailable_or_unsafe"
                    },
                );
            }
        }
        observation
    }

    pub(super) fn authenticated(&self) -> bool {
        self.input.is_some()
    }

    pub(super) fn slot_matched(&self) -> bool {
        self.slot.is_some()
    }

    /// Repeat after the immutable verification and after local observation.
    /// Revalidate the independently pinned slot, not the CLI executable.
    pub(super) fn revalidate(&self, file: &File) -> Result<()> {
        let original = self.input.as_ref().ok_or(UNSAFE)?;
        let fresh = InputPin::open(file)?;
        original.same(&fresh)?;
        if let Some(slot) = &self.slot {
            fresh.full_maps()?;
            slot.revalidate(self.id.as_deref().ok_or(UNSAFE)?)?;
            if Stamp::read(file)? != slot.stamp
                || Stamp::read(&fresh.actual)? != slot.stamp
                || Stamp::read(&original.actual)? != slot.stamp
            {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
}

pub(super) struct Origin {
    id: String,
    user: User,
    proc: ProcPin,
    slot: RootLeaf,
}

impl Origin {
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn revalidate_metadata(&self, executable: &File) -> Result<()> {
        self.slot.revalidate_metadata(&self.id)?;
        let proc = ProcPin::open(executable)?;
        self.proc.same(&proc)?;
        // Full UID/GID mappings were checked immediately before acquiring
        // the publisher guard. Here recheck effective process identities and
        // the already pinned proc/executable witnesses; no policy data read.
        if User::read()? != self.user
            || Stamp::read(&proc.actual)? != self.slot.stamp
            || Stamp::read(executable)? != self.slot.stamp
            || Stamp::read(&self.proc.actual)? != self.slot.stamp
        {
            return Err(CHANGED.into());
        }
        self.slot.revalidate_metadata(&self.id)
    }

    pub(super) fn revalidate(&self, executable: &File) -> Result<()> {
        self.slot.revalidate(&self.id)?;
        let proc = ProcPin::open(executable)?;
        self.proc.same(&proc)?;
        if proc.user()? != self.user
            || Stamp::read(&proc.actual)? != self.slot.stamp
            || Stamp::read(executable)? != self.slot.stamp
            || Stamp::read(&self.proc.actual)? != self.slot.stamp
        {
            return Err(CHANGED.into());
        }
        self.slot.revalidate(&self.id)
    }
}

pub(super) fn classify(executable: &File) -> Result<Option<Origin>> {
    let proc = ProcPin::open(executable)?;
    if proc.path == b"/usr/lib/bundle/system-apps"
        || proc.path == b"/usr/lib/bundle/system-apps (deleted)"
    {
        return Err(UNSAFE.into());
    }
    let Some(leaf) = proc.path.strip_prefix(SLOT_PREFIX) else {
        // An ordinary executable retains the ordinary portable path. Verify
        // actual origin even here; uncertainty is not authority to fall back.
        proc.same(&ProcPin::open(executable)?)?;
        return Ok(None);
    };
    // Any malformed entry below the reserved path, including a deleted slot
    // or nested path, is an error, not an ordinary portable application.
    let id = std::str::from_utf8(leaf)?
        .strip_suffix(Kind::Slot.suffix())
        .ok_or(UNSAFE)?;
    checked_id(id)?;
    let id = id.to_owned();
    let user = proc.user()?;
    let slot = RootLeaf::open(&id, Kind::Slot)?;
    let origin = Origin {
        id,
        user,
        proc,
        slot,
    };
    origin.revalidate(executable)?;
    Ok(Some(origin))
}

pub(super) struct PolicyPin {
    id: String,
    leaf: RootLeaf,
}

pub(super) fn open_policy(id: &str) -> Result<PolicyPin> {
    let leaf = RootLeaf::open(id, Kind::Policy)?;
    if leaf.stamp.bytes > MAX_POLICY_BYTES as u64 {
        return Err("system application policy exceeds 128 KiB".into());
    }
    let pin = PolicyPin {
        id: id.to_owned(),
        leaf,
    };
    pin.leaf.revalidate(id)?;
    Ok(pin)
}

impl PolicyPin {
    pub(super) fn retry_witness(&self, id: &str, expected: &[u8]) -> Result<[u8; 32]> {
        self.revalidate(id, expected)?;
        let mut hash = RetryWitness::new(b"bundle-system-required-retry-policy/v1");
        self.leaf.append_retry_witness(&mut hash);
        hash.field(&Sha256::digest(expected));
        self.revalidate(id, expected)?;
        Ok(hash.finish())
    }

    pub(super) fn read_bytes(&self) -> Result<Vec<u8>> {
        self.leaf.revalidate(&self.id)?;
        let mut bytes = vec![0; self.leaf.stamp.bytes as usize];
        self.leaf.file.read_exact_at(&mut bytes, 0)?;
        self.leaf.revalidate(&self.id)?;
        Ok(bytes)
    }

    pub(super) fn revalidate_metadata(&self, id: &str) -> Result<()> {
        if id != self.id {
            return Err(CHANGED.into());
        }
        self.leaf.revalidate_metadata(id)
    }

    pub(super) fn revalidate(&self, id: &str, expected: &[u8]) -> Result<()> {
        if id != self.id || self.read_bytes()? != expected {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

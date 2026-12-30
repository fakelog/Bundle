//! Read-only native candidate-file acquisition shared by deployment callers.
//! These file/metadata witnesses do not establish publisher or deployment authority.
use bundle_core::Result;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::Path,
};

const MAX_LINK: usize = 64 * 1024;
pub const NAME_MAX: usize = 255;
const UNSAFE: &str = "cannot authenticate system application origin";
const CHANGED: &str = "system application origin or policy changed";
// Linux uapi/linux/magic.h: kernel FUSE superblock type (also fuseblk).
const FUSE_SUPER_MAGIC: libc::c_long = 0x65735546;

// Ownership/mode returned by a userspace filesystem can be chosen by its
// server. Never treat such metadata as administrator authority. Inspect the
// actual pinned security-path FD, not a textual mount name or its pathname.
pub fn reject_fuse(file: &File) -> Result<()> {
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

pub fn open_at(parent: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    if flags
        & !(libc::O_PATH
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC)
        != 0
    {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: a live directory FD (or AT_FDCWD) and a NUL-terminated path.
    // No creation flags are used by any caller, so no mode argument is needed.
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn directory(parent: libc::c_int, name: &CStr) -> io::Result<File> {
    open_at(
        parent,
        name,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}

pub fn read_link(link: &File) -> io::Result<Vec<u8>> {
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

pub fn stat(file: &File, mask: libc::c_uint) -> Result<libc::statx> {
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

pub const IDENTITY_MASK: libc::c_uint = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_TYPE;
pub const MODE_MASK: libc::c_uint =
    IDENTITY_MASK | libc::STATX_MODE | libc::STATX_UID | libc::STATX_GID;
const STAMP_MASK: libc::c_uint =
    MODE_MASK | libc::STATX_NLINK | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_CTIME;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Identity {
    pub mount: u64,
    pub dev: (u32, u32),
    pub ino: u64,
    pub kind: u32,
}
impl Identity {
    pub fn from_stat(info: &libc::statx) -> Self {
        Self {
            mount: info.stx_mnt_id,
            dev: (info.stx_dev_major, info.stx_dev_minor),
            ino: info.stx_ino,
            kind: u32::from(info.stx_mode) & libc::S_IFMT,
        }
    }
    pub fn read(file: &File) -> Result<Self> {
        Ok(Self::from_stat(&stat(file, IDENTITY_MASK)?))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Stamp {
    pub identity: Identity,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub links: u32,
    pub bytes: u64,
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
}
impl Stamp {
    pub fn read(file: &File) -> Result<Self> {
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
}

pub fn require_proc(file: &File, mount: Option<u64>, kind: u32) -> Result<Identity> {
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

pub fn same_anchors(before: &[(File, Identity)], after: &[(File, Identity)]) -> Result<()> {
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
pub fn proc_anchors() -> Result<Vec<(File, Identity)>> {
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

/// A diagnostic input FD is NOT the executable of this process. Authenticate
/// its own procfs magic link and pin the observed object; never use argv[0]
/// or /proc/self/exe to infer a system slot for the supplied file.
pub struct InputPin {
    anchors: Vec<(File, Identity)>,
    actual: File,
    path: Vec<u8>,
}

impl InputPin {
    pub fn open(input: &File) -> Result<Self> {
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

    pub fn same(&self, fresh: &Self) -> Result<()> {
        if self.path != fresh.path
            || Identity::read(&self.actual)? != Identity::read(&fresh.actual)?
        {
            return Err(CHANGED.into());
        }
        same_anchors(&self.anchors, &fresh.anchors)
    }

    pub fn actual(&self) -> &File {
        &self.actual
    }
    pub fn path(&self) -> &[u8] {
        &self.path
    }
    pub fn anchors(&self) -> &[(File, Identity)] {
        &self.anchors
    }

    pub fn reopen(&self, pin: &File) -> Result<File> {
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
pub fn open_inspection_input(path: &Path) -> Result<File> {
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
pub fn reopen_inspection_input(pin: &File) -> Result<File> {
    let input = InputPin::open(pin).map_err(|_| "cannot authenticate regular bundle input")?;
    input
        .reopen(pin)
        .map_err(|_| "cannot safely read authenticated bundle input".into())
}

/// Candidate inputs are explicit ordinary files, not a lookup service.
/// Resolve the exact validated raw path beneath the real root or cwd, without
/// following either ordinary symlinks or procfs-style magic links. Hold the
/// resulting O_PATH inode across authentication and the eventual data open.
pub fn open_candidate_input(path: &Path) -> Result<File> {
    open_candidate_input_with(path, false)
}

/// Service input must satisfy native regular-file classification before
/// any data reopen. Keep the older ordinary/system-app contract unchanged.
pub fn open_service_candidate_input(path: &Path) -> Result<File> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Read, os::unix::fs::symlink};

    #[test]
    fn candidate_resolution_preserves_explicit_regular_file_contract() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("candidate.bundle");
        fs::write(&path, b"synthetic candidate")?;
        let alias = temp.path().join("alias.bundle");
        symlink(&path, &alias)?;
        let malformed = temp.path().join("./candidate.bundle");
        for opener in [open_candidate_input, open_service_candidate_input] {
            let mut contents = Vec::new();
            opener(&path)?.read_to_end(&mut contents)?;
            assert_eq!(contents, b"synthetic candidate");
            assert!(opener(&alias).is_err());
            assert!(opener(temp.path()).is_err());
            assert!(opener(&malformed).is_err());
        }
        Ok(())
    }

    #[test]
    fn shared_native_helper_cannot_create_or_write() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = File::open(temp.path())?;
        assert!(open_at(base.as_raw_fd(), c"new", libc::O_CREAT | libc::O_WRONLY).is_err());
        assert!(!temp.path().join("new").exists());
        Ok(())
    }
}

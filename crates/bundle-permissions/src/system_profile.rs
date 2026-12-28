//! Canonical per-account state for an actual root-admitted system launch.
//! This is not a source of publisher trust or of persistent permission grants.
//! The profile has exactly one open directory File (shared only by Arc):
//! opening and closing a duplicate of its inode would lose POSIX snapshot
//! leases. All subsequent name observations use statx relative to pinned
//! ancestors; all locks and marker lookups stay beneath the held descriptor.
mod optional_reduction;
mod reduction;
mod required_reaffirm;
mod required_retry;
pub(crate) mod required_revision;
use crate::{ReviewedState, ReviewedStates, batch_scope_allowed};
use bundle_core::{Permission, Result};
pub use optional_reduction::{
    CanonicalOptionalReductionBinding, CanonicalOptionalReductionReceipt,
    CanonicalOptionalReductionReview, review_optional_reduction, revoke_optional_reduction,
};
pub use reduction::{
    CanonicalReductionBinding, CanonicalReductionReceipt, CanonicalReductionReview,
    review_required_reduction, revoke_required_reduction,
};
pub use required_reaffirm::{
    CanonicalReaffirmBinding, CanonicalReaffirmReceipt, CanonicalReaffirmReview,
    reaffirm_denied_revision, review_required_reaffirm,
};
pub use required_retry::{
    CanonicalGrantBinding, CanonicalGrantReceipt, CanonicalGrantReview, CanonicalRetryBinding,
    CanonicalRetryReceipt, CanonicalRetryReview, grant_required_conditionally,
    retry_required_conditionally, review_required_grant, review_required_retry,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{CStr, CString, OsString},
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{FileExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const UNSAFE: &str = "system preapproval requires verified canonical account state";
const CHANGED: &str = "canonical system application profile or account state changed";
const MAX_PASSWD: u64 = 1024 * 1024;
const MAX_NAME: usize = 255;
const MAX_PATH: usize = 4096;
// Linux uapi/linux/magic.h: kernel FUSE superblock type (also fuseblk).
const FUSE_SUPER_MAGIC: libc::c_long = 0x65735546;
// Linux uapi/linux/magic.h. A not-yet-triggered autofs directory may
// activate on lookup of a child despite AT_NO_AUTOMOUNT on the terminal name.
const AUTOFS_SUPER_MAGIC: libc::c_long = 0x0187;
const ID_MASK: u32 = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_TYPE;
const MODE_MASK: u32 = ID_MASK | libc::STATX_MODE | libc::STATX_UID | libc::STATX_GID;
const FILE_MASK: u32 =
    MODE_MASK | libc::STATX_NLINK | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_CTIME;

// A userspace filesystem can fabricate root-owned metadata for an entire
// ancestor chain. Check every actual pinned security directory or file,
// including the existing profile descriptor, without reopening that inode.
fn super_magic(file: &File) -> Result<libc::c_long> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes this record for the live file descriptor.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded.
    Ok(unsafe { info.assume_init() }.f_type as libc::c_long)
}
fn reject_fuse(file: &File) -> Result<()> {
    if super_magic(file)? == FUSE_SUPER_MAGIC {
        return Err("canonical system application authority paths cannot be backed by FUSE".into());
    }
    Ok(())
}
fn reject_launch_fs(file: &File) -> Result<()> {
    if matches!(super_magic(file)?, FUSE_SUPER_MAGIC | AUTOFS_SUPER_MAGIC) {
        return Err("launch authority cannot descend into FUSE or inactive autofs".into());
    }
    Ok(())
}

pub(super) fn open_at(parent: RawFd, name: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: the directory FD is live (or AT_FDCWD), the string terminated,
    // and mode is supplied for callers which exclusively create a lock.
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn directory(parent: RawFd, name: &CStr) -> io::Result<File> {
    open_at(
        parent,
        name,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}

fn stat(parent: RawFd, name: &CStr, flags: i32, mask: u32) -> io::Result<libc::statx> {
    let mut info = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: the pathname and statx buffer are valid for the call.
    if unsafe { libc::statx(parent, name.as_ptr(), flags, mask, info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statx returned success and initialized the result.
    let info = unsafe { info.assume_init() };
    if info.stx_mask & mask != mask {
        return Err(io::Error::other(UNSAFE));
    }
    Ok(info)
}

fn fd_stat(file: &File, mask: u32) -> Result<libc::statx> {
    Ok(stat(
        file.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        mask,
    )?)
}

fn at_stat(parent: &File, name: &CStr, mask: u32) -> Result<Option<libc::statx>> {
    // Observe the name without activating an automount at its terminal
    // leaf. Compare that unopened entry to the already held authority.
    match stat(
        parent.as_raw_fd(),
        name,
        libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        mask,
    ) {
        Ok(info) => Ok(Some(info)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Identity {
    pub(super) mount: u64,
    dev: (u32, u32),
    inode: u64,
    pub(super) kind: u32,
}
impl Identity {
    fn from_stat(s: &libc::statx) -> Self {
        Self {
            mount: s.stx_mnt_id,
            dev: (s.stx_dev_major, s.stx_dev_minor),
            inode: s.stx_ino,
            kind: u32::from(s.stx_mode) & libc::S_IFMT,
        }
    }
    pub(super) fn read(file: &File) -> Result<Self> {
        Ok(Self::from_stat(&fd_stat(file, ID_MASK)?))
    }

    pub(super) fn named(parent: RawFd, name: &CStr, follow: bool) -> io::Result<Self> {
        let flags = libc::AT_NO_AUTOMOUNT | if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
        Ok(Self::from_stat(&stat(parent, name, flags, ID_MASK)?))
    }

    pub(super) fn inode_pair(self) -> (u64, u64) {
        (libc::makedev(self.dev.0, self.dev.1), self.inode)
    }

    /// Negative POSIX lease exclusion ONLY for the borrowed, already
    /// acquired legacy ordinary profile. Do not use this to qualify a route,
    /// native directory, trust store or other positive authority. Unlike
    /// native profile-v2 this does not reject a filesystem by its type.
    pub(super) fn legacy_consent_lease(file: &File) -> Result<Self> {
        let user = User::read()?;
        let observe = || -> Result<DirStamp> {
            let stamp = DirStamp::from_stat(&fd_stat(file, MODE_MASK)?);
            let meta = file.metadata()?;
            if stamp.id.kind != libc::S_IFDIR
                || !meta.is_dir()
                || stamp.uid != user.uid
                || stamp.mode & 0o077 != 0
                || stamp.id.inode_pair() != (meta.dev(), meta.ino())
                || stamp.uid != meta.uid()
                || stamp.gid != meta.gid()
                || stamp.mode != meta.mode()
            {
                return Err("cannot identify the held legacy consent profile lease".into());
            }
            Ok(stamp)
        };
        let before = observe()?;
        if observe()? != before || User::read()? != user {
            return Err("held legacy consent profile lease changed".into());
        }
        Ok(before.id)
    }

    // POSIX directory leases attach to the inode, not its vfsmount.
    pub(super) fn same_inode(self, other: Self) -> bool {
        self.dev == other.dev && self.inode == other.inode
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct DirStamp {
    pub(super) id: Identity,
    uid: u32,
    gid: u32,
    mode: u32,
}

impl DirStamp {
    fn from_stat(s: &libc::statx) -> Self {
        Self {
            id: Identity::from_stat(s),
            uid: s.stx_uid,
            gid: s.stx_gid,
            mode: u32::from(s.stx_mode),
        }
    }
    pub(super) fn read(file: &File) -> Result<Self> {
        reject_fuse(file)?;
        Ok(Self::from_stat(&fd_stat(file, MODE_MASK)?))
    }
    pub(super) fn read_launch(file: &File) -> Result<Self> {
        reject_launch_fs(file)?;
        Ok(Self::from_stat(&fd_stat(file, MODE_MASK)?))
    }
    pub(super) fn read_profile_route(file: &File) -> Result<Self> {
        if super_magic(file)? == libc::PROC_SUPER_MAGIC as libc::c_long {
            return Err("procfs cannot provide document profile authority".into());
        }
        Self::read_launch(file)
    }
    pub(super) fn require_route_ancestor(self, uid: u32) -> Result<Self> {
        if self.uid != 0 && self.uid != uid {
            return Err(UNSAFE.into());
        }
        self.require(self.uid, false, None)
    }
    pub(super) fn at(parent: &File, name: &CStr) -> Result<Option<Self>> {
        Ok(at_stat(parent, name, MODE_MASK)?
            .as_ref()
            .map(Self::from_stat))
    }
    /// Portable launch may reuse an existing owner-only native directory
    /// (e.g. a read-only publisher directory), unlike canonical system state
    /// which must still be exactly 0700. No special or group/other access.
    pub(super) fn launch_private(self, uid: u32, mount: Option<u64>) -> Result<Self> {
        let dir = self.require(uid, false, mount)?;
        if dir.mode & 0o7077 != 0 {
            return Err(UNSAFE.into());
        }
        Ok(dir)
    }

    pub(super) fn require(self, uid: u32, private: bool, mount: Option<u64>) -> Result<Self> {
        if self.id.kind != libc::S_IFDIR
            || self.uid != uid
            || self.mode & 0o022 != 0
            || (private && self.mode & 0o7777 != 0o700)
            || mount.is_some_and(|m| self.id.mount != m)
        {
            return Err(UNSAFE.into());
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct FileStamp {
    pub(super) id: Identity,
    pub(super) uid: u32,
    gid: u32,
    mode: u32,
    pub(super) links: u32,
    bytes: u64,
    modified: (i64, u32),
    changed: (i64, u32),
}
impl FileStamp {
    fn from_stat(s: &libc::statx) -> Self {
        Self {
            id: Identity::from_stat(s),
            uid: s.stx_uid,
            gid: s.stx_gid,
            mode: u32::from(s.stx_mode),
            links: s.stx_nlink,
            bytes: s.stx_size,
            modified: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
            changed: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
        }
    }
    pub(super) fn read(file: &File) -> Result<Self> {
        reject_fuse(file)?;
        Ok(Self::from_stat(&fd_stat(file, FILE_MASK)?))
    }
    pub(super) fn at(parent: &File, name: &CStr) -> Result<Option<Self>> {
        Ok(at_stat(parent, name, FILE_MASK)?
            .as_ref()
            .map(Self::from_stat))
    }
    pub(super) fn launch_regular(self, uid: u32, mount: u64, len: u64) -> Result<Self> {
        // Actual ordinary launch does not require one fixed owner access
        // mode. No non-owner access, special bits, links or foreign mount.
        let stamp = self;
        if stamp.id.kind != libc::S_IFREG
            || stamp.uid != uid
            || stamp.links != 1
            || stamp.id.mount != mount
            || stamp.mode & 0o7077 != 0
            || stamp.bytes != len
        {
            return Err("unexpected launch authority file length".into());
        }
        Ok(stamp)
    }

    pub(super) fn launch_empty_marker(self, uid: u32, mount: u64, strict: bool) -> Result<()> {
        if self.id.kind != libc::S_IFREG || self.id.mount != mount || self.bytes != 0 {
            return Err("invalid launch marker".into());
        }
        if strict {
            self.private(uid, mount)?;
            if self.mode & 0o7777 != 0o600 {
                return Err("invalid private launch marker".into());
            }
        }
        Ok(())
    }

    fn root_file(self) -> Result<Self> {
        if self.id.kind != libc::S_IFREG
            || self.uid != 0
            || self.links != 1
            || self.mode & (0o022 | libc::S_ISUID | libc::S_ISGID) != 0
            || self.bytes > MAX_PASSWD
        {
            return Err(UNSAFE.into());
        }
        Ok(self)
    }
    fn private(self, uid: u32, mount: u64) -> Result<Self> {
        if self.id.kind != libc::S_IFREG
            || self.uid != uid
            || self.links != 1
            || self.id.mount != mount
            || self.mode & 0o7777 & !0o600 != 0
        {
            return Err(UNSAFE.into());
        }
        Ok(self)
    }
}

fn component(name: &[u8]) -> Result<CString> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || name == b"."
        || name == b".."
        || name.contains(&b'/')
        || name.contains(&0)
    {
        return Err(UNSAFE.into());
    }
    Ok(CString::new(name)?)
}

pub(super) fn read_link(link: &File) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 64 * 1024];
    // SAFETY: an empty pathname selects the pinned symlink itself.
    let n = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if n == 0 || n as usize >= bytes.len() {
        return Err(UNSAFE.into());
    }
    bytes.truncate(n as usize);
    Ok(bytes)
}

pub(super) fn require_proc(file: &File, mount: Option<u64>, kind: u32) -> Result<Identity> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the record on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let id = Identity::read(file)?;
    // SAFETY: fstatfs succeeded.
    let fs = unsafe { info.assume_init() };
    if fs.f_type as libc::c_long != libc::PROC_SUPER_MAGIC as libc::c_long
        || id.kind != kind
        || mount.is_some_and(|m| id.mount != m)
    {
        return Err(UNSAFE.into());
    }
    Ok(id)
}

/// Distinct from an unsafe/replaced proc or authority. Only a failed
/// data-capable open of the already classified exact pinned regular file
/// gets this marker. Optional named records may remain Unknown.
#[derive(Debug)]
pub(super) struct LaunchDataUnavailable(io::Error);
impl std::fmt::Display for LaunchDataUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "launch device grant content unavailable: {}", self.0)
    }
}
impl std::error::Error for LaunchDataUnavailable {}

// A launch can already own a process POSIX lease on its digest. For any
// fresh proc-related FD, exclude that inode before opening, and immediately
// reclassify the new FD before any error can drop it. Mount IDs alone cannot
// distinguish bind aliases of a leased inode.
fn guarded_proc_open(
    parent: RawFd,
    name: &CStr,
    flags: i32,
    kind: u32,
    leased: Option<Identity>,
) -> Result<File> {
    guarded_proc_open_exact(parent, name, flags, kind, leased, None)
}

pub(super) fn guarded_proc_open_exact(
    parent: RawFd,
    name: &CStr,
    flags: i32,
    kind: u32,
    leased: Option<Identity>,
    expected: Option<Identity>,
) -> Result<File> {
    let Some(leased) = leased else {
        return Ok(open_at(parent, name, flags)?);
    };
    let stat_flags = libc::AT_NO_AUTOMOUNT
        | if flags & libc::O_NOFOLLOW != 0 {
            libc::AT_SYMLINK_NOFOLLOW
        } else {
            0
        };
    let before = Identity::from_stat(&stat(parent, name, stat_flags, ID_MASK)?);
    if before.kind != kind || before.same_inode(leased) || expected.is_some_and(|id| id != before) {
        return Err(CHANGED.into());
    }
    let file = match open_at(parent, name, flags) {
        Ok(file) => file,
        Err(e)
            if expected.is_some()
                && flags & libc::O_ACCMODE == libc::O_RDONLY
                && e.raw_os_error().is_some_and(|errno| {
                    matches!(errno, libc::EACCES | libc::EPERM | libc::EIO)
                }) =>
        {
            return Err(LaunchDataUnavailable(e).into());
        }
        Err(e) => return Err(e.into()),
    };
    let actual = match Identity::read(&file) {
        Ok(id) if !id.same_inode(leased) => id,
        _ => {
            std::mem::forget(file);
            return Err(CHANGED.into());
        }
    };
    if actual != before || Identity::from_stat(&stat(parent, name, stat_flags, ID_MASK)?) != before
    {
        return Err(CHANGED.into());
    }
    Ok(file)
}

pub(super) fn route_directory_at(
    parent: RawFd,
    name: &CStr,
    leased: Option<Identity>,
) -> Result<File> {
    let dir = guarded_proc_open(
        parent,
        name,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY,
        libc::S_IFDIR,
        leased,
    )?;
    reject_launch_fs(&dir)?;
    Ok(dir)
}

pub(super) fn route_symlink_at(
    parent: RawFd,
    name: &CStr,
    leased: Option<Identity>,
) -> Result<File> {
    let link = guarded_proc_open(
        parent,
        name,
        libc::O_PATH | libc::O_NOFOLLOW,
        libc::S_IFLNK,
        leased,
    )?;
    reject_launch_fs(&link)?;
    Ok(link)
}

/// Authenticate the current process in the actual procfs mount. `self` may
/// render an outer PID namespace's number; do not use a caller's numeric path.
pub(super) struct Proc {
    _root: File,
    _proc: File,
    _self_link: File,
    process: File,
    pid: CString,
    mount: u64,
    leased: Option<Identity>,
    launch_native: bool,
    profile_v2_host: bool,
}

impl Proc {
    pub(super) fn open() -> Result<Self> {
        Self::open_checked(None, false)
    }

    pub(super) fn open_for_launch(leased: Identity) -> Result<Self> {
        Self::open_checked(Some(leased), true)
    }

    // Strict native proc route without a launch lease. Do not manufacture an
    // inode sentinel merely to select the stronger host proof.
    pub(super) fn open_profile_v2_host() -> Result<Self> {
        let mut proc = Self::open_checked(None, true)?;
        proc.profile_v2_host = true;
        Ok(proc)
    }

    fn open_checked(leased: Option<Identity>, launch_native: bool) -> Result<Self> {
        let dir_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let root = guarded_proc_open(libc::AT_FDCWD, c"/", dir_flags, libc::S_IFDIR, leased)?;
        if launch_native {
            reject_launch_fs(&root)?;
        }
        let proc = guarded_proc_open(root.as_raw_fd(), c"proc", dir_flags, libc::S_IFDIR, leased)?;
        let mount = require_proc(&proc, None, libc::S_IFDIR)?.mount;
        let link = guarded_proc_open(
            proc.as_raw_fd(),
            c"self",
            libc::O_PATH | libc::O_NOFOLLOW,
            libc::S_IFLNK,
            leased,
        )?;
        let link_id = require_proc(&link, Some(mount), libc::S_IFLNK)?;
        let pid = read_link(&link)?;
        if pid.len() > 10
            || pid.first() == Some(&b'0')
            || !pid.iter().all(u8::is_ascii_digit)
            || std::str::from_utf8(&pid)?
                .parse::<libc::pid_t>()
                .ok()
                .filter(|n| *n > 0)
                .is_none()
        {
            return Err(UNSAFE.into());
        }
        let process = guarded_proc_open(
            proc.as_raw_fd(),
            &CString::new(pid.as_slice())?,
            dir_flags,
            libc::S_IFDIR,
            leased,
        )?;
        let id = require_proc(&process, Some(mount), libc::S_IFDIR)?;
        let followed = guarded_proc_open(
            proc.as_raw_fd(),
            c"self",
            libc::O_PATH | libc::O_DIRECTORY,
            libc::S_IFDIR,
            leased,
        )?;
        let again = guarded_proc_open(
            proc.as_raw_fd(),
            c"self",
            libc::O_PATH | libc::O_NOFOLLOW,
            libc::S_IFLNK,
            leased,
        )?;
        if require_proc(&followed, Some(mount), libc::S_IFDIR)? != id
            || require_proc(&again, Some(mount), libc::S_IFLNK)? != link_id
            || read_link(&again)? != pid
            || read_link(&link)? != pid
        {
            return Err(CHANGED.into());
        }
        Ok(Self {
            _root: root,
            _proc: proc,
            _self_link: link,
            process,
            pid: CString::new(pid)?,
            mount,
            leased,
            launch_native,
            profile_v2_host: false,
        })
    }

    pub(super) fn full_maps(&self) -> Result<()> {
        for name in [c"uid_map", c"gid_map"] {
            let pin = guarded_proc_open(
                self.process.as_raw_fd(),
                name,
                libc::O_PATH | libc::O_NOFOLLOW,
                libc::S_IFREG,
                self.leased,
            )?;
            let id = require_proc(&pin, Some(self.mount), libc::S_IFREG)?;
            let stamp = FileStamp::read(&pin)?;
            let file = if self.leased.is_some() || self.profile_v2_host {
                reopen_regular_with_proc(self, &pin, stamp, libc::O_RDONLY)?
            } else {
                reopen_regular(&pin, stamp, libc::O_RDONLY)?
            };
            if require_proc(&file, Some(self.mount), libc::S_IFREG)? != id {
                return Err(CHANGED.into());
            }
            let mut bytes = vec![];
            file.take(257).read_to_end(&mut bytes)?;
            if bytes.len() > 256
                || std::str::from_utf8(&bytes)?
                    .split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    != ["0", "0", "4294967295"]
            {
                return Err(UNSAFE.into());
            }
        }
        Ok(())
    }

    pub(super) fn fd_dir(&self) -> Result<File> {
        self.fd_dir_with_lease(self.leased)
    }

    fn fd_dir_with_lease(&self, leased: Option<Identity>) -> Result<File> {
        let dir = guarded_proc_open(
            self.process.as_raw_fd(),
            c"fd",
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            libc::S_IFDIR,
            leased,
        )?;
        require_proc(&dir, Some(self.mount), libc::S_IFDIR)?;
        Ok(dir)
    }

    pub(super) fn link(&self, dir: &File, name: &CStr) -> Result<File> {
        self.link_with_lease(dir, name, self.leased)
    }

    fn link_with_lease(&self, dir: &File, name: &CStr, leased: Option<Identity>) -> Result<File> {
        let link = guarded_proc_open(
            dir.as_raw_fd(),
            name,
            libc::O_PATH | libc::O_NOFOLLOW,
            libc::S_IFLNK,
            leased,
        )?;
        require_proc(&link, Some(self.mount), libc::S_IFLNK)?;
        Ok(link)
    }

    /// Compare the same genuine procfs root/self/numeric process anchors.
    /// Shared by the native session-bus pin; no account or profile reads.
    pub(super) fn revalidate_proc(&self) -> Result<()> {
        let current = Self::open_checked(self.leased, self.launch_native)?;
        if self.mount != current.mount {
            return Err(CHANGED.into());
        }
        for (old, new) in [
            (&self._root, &current._root),
            (&self._proc, &current._proc),
            (&self._self_link, &current._self_link),
            (&self.process, &current.process),
        ] {
            if Identity::read(old)? != Identity::read(new)? {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }

    pub(super) fn mount_id(&self) -> u64 {
        self.mount
    }

    /// Borrow the exact genuine proc root and numeric self anchors for the
    /// independent host-side tree supervisor proof. No new path selection.
    pub(super) fn peer_anchors(&self) -> (&File, &File, &CStr) {
        (&self._proc, &self.process, &self.pid)
    }

    // Canonical launch retains these anchors before the profile lease.
    // Under publisher custody compare exact current metadata only; avoid
    // walking a fresh /proc path or re-reading account maps/passwd.
    pub(super) fn verify_named_anchors(&self) -> Result<()> {
        let id_at = |dir: RawFd, name: &CStr, flags: i32| -> Result<Identity> {
            Ok(Identity::from_stat(&stat(
                dir,
                name,
                flags | libc::AT_NO_AUTOMOUNT,
                ID_MASK,
            )?))
        };
        reject_launch_fs(&self._root)?;
        let root = Identity::read(&self._root)?;
        let proc = require_proc(&self._proc, Some(self.mount), libc::S_IFDIR)?;
        let slink = require_proc(&self._self_link, Some(self.mount), libc::S_IFLNK)?;
        let process = require_proc(&self.process, Some(self.mount), libc::S_IFDIR)?;
        if id_at(libc::AT_FDCWD, c"/", libc::AT_SYMLINK_NOFOLLOW)? != root
            || id_at(self._root.as_raw_fd(), c"proc", libc::AT_SYMLINK_NOFOLLOW)? != proc
            || id_at(self._proc.as_raw_fd(), c"self", libc::AT_SYMLINK_NOFOLLOW)? != slink
            || id_at(self._proc.as_raw_fd(), &self.pid, libc::AT_SYMLINK_NOFOLLOW)? != process
            || id_at(self._proc.as_raw_fd(), c"self", 0)? != process
            || read_link(&self._self_link)? != self.pid.as_bytes()
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// Metadata-only validation of an already pinned numeric proc magic link.
    /// No fd is opened, including the target. The caller keeps the target fd live.
    pub(super) fn verify_fd_target(
        &self,
        dir: &File,
        link: &File,
        file: &File,
        path: &[u8],
    ) -> Result<()> {
        self.verify_named_anchors()?;
        let mount = Some(self.mount);
        let parent = require_proc(dir, mount, libc::S_IFDIR)?;
        let link_id = require_proc(link, mount, libc::S_IFLNK)?;
        let target = Identity::read(file)?;
        let number = CString::new(file.as_raw_fd().to_string())?;
        if Identity::named(self.process.as_raw_fd(), c"fd", false)? != parent
            || Identity::named(dir.as_raw_fd(), &number, false)? != link_id
            || Identity::named(dir.as_raw_fd(), &number, true)? != target
            || read_link(link)? != path
        {
            return Err(CHANGED.into());
        }
        self.verify_named_anchors()
    }

    // Retain the existing three-argument API for account/revision readers.
    // Even that late open excludes the observed profile inode; canonical
    // launch instead supplies its already pinned fd directory below.
    fn verify_profile_link(&self, profile: &File, stamp: DirStamp, base: &Path) -> Result<()> {
        self.verify_named_anchors()?;
        let dir = self.fd_dir_with_lease(Some(stamp.id))?;
        self.verify_profile_link_pinned(&dir, profile, stamp, base)
    }

    fn verify_profile_link_pinned(
        &self,
        dir: &File,
        profile: &File,
        stamp: DirStamp,
        base: &Path,
    ) -> Result<()> {
        self.verify_named_anchors()?;
        let fd_id = require_proc(dir, Some(self.mount), libc::S_IFDIR)?;
        let check_fd_dir = || -> Result<()> {
            if Identity::from_stat(&stat(
                self.process.as_raw_fd(),
                c"fd",
                libc::AT_NO_AUTOMOUNT | libc::AT_SYMLINK_NOFOLLOW,
                ID_MASK,
            )?) != fd_id
                || require_proc(dir, Some(self.mount), libc::S_IFDIR)? != fd_id
            {
                return Err(CHANGED.into());
            }
            Ok(())
        };
        check_fd_dir()?;
        let name = CString::new(profile.as_raw_fd().to_string())?;
        let link = self.link_with_lease(dir, &name, Some(stamp.id))?;
        let id = require_proc(&link, Some(self.mount), libc::S_IFLNK)?;
        // Following the genuine numeric magic link with statx does NOT
        // open the leased directory. Never duplicate that actual inode.
        let target = DirStamp::from_stat(&stat(dir.as_raw_fd(), &name, 0, MODE_MASK)?);
        let again = self.link_with_lease(dir, &name, Some(stamp.id))?;
        if target != stamp
            || DirStamp::read_launch(profile)? != stamp
            || require_proc(&again, Some(self.mount), libc::S_IFLNK)? != id
            || read_link(&link)? != base.as_os_str().as_bytes()
            || read_link(&again)? != base.as_os_str().as_bytes()
        {
            return Err(CHANGED.into());
        }
        check_fd_dir()?;
        self.verify_named_anchors()
    }
}

pub(super) fn require_launch_mkdir_mode(leased: Identity) -> Result<()> {
    let proc = Proc::open_for_launch(leased)?;
    let pin = guarded_proc_open(
        proc.process.as_raw_fd(),
        c"status",
        libc::O_PATH | libc::O_NOFOLLOW,
        libc::S_IFREG,
        Some(leased),
    )?;
    let id = require_proc(&pin, Some(proc.mount), libc::S_IFREG)?;
    let stamp = FileStamp::read(&pin)?;
    let file = reopen_regular_with_proc(&proc, &pin, stamp, libc::O_RDONLY)?;
    if require_proc(&file, Some(proc.mount), libc::S_IFREG)? != id {
        return Err(CHANGED.into());
    }
    // Umask is in the initial lines of the genuine Linux task status.
    // Read a bounded prefix, not account inventory. No global umask change.
    let mut prefix = Vec::new();
    file.take(4096).read_to_end(&mut prefix)?;
    proc.verify_named_anchors()?;
    let mut mode = None;
    for line in prefix.split(|&b| b == b'\n') {
        if let Some(field) = line.strip_prefix(b"Umask:") {
            let field = std::str::from_utf8(field)?.trim();
            if mode.is_some()
                || field.len() != 4
                || !field.bytes().all(|b| matches!(b, b'0'..=b'7'))
            {
                return Err("launch umask unavailable".into());
            }
            mode = Some(u32::from_str_radix(field, 8)?);
        }
    }
    if mode.is_none_or(|mode| mode & 0o700 != 0) {
        return Err("cannot provision private publishers directory with current umask".into());
    }
    Ok(())
}

// Reopen exactly a classified regular file through the live numeric proc FD
// link. Never open an untrusted leaf by name after checking its metadata.
pub(super) fn reopen_regular(pin: &File, stamp: FileStamp, flags: i32) -> Result<File> {
    let proc = Proc::open()?;
    reopen_regular_with_proc(&proc, pin, stamp, flags)
}

pub(super) fn reopen_launch_regular(
    pin: &File,
    stamp: FileStamp,
    flags: i32,
    leased: Identity,
) -> Result<File> {
    let proc = Proc::open_for_launch(leased)?;
    reopen_regular_with_proc(&proc, pin, stamp, flags)
}

pub(super) fn reopen_regular_with_proc(
    proc: &Proc,
    pin: &File,
    stamp: FileStamp,
    flags: i32,
) -> Result<File> {
    if stamp.id.kind != libc::S_IFREG
        || proc
            .leased
            .is_some_and(|leased| leased.same_inode(stamp.id))
    {
        return Err(UNSAFE.into());
    }
    let dir = proc.fd_dir()?;
    let dir_id = require_proc(&dir, Some(proc.mount), libc::S_IFDIR)?;
    let name = CString::new(pin.as_raw_fd().to_string())?;
    let link = proc.link(&dir, &name)?;
    let link_id = require_proc(&link, Some(proc.mount), libc::S_IFLNK)?;
    if FileStamp::from_stat(&stat(dir.as_raw_fd(), &name, 0, FILE_MASK)?) != stamp {
        return Err(CHANGED.into());
    }
    let text = if proc.leased.is_some() || proc.profile_v2_host {
        Some(read_link(&link)?)
    } else {
        None
    };
    let validate_link = || -> Result<()> {
        let again = proc.link(&dir, &name)?;
        if require_proc(&again, Some(proc.mount), libc::S_IFLNK)? != link_id
            || FileStamp::read(pin)? != stamp
        {
            return Err(CHANGED.into());
        }
        if let Some(text) = &text {
            if read_link(&again)? != *text
                || read_link(&link)? != *text
                || FileStamp::from_stat(&stat(dir.as_raw_fd(), &name, 0, FILE_MASK)?) != stamp
                || Identity::from_stat(&stat(
                    proc.process.as_raw_fd(),
                    c"fd",
                    libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
                    ID_MASK,
                )?) != dir_id
                || require_proc(&dir, Some(proc.mount), libc::S_IFDIR)? != dir_id
            {
                return Err(CHANGED.into());
            }
            proc.verify_named_anchors()?;
        }
        Ok(())
    };
    let file = match guarded_proc_open_exact(
        dir.as_raw_fd(),
        &name,
        flags | libc::O_NONBLOCK,
        libc::S_IFREG,
        proc.leased,
        Some(stamp.id),
    ) {
        Ok(file) => file,
        Err(e) if e.is::<LaunchDataUnavailable>() => {
            // Stable record I/O failure may be Unknown only after the exact
            // proc authority and original regular source are still proven.
            validate_link()?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    if FileStamp::read(&file)? != stamp {
        return Err(CHANGED.into());
    }
    validate_link()?;
    Ok(file)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct User {
    pub(super) uid: u32,
    pub(super) gid: u32,
}
impl User {
    pub(super) fn read() -> Result<Self> {
        let (mut u, mut e, mut s) = (0, 0, 0);
        let (mut g, mut eg, mut sg) = (0, 0, 0);
        // SAFETY: all argument pointers are live writable ID values.
        if unsafe { libc::getresuid(&mut u, &mut e, &mut s) } != 0
            || unsafe { libc::getresgid(&mut g, &mut eg, &mut sg) } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if u == 0 || u != e || u != s || g != eg || g != sg {
            return Err(UNSAFE.into());
        }
        Ok(Self { uid: u, gid: g })
    }
}

struct DirPin {
    file: File,
    stamp: DirStamp,
}

/// A fixed chain of real directories. Each directory is pinned through the
/// traversal; on recheck each name is verified beneath its preceding pin.
struct Chain {
    names: Vec<CString>,
    dirs: Vec<DirPin>,
}
impl Chain {
    fn root() -> Result<Self> {
        let file = directory(libc::AT_FDCWD, c"/")?;
        let stamp = DirStamp::read_launch(&file)?.require(0, false, None)?;
        Ok(Self {
            names: vec![],
            dirs: vec![DirPin { file, stamp }],
        })
    }
    fn end(&self) -> &DirPin {
        // Construction always supplies the root.
        self.dirs.last().expect("root directory pin")
    }
    fn append(&mut self, name: CString, uid: u32, private: bool, mount: Option<u64>) -> Result<()> {
        let file = directory(self.end().file.as_raw_fd(), &name)?;
        let stamp = DirStamp::read_launch(&file)?.require(uid, private, mount)?;
        if DirStamp::at(&self.end().file, &name)? != Some(stamp) {
            return Err(CHANGED.into());
        }
        self.names.push(name);
        self.dirs.push(DirPin { file, stamp });
        Ok(())
    }
    fn revalidate(&self) -> Result<()> {
        // Never freshly open account/state ancestry while a digest may be
        // leased. A renamed directory (or a bind alias) could otherwise lose
        // the process's lease when a mismatching FD was closed. A full named
        // DirStamp includes kind and kernel mount ID; each corresponding
        // held pin is independently proven native, including the root.
        let root = &self.dirs[0];
        let current_root = || -> Result<DirStamp> {
            Ok(DirStamp::from_stat(&stat(
                libc::AT_FDCWD,
                c"/",
                libc::AT_SYMLINK_NOFOLLOW,
                MODE_MASK,
            )?))
        };
        if current_root()? != root.stamp || DirStamp::read_launch(&root.file)? != root.stamp {
            return Err(CHANGED.into());
        }
        for (name, pair) in self.names.iter().zip(self.dirs.windows(2)) {
            recheck_dir(&pair[0].file, name, &pair[1])?;
        }
        if current_root()? != root.stamp {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn pathname(raw: &[u8]) -> Result<PathBuf> {
    if raw.len() > MAX_PATH || !raw.starts_with(b"/") || raw == b"/" {
        return Err(UNSAFE.into());
    }
    for part in raw[1..].split(|b| *b == b'/') {
        component(part)?;
    }
    Ok(PathBuf::from(OsString::from_vec(raw.to_vec())))
}

fn decimal(raw: &[u8]) -> Result<u32> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return Err(UNSAFE.into());
    }
    Ok(std::str::from_utf8(raw)?.parse()?)
}

/// No NSS helpers, account environment aliases, NIS compatibility entries,
/// or multiple local entries for the same UID. Preserve literal path bytes.
fn passwd_home(bytes: &[u8], uid: u32) -> Result<PathBuf> {
    if bytes.contains(&0) || bytes.contains(&b'\r') {
        return Err(UNSAFE.into());
    }
    let mut home = None;
    for line in bytes.split(|b| *b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let parts: Vec<_> = line.split(|b| *b == b':').collect();
        if parts.len() != 7 || parts[0].is_empty() || matches!(parts[0][0], b'+' | b'-') {
            return Err(UNSAFE.into());
        }
        let id = decimal(parts[2])?;
        decimal(parts[3])?;
        if id == uid {
            if home.is_some() {
                return Err(UNSAFE.into());
            }
            home = Some(pathname(parts[5])?);
        }
    }
    home.ok_or(UNSAFE.into())
}

fn check_env(home: &Path) -> Result<()> {
    if env::var_os("HOME").as_deref() != Some(home.as_os_str())
        || env::var_os("XDG_STATE_HOME")
            .is_some_and(|state| state != home.join(".local/state").as_os_str())
    {
        return Err(
            "system preapproval requires the literal account HOME and default XDG_STATE_HOME"
                .into(),
        );
    }
    Ok(())
}

struct Account {
    user: User,
    chain: Chain,
    passwd: File,
    stamp: FileStamp,
    bytes: Vec<u8>,
    home: PathBuf,
}

impl Account {
    fn acquire() -> Result<Self> {
        let account = Self::pin()?;
        account.revalidate()?;
        Ok(account)
    }

    fn pin() -> Result<Self> {
        let user = User::read()?;
        Proc::open()?.full_maps()?;
        let mut chain = Chain::root()?;
        chain.append(CString::new("etc")?, 0, false, None)?;
        let pin = open_at(
            chain.end().file.as_raw_fd(),
            c"passwd",
            libc::O_PATH | libc::O_NOFOLLOW,
        )?;
        let stamp = FileStamp::read(&pin)?.root_file()?;
        let passwd = reopen_regular(&pin, stamp, libc::O_RDONLY)?;
        let mut bytes = vec![0; stamp.bytes as usize];
        passwd.read_exact_at(&mut bytes, 0)?;
        let home = passwd_home(&bytes, user.uid)?;
        Ok(Self {
            user,
            chain,
            passwd,
            stamp,
            bytes,
            home,
        })
    }

    fn revalidate_metadata(&self) -> Result<()> {
        check_env(&self.home)?;
        self.revalidate_account_metadata()
    }

    fn revalidate_account_metadata(&self) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        self.chain.revalidate()?;
        if FileStamp::read(&self.passwd)? != self.stamp
            || FileStamp::at(&self.chain.end().file, c"passwd")? != Some(self.stamp)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn revalidate(&self) -> Result<()> {
        self.revalidate_metadata()?;
        self.revalidate_account()?;
        self.revalidate_metadata()
    }

    fn revalidate_account(&self) -> Result<()> {
        self.revalidate_account_with_lease(None)
    }

    fn revalidate_account_with_lease(&self, leased: Option<Identity>) -> Result<()> {
        self.revalidate_account_metadata()?;
        Proc::open_checked(leased, leased.is_some())?.full_maps()?;
        let mut bytes = vec![0; self.bytes.len()];
        self.passwd.read_exact_at(&mut bytes, 0)?;
        if bytes != self.bytes {
            return Err(CHANGED.into());
        }
        self.revalidate_account_metadata()
    }
}

fn state_chain(account: &Account) -> Result<Chain> {
    let mut chain = Chain::root()?;
    let raw = account.home.as_os_str().as_bytes();
    let names: Vec<_> = raw[1..].split(|b| *b == b'/').collect();
    for (i, name) in names.iter().enumerate() {
        if i + 1 == names.len() {
            // The final HOME is user-owned, unlike its administrator-owned
            // ancestors. Do not accept a user-mounted substitute for the
            // entire profile (for example a FUSE HOME containing a copied
            // publisher pin but no prior denial). Only root-owned ancestors
            // can introduce a mount boundary. Keep HOME on its parent's
            // pinned mount and all state descendants on that same mount.
            let parent_mount = chain.end().stamp.id.mount;
            chain
                .append(
                    component(name)?,
                    account.user.uid,
                    false,
                    Some(parent_mount),
                )
                .map_err(|e| {
                    format!(
                        "canonical HOME must remain on its administrator-owned parent's mount: {e}"
                    )
                })?;
        } else {
            chain.append(component(name)?, 0, false, None)?;
        }
    }
    let mount = Some(chain.end().stamp.id.mount);
    for (name, private) in [
        (b".local".as_slice(), false),
        (b"state".as_slice(), false),
        (b"bundle".as_slice(), true),
    ] {
        chain.append(component(name)?, account.user.uid, private, mount)?;
    }
    chain.revalidate()?;
    Ok(chain)
}

fn open_private_dir(parent: &DirPin, name: &CStr, uid: u32, io_open: bool) -> Result<DirPin> {
    let file = if io_open {
        open_at(
            parent.file.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?
    } else {
        directory(parent.file.as_raw_fd(), name)?
    };
    let stamp = DirStamp::read_launch(&file)?.require(uid, true, Some(parent.stamp.id.mount))?;
    if DirStamp::at(&parent.file, name)? != Some(stamp) {
        return Err(CHANGED.into());
    }
    Ok(DirPin { file, stamp })
}

fn mkdir_if_missing(parent: &File, name: &CStr) -> Result<()> {
    if DirStamp::at(parent, name)?.is_some() {
        return Ok(());
    }
    // SAFETY: the parent is a pinned private directory, the name a single
    // validated component; mkdirat never overwrites or follows a leaf link.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e.into());
        }
    }
    Ok(())
}

fn recheck_dir(parent: &File, name: &CStr, pin: &DirPin) -> Result<()> {
    if DirStamp::read_launch(&pin.file)? != pin.stamp
        || DirStamp::at(parent, name)? != Some(pin.stamp)
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

struct Publisher {
    dir: DirPin,
    key_name: CString,
    pin: File,
    stamp: FileStamp,
    key: [u8; 32],
}

impl Publisher {
    fn acquire(bundle: &DirPin, user: User, id: &str, key: &[u8; 32]) -> Result<Self> {
        let dir = open_private_dir(bundle, c"publishers", user.uid, true)?;
        let key_name = component(id.as_bytes())?;
        let pin = open_at(
            dir.file.as_raw_fd(),
            &key_name,
            libc::O_PATH | libc::O_NOFOLLOW,
        )?;
        let stamp = FileStamp::read(&pin)?.private(user.uid, dir.stamp.id.mount)?;
        if stamp.bytes != 32 {
            return Err("system preapproval requires the existing exact publisher pin".into());
        }
        let pin = reopen_regular(&pin, stamp, libc::O_RDONLY)?;
        let publisher = Self {
            dir,
            key_name,
            pin,
            stamp,
            key: *key,
        };
        publisher.revalidate_bytes(bundle)?;
        Ok(publisher)
    }

    fn revalidate_metadata(&self, bundle: &DirPin) -> Result<()> {
        recheck_dir(&bundle.file, c"publishers", &self.dir)?;
        if FileStamp::read(&self.pin)? != self.stamp
            || FileStamp::at(&self.dir.file, &self.key_name)? != Some(self.stamp)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn revalidate_bytes(&self, bundle: &DirPin) -> Result<()> {
        self.revalidate_metadata(bundle)?;
        let mut key = [0; 32];
        self.pin.read_exact_at(&mut key, 0)?;
        if key != self.key {
            return Err("system preapproval requires the existing exact publisher pin".into());
        }
        self.revalidate_metadata(bundle)
    }

    fn lock(&self, bundle: &DirPin, uid: u32, nonblocking: bool) -> Result<File> {
        self.lock_anchored(bundle, uid, nonblocking, None)
    }

    fn lock_anchored(
        &self,
        bundle: &DirPin,
        uid: u32,
        nonblocking: bool,
        leased: Option<Identity>,
    ) -> Result<File> {
        let fresh = if let Some(leased) = leased {
            // A runtime may already hold a POSIX lease on its digest inode.
            // Never open and subsequently close that same inode via a
            // replaced/bind-mounted publishers directory. Scope this extra
            // check to calls which actually hold the profile.
            let expected = self.dir.stamp;
            if DirStamp::at(&bundle.file, c"publishers")? != Some(expected)
                || expected.id.same_inode(leased)
            {
                return Err(CHANGED.into());
            }
            let file = open_at(
                bundle.file.as_raw_fd(),
                c"publishers",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )?;
            let id = match Identity::read(&file) {
                Ok(id) if !id.same_inode(leased) => id,
                _ => {
                    std::mem::forget(file);
                    return Err(CHANGED.into());
                }
            };
            if id != expected.id
                || DirStamp::read(&file)? != expected
                || DirStamp::at(&bundle.file, c"publishers")? != Some(expected)
            {
                return Err(CHANGED.into());
            }
            DirPin {
                file,
                stamp: expected,
            }
        } else {
            open_private_dir(bundle, c"publishers", uid, true)?
        };
        if fresh.stamp != self.dir.stamp {
            return Err(CHANGED.into());
        }
        if nonblocking {
            fresh
                .file
                .try_lock_shared()
                .map_err(|_| "publisher policy busy or unavailable")?;
        } else {
            fresh.file.lock_shared()?;
        }
        // Re-read only the existing 32 public bytes under the publisher guard.
        // Account/policy full bytes are checked outside this short lock.
        self.revalidate_bytes(bundle)?;
        recheck_dir(&bundle.file, c"publishers", &fresh)?;
        Ok(fresh.file)
    }
}

fn marker_stamp(profile: &File, uid: u32, mount: u64, name: &str) -> Result<Option<FileStamp>> {
    let name = component(name.as_bytes())?;
    let stamp = FileStamp::at(profile, &name)?;
    if let Some(stamp) = stamp {
        // The profile FD is pinned and checked non-FUSE; a leaf must be on
        // that exact kernel mount. A mounted replacement is not a marker.
        stamp.private(uid, mount)?;
        if stamp.bytes != 0 {
            return Err("invalid canonical permission marker".into());
        }
    }
    Ok(stamp)
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct RequiredMarkers(Option<FileStamp>, Option<FileStamp>, Option<FileStamp>);

impl RequiredMarkers {
    fn observe(profile: &File, uid: u32, mount: u64, key: &str) -> Result<Self> {
        let parsed = Permission::parse(key)?;
        if parsed.name() != key {
            return Err(UNSAFE.into());
        }
        Ok(Self(
            marker_stamp(profile, uid, mount, key)?,
            marker_stamp(profile, uid, mount, &format!("retry-{key}"))?,
            marker_stamp(profile, uid, mount, &format!("decided-{key}"))?,
        ))
    }

    fn decision(self) -> Result<ReviewedState> {
        let (grant, retry, decided) = (self.0.is_some(), self.1.is_some(), self.2.is_some());
        if retry && (!decided || grant) {
            return Err("contradictory canonical required decision".into());
        }
        // Grant-only is a valid older/interrupted explicit grant, never an
        // undecided state eligible for administrator preapproval.
        Ok(if grant {
            ReviewedState::Granted
        } else if retry {
            ReviewedState::RetryPending
        } else if decided {
            ReviewedState::Denied
        } else {
            ReviewedState::Undecided
        })
    }
}

pub(super) fn checked_lock_stamp(file: &File, uid: u32, mount: u64) -> Result<FileStamp> {
    let stamp = FileStamp::read(file)?.private(uid, mount)?;
    if stamp.mode & 0o7777 != 0o600 || stamp.bytes != 0 {
        return Err("invalid canonical permission lock".into());
    }
    Ok(stamp)
}

pub struct SystemProfile {
    account: Account,
    state: Chain,
    publisher: Publisher,
    digest_name: CString,
    profile: Arc<File>,
    profile_stamp: DirStamp,
    base: PathBuf,
    fd_path: PathBuf,
    proc: Proc,
    proc_fd: File,
    resources: Mutex<BTreeMap<String, DirPin>>,
}

impl SystemProfile {
    /// Only call for a verified, root-admitted signed launch with a nonempty
    /// preapproval rule. Confirm existing canonical trust before creating
    /// even the new exact digest directory. No trust / grant writes occur.
    pub fn acquire(app_id: &str, digest: &[u8; 32], publisher: &[u8; 32]) -> Result<Self> {
        bundle_core::validate_id(app_id)?;
        let account = Account::acquire()?;
        let state = state_chain(&account)?;
        let bundle = state.end();
        let publisher = Publisher::acquire(bundle, account.user, app_id, publisher)?;
        let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let digest_name = component(digest.as_bytes())?;
        let mut proc = Proc::open_checked(None, true)?;
        let proc_fd = proc.fd_dir()?;
        account.revalidate()?;
        state.revalidate()?;
        let guard = publisher.lock(bundle, account.user.uid, false)?;
        account.revalidate_metadata()?;
        state.revalidate()?;
        publisher.revalidate_bytes(bundle)?;
        mkdir_if_missing(&bundle.file, &digest_name)?;
        // This is the one and only profile directory FD. It is suitable for
        // the runtime's flock and process-owned POSIX record lease.
        let profile = open_private_dir(bundle, &digest_name, account.user.uid, true)?;
        let base = account.home.join(".local/state/bundle").join(digest);
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", profile.file.as_raw_fd()));
        for fd in [
            &proc._root,
            &proc._proc,
            &proc._self_link,
            &proc.process,
            &proc_fd,
        ] {
            if Identity::read(fd)?.same_inode(profile.stamp.id) {
                return Err(CHANGED.into());
            }
        }
        proc.leased = Some(profile.stamp.id);
        let result = Self {
            account,
            state,
            publisher,
            digest_name,
            profile: Arc::new(profile.file),
            profile_stamp: profile.stamp,
            base,
            fd_path,
            proc,
            proc_fd,
            resources: Mutex::new(BTreeMap::new()),
        };
        result.revalidate_metadata()?;
        drop(guard);
        // A newly created digest directory must survive before an explicit
        // user's later durable decision can depend on that directory entry.
        // The publisher guard is already released; do not hold it over fsync.
        result.sync_profile_parent()?;
        result.revalidate()?;
        Ok(result)
    }

    pub fn profile(&self) -> &Arc<File> {
        &self.profile
    }

    // Borrow the canonical, already held bundle authority. Never dup or
    // reopen either this root or the digest directory for document identity.
    pub(super) fn document_profile_parent(&self) -> &File {
        &self.state.end().file
    }

    pub(crate) fn base(&self) -> &Path {
        &self.base
    }

    pub(crate) fn fd_path(&self) -> &Path {
        &self.fd_path
    }

    pub(crate) fn publisher_matches(&self, id: &str, key: &[u8; 32]) -> bool {
        self.publisher.key_name.as_bytes() == id.as_bytes() && &self.publisher.key == key
    }

    pub(crate) fn revalidate_metadata(&self) -> Result<()> {
        self.account.revalidate_metadata()?;
        self.state.revalidate()?;
        let bundle = self.state.end();
        self.publisher.revalidate_metadata(bundle)?;
        if DirStamp::read(&self.profile)? != self.profile_stamp
            || DirStamp::at(&bundle.file, &self.digest_name)? != Some(self.profile_stamp)
        {
            return Err(CHANGED.into());
        }
        self.proc.verify_profile_link_pinned(
            &self.proc_fd,
            &self.profile,
            self.profile_stamp,
            &self.base,
        )?;
        for (name, pin) in self.resources.lock().map_err(|_| CHANGED)?.iter() {
            recheck_dir(&self.profile, &component(name.as_bytes())?, pin)?;
        }
        Ok(())
    }

    pub fn revalidate(&self) -> Result<()> {
        self.revalidate_metadata()?;
        self.account
            .revalidate_account_with_lease(Some(self.profile_stamp.id))?;
        self.publisher.revalidate_bytes(self.state.end())?;
        self.revalidate_metadata()
    }

    fn marker_stamp(&self, name: &str) -> Result<Option<FileStamp>> {
        marker_stamp(
            &self.profile,
            self.account.user.uid,
            self.profile_stamp.id.mount,
            name,
        )
    }

    pub(crate) fn marker(&self, name: &str) -> Result<bool> {
        let a = self.marker_stamp(name)?;
        if self.marker_stamp(name)? != a {
            return Err(CHANGED.into());
        }
        Ok(a.is_some())
    }

    /// Persist the digest directory entry in its actual authenticated parent.
    /// Never reopen the digest inode: it may already carry a POSIX lease.
    /// Only the distinct, pinned bundle parent is opened for directory I/O.
    pub(crate) fn sync_profile_parent(&self) -> Result<()> {
        self.revalidate_metadata()?;
        let bundle = self.state.end();
        if bundle.stamp.id == self.profile_stamp.id {
            return Err(UNSAFE.into());
        }
        let parent = open_at(
            bundle.file.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        if DirStamp::read(&parent)? != bundle.stamp {
            return Err(CHANGED.into());
        }
        parent.sync_all()?;
        if DirStamp::read(&parent)? != bundle.stamp {
            return Err(CHANGED.into());
        }
        self.revalidate_metadata()
    }

    pub(crate) fn required_state(&self, key: &str) -> Result<ReviewedState> {
        let observe = || {
            RequiredMarkers::observe(
                &self.profile,
                self.account.user.uid,
                self.profile_stamp.id.mount,
                key,
            )
        };
        let first = observe()?;
        if observe()? != first {
            return Err(CHANGED.into());
        }
        first.decision()
    }

    fn lock_name(name: &str) -> Result<CString> {
        if !matches!(
            name,
            "permission-choices.lock"
                | "permission-prompt.lock"
                | "documents.lock"
                | "document-folders.lock"
                | "document-folders-write.lock"
                | "documents-write.lock"
                | "documents-write-picker.lock"
        ) {
            return Err(UNSAFE.into());
        }
        component(name.as_bytes())
    }

    fn checked_lock_stamp(&self, file: &File) -> Result<FileStamp> {
        checked_lock_stamp(file, self.account.user.uid, self.profile_stamp.id.mount)
    }

    pub(crate) fn lock_file(&self, name: &str) -> Result<File> {
        let leaf = Self::lock_name(name)?;
        self.revalidate_metadata()?;
        let open_existing = || -> Result<File> {
            let pin = open_at(
                self.profile.as_raw_fd(),
                &leaf,
                libc::O_PATH | libc::O_NOFOLLOW,
            )?;
            let stamp = self.checked_lock_stamp(&pin)?;
            reopen_regular(&pin, stamp, libc::O_RDWR)
        };
        let file = match FileStamp::at(&self.profile, &leaf)? {
            Some(_) => open_existing()?,
            None => match open_at(
                self.profile.as_raw_fd(),
                &leaf,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            ) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => open_existing()?,
                Err(e) => return Err(e.into()),
            },
        };
        self.validate_lock(name, &file)?;
        Ok(file)
    }

    pub(crate) fn validate_lock(&self, name: &str, lock: &File) -> Result<()> {
        let leaf = Self::lock_name(name)?;
        let stamp = self.checked_lock_stamp(lock)?;
        if FileStamp::at(&self.profile, &leaf)? != Some(stamp) {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    pub(crate) fn try_publisher_guard(&self) -> Result<File> {
        self.revalidate_metadata()?;
        let guard = self.publisher.lock_anchored(
            self.state.end(),
            self.account.user.uid,
            true,
            Some(self.profile_stamp.id),
        )?;
        self.revalidate_metadata()?;
        Ok(guard)
    }

    pub(crate) fn publisher_guard(&self) -> Result<File> {
        self.revalidate_metadata()?;
        let guard = self.publisher.lock_anchored(
            self.state.end(),
            self.account.user.uid,
            false,
            Some(self.profile_stamp.id),
        )?;
        self.revalidate_metadata()?;
        Ok(guard)
    }

    pub(crate) fn directory(&self, name: &str) -> Result<PathBuf> {
        if !matches!(name, "data" | "cache" | "config") {
            return Err(UNSAFE.into());
        }
        self.revalidate_metadata()?;
        let leaf = component(name.as_bytes())?;
        mkdir_if_missing(&self.profile, &leaf)?;
        let file = directory(self.profile.as_raw_fd(), &leaf)?;
        let stamp = DirStamp::read(&file)?.require(
            self.account.user.uid,
            true,
            Some(self.profile_stamp.id.mount),
        )?;
        let pin = DirPin { file, stamp };
        recheck_dir(&self.profile, &leaf, &pin)?;
        {
            let mut resources = self.resources.lock().map_err(|_| CHANGED)?;
            if let Some(old) = resources.get(name) {
                if old.stamp != stamp {
                    return Err(CHANGED.into());
                }
            } else {
                resources.insert(name.to_owned(), pin);
            }
        }
        self.revalidate_metadata()?;
        // A child cannot resolve our procfd path after exec. Return the
        // verified literal mount source, retaining its pin through staging.
        Ok(self.base.join(name))
    }
}

// ---- Read-only diagnosis -------------------------------------------------
// Separate from SystemProfile::acquire: this cannot confer authority, create a
// directory or marker, initialize a lock, or be passed to a launcher. The CLI
// process owns no POSIX profile lease. Return only sanitized observations.

/// A point-in-time, read-only observation of the canonical profile used for
/// nonempty system preapproval. States are present only after a complete
/// coherent observation. They are saved decisions, NEVER effective overlays.
pub struct CanonicalInspection {
    pub account_status: &'static str,
    pub trust: &'static str,
    pub profile_status: &'static str,
    pub states: Option<ReviewedStates>,
    pub blockers: BTreeSet<&'static str>,
    pub unknowns: BTreeSet<&'static str>,
}

impl CanonicalInspection {
    fn new() -> Self {
        Self {
            account_status: "unknown",
            trust: "not_checked",
            profile_status: "not_checked",
            states: None,
            blockers: BTreeSet::new(),
            unknowns: BTreeSet::new(),
        }
    }

    fn account_unknown(mut self, code: &'static str) -> Self {
        self.account_status = "unknown";
        self.trust = "unknown";
        self.profile_status = "unknown";
        self.states = None;
        self.unknowns.insert(code);
        self
    }

    fn trust_unknown(mut self, code: &'static str) -> Self {
        self.trust = "unknown";
        self.profile_status = "unknown";
        self.states = None;
        self.unknowns.insert(code);
        self
    }

    fn record_trust(&mut self, trust: &'static str) {
        self.trust = trust;
        match trust {
            "missing" => {
                self.blockers.insert("canonical_publisher_missing");
            }
            "revoked" => {
                self.blockers.insert("canonical_publisher_revoked");
            }
            "untrusted" => {
                self.blockers.insert("canonical_publisher_untrusted");
            }
            _ => {}
        }
    }
}

type ObservationResult<T> = std::result::Result<T, &'static str>;
const OBS_CHANGED: &str = "canonical_observation_changed";
const ACCOUNT_UNVERIFIED: &str = "canonical_account_unverified";
const STATE_UNVERIFIED: &str = "canonical_state_unverified";
const PUBLISHER_UNVERIFIED: &str = "canonical_publisher_unverified";
const PROFILE_UNVERIFIED: &str = "canonical_profile_unverified";
const CHOICES_UNVERIFIED: &str = "canonical_choices_unverified";

/// Keeps the exact original pin (including an empty revoked pin) alive. Do
/// not construct Publisher/SystemProfile launch authority for diagnosis.
struct ObservedPin {
    file: File,
    stamp: FileStamp,
    bytes: Vec<u8>,
}

impl ObservedPin {
    fn read(dir: &DirPin, name: &CStr, uid: u32) -> ObservationResult<Option<Self>> {
        let stamp = FileStamp::at(&dir.file, name).map_err(|_| PUBLISHER_UNVERIFIED)?;
        let Some(stamp) = stamp else {
            return Ok(None);
        };
        let stamp = stamp
            .private(uid, dir.stamp.id.mount)
            .map_err(|_| PUBLISHER_UNVERIFIED)?;
        if !matches!(stamp.bytes, 0 | 32) {
            return Err(PUBLISHER_UNVERIFIED);
        }
        let pin = open_at(dir.file.as_raw_fd(), name, libc::O_PATH | libc::O_NOFOLLOW)
            .map_err(|_| PUBLISHER_UNVERIFIED)?;
        if FileStamp::read(&pin).map_err(|_| PUBLISHER_UNVERIFIED)? != stamp {
            return Err(OBS_CHANGED);
        }
        let file = reopen_regular(&pin, stamp, libc::O_RDONLY).map_err(|_| PUBLISHER_UNVERIFIED)?;
        let mut bytes = vec![0; stamp.bytes as usize];
        file.read_exact_at(&mut bytes, 0)
            .map_err(|_| PUBLISHER_UNVERIFIED)?;
        let observed = Self { file, stamp, bytes };
        Self::confirm(Some(&observed), dir, name)?;
        Ok(Some(observed))
    }

    fn confirm(observed: Option<&Self>, dir: &DirPin, name: &CStr) -> ObservationResult<()> {
        let current = FileStamp::at(&dir.file, name).map_err(|_| PUBLISHER_UNVERIFIED)?;
        if current != observed.map(|pin| pin.stamp) {
            return Err(OBS_CHANGED);
        }
        if let Some(pin) = observed {
            if FileStamp::read(&pin.file).map_err(|_| PUBLISHER_UNVERIFIED)? != pin.stamp {
                return Err(OBS_CHANGED);
            }
            // Bounded to zero or exactly 32 bytes. No passwd/policy bytes
            // are read while the existing publisher lock is held.
            let mut bytes = vec![0; pin.bytes.len()];
            pin.file
                .read_exact_at(&mut bytes, 0)
                .map_err(|_| PUBLISHER_UNVERIFIED)?;
            if bytes != pin.bytes
                || FileStamp::read(&pin.file).map_err(|_| PUBLISHER_UNVERIFIED)? != pin.stamp
                || FileStamp::at(&dir.file, name).map_err(|_| PUBLISHER_UNVERIFIED)?
                    != Some(pin.stamp)
            {
                return Err(OBS_CHANGED);
            }
        }
        Ok(())
    }

    fn trust(observed: Option<&Self>, signer: &[u8; 32]) -> &'static str {
        match observed.map(|pin| pin.bytes.as_slice()) {
            None => "missing",
            Some([]) => "revoked",
            Some(bytes) if bytes == signer => "trusted",
            Some(_) => "untrusted",
        }
    }
}

struct ObservedChoices {
    lock: File,
    stamp: FileStamp,
}

impl ObservedChoices {
    const NAME: &'static CStr = c"permission-choices.lock";

    fn read(profile: &DirPin, user: User) -> ObservationResult<Option<Self>> {
        let Some(stamp) =
            FileStamp::at(&profile.file, Self::NAME).map_err(|_| CHOICES_UNVERIFIED)?
        else {
            return Ok(None);
        };
        // O_PATH before data I/O. Never create a lock to take this snapshot.
        let pin = open_at(
            profile.file.as_raw_fd(),
            Self::NAME,
            libc::O_PATH | libc::O_NOFOLLOW,
        )
        .map_err(|_| CHOICES_UNVERIFIED)?;
        if checked_lock_stamp(&pin, user.uid, profile.stamp.id.mount)
            .map_err(|_| CHOICES_UNVERIFIED)?
            != stamp
        {
            return Err(OBS_CHANGED);
        }
        let lock = reopen_regular(&pin, stamp, libc::O_RDONLY).map_err(|_| CHOICES_UNVERIFIED)?;
        lock.try_lock_shared()
            .map_err(|_| "canonical_choices_busy")?;
        let observed = Self { lock, stamp };
        Self::confirm(Some(&observed), profile, user)?;
        Ok(Some(observed))
    }

    fn confirm(observed: Option<&Self>, profile: &DirPin, user: User) -> ObservationResult<()> {
        if FileStamp::at(&profile.file, Self::NAME).map_err(|_| CHOICES_UNVERIFIED)?
            != observed.map(|choice| choice.stamp)
        {
            return Err(OBS_CHANGED);
        }
        if let Some(choice) = observed
            && checked_lock_stamp(&choice.lock, user.uid, profile.stamp.id.mount)
                .map_err(|_| CHOICES_UNVERIFIED)?
                != choice.stamp
        {
            return Err(OBS_CHANGED);
        }
        Ok(())
    }
}

/// A strictly existing profile, or twice-confirmed absence beneath the
/// authenticated state parent. No second open of this directory is needed.
struct ObservedProfile {
    profile: Option<DirPin>,
    choices: Option<ObservedChoices>,
    markers: BTreeMap<String, RequiredMarkers>,
}

impl ObservedProfile {
    fn capture(
        profile: Option<&DirPin>,
        user: User,
        required: &[Permission],
    ) -> ObservationResult<BTreeMap<String, RequiredMarkers>> {
        required
            .iter()
            .map(|permission| {
                let key = permission.name();
                let markers = match profile {
                    Some(profile) => RequiredMarkers::observe(
                        &profile.file,
                        user.uid,
                        profile.stamp.id.mount,
                        key,
                    )
                    .map_err(|_| "canonical_marker_invalid")?,
                    // Prospective decisions only, after actual nonexistence has
                    // been confirmed. Never substitute absence for a failed read.
                    None => RequiredMarkers::default(),
                };
                markers
                    .decision()
                    .map_err(|_| "canonical_marker_contradiction")?;
                Ok((key.to_owned(), markers))
            })
            .collect()
    }

    fn read(
        bundle: &DirPin,
        name: &CStr,
        user: User,
        required: &[Permission],
    ) -> ObservationResult<Self> {
        let stamp = DirStamp::at(&bundle.file, name).map_err(|_| PROFILE_UNVERIFIED)?;
        let profile = match stamp {
            Some(expected) => {
                let pin = open_private_dir(bundle, name, user.uid, false)
                    .map_err(|_| PROFILE_UNVERIFIED)?;
                if pin.stamp != expected {
                    return Err(OBS_CHANGED);
                }
                Some(pin)
            }
            None => None,
        };
        let choices = profile
            .as_ref()
            .map(|profile| ObservedChoices::read(profile, user))
            .transpose()?
            .flatten();
        let markers = Self::capture(profile.as_ref(), user, required)?;
        let observed = Self {
            profile,
            choices,
            markers,
        };
        observed.confirm(bundle, name, user, required)?;
        Ok(observed)
    }

    fn confirm(
        &self,
        bundle: &DirPin,
        name: &CStr,
        user: User,
        required: &[Permission],
    ) -> ObservationResult<()> {
        let compare_names = || -> ObservationResult<()> {
            if DirStamp::at(&bundle.file, name).map_err(|_| PROFILE_UNVERIFIED)?
                != self.profile.as_ref().map(|p| p.stamp)
            {
                return Err(OBS_CHANGED);
            }
            if let Some(profile) = &self.profile {
                recheck_dir(&bundle.file, name, profile).map_err(|_| OBS_CHANGED)?;
                ObservedChoices::confirm(self.choices.as_ref(), profile, user)?;
            }
            Ok(())
        };
        compare_names()?;
        if Self::capture(self.profile.as_ref(), user, required)? != self.markers {
            return Err(OBS_CHANGED);
        }
        compare_names()
    }

    fn states(&self) -> ObservationResult<ReviewedStates> {
        self.markers
            .iter()
            .map(|(key, markers)| {
                Ok((
                    key.clone(),
                    markers
                        .decision()
                        .map_err(|_| "canonical_marker_contradiction")?,
                ))
            })
            .collect()
    }

    fn unlock(&self) -> ObservationResult<()> {
        if let Some(choice) = &self.choices {
            choice.lock.unlock().map_err(|_| CHOICES_UNVERIFIED)?;
        }
        Ok(())
    }
}

/// Observe exactly one already verified system build's canonical local
/// decisions. Call only from the CLI inspector (which has no snapshot lease),
/// never from the runtime after its lease is published. The caller supplies
/// the verified manifest's grouped required builtin declarations. No
/// profile/directory/lock/marker/trust creation, no portal or external helper.
pub fn inspect_system_profile(
    app_id: &str,
    digest: &[u8; 32],
    publisher: &[u8; 32],
    required: &[Permission],
) -> CanonicalInspection {
    let mut report = CanonicalInspection::new();
    let scopes: BTreeSet<_> = required.iter().map(|p| p.name()).collect();
    if bundle_core::validate_id(app_id).is_err()
        // X11, CUPS and PC/SC can have individually reviewed required decisions.
        // Observing these states does not add them to preapproval/batch.
        || required.iter().any(|p| !matches!(*p, Permission::X11 | Permission::Cups | Permission::Pcsc) && !batch_scope_allowed(p.name()))
        || scopes.len() != required.len()
    {
        return report.account_unknown("canonical_inspection_input_invalid");
    }

    // The account proof is the same trust chain as SystemProfile::acquire,
    // but without any writable profile/lock initialization.
    if User::read().is_err() {
        report.account_status = "blocked";
        report.blockers.insert("canonical_user_identity_required");
        return report;
    }
    let Ok(account) = Account::pin() else {
        return report.account_unknown(ACCOUNT_UNVERIFIED);
    };
    if account.revalidate_account().is_err() {
        return report.account_unknown(OBS_CHANGED);
    }
    if check_env(&account.home).is_err() {
        report.account_status = "blocked";
        report.blockers.insert("canonical_environment_mismatch");
        return report;
    }
    if account.revalidate_metadata().is_err() {
        return report.account_unknown(OBS_CHANGED);
    }
    let Ok(state) = state_chain(&account) else {
        return report.account_unknown(STATE_UNVERIFIED);
    };
    if account.revalidate_metadata().is_err() || state.revalidate().is_err() {
        return report.account_unknown(OBS_CHANGED);
    }
    report.account_status = "ok";
    let bundle = state.end();
    let Ok(key_name) = component(app_id.as_bytes()) else {
        return report.account_unknown("canonical_inspection_input_invalid");
    };
    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let Ok(digest_name) = component(digest_hex.as_bytes()) else {
        return report.account_unknown("canonical_inspection_input_invalid");
    };

    let expected = match DirStamp::at(&bundle.file, c"publishers") {
        Ok(expected) => expected,
        Err(_) => return report.trust_unknown(PUBLISHER_UNVERIFIED),
    };
    let Some(expected) = expected else {
        // No publisher directory; confirm absence with the full account and
        // parent chain recheck outside any locks. No reason to probe a
        // profile in this case (actual launch cannot obtain trust).
        if account.revalidate().is_err()
            || state.revalidate().is_err()
            || !matches!(DirStamp::at(&bundle.file, c"publishers"), Ok(None))
        {
            return report.account_unknown(OBS_CHANGED);
        }
        report.record_trust("missing");
        return report;
    };
    let Ok(dir) = open_private_dir(bundle, c"publishers", account.user.uid, true) else {
        return report.trust_unknown(PUBLISHER_UNVERIFIED);
    };
    if dir.stamp != expected {
        return report.trust_unknown(OBS_CHANGED);
    }

    // Publisher -> try choices. Never wait for a writer, never take a lock
    // on a directory/file that did not exist. Full /etc/passwd reads occur
    // only outside this section.
    if dir.file.try_lock_shared().is_err() {
        return report.trust_unknown("canonical_publisher_busy");
    }
    let check_metadata = || -> ObservationResult<()> {
        account.revalidate_metadata().map_err(|_| OBS_CHANGED)?;
        state.revalidate().map_err(|_| OBS_CHANGED)?;
        recheck_dir(&bundle.file, c"publishers", &dir).map_err(|_| OBS_CHANGED)
    };
    if check_metadata().is_err() {
        return report.account_unknown(OBS_CHANGED);
    }
    let pin = match ObservedPin::read(&dir, &key_name, account.user.uid) {
        Ok(pin) => pin,
        Err(code) => return report.trust_unknown(code),
    };
    // Even if the existing key is missing, revoked, or different, show the
    // same user's saved required decisions if the state can be proven.
    // Nothing in the result authorizes any use of the observed state.
    let mut profile = ObservedProfile::read(bundle, &digest_name, account.user, required);
    if check_metadata().is_err() {
        return report.account_unknown(OBS_CHANGED);
    }
    if let Err(code) = ObservedPin::confirm(pin.as_ref(), &dir, &key_name) {
        return report.trust_unknown(code);
    }
    if let Ok(observed) = &profile
        && let Err(code) = observed.confirm(bundle, &digest_name, account.user, required)
    {
        profile = Err(code);
    }
    // Release both guards before a final full account byte check.
    if let Ok(observed) = &profile
        && let Err(code) = observed.unlock()
    {
        profile = Err(code);
    }
    if dir.file.unlock().is_err() {
        return report.trust_unknown(PUBLISHER_UNVERIFIED);
    }
    if account.revalidate().is_err() || check_metadata().is_err() {
        return report.account_unknown(OBS_CHANGED);
    }
    if let Err(code) = ObservedPin::confirm(pin.as_ref(), &dir, &key_name) {
        return report.trust_unknown(code);
    }
    report.record_trust(ObservedPin::trust(pin.as_ref(), publisher));
    match profile {
        Ok(observed) => {
            let result = observed
                .confirm(bundle, &digest_name, account.user, required)
                .and_then(|()| observed.states());
            match result {
                Ok(states) => {
                    report.profile_status = if observed.profile.is_some() {
                        "existing"
                    } else {
                        "absent"
                    };
                    report.states = Some(states);
                }
                Err(code) => {
                    report.profile_status = "unknown";
                    report.unknowns.insert(code);
                }
            }
        }
        Err(code) => {
            report.profile_status = "unknown";
            report.unknowns.insert(code);
        }
    }
    // Don't report a coherent vector if trust or account identity became
    // unreadable during the final unlocked comparison. Observation remains
    // point-in-time, not a promise about any later actual launch.
    if check_metadata().is_err() {
        report.blockers.clear();
        return report.account_unknown(OBS_CHANGED);
    }
    if let Err(code) = ObservedPin::confirm(pin.as_ref(), &dir, &key_name) {
        report.blockers.clear();
        return report.trust_unknown(code);
    }
    report
}

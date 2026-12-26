//! Descriptor-only native service store authority. Never resolve a caller's
//! storage root, use a pathname cleanup, or execute package content.
// Authenticated native host/manager and distribution guard proofs.
mod guard_pin;
#[allow(dead_code)]
mod manager_host;
use bundle_core::Result;
pub(super) use guard_pin::GuardPin;
#[allow(unused_imports)]
pub(in crate::service) use manager_host::ServiceMainPin;
#[allow(unused_imports)]
pub(in crate::service::store) use manager_host::{
    ActualResources, CgroupPin, LifecycleCgroupRoot, LiveCgroup, QuiescentCgroup, StoppedCgroup,
};
pub(in crate::service) use manager_host::{AdministratorAnchor, HostProof};
#[allow(unused_imports)]
pub(in crate::service::store) use manager_host::{ExecutableObservation, PayloadPin};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::FileExt,
    },
};
pub(super) const CHANGED: &str = "service store authority changed; inspect before retrying";
const MASK: u32 = libc::STATX_TYPE
    | libc::STATX_MODE
    | libc::STATX_INO
    | libc::STATX_UID
    | libc::STATX_GID
    | libc::STATX_NLINK
    | libc::STATX_SIZE
    | libc::STATX_MTIME
    | libc::STATX_CTIME
    | libc::STATX_MNT_ID;
const BELOW: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
const SAME: u64 = BELOW | libc::RESOLVE_NO_XDEV;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) mount: u64,
    pub(super) dev: (u32, u32),
    pub(super) ino: u64,
    pub(super) kind: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stamp {
    pub(super) id: Identity,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) links: u32,
    pub(super) bytes: u64,
    pub(super) modified: (i64, u32),
    pub(super) changed: (i64, u32),
}
impl Stamp {
    fn read_at(parent: RawFd, name: &CStr, flags: i32) -> io::Result<Self> {
        let mut raw = MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: live descriptor, terminated name, initialized output buffer.
        if unsafe {
            libc::statx(
                parent,
                name.as_ptr(),
                flags | libc::AT_NO_AUTOMOUNT,
                MASK,
                raw.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let r = unsafe { raw.assume_init() };
        if r.stx_mask & MASK != MASK {
            return Err(io::Error::other(CHANGED));
        }
        Ok(Self {
            id: Identity {
                mount: r.stx_mnt_id,
                dev: (r.stx_dev_major, r.stx_dev_minor),
                ino: r.stx_ino,
                kind: u32::from(r.stx_mode) & libc::S_IFMT,
            },
            mode: u32::from(r.stx_mode) & 0o7777,
            uid: r.stx_uid,
            gid: r.stx_gid,
            links: r.stx_nlink,
            bytes: r.stx_size,
            modified: (r.stx_mtime.tv_sec, r.stx_mtime.tv_nsec),
            changed: (r.stx_ctime.tv_sec, r.stx_ctime.tv_nsec),
        })
    }
    pub(super) fn fd(file: &File) -> io::Result<Self> {
        Self::read_at(
            file.as_raw_fd(),
            c"",
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    }
    pub(super) fn at(parent: &File, name: &CStr) -> io::Result<Option<Self>> {
        match Self::read_at(parent.as_raw_fd(), name, libc::AT_SYMLINK_NOFOLLOW) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub(super) fn dir(
        self,
        owner: u32,
        group: Option<u32>,
        mode: Option<u32>,
        mount: Option<u64>,
    ) -> Result<Self> {
        if self.id.kind != libc::S_IFDIR
            || self.uid != owner
            || group.is_some_and(|g| self.gid != g)
            || self.mode & 0o7022 != 0
            || mode.is_some_and(|m| self.mode != m)
            || mount.is_some_and(|m| self.id.mount != m)
        {
            return Err("unsafe service directory ownership, mode, or mount".into());
        }
        Ok(self)
    }
    pub(super) fn regular(
        self,
        owner: u32,
        group: Option<u32>,
        mode: Option<u32>,
        mount: u64,
        max: u64,
    ) -> Result<Self> {
        if self.id.kind != libc::S_IFREG
            || self.uid != owner
            || group.is_some_and(|g| self.gid != g)
            || self.mode & 0o7022 != 0
            || mode.is_some_and(|m| self.mode != m)
            || self.id.mount != mount
            || self.links != 1
            || self.bytes > max
        {
            return Err("unsafe service file ownership, mode, links, length, or mount".into());
        }
        Ok(self)
    }
    pub(super) fn dir_authority(self, b: Self) -> bool {
        self.id.kind == libc::S_IFDIR
            && self.id == b.id
            && self.mode == b.mode
            && self.uid == b.uid
            && self.gid == b.gid
    }
    pub(super) fn check_named(self, parent: &File, name: &CStr, file: &File) -> Result<()> {
        if Self::fd(file)? != self
            || Self::at(parent, name)? != Some(self)
            || Self::fd(file)? != self
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn check_dir_named(self, parent: &File, name: &CStr, file: &File) -> Result<()> {
        if !self.dir_authority(Self::fd(file)?)
            || !Self::at(parent, name)?.is_some_and(|s| self.dir_authority(s))
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}
fn fs_magic(file: &File) -> io::Result<libc::c_long> {
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { raw.assume_init() }.f_type as _)
}
pub(super) fn native(file: &File) -> Result<()> {
    // Same conservative local Linux filesystem family as the reviewed tree
    // author and managed store. No FUSE, network/9p, autofs or pseudo FS.
    match fs_magic(file)? as u32 {
        0x0000ef53 | 0x58465342 | 0x9123683e | 0xf2f52010 | 0x2fc12fc1 | 0x794c7630
        | 0x01021994 | 0x858458f6 | 0xe0f5e1e2 | 0x73717368 | 0x3434 | 0x3153464a | 0x24051905
        | 0xca451a4e => Ok(()),
        _ => Err("service authority requires a supported native local filesystem".into()),
    }
}
fn persistent(file: &File) -> Result<()> {
    // These stores need real local persistent backing. Do not assume an
    // overlay upper layer is durable, or install onto a memory/read-only FS.
    match fs_magic(file)? as u32 {
        0x0000ef53 | 0x58465342 | 0x9123683e | 0xf2f52010 | 0x2fc12fc1 | 0x3434 | 0x3153464a
        | 0x24051905 | 0xca451a4e => Ok(()),
        _ => Err("service storage requires supported persistent local backing".into()),
    }
}
fn held_mount_flags(file: &File) -> Result<libc::c_ulong> {
    let mut raw = MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { raw.assume_init() }.f_flag)
}
fn safe_mount_flags(file: &File, require_exec: bool) -> Result<u64> {
    // Query the flags of the actual held native mount, not an fstab path
    // string. Every child in the service store stays on this same mount.
    let flags = held_mount_flags(file)?;
    // Linux statvfs ST_NODEV is bit 4. Do not infer from a filesystem type.
    const NODEV: libc::c_ulong = 4;
    if flags & NODEV == 0 || flags & libc::ST_NOSUID == 0 {
        return Err(
            "service storage backing mounts must be nodev,nosuid; provision them explicitly".into(),
        );
    }
    if flags & libc::ST_RDONLY != 0 || (require_exec && flags & libc::ST_NOEXEC != 0) {
        return Err(
            "service backing must be writable and code backing must allow execution".into(),
        );
    }
    Ok(flags as u64)
}
pub(super) fn name(value: &str) -> Result<CString> {
    if value.is_empty() || value.len() > 255 || value == "." || value == ".." || value.contains('/')
    {
        return Err("invalid service leaf name".into());
    }
    Ok(CString::new(value)?)
}
fn openat2(
    parent: &File,
    leaf: &CStr,
    flags: i32,
    mode: u32,
    same_mount: bool,
) -> io::Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.mode = u64::from(mode);
    how.resolve = if same_mount { SAME } else { BELOW };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            leaf.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}
fn openat_follow(parent: &File, leaf: &CStr, flags: i32) -> io::Result<File> {
    // Only authenticated proc magic links.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn slash() -> Result<File> {
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let pin = unsafe { File::from_raw_fd(fd) };
    native(&pin)?;
    let mark = Stamp::fd(&pin)?.dir(0, None, None, None)?;
    let dir = openat2(&pin, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0, true)?;
    native(&dir)?;
    if !mark.dir_authority(Stamp::fd(&dir)?)
        || !mark.dir_authority(Stamp::read_at(
            libc::AT_FDCWD,
            c"/",
            libc::AT_SYMLINK_NOFOLLOW,
        )?)
    {
        return Err(CHANGED.into());
    }
    Ok(dir)
}
pub(super) fn pin(parent: &File, leaf: &CStr, same_mount: bool) -> Result<(File, Stamp)> {
    let file = openat2(parent, leaf, libc::O_PATH, 0, same_mount)?;
    native(&file)?;
    let stamp = Stamp::fd(&file)?;
    stamp.check_named(parent, leaf, &file)?;
    Ok((file, stamp))
}
pub(super) fn child_dir(
    parent: &File,
    leaf: &CStr,
    owner: u32,
    group: Option<u32>,
    mode: Option<u32>,
    same_mount: bool,
) -> Result<(File, Stamp)> {
    let (pinned, mark) = pin(parent, leaf, same_mount)?;
    mark.dir(
        owner,
        group,
        mode,
        same_mount.then_some(Stamp::fd(parent)?.id.mount),
    )?;
    let readable = openat2(&pinned, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0, true)?;
    native(&readable)?;
    mark.check_dir_named(parent, leaf, &readable)?;
    if !mark.dir_authority(Stamp::fd(&pinned)?) {
        return Err(CHANGED.into());
    }
    Ok((readable, mark))
}
/// Account-owned data directories are mutable by the service itself. For
/// unrelated records, prove only the protected parent/name, actual native
/// same-mount directory, inode identity and dedicated numeric owner/group.
/// Do not data-open the directory, observe ACLs, or require stable mtime/mode.
pub(super) fn data_identity(
    parent: &File,
    leaf: &CStr,
    uid: u32,
    gid: u32,
) -> Result<(File, Stamp)> {
    let file = openat2(parent, leaf, libc::O_PATH | libc::O_DIRECTORY, 0, true)?;
    let stamp = Stamp::fd(&file)?;
    if stamp.id.kind != libc::S_IFDIR
        || stamp.id.mount != Stamp::fd(parent)?.id.mount
        || stamp.uid != uid
        || stamp.gid != gid
    {
        return Err("service data directory identity/owner differs from its record".into());
    }
    check_data_identity(parent, leaf, &file, stamp)?;
    Ok((file, stamp))
}
pub(super) fn check_data_identity(
    parent: &File,
    leaf: &CStr,
    file: &File,
    stamp: Stamp,
) -> Result<()> {
    native(file)?;
    let same = |s: Stamp| s.id == stamp.id && s.uid == stamp.uid && s.gid == stamp.gid;
    if stamp.id.kind != libc::S_IFDIR
        || stamp.id.mount != Stamp::fd(parent)?.id.mount
        || !same(Stamp::fd(file)?)
        || !Stamp::at(parent, leaf)?.is_some_and(same)
    {
        return Err(CHANGED.into());
    }
    Ok(())
}
/// Allow administrator's distinct /var and /etc mounts on the fixed route,
/// not any foreign nested mount inside a store.
pub(super) struct Route {
    dirs: Vec<(File, Stamp)>,
    leaves: Vec<CString>,
    private: bool,
    require_exec: bool,
    mount_flags: Option<u64>,
}
impl Route {
    pub(super) fn fixed_from_admin(
        admin: &Admin,
        parts: &[&str],
        require_exec: bool,
    ) -> Result<Self> {
        // Borrow+clone only the original authenticated slash descriptor,
        // never the selected Store var-root flock OFD.
        let root = admin.store_root_anchor()?.try_clone()?;
        Self::open_from(root, parts, true, require_exec)
    }
    pub(super) fn account_etc() -> Result<Self> {
        Self::open(&["etc"], false, false)
    }
    fn open(parts: &[&str], private: bool, require_exec: bool) -> Result<Self> {
        Self::open_from(slash()?, parts, private, require_exec)
    }
    fn open_from(root: File, parts: &[&str], private: bool, require_exec: bool) -> Result<Self> {
        native(&root)?;
        let mark = Stamp::fd(&root)?.dir(0, None, None, None)?;
        let mut s = Self {
            dirs: vec![(root, mark)],
            leaves: vec![],
            private,
            require_exec,
            mount_flags: None,
        };
        for part in parts {
            let leaf = name(part)?;
            let (dir, stamp) = child_dir(s.end(), &leaf, 0, None, None, false)?;
            s.leaves.push(leaf);
            s.dirs.push((dir, stamp));
        }
        if private {
            persistent(s.end())?;
            Stamp::fd(s.end())?.dir(0, Some(0), Some(0o700), None)?;
            s.mount_flags = Some(safe_mount_flags(s.end(), require_exec)?);
        }
        s.current()?;
        Ok(s)
    }
    pub(super) fn end(&self) -> &File {
        &self.dirs.last().expect("root route").0
    }
    pub(super) fn current(&self) -> Result<()> {
        let root = &self.dirs[0];
        if !root.1.dir_authority(Stamp::fd(&root.0)?)
            || !root.1.dir_authority(Stamp::read_at(
                libc::AT_FDCWD,
                c"/",
                libc::AT_SYMLINK_NOFOLLOW,
            )?)
        {
            return Err(CHANGED.into());
        }
        native(&root.0)?;
        for (leaf, pair) in self.leaves.iter().zip(self.dirs.windows(2)) {
            native(&pair[1].0)?;
            pair[1].1.check_dir_named(&pair[0].0, leaf, &pair[1].0)?;
        }
        if self.private {
            persistent(self.end())?;
            if self.mount_flags != Some(safe_mount_flags(self.end(), self.require_exec)?) {
                return Err(CHANGED.into());
            }
            no_acl(self.end(), true)?;
        }
        Ok(())
    }
    // Explicit install only: make the pre-provisioned ancestry durable too.
    pub(super) fn sync_ancestors(&self) -> Result<()> {
        self.current()?;
        for (dir, mark) in self.dirs.iter().rev() {
            if !mark.dir_authority(Stamp::fd(dir)?) {
                return Err(CHANGED.into());
            }
            dir.sync_all()?;
            self.current()?;
        }
        Ok(())
    }
    pub(super) fn mount_flags(&self) -> Result<u64> {
        self.mount_flags
            .ok_or_else(|| "service root mount flags not captured".into())
    }
    pub(super) fn stamps(&self) -> impl Iterator<Item = Stamp> + '_ {
        self.dirs.iter().map(|(_, s)| *s)
    }
}
/// Fixed protected native `/etc/systemd/system` route. A unit is trusted
/// configuration, not service payload/state: its actual persistent backing
/// must be writable, but does not inherit S2 nodev/nosuid/exec requirements.
/// This proof is read-only and exposes no publication operation.
pub(super) struct UnitDirectory {
    route: Route,
    root_identity: Identity,
    flags: u64,
    writable: bool,
}
impl UnitDirectory {
    pub(super) fn open(admin: &Admin) -> Result<Self> {
        Self::open_mode(admin, true)
    }
    fn open_mode(admin: &Admin, writable: bool) -> Result<Self> {
        // Walk from the exact original authenticated Administrator root FD,
        // never from an independently reacquired slash or caller path. The
        // clone is not the Store's separately locked var-root descriptor.
        let root = admin.root_anchor()?.try_clone()?;
        let root_identity = admin.root_id;
        let route = Route::open_from(root, &["etc", "systemd", "system"], false, false)?;
        let flags = Self::qualified_flags(route.end(), writable)?;
        let s = Self {
            route,
            root_identity,
            flags,
            writable,
        };
        s.current(admin)?;
        Ok(s)
    }
    fn qualified_flags(dir: &File, writable: bool) -> Result<u64> {
        persistent(dir)?;
        let flags = held_mount_flags(dir)?;
        if writable && flags & libc::ST_RDONLY != 0 {
            return Err("service unit directory requires writable persistent local backing".into());
        }
        Ok(flags as u64)
    }
    pub(super) fn current(&self, admin: &Admin) -> Result<()> {
        let same_root = || -> Result<()> {
            admin.anchors()?;
            if admin.root_id != self.root_identity
                || self.route.dirs[0].1.id != self.root_identity
                || Stamp::fd(&self.route.dirs[0].0)?.id != self.root_identity
            {
                return Err(CHANGED.into());
            }
            Ok(())
        };
        same_root()?;
        self.route.current()?;
        if Self::qualified_flags(self.route.end(), self.writable)? != self.flags {
            return Err(CHANGED.into());
        }
        for (dir, stamp) in &self.route.dirs {
            let now = Stamp::fd(dir)?.dir(0, Some(0), None, None)?;
            if !stamp.dir_authority(now) {
                return Err(CHANGED.into());
            }
            no_acl(dir, true)?;
        }
        self.route.current()?;
        if Self::qualified_flags(self.route.end(), self.writable)? != self.flags {
            return Err(CHANGED.into());
        }
        same_root()
    }
    pub(super) fn sync_ancestors(&self, admin: &Admin) -> Result<()> {
        if !self.writable {
            return Err("historical service unit parent is read-only authority".into());
        }
        self.current(admin)?;
        self.route.sync_ancestors()?;
        self.current(admin)
    }
    pub(super) fn end(&self) -> &File {
        self.route.end()
    }
    pub(super) fn flags(&self) -> u64 {
        self.flags
    }
    pub(super) fn stamps(&self) -> impl Iterator<Item = Stamp> + '_ {
        self.route.stamps()
    }
}

/// Historical read-only parent proof may qualify a protected native unit
/// directory even if its backing mount is RO. Only the exact boot link
/// transition can sync its RW original route; no file publication method.
/// The exact C3 writer's UnitDirectory::open remains RW-only.
#[allow(dead_code)]
pub(super) struct HistoricalUnitDirectory(UnitDirectory);
#[allow(dead_code)]
impl HistoricalUnitDirectory {
    pub(super) fn open(admin: &Admin) -> Result<Self> {
        Ok(Self(UnitDirectory::open_mode(admin, false)?))
    }
    pub(super) fn current(&self, admin: &Admin) -> Result<()> {
        self.0.current(admin)
    }
    /// Boot link publication/removal syncs this exact retained native
    /// route, never a reopened writable unit directory. Historical reads
    /// still permit RO backing; this narrowly requires actual RW flags.
    pub(super) fn sync_boot_ancestors(&self, admin: &Admin) -> Result<()> {
        self.current(admin)?;
        if self.flags() & libc::ST_RDONLY as u64 != 0 {
            return Err("service boot link requires writable native backing".into());
        }
        self.0.route.sync_ancestors()?;
        self.current(admin)
    }
    /// Definition removal syncs only this original held protected native
    /// historical route after the concrete exact unlink. No writable
    /// route is reacquired and no other file publication is admitted.
    pub(super) fn sync_deactivation_ancestors(&self, admin: &Admin) -> Result<()> {
        self.current(admin)?;
        if self.flags() & libc::ST_RDONLY as u64 != 0 {
            return Err("service deactivation requires writable native unit backing".into());
        }
        self.0.route.sync_ancestors()?;
        self.current(admin)
    }
    pub(super) fn end(&self) -> &File {
        self.0.end()
    }
    pub(super) fn flags(&self) -> u64 {
        self.0.flags()
    }
    pub(super) fn stamps(&self) -> impl Iterator<Item = Stamp> + '_ {
        self.0.stamps()
    }
}

fn proc_kind(file: &File, mount: Option<u64>, kind: u32) -> Result<Stamp> {
    let s = Stamp::fd(file)?;
    if fs_magic(file)? != libc::PROC_SUPER_MAGIC as libc::c_long
        || s.id.kind != kind
        || mount.is_some_and(|m| s.id.mount != m)
    {
        return Err("cannot authenticate service process procfs authority".into());
    }
    Ok(s)
}
fn link(pin: &File) -> Result<Vec<u8>> {
    let mut b = [0u8; 64];
    let n = unsafe {
        libc::readlinkat(
            pin.as_raw_fd(),
            c"".as_ptr(),
            b.as_mut_ptr().cast(),
            b.len(),
        )
    };
    if n <= 0 || n as usize == b.len() {
        return Err(CHANGED.into());
    }
    Ok(b[..n as usize].to_vec())
}
/// Authenticate root credentials and the actual procfs magic links used to
/// reopen a classified regular O_PATH descriptor. No source path is reopened.
pub(super) struct Admin {
    root: File,
    root_id: Identity,
    proc: File,
    proc_id: Identity,
    self_link: File,
    self_id: Identity,
    pid: CString,
    process: File,
    process_id: Identity,
    fds: File,
    fds_id: Identity,
}
impl Admin {
    pub(super) fn current_root() -> Result<Self> {
        credentials()?;
        let root = slash()?;
        let root_id = Stamp::fd(&root)?.id;
        native(&root)?;
        let proc = openat2(&root, c"proc", libc::O_PATH | libc::O_DIRECTORY, 0, false)?;
        let proc_id = proc_kind(&proc, None, libc::S_IFDIR)?.id;
        let self_link = openat2(&proc, c"self", libc::O_PATH, 0, true)?;
        let self_id = proc_kind(&self_link, Some(proc_id.mount), libc::S_IFLNK)?.id;
        let value = link(&self_link)?;
        if value.is_empty()
            || value.len() > 10
            || value.first() == Some(&b'0')
            || !value.iter().all(u8::is_ascii_digit)
        {
            return Err(CHANGED.into());
        }
        let pid = CString::new(value)?;
        let process = openat2(&proc, &pid, libc::O_PATH | libc::O_DIRECTORY, 0, true)?;
        let process_id = proc_kind(&process, Some(proc_id.mount), libc::S_IFDIR)?.id;
        let followed = openat_follow(&proc, c"self", libc::O_PATH | libc::O_DIRECTORY)?;
        if proc_kind(&followed, Some(proc_id.mount), libc::S_IFDIR)?.id != process_id {
            return Err(CHANGED.into());
        }
        let fds = openat2(&process, c"fd", libc::O_PATH | libc::O_DIRECTORY, 0, true)?;
        let fds_id = proc_kind(&fds, Some(proc_id.mount), libc::S_IFDIR)?.id;
        let a = Self {
            root,
            root_id,
            proc,
            proc_id,
            self_link,
            self_id,
            pid,
            process,
            process_id,
            fds,
            fds_id,
        };
        a.check()?;
        Ok(a)
    }
    fn anchors(&self) -> Result<()> {
        let at = |dir: &File, leaf: &CStr, id: Identity| -> Result<()> {
            if Stamp::at(dir, leaf)?.is_none_or(|s| s.id != id) {
                return Err(CHANGED.into());
            }
            Ok(())
        };
        if Stamp::fd(&self.root)?.id != self.root_id
            || Stamp::read_at(libc::AT_FDCWD, c"/", libc::AT_SYMLINK_NOFOLLOW)?.id != self.root_id
            || proc_kind(&self.proc, None, libc::S_IFDIR)?.id != self.proc_id
            || proc_kind(&self.self_link, Some(self.proc_id.mount), libc::S_IFLNK)?.id
                != self.self_id
            || proc_kind(&self.process, Some(self.proc_id.mount), libc::S_IFDIR)?.id
                != self.process_id
            || proc_kind(&self.fds, Some(self.proc_id.mount), libc::S_IFDIR)?.id != self.fds_id
            || link(&self.self_link)? != self.pid.as_bytes()
        {
            return Err(CHANGED.into());
        }
        at(&self.root, c"proc", self.proc_id)?;
        at(&self.proc, c"self", self.self_id)?;
        at(&self.proc, &self.pid, self.process_id)?;
        at(&self.process, c"fd", self.fds_id)?;
        if Stamp::read_at(self.proc.as_raw_fd(), c"self", 0)?.id != self.process_id {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn check(&self) -> Result<()> {
        credentials()?;
        self.anchors()?;
        for leaf in [c"uid_map", c"gid_map"] {
            let f = openat2(&self.process, leaf, libc::O_RDONLY, 0, true)?;
            let mark = proc_kind(&f, Some(self.proc_id.mount), libc::S_IFREG)?;
            let mut b = Vec::new();
            (&f).take(256).read_to_end(&mut b)?;
            if Stamp::at(&self.process, leaf)?.is_none_or(|s| s.id != mark.id)
                || std::str::from_utf8(&b)?
                    .split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    != ["0", "0", "4294967295"]
            {
                return Err("service administration requires full initial UID/GID mappings".into());
            }
        }
        self.anchors()?;
        credentials()
    }
    /// Borrow the exact original authenticated host root for a passive
    /// qualified load-path walk. No replacement path or new root open.
    pub(super) fn root_anchor(&self) -> Result<&File> {
        self.route_anchor(Some(0))
    }
    /// S2's original fixed Store routes require a root-owned protected
    /// native slash, but not a particular group on slash. Borrow exactly
    /// the original authenticated Admin FD without broadening the stricter
    /// C3/manager/UnitPath root:root anchor above.
    pub(super) fn store_root_anchor(&self) -> Result<&File> {
        self.route_anchor(None)
    }
    fn route_anchor(&self, group: Option<u32>) -> Result<&File> {
        self.check()?;
        Stamp::fd(&self.root)?.dir(0, group, None, None)?;
        native(&self.root)?;
        Ok(&self.root)
    }
    /// Count the genuine held /proc/<self>/fd directory, and additionally
    /// check actual free slots below a bounded RLIMIT_NOFILE window. The
    /// enumeration's own FD counts conservatively; no limits are raised.
    pub(super) fn fd_headroom(&self, needed: usize) -> Result<()> {
        self.anchors()?;
        let max = fd_window()?;
        if u64::try_from(needed)? > max {
            return Err("insufficient service store descriptor budget".into());
        }
        let dir = openat2(&self.fds, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0, true)?;
        if proc_kind(&dir, Some(self.proc_id.mount), libc::S_IFDIR)?.id != self.fds_id {
            return Err(CHANGED.into());
        }
        let mut occupied = 0u64;
        for entry in names(&dir, 4096)? {
            if entry.len() > 10
                || (entry.len() > 1 && entry.starts_with('0'))
                || !entry.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("invalid proc descriptor inventory".into());
            }
            let fd: u64 = entry.parse()?;
            if fd < max {
                occupied = occupied.checked_add(1).ok_or(CHANGED)?;
            }
        }
        self.anchors()?;
        if max
            .checked_sub(occupied)
            .is_none_or(|n| n < u64::try_from(needed).unwrap_or(u64::MAX))
        {
            return Err("insufficient service store descriptor budget".into());
        }
        drop(dir);
        low_fd_headroom(needed)
    }
    pub(super) fn reopen_regular(&self, pin: &File, mark: Stamp) -> Result<File> {
        self.anchors()?;
        if mark.id.kind != libc::S_IFREG || Stamp::fd(pin)? != mark {
            return Err(CHANGED.into());
        }
        let number = name(&pin.as_raw_fd().to_string())?;
        let magic = openat2(&self.fds, &number, libc::O_PATH, 0, true)?;
        let id = proc_kind(&magic, Some(self.proc_id.mount), libc::S_IFLNK)?.id;
        if Stamp::read_at(self.fds.as_raw_fd(), &number, 0)? != mark {
            return Err(CHANGED.into());
        }
        let file = openat_follow(&self.fds, &number, libc::O_RDONLY | libc::O_NONBLOCK)?;
        native(&file)?;
        if Stamp::fd(&file)? != mark
            || Stamp::fd(pin)? != mark
            || Stamp::at(&self.fds, &number)?.is_none_or(|s| s.id != id)
            || Stamp::read_at(self.fds.as_raw_fd(), &number, 0)? != mark
        {
            return Err(CHANGED.into());
        }
        self.anchors()?;
        Ok(file)
    }
}
fn credentials() -> Result<()> {
    let (mut u, mut e, mut s) = (0, 0, 0);
    let (mut g, mut eg, mut sg) = (0, 0, 0);
    if unsafe { libc::getresuid(&mut u, &mut e, &mut s) } != 0
        || unsafe { libc::getresgid(&mut g, &mut eg, &mut sg) } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if [u, e, s, g, eg, sg] != [0; 6] {
        return Err("service administration requires unchanged root UID/GID".into());
    }
    Ok(())
}
fn absent_xattr(file: &File, key: &CStr) -> Result<()> {
    let n = unsafe { libc::fgetxattr(file.as_raw_fd(), key.as_ptr(), std::ptr::null_mut(), 0) };
    if n >= 0 {
        return Err("ACLs or file capabilities are forbidden in service authority".into());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(libc::ENODATA) {
        return Err(e.into());
    }
    Ok(())
}
pub(super) fn no_acl(file: &File, directory: bool) -> Result<()> {
    absent_xattr(file, c"system.posix_acl_access")?;
    if directory {
        absent_xattr(file, c"system.posix_acl_default")?;
    } else {
        absent_xattr(file, c"security.capability")?;
    }
    Ok(())
}
pub(super) fn held_regular(
    admin: &Admin,
    parent: &File,
    leaf: &CStr,
    owner: u32,
    group: Option<u32>,
    mode: Option<u32>,
    max: u64,
) -> Result<(File, Stamp)> {
    let (p, s) = pin(parent, leaf, true)?;
    s.regular(owner, group, mode, Stamp::fd(parent)?.id.mount, max)?;
    let file = admin.reopen_regular(&p, s)?;
    s.check_named(parent, leaf, &file)?;
    no_acl(&file, false)?;
    s.check_named(parent, leaf, &file)?;
    Ok((file, s))
}
pub(super) fn read_exact_bytes(file: &File, stamp: Stamp) -> Result<Vec<u8>> {
    let mut b = vec![0; usize::try_from(stamp.bytes)?];
    file.read_exact_at(&mut b, 0)?;
    let mut tail = [0u8; 1];
    if file.read_at(&mut tail, stamp.bytes)? != 0 || Stamp::fd(file)? != stamp {
        return Err(CHANGED.into());
    }
    Ok(b)
}
pub(super) fn digest_file(file: &File, size: u64) -> Result<[u8; 32]> {
    let mut pos = 0u64;
    let mut h = Sha256::new();
    let mut b = [0u8; 64 * 1024];
    while pos < size {
        let n = usize::try_from((size - pos).min(b.len() as u64))?;
        file.read_exact_at(&mut b[..n], pos)?;
        h.update(&b[..n]);
        pos = pos.checked_add(n as u64).ok_or(CHANGED)?;
    }
    let mut tail = [0u8; 1];
    if file.read_at(&mut tail, size)? != 0 {
        return Err(CHANGED.into());
    }
    Ok(h.finalize().into())
}
pub(super) fn ensure_absent(parent: &File, leaf: &CStr) -> Result<()> {
    if Stamp::at(parent, leaf)?.is_some() {
        return Err("service destination already exists; unknown objects are not adopted".into());
    }
    Ok(())
}
pub(super) fn create_file(parent: &File, leaf: &CStr) -> Result<(File, Stamp)> {
    let f = openat2(
        parent,
        leaf,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
        0o600,
        true,
    )?;
    native(&f)?;
    let s = Stamp::fd(&f)?;
    s.regular(0, Some(0), None, Stamp::fd(parent)?.id.mount, 0)?;
    if s.mode & !0o600 != 0 {
        return Err(CHANGED.into());
    }
    s.check_named(parent, leaf, &f)?;
    no_acl(&f, false)?;
    Ok((f, s))
}
pub(super) fn create_dir(parent: &File, leaf: &CStr) -> Result<(File, Stamp)> {
    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let (f, s) = child_dir(parent, leaf, 0, Some(0), None, true)?;
    if s.mode & !0o700 != 0 {
        return Err(CHANGED.into());
    }
    no_acl(&f, true)?;
    Ok((f, s))
}
pub(super) fn set_mode(file: &File, mark: Stamp, mode: u32) -> Result<Stamp> {
    if Stamp::fd(file)? != mark {
        return Err(CHANGED.into());
    }
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let after = Stamp::fd(file)?;
    if after.mode != mode
        || (Stamp {
            mode,
            changed: after.changed,
            ..mark
        }) != after
    {
        return Err(CHANGED.into());
    }
    no_acl(file, mark.id.kind == libc::S_IFDIR)?;
    Ok(after)
}
pub(super) fn set_owner(file: &File, mark: Stamp, uid: u32, gid: u32) -> Result<Stamp> {
    if mark.uid != 0 || mark.gid != 0 || Stamp::fd(file)? != mark {
        return Err(CHANGED.into());
    }
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let after = Stamp::fd(file)?;
    if after.uid != uid
        || after.gid != gid
        || (Stamp {
            uid,
            gid,
            changed: after.changed,
            ..mark
        }) != after
    {
        return Err(CHANGED.into());
    }
    Ok(after)
}
pub(super) fn random_stage() -> Result<CString> {
    let mut b = [0u8; 16];
    let mut pos = 0;
    while pos < b.len() {
        let n = unsafe { libc::getrandom(b[pos..].as_mut_ptr().cast(), b.len() - pos, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if n == 0 {
            return Err(CHANGED.into());
        }
        pos += n as usize;
    }
    name(&format!(".stage-{:032x}", u128::from_be_bytes(b)))
}
pub(super) fn rename_noreplace(parent: &File, stage: &CStr, dest: &CStr) -> Result<()> {
    // Caller marks attempt before this one namespace publication.
    let n = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            parent.as_raw_fd(),
            stage.as_ptr(),
            parent.as_raw_fd(),
            dest.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if n != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
/// Metadata-only bounded enumeration. No recursion into account-owned data.
pub(super) fn names(dir: &File, max: usize) -> Result<BTreeSet<String>> {
    let before = Stamp::fd(dir)?;
    if before.id.kind != libc::S_IFDIR {
        return Err(CHANGED.into());
    }
    let mut f = dir;
    f.seek(SeekFrom::Start(0))?;
    let mut b = [0u8; 8192];
    let mut read = 0usize;
    let mut set = BTreeSet::new();
    let (mut dot, mut dotdot) = (false, false);
    loop {
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                b.as_mut_ptr(),
                b.len(),
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if n == 0 {
            break;
        }
        let n = usize::try_from(n)?;
        read = read.checked_add(n).ok_or(CHANGED)?;
        if n > b.len() || read > 512 * 1024 {
            return Err("service directory inventory exceeds bounds".into());
        }
        let mut pos = 0usize;
        while pos < n {
            let len_at = pos.checked_add(16).ok_or(CHANGED)?;
            let end_at = len_at.checked_add(2).ok_or(CHANGED)?;
            let len = usize::from(u16::from_ne_bytes(
                b.get(len_at..end_at).ok_or(CHANGED)?.try_into()?,
            ));
            let end = pos.checked_add(len).ok_or(CHANGED)?;
            let start = pos.checked_add(19).ok_or(CHANGED)?;
            if len < 20 || end > n || start >= end {
                return Err(CHANGED.into());
            }
            let raw = &b[start..end];
            let nul = raw.iter().position(|b| *b == 0).ok_or(CHANGED)?;
            let raw = &raw[..nul];
            pos = end;
            match raw {
                b"." if !dot => dot = true,
                b".." if !dotdot => dotdot = true,
                b"." | b".." => return Err(CHANGED.into()),
                _ => {
                    let value = std::str::from_utf8(raw)?;
                    name(value)?;
                    if !set.insert(value.to_owned()) || set.len() > max {
                        return Err("service directory inventory exceeds bounds or changed".into());
                    }
                }
            }
        }
    }
    if !dot || !dotdot || Stamp::fd(dir)? != before {
        return Err(CHANGED.into());
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn unrelated_data_mode_drift_is_not_authority_drift() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("leaf");
        std::fs::create_dir(&path).unwrap();
        let parent = File::open(t.path()).unwrap();
        let (child, mark) = data_identity(&parent, c"leaf", unsafe { libc::geteuid() }, unsafe {
            libc::getegid()
        })
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_data_identity(&parent, c"leaf", &child, mark).is_ok());
        std::fs::rename(&path, t.path().join("old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(check_data_identity(&parent, c"leaf", &child, mark).is_err());
    }
    #[test]
    fn bounded_metadata_only_inventory() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("one")).unwrap();
        std::fs::create_dir(t.path().join("two")).unwrap();
        let dir = File::open(t.path()).unwrap();
        assert_eq!(
            names(&dir, 2).unwrap(),
            ["one".to_owned(), "two".to_owned()].into_iter().collect()
        );
        assert!(names(&dir, 1).is_err());
    }
}

/// Bound the actual low-numbered FD allocation headroom before any service
/// store mutation, without proc directory walks or raising a process limit.
fn fd_window() -> Result<u64> {
    const WINDOW: u64 = 4096;
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { limit.assume_init() }.rlim_cur.min(WINDOW))
}
fn low_fd_headroom(needed: usize) -> Result<()> {
    let max = fd_window()?;
    if u64::try_from(needed)? > max {
        return Err("insufficient service store descriptor budget".into());
    }
    let mut free = 0usize;
    for fd in 0..max {
        if unsafe { libc::fcntl(fd as i32, libc::F_GETFD) } < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EBADF) {
                return Err(e.into());
            }
            free += 1;
        }
    }
    if free < needed {
        return Err("insufficient service store descriptor budget".into());
    }
    Ok(())
}

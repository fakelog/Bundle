//! Held directory and file authority for explicit, durable store mutations.
//! Reading/listing a store deliberately does not acquire this proof or sync it.
mod managed_review;
mod review;
use super::{MAX_REGISTRY, Registry, Revision, parse_registry};
use bundle_core::Result;
use bundle_format::Package;
pub(super) use managed_review::{
    ManagedStoreWitness, account as managed_account, with_managed_read,
};
pub(super) use review::{ReviewLeaf, ReviewObjects, ReviewVerifier};
use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};

const CHANGED: &str = "store authority changed; no new activation was confirmed";
const REGISTRY: &CStr = c"registry.json";

fn changed() -> io::Error {
    io::Error::other(CHANGED)
}

// libc stat fields have different integer widths across Linux ABIs. Keep
// the same comparison widths as MetadataExt and reject lossy conversions
// at compile time, including when the native typedef already has that width.
fn stat_number<T, U: From<T>>(value: T) -> U {
    U::from(value)
}

fn stat(file: &File) -> io::Result<libc::stat> {
    let mut value = MaybeUninit::uninit();
    // SAFETY: file is live, stat writes this initialized-on-success buffer.
    if unsafe { libc::fstat(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { value.assume_init() })
}

fn at(parent: &File, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut value = MaybeUninit::uninit();
    // SAFETY: live parent and C string; do not follow the named leaf.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(err)
        };
    }
    Ok(Some(unsafe { value.assume_init() }))
}

fn open_at(parent: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    // SAFETY: live descriptor + NUL-terminated literal name.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DirStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl DirStamp {
    fn from_stat(s: &libc::stat) -> io::Result<Self> {
        if s.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(changed());
        }
        Ok(Self {
            dev: stat_number(s.st_dev),
            ino: stat_number(s.st_ino),
            mode: stat_number(s.st_mode),
            uid: s.st_uid,
            gid: s.st_gid,
        })
    }
    pub(super) fn read(f: &File) -> io::Result<Self> {
        Self::from_stat(&stat(f)?)
    }
    pub(super) fn from_metadata(m: &fs::Metadata) -> io::Result<Self> {
        if !m.is_dir() {
            return Err(changed());
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
        })
    }
    fn named(parent: &File, name: &CStr) -> io::Result<Option<Self>> {
        at(parent, name)?.as_ref().map(Self::from_stat).transpose()
    }
    fn private(self) -> io::Result<Self> {
        if self.uid != unsafe { libc::geteuid() } || self.mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "expected private user-owned store directory",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    bytes: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl FileStamp {
    fn from_stat(s: &libc::stat) -> io::Result<Self> {
        if s.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected regular store file",
            ));
        }
        Ok(Self {
            dev: stat_number(s.st_dev),
            ino: stat_number(s.st_ino),
            mode: stat_number(s.st_mode),
            uid: s.st_uid,
            gid: s.st_gid,
            links: stat_number(s.st_nlink),
            bytes: u64::try_from(s.st_size).map_err(|_| changed())?,
            mtime: (stat_number(s.st_mtime), stat_number(s.st_mtime_nsec)),
            ctime: (stat_number(s.st_ctime), stat_number(s.st_ctime_nsec)),
        })
    }
    pub(super) fn read(f: &File) -> io::Result<Self> {
        Self::from_stat(&stat(f)?)
    }
    pub(super) fn len(self) -> u64 {
        self.bytes
    }
    fn repair_private(self) -> Result<()> {
        if self.mode != (libc::S_IFREG | 0o400)
            || self.uid != unsafe { libc::geteuid() }
            || self.links != 1
        {
            return Err("repair requires an existing private regular object owned by the current user, mode 0400, with one link; inspect app audit --json".into());
        }
        Ok(())
    }
    pub(super) fn named(parent: &File, name: &CStr) -> io::Result<Option<Self>> {
        at(parent, name)?.as_ref().map(Self::from_stat).transpose()
    }
    /// fchmod to the intended immutable regular-file mode may change only
    /// mode and ctime, never the verified payload or inode.
    pub(super) fn same_after_chmod(self, other: Self, mode: u32) -> bool {
        other.mode == (libc::S_IFREG | mode)
            && Self {
                mode: other.mode,
                ctime: other.ctime,
                ..self
            } == other
    }
    fn same_after_rename(self, other: Self) -> bool {
        // rename may change ctime. No other observed property may drift.
        Self {
            ctime: other.ctime,
            ..self
        } == other
    }
    pub(super) fn check(self, parent: &File, name: &CStr, file: &File) -> io::Result<()> {
        if Self::read(file)? != self || Self::named(parent, name)? != Some(self) {
            return Err(changed());
        }
        Ok(())
    }
}

fn directory_at(
    parent: &File,
    name: &CStr,
    private: bool,
    create: bool,
) -> io::Result<(File, DirStamp)> {
    if create {
        // Existing private-directory policy, including its requested mode.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(err);
            }
        }
    }
    let before = DirStamp::named(parent, name)?.ok_or(io::ErrorKind::NotFound)?;
    let before = if private { before.private()? } else { before };
    let file = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            changed()
        } else {
            e
        }
    })?;
    if DirStamp::read(&file)? != before || DirStamp::named(parent, name)? != Some(before) {
        return Err(changed());
    }
    Ok((file, before))
}

struct Edge {
    name: CString,
    file: File,
    mark: DirStamp,
}

struct Ancestors {
    slash: File,
    slash_mark: DirStamp,
    edges: Vec<Edge>,
}
impl Ancestors {
    fn open(canonical: &Path) -> Result<Self> {
        if !canonical.is_absolute() {
            return Err(CHANGED.into());
        }
        let slash = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open("/")?;
        let slash_mark = DirStamp::read(&slash)?;
        let mut edges: Vec<Edge> = Vec::new();
        for part in canonical.components().skip(1) {
            let Component::Normal(name) = part else {
                return Err(CHANGED.into());
            };
            let name = CString::new(name.as_bytes())?;
            let parent = edges.last().map(|e| &e.file).unwrap_or(&slash);
            let (file, mark) = directory_at(parent, &name, false, false)?;
            edges.push(Edge { name, file, mark });
        }
        let value = Self {
            slash,
            slash_mark,
            edges,
        };
        value.check()?;
        Ok(value)
    }
    fn end(&self) -> &File {
        self.edges.last().map(|e| &e.file).unwrap_or(&self.slash)
    }
    fn check(&self) -> Result<()> {
        if DirStamp::read(&self.slash)? != self.slash_mark {
            return Err(CHANGED.into());
        }
        let mut parent = &self.slash;
        for edge in &self.edges {
            if DirStamp::read(&edge.file)? != edge.mark
                || DirStamp::named(parent, &edge.name)? != Some(edge.mark)
            {
                return Err(CHANGED.into());
            }
            parent = &edge.file;
        }
        Ok(())
    }
    fn sync(&self) -> Result<()> {
        for edge in self.edges.iter().rev() {
            edge.file.sync_all()?;
        }
        self.slash.sync_all()?;
        Ok(())
    }
}

/// A point-in-time root identity on the read side, retaining an O_PATH pin
/// without the shared flock. Prevent inode reuse between read and write.
pub(crate) struct StoreIdentity {
    configured: PathBuf,
    canonical: PathBuf,
    root: File,
    mark: DirStamp,
}
impl StoreIdentity {
    pub(super) fn capture(configured: &Path, root: &Path, original: &File) -> Result<Self> {
        let mark = DirStamp::read(original)?.private()?;
        let pinned = open_at(original, c".", libc::O_PATH | libc::O_DIRECTORY, 0)?;
        if DirStamp::read(&pinned)? != mark || DirStamp::read(original)? != mark {
            return Err(CHANGED.into());
        }
        Ok(Self {
            configured: configured.to_owned(),
            canonical: root.to_owned(),
            root: pinned,
            mark,
        })
    }
    pub(super) fn check(&self, configured: &Path, canonical: &Path, root: &File) -> Result<()> {
        if configured.as_os_str() != self.configured.as_os_str()
            || canonical.as_os_str() != self.canonical.as_os_str()
            || DirStamp::read(&self.root)? != self.mark
            || DirStamp::read(root)? != self.mark
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

/// Exactly the original exclusive root flock owner and objects descriptor.
/// The canonical actual parent route is *held*, not reconstructed on commit.
pub(super) struct Authority {
    configured: PathBuf,
    canonical_data: PathBuf,
    ancestors: Ancestors,
    root_mark: DirStamp,
    objects_mark: DirStamp,
    pub(super) objects: Arc<File>,
}
impl Authority {
    pub(super) fn acquire(
        configured: PathBuf,
        expected: Option<&StoreIdentity>,
        allow_provision: bool,
    ) -> Result<(PathBuf, Arc<File>, Self)> {
        let create = allow_provision && expected.is_none();
        if let Some(expected) = expected {
            if configured.as_os_str() != expected.configured.as_os_str() {
                return Err(CHANGED.into());
            }
        } else if create {
            // Only explicit new installs may provision. Preserve configured
            // aliases, capturing the actual canonical route after creation.
            fs::create_dir_all(&configured)?;
        }
        let canonical_data = configured.canonicalize()?;
        let canonical_root = canonical_data.join("bundle-store");
        let ancestors = Ancestors::open(&canonical_data)?;
        let check_parent = || -> Result<()> {
            ancestors.check()?;
            if configured.canonicalize()?.as_os_str() != canonical_data.as_os_str()
                || DirStamp::from_metadata(&fs::metadata(&configured)?)?
                    != DirStamp::read(ancestors.end())?
                || DirStamp::from_metadata(&fs::metadata("/")?)? != ancestors.slash_mark
            {
                return Err(CHANGED.into());
            }
            Ok(())
        };
        check_parent()?;
        let (root, root_mark) = directory_at(ancestors.end(), c"bundle-store", true, create)?;
        if let Some(expected) = expected {
            expected.check(&configured, &canonical_root, &root)?;
        }
        root.lock()?;
        check_parent()?;
        if DirStamp::read(&root)? != root_mark
            || DirStamp::named(ancestors.end(), c"bundle-store")? != Some(root_mark)
            || configured.canonicalize()? != canonical_data
        {
            return Err(CHANGED.into());
        }
        let (objects, objects_mark) = match directory_at(&root, c"objects", true, false) {
            Ok(value) => value,
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                // An interrupted new, empty install may finish provisioning.
                // Never repair missing object storage for a registered app.
                let (registry, witness) = RegistryWitness::capture(&root)?;
                if !registry.apps.is_empty() {
                    return Err(
                        "installed object directory is missing; inspect the store before repair"
                            .into(),
                    );
                }
                let value = directory_at(&root, c"objects", true, true)?;
                witness.full(&root)?;
                value
            }
            Err(e) => return Err(e.into()),
        };
        let root = Arc::new(root);
        let value = Self {
            configured,
            canonical_data,
            ancestors,
            root_mark,
            objects_mark,
            objects: Arc::new(objects),
        };
        value.check_full(&root)?;
        Ok((canonical_root, root, value))
    }

    /// The approved GC operation already owns an exclusive root flock and
    /// the actual reviewed objects directory. Adopt those exact descriptors,
    /// never acquire a replacement lock or provision missing paths.
    pub(super) fn capture_existing(
        configured: PathBuf,
        root: &File,
        objects: Arc<File>,
    ) -> Result<Self> {
        let canonical_data = configured.canonicalize()?;
        let ancestors = Ancestors::open(&canonical_data)?;
        let root_mark = DirStamp::read(root)?.private()?;
        let objects_mark = DirStamp::read(&objects)?.private()?;
        let value = Self {
            configured,
            canonical_data,
            ancestors,
            root_mark,
            objects_mark,
            objects,
        };
        value.check_full(root)?;
        Ok(value)
    }

    /// Bounded metadata only. No raw path lookup, no fsync, no reopen.
    pub(super) fn check_held(&self, root: &File) -> Result<()> {
        self.ancestors.check()?;
        if DirStamp::read(root)? != self.root_mark
            || DirStamp::named(self.ancestors.end(), c"bundle-store")? != Some(self.root_mark)
            || DirStamp::read(&self.objects)? != self.objects_mark
            || DirStamp::named(root, c"objects")? != Some(self.objects_mark)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// Outside global publisher custody: aliases may exist, but may not
    /// retarget the original configured path during this operation.
    pub(super) fn check_full(&self, root: &File) -> Result<()> {
        self.check_held(root)?;
        if super::data_home()?.as_os_str() != self.configured.as_os_str()
            || self.configured.canonicalize()?.as_os_str() != self.canonical_data.as_os_str()
            || DirStamp::from_metadata(&fs::metadata(&self.configured)?)?
                != DirStamp::read(self.ancestors.end())?
            || DirStamp::from_metadata(&fs::metadata("/")?)? != self.ancestors.slash_mark
        {
            return Err(CHANGED.into());
        }
        self.check_held(root)
    }

    pub(super) fn barrier(&self, root: &File) -> Result<()> {
        self.check_full(root)?;
        self.objects.sync_all()?;
        root.sync_all()?;
        self.ancestors.sync()?;
        self.check_full(root)
    }
}

/// Repair-only mount identity. Do not change compatibility of the legacy
/// store readers or mutators. Require actual statx mount/device/inode/type;
/// an unresolved or unsupported mount ID is not repair authority.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct MountStamp {
    mount: u64,
    device: (u32, u32),
    inode: u64,
    kind: u32,
}
impl MountStamp {
    fn stat(fd: i32, name: &CStr, flags: i32) -> io::Result<Self> {
        let mut value = MaybeUninit::<libc::statx>::zeroed();
        let mask = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
        // SAFETY: valid live FD or AT_FDCWD and NUL-terminated name.
        if unsafe { libc::statx(fd, name.as_ptr(), flags, mask, value.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let value = unsafe { value.assume_init() };
        if value.stx_mask & mask != mask {
            return Err(io::Error::other("repair requires statx mount identity"));
        }
        Ok(Self {
            mount: value.stx_mnt_id,
            device: (value.stx_dev_major, value.stx_dev_minor),
            inode: value.stx_ino,
            kind: u32::from(value.stx_mode) & libc::S_IFMT,
        })
    }
    pub(super) fn read(file: &File) -> io::Result<Self> {
        Self::stat(
            file.as_raw_fd(),
            c"",
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    }
    fn named(parent: &File, name: &CStr) -> io::Result<Option<Self>> {
        match Self::stat(
            parent.as_raw_fd(),
            name,
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        ) {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn on(self, directory: Self) -> bool {
        self.mount == directory.mount && self.device == directory.device
    }
}

/// Follow only a genuine procfs numeric descriptor link to an already held
/// regular file. This stronger route is intentionally limited to repair.
pub(super) fn reopen_repair(pin: &File, mark: FileStamp, location: MountStamp) -> Result<File> {
    fn proc_directory(file: &File, location: MountStamp) -> Result<()> {
        let mut info = MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: live held FD; fstatfs initializes the result on success.
        if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let info = unsafe { info.assume_init() };
        if i128::from(info.f_type) != i128::from(libc::PROC_SUPER_MAGIC)
            || MountStamp::read(file)?.kind != libc::S_IFDIR
            || !MountStamp::read(file)?.on(location)
        {
            return Err("repair requires the genuine procfs descriptor route".into());
        }
        Ok(())
    }
    fn follow_at(parent: &File, name: &CStr, flags: i32) -> Result<File> {
        // SAFETY: live parent and NUL-terminated name. Only called on held
        // genuine procfs for the self and exact numeric descriptor links.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    if FileStamp::read(pin)? != mark
        || MountStamp::read(pin)? != location
        || location.kind != libc::S_IFREG
    {
        return Err(CHANGED.into());
    }
    let proc = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open("/proc")?;
    let proc_mount = MountStamp::read(&proc)?;
    proc_directory(&proc, proc_mount)?;
    let me = follow_at(&proc, c"self", libc::O_PATH | libc::O_DIRECTORY)?;
    proc_directory(&me, proc_mount)?;
    let me_mark = MountStamp::read(&me)?;
    let descriptors = open_at(&me, c"fd", libc::O_PATH | libc::O_DIRECTORY, 0)?;
    proc_directory(&descriptors, proc_mount)?;
    let descriptor_mark = MountStamp::read(&descriptors)?;
    let name = CString::new(pin.as_raw_fd().to_string())?;
    let check_link = || -> Result<()> {
        if MountStamp::stat(proc.as_raw_fd(), c"self", libc::AT_NO_AUTOMOUNT)? != me_mark
            || MountStamp::named(&me, c"fd")? != Some(descriptor_mark)
            || MountStamp::stat(descriptors.as_raw_fd(), &name, libc::AT_NO_AUTOMOUNT)? != location
            || FileStamp::read(pin)? != mark
            || MountStamp::read(pin)? != location
        {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check_link()?;
    let file = follow_at(&descriptors, &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    if FileStamp::read(&file)? != mark || MountStamp::read(&file)? != location {
        return Err(CHANGED.into());
    }
    check_link()?;
    Ok(file)
}

/// Exact root/objects mount observations captured once for explicit repair.
/// The original Authority still owns the actual held ancestor path and root
/// flock. Each short check uses held or fd-relative nonfollowing metadata.
pub(super) struct RepairMounts {
    root: MountStamp,
    objects: MountStamp,
}
impl RepairMounts {
    pub(super) fn capture(authority: &Authority, root: &File) -> Result<Self> {
        let value = Self {
            root: MountStamp::read(root)?,
            objects: MountStamp::read(&authority.objects)?,
        };
        value.check(authority, root)?;
        Ok(value)
    }
    pub(super) fn check(&self, authority: &Authority, root: &File) -> Result<()> {
        authority.check_held(root)?;
        if self.root.kind != libc::S_IFDIR
            || self.objects.kind != libc::S_IFDIR
            || MountStamp::read(root)? != self.root
            || MountStamp::named(authority.ancestors.end(), c"bundle-store")? != Some(self.root)
            || MountStamp::read(&authority.objects)? != self.objects
            || MountStamp::named(root, c"objects")? != Some(self.objects)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn check_file(
        &self,
        objects: &File,
        name: &CStr,
        file: &File,
        mark: FileStamp,
        location: MountStamp,
    ) -> Result<()> {
        mark.repair_private()?;
        mark.check(objects, name, file)?;
        if location.kind != libc::S_IFREG
            || !location.on(self.objects)
            || MountStamp::read(objects)? != self.objects
            || MountStamp::read(file)? != location
            || MountStamp::named(objects, name)? != Some(location)
        {
            return Err("repair object mount or identity changed; inspect app audit --json".into());
        }
        mark.check(objects, name, file)?;
        Ok(())
    }
    pub(super) fn absent(&self, objects: &File, name: &CStr) -> Result<()> {
        if MountStamp::read(objects)? != self.objects
            || FileStamp::named(objects, name)?.is_some()
            || MountStamp::named(objects, name)?.is_some()
        {
            return Err("repair target is no longer absent; inspect app audit --json".into());
        }
        Ok(())
    }
    /// Only genuine absence of the literal named digest permits repair.
    /// Classify the original leaf and mount before opening a data FD; invalid
    /// or disappeared observed entries never become the missing branch.
    pub(super) fn open_target(
        &self,
        objects: &File,
        name: &CStr,
    ) -> Result<Option<(File, FileStamp, MountStamp)>> {
        let Some(mark) = FileStamp::named(objects, name)? else {
            self.absent(objects, name)?;
            return Ok(None);
        };
        mark.repair_private()?;
        let location = MountStamp::named(objects, name)?.ok_or(CHANGED)?;
        if location.kind != libc::S_IFREG || !location.on(self.objects) {
            return Err("repair target is not a regular object on the actual objects mount".into());
        }
        let pin = open_at(objects, name, libc::O_PATH, 0)?;
        self.check_file(objects, name, &pin, mark, location)?;
        let file = reopen_repair(&pin, mark, location)?;
        self.check_file(objects, name, &file, mark, location)?;
        Ok(Some((file, mark, location)))
    }
}

/// Classify the named regular leaf before opening a data FD. Follow only
/// our still-held O_PATH descriptor, then compare the exact named stamp.
pub(super) fn regular_at(parent: &File, name: &CStr) -> io::Result<(File, FileStamp)> {
    let mark = FileStamp::named(parent, name)?.ok_or(io::ErrorKind::NotFound)?;
    let pin = open_at(parent, name, libc::O_PATH, 0).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            changed()
        } else {
            err
        }
    })?;
    mark.check(parent, name, &pin)?;
    let file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd())).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            changed()
        } else {
            err
        }
    })?;
    mark.check(parent, name, &file)?;
    Ok((file, mark))
}

pub(super) struct RegistryWitness {
    present: Option<(File, FileStamp, Vec<u8>)>,
}
impl RegistryWitness {
    pub(super) fn capture(root: &File) -> Result<(Registry, Self)> {
        let present = match regular_at(root, REGISTRY) {
            Ok((file, mark)) => {
                let bytes = Self::bytes(root, &file, mark)?;
                Some((file, mark, bytes))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let registry = parse_registry(present.as_ref().map(|(_, _, bytes)| bytes.as_slice()))?;
        let witness = Self { present };
        witness.check(root)?;
        Ok((registry, witness))
    }
    pub(super) fn mark(&self) -> Option<FileStamp> {
        self.present.as_ref().map(|(_, mark, _)| *mark)
    }
    pub(super) fn raw_bytes(&self) -> Option<&[u8]> {
        self.present.as_ref().map(|(_, _, bytes)| bytes.as_slice())
    }
    fn bytes(root: &File, file: &File, mark: FileStamp) -> Result<Vec<u8>> {
        mark.check(root, REGISTRY, file)?;
        if mark.bytes > MAX_REGISTRY {
            return Err("registry too large".into());
        }
        let mut bytes = vec![0; usize::try_from(mark.bytes)?];
        file.read_exact_at(&mut bytes, 0)?;
        mark.check(root, REGISTRY, file)?;
        Ok(bytes)
    }
    pub(super) fn check(&self, root: &File) -> Result<()> {
        if let Some((file, mark, _)) = &self.present {
            mark.check(root, REGISTRY, file)?;
        } else if FileStamp::named(root, REGISTRY)?.is_some() {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn full(&self, root: &File) -> Result<()> {
        self.check(root)?;
        if let Some((file, mark, expected)) = &self.present
            && Self::bytes(root, file, *mark)? != *expected
        {
            return Err(CHANGED.into());
        }
        self.check(root)
    }
    pub(super) fn sync(&self, root: &File) -> Result<()> {
        self.full(root)?;
        if let Some((file, _, _)) = &self.present {
            file.sync_all()?;
        }
        self.full(root)
    }
    pub(super) fn published(
        root: &File,
        file: File,
        mark: FileStamp,
        bytes: Vec<u8>,
    ) -> Result<Self> {
        let value = Self {
            present: Some((file, mark, bytes)),
        };
        value.full(root)?;
        Ok(value)
    }
}

// Explicit single-directory, exclusive temporary creation. Own the actual
// parent FD and remove only the exact known staging inode before publication.
// After any rename attempt, leave ambiguous residue for explicit GC.
pub(super) struct Stage {
    parent: Arc<File>,
    name: CString,
    file: Option<File>,
    pub(super) attempted: bool,
    pub(super) renamed: bool,
}
impl Stage {
    pub(super) fn create(parent: Arc<File>, prefix: &str) -> Result<Self> {
        for _ in 0..16 {
            let mut random = [0u8; 16];
            let mut offset = 0usize;
            while offset < random.len() {
                let len = unsafe {
                    libc::getrandom(
                        random[offset..].as_mut_ptr().cast(),
                        random.len() - offset,
                        0,
                    )
                };
                if len < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err.into());
                }
                if len == 0 {
                    return Err("could not create unique store staging name".into());
                }
                offset += len as usize;
            }
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let name = CString::new(format!("{prefix}{suffix}"))?;
            match open_at(
                &parent,
                &name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(file) => {
                    let stage = Self {
                        parent,
                        name,
                        file: Some(file),
                        attempted: false,
                        renamed: false,
                    };
                    stage.mark()?;
                    return Ok(stage);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        Err("could not create unique store staging name".into())
    }
    pub(super) fn file(&self) -> &File {
        self.file
            .as_ref()
            .expect("stage file retained until publication")
    }
    pub(super) fn file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("stage file retained until publication")
    }
    pub(super) fn mark(&self) -> Result<FileStamp> {
        let mark = FileStamp::read(self.file())?;
        mark.check(&self.parent, &self.name, self.file())?;
        Ok(mark)
    }
    pub(super) fn check(&self, mark: FileStamp) -> Result<()> {
        Ok(mark.check(&self.parent, &self.name, self.file())?)
    }
    pub(super) fn repair_location(
        &self,
        mounts: &RepairMounts,
        mark: FileStamp,
    ) -> Result<MountStamp> {
        let location = MountStamp::read(self.file())?;
        self.repair_check(mounts, mark, location)?;
        Ok(location)
    }
    pub(super) fn repair_check(
        &self,
        mounts: &RepairMounts,
        mark: FileStamp,
        location: MountStamp,
    ) -> Result<()> {
        mounts.check_file(&self.parent, &self.name, self.file(), mark, location)
    }
    pub(super) fn check_bytes(&self, mark: FileStamp, bytes: &[u8]) -> Result<()> {
        self.check(mark)?;
        if mark.bytes != bytes.len() as u64 || mark.bytes > MAX_REGISTRY {
            return Err(CHANGED.into());
        }
        let mut actual = vec![0; bytes.len()];
        self.file().read_exact_at(&mut actual, 0)?;
        self.check(mark)?;
        if actual != bytes {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn sync(&self) -> Result<FileStamp> {
        let mark = self.mark()?;
        self.file().sync_all()?;
        self.check(mark)?;
        Ok(mark)
    }
    /// One atomic attempt only. For first publication do not overwrite
    /// any existing entry. The caller has checked the old registry stamp.
    pub(super) fn rename(
        &mut self,
        target: &CStr,
        before: FileStamp,
        replace: bool,
    ) -> Result<FileStamp> {
        self.check(before)?;
        self.attempted = true;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                self.parent.as_raw_fd(),
                target.as_ptr(),
                if replace { 0 } else { libc::RENAME_NOREPLACE },
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        self.renamed = true;
        let mark = FileStamp::read(self.file())?;
        if !before.same_after_rename(mark) {
            return Err(CHANGED.into());
        }
        mark.check(&self.parent, target, self.file())?;
        Ok(mark)
    }
    pub(super) fn into_file(mut self) -> Result<File> {
        if !self.renamed {
            return Err(CHANGED.into());
        }
        self.file.take().ok_or_else(|| CHANGED.into())
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if !self.attempted && self.mark().is_ok() {
            // A malicious concurrent same-UID unlink/rename is not a kernel
            // CAS. Never recursively clean or follow a staging pathname.
            let _ = unsafe { libc::unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), 0) };
        }
    }
}

// Verify no more bytes than the actual originally observed regular file.
// A concurrent growth does not turn verification into an unbounded stream.
struct Bounded<'a> {
    file: &'a mut File,
    len: u64,
    pos: u64,
}
impl<'a> Bounded<'a> {
    fn new(file: &'a mut File, len: u64) -> io::Result<Self> {
        file.rewind()?;
        Ok(Self { file, len, pos: 0 })
    }
}
impl Read for Bounded<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let limit = usize::try_from(self.len - self.pos)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let count = self.file.read(&mut bytes[..limit])?;
        self.pos += count as u64;
        Ok(count)
    }
}
impl Seek for Bounded<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(offset) => self.len.checked_add_signed(offset),
            SeekFrom::Current(offset) => self.pos.checked_add_signed(offset),
        }
        .filter(|pos| *pos <= self.len)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "repair source seek beyond observed file",
            )
        })?;
        self.pos = self.file.seek(SeekFrom::Start(next))?;
        if self.pos != next {
            return Err(io::Error::other("repair source seek changed"));
        }
        Ok(self.pos)
    }
}

/// Reuse the exact observed length for a bounded regular-file verification.
/// Callers check the held/named stamps across this potentially slow operation.
pub(super) fn verify_observed(file: &mut File, mark: FileStamp) -> Result<Package> {
    bundle_runtime::verify(&mut Bounded::new(file, mark.len())?)
}

// Dashboard-only transport: retain precisely the same observed-length bound
// and original readable FD, but do not create named signature scratch files.
fn verify_observed_memory_signature(file: &mut File, mark: FileStamp) -> Result<Package> {
    bundle_runtime::verify_memory_signature(&mut Bounded::new(file, mark.len())?)
}

/// Store-anchored metadata witness for a verified outgoing rollback
/// object. It deliberately does not fsync or reopen that possibly damaged
/// object as an extra prerequisite for the rescue activation.
pub(crate) struct RevisionCheck {
    objects: Arc<File>,
    name: CString,
    mark: FileStamp,
}
impl RevisionCheck {
    pub(super) fn prepare(objects: Arc<File>, revision: &Revision, file: &File) -> Result<Self> {
        let name = CString::new(revision.digest.as_bytes())?;
        let mark = FileStamp::read(file)?;
        mark.check(&objects, &name, file)?;
        Ok(Self {
            objects,
            name,
            mark,
        })
    }
    pub(crate) fn check(&self, file: &File) -> Result<()> {
        Ok(self.mark.check(&self.objects, &self.name, file)?)
    }
}

/// Verified, synchronized actual object FD plus its exact named stamp.
/// Retain through the final short activation check, without re-verifying
/// package contents or reopening a potentially replaced pathname.
pub(crate) struct DurableRevision {
    pub(super) revision: Revision,
    pub(super) package: Package,
    pub(super) file: File,
    pub(super) mark: FileStamp,
}
impl DurableRevision {
    pub(crate) fn package(&self) -> &Package {
        &self.package
    }
    pub(super) fn check(&self, objects: &File) -> Result<()> {
        let name = CString::new(self.revision.digest.as_bytes())?;
        if Revision::from_package(&self.package) != self.revision {
            return Err(CHANGED.into());
        }
        Ok(self.mark.check(objects, &name, &self.file)?)
    }
    pub(super) fn sync(&self, objects: &File) -> Result<()> {
        self.check(objects)?;
        self.file.sync_all()?;
        self.check(objects)
    }
}

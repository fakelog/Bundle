//! Read-only host path primitives shared by data exchange and folder selection.
//! No canonical spelling alone authorizes an export. Hold the pins through
//! the operation and recheck protected locations at the point of use.
use crate::{
    bus,
    system_profile::{DirStamp, Identity, Proc, User, directory, open_at, read_link},
};
use bundle_core::Result;
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File},
    io::{self, ErrorKind},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

// Split the raw bytes, not Path::components: the latter silently removes ".",
// trailing separators and repeated slashes. Do not lossy-convert user names.
pub fn components(raw: &[u8], visible: bool) -> Result<Vec<OsString>> {
    let mut names = Vec::new();
    if raw.len() > 4096 {
        return Err("exchange path exceeds 4096 bytes".into());
    }
    for b in raw.split(|b| *b == b'/') {
        if names.len() == 64
            || b.is_empty()
            || b.len() > 255
            || b == b"."
            || b == b".."
            || b.contains(&0)
            || (visible && b.starts_with(b"."))
        {
            return Err(
                "expected 1–64 ordinary path components; explicit host names must not be hidden"
                    .into(),
            );
        }
        names.push(OsStr::from_bytes(b).to_owned());
    }
    Ok(names)
}

// Only for already-canonical absolute directory names. A dedicated home or
// state mount is legitimate, so allow mount crossings *up to* these anchors.
// NO_SYMLINKS also rejects symlinks in intermediate components.
pub fn absolute_dir(path: &Path) -> Result<File> {
    if !path.is_absolute() {
        return Err("expected an absolute directory".into());
    }
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: open_how's unused fields must be zero.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as _;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: the path and the open_how structure outlive the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: openat2 returned an owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

// Pin the *object* with O_PATH before inspecting its type. Never follow a
// symlink or traverse a nested mount, even if a component changes concurrently.
pub fn pin_child(dir: &File, name: &OsStr) -> io::Result<File> {
    open_component(dir, name, false)
}

pub(crate) fn pin_directory(dir: &File, name: &OsStr) -> io::Result<File> {
    open_component(dir, name, true)
}

fn open_component(dir: &File, name: &OsStr, directory: bool) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: unused fields in the extensible Linux open_how ABI must be zero.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as _;
    if directory {
        how.flags |= libc::O_DIRECTORY as u64;
    }
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_XDEV
        | libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: the directory descriptor and both pointers are live for this syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat2 transferred ownership of a new descriptor.
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

pub type Inode = (u64, u64);
pub fn inode(f: &File) -> io::Result<Inode> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}

/// For a caller retaining a POSIX digest lease, a close of ANY exact
/// directory alias would release that lease. Reject the named candidate
/// before opening, then classify the actual new descriptor before any
/// failure path can drop it. Legacy callers pass None unchanged.
pub(crate) fn lease_disjoint(file: File, leased: Option<Inode>) -> io::Result<File> {
    let Some(leased) = leased else {
        return Ok(file);
    };
    match Identity::read(&file) {
        Ok(actual) if actual.inode_pair() != leased => Ok(file),
        _ => {
            std::mem::forget(file);
            Err(io::Error::other("document source aliases the live profile"))
        }
    }
}

fn changed() -> io::Error {
    io::Error::other("document source changed or aliases live profile")
}

fn named(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    lease: Inode,
    kind: Option<u32>,
    follow: bool,
) -> io::Result<Identity> {
    let id = Identity::named(parent, name, follow)?;
    if id.inode_pair() == lease || kind.is_some_and(|kind| id.kind != kind) {
        return Err(changed());
    }
    Ok(id)
}

fn classify(file: File, lease: Inode, before: Identity) -> io::Result<File> {
    let f = lease_disjoint(file, Some(lease))?;
    if Identity::read(&f).map_err(|_| changed())? != before {
        return Err(changed());
    }
    Ok(f)
}

/// Duplicating an unqualified held descriptor is not harmless: closing the
/// duplicate can release the POSIX record. Compare both identities first/last.
pub(crate) fn duplicate_guarded(file: &File, leased: Option<Inode>) -> Result<File> {
    let Some(lease) = leased else {
        return Ok(file.try_clone()?);
    };
    let before = Identity::read(file)?;
    if before.inode_pair() == lease {
        return Err(changed().into());
    }
    let duplicate = classify(file.try_clone()?, lease, before)?;
    if Identity::read(file)? != before {
        return Err(changed().into());
    }
    Ok(duplicate)
}

/// Walk literal names one at a time: no symlink, dot, procfs, FUSE or
/// inactive autofs ancestor. Each actual opened descriptor is classified
/// before any return/drop; no late open of a composed absolute target.
struct NativeRoute {
    entries: Vec<(File, DirStamp)>,
    names: Vec<CString>,
    user: User,
    lease: Inode,
}
impl NativeRoute {
    fn open(path: &Path, lease: Inode) -> Result<Self> {
        let parts = if path == Path::new("/") {
            Vec::new()
        } else {
            components(
                path.as_os_str()
                    .as_bytes()
                    .strip_prefix(b"/")
                    .ok_or("expected literal absolute route")?,
                false,
            )?
        };
        let user = User::read()?;
        let root = named(libc::AT_FDCWD, c"/", lease, Some(libc::S_IFDIR), false)?;
        let file = classify(directory(libc::AT_FDCWD, c"/")?, lease, root)?;
        let stamp = DirStamp::read_profile_route(&file)?.require(0, false, None)?;
        let mut route = Self {
            entries: vec![(file, stamp)],
            names: Vec::new(),
            user,
            lease,
        };
        for part in parts {
            let parent = &route.entries.last().ok_or("missing native route")?.0;
            let name = CString::new(part.as_os_str().as_bytes())?;
            let before = named(parent.as_raw_fd(), &name, lease, Some(libc::S_IFDIR), false)?;
            let next = classify(directory(parent.as_raw_fd(), &name)?, lease, before)?;
            let stamp = DirStamp::read_profile_route(&next)?.require_route_ancestor(user.uid)?;
            if named(parent.as_raw_fd(), &name, lease, Some(libc::S_IFDIR), false)? != before {
                return Err(changed().into());
            }
            route.entries.push((next, stamp));
            route.names.push(name);
        }
        route.check()?;
        Ok(route)
    }
    fn end(&self) -> Result<&File> {
        Ok(&self.entries.last().ok_or("missing native route")?.0)
    }
    fn check(&self) -> Result<()> {
        if User::read()? != self.user {
            return Err(changed().into());
        }
        for (i, (file, stamp)) in self.entries.iter().enumerate() {
            let actual = if i == 0 {
                named(libc::AT_FDCWD, c"/", self.lease, Some(libc::S_IFDIR), false)?
            } else {
                named(
                    self.entries[i - 1].0.as_raw_fd(),
                    &self.names[i - 1],
                    self.lease,
                    Some(libc::S_IFDIR),
                    false,
                )?
            };
            if actual != stamp.id
                || DirStamp::read_profile_route(file)? != *stamp
                || Identity::read(file)?.inode_pair() == self.lease
            {
                return Err(changed().into());
            }
        }
        Ok(())
    }
}
pub(crate) fn absolute_dir_guarded(path: &Path, leased: Option<Inode>) -> Result<File> {
    let Some(lease) = leased else {
        return absolute_dir(path);
    };
    let mut route = NativeRoute::open(path, lease)?;
    Ok(route.entries.pop().ok_or("missing native route")?.0)
}

pub(crate) fn pin_child_guarded(
    dir: &File,
    name: &OsStr,
    leased: Option<Inode>,
    directory: bool,
) -> io::Result<File> {
    let Some(lease) = leased else {
        return open_component(dir, name, directory);
    };
    if name.as_bytes().contains(&b'/')
        || name.as_bytes() == b"."
        || name.as_bytes() == b".."
        || name.is_empty()
    {
        return Err(changed());
    }
    let name_c = CString::new(name.as_bytes())?;
    let parent = Identity::read(dir).map_err(|_| changed())?;
    if parent.inode_pair() == lease || parent.kind != libc::S_IFDIR {
        return Err(changed());
    }
    let kind = directory.then_some(libc::S_IFDIR);
    let before = named(dir.as_raw_fd(), &name_c, lease, kind, false)?;
    if before.mount != parent.mount || !matches!(before.kind, libc::S_IFDIR | libc::S_IFREG) {
        return Err(changed());
    }
    let file = classify(open_component(dir, name, directory)?, lease, before)?;
    if named(dir.as_raw_fd(), &name_c, lease, kind, false)? != before
        || Identity::read(dir).map_err(|_| changed())? != parent
    {
        return Err(changed());
    }
    Ok(file)
}

/// Virtual Documents entries are literal recipient/ID/name components on
/// one held FUSE mount. Check each before and after opening, not just the leaf.
pub(crate) fn pin_relative_profile(
    dir: &File,
    path: &Path,
    lease: Option<Inode>,
    kind: u32,
) -> Result<File> {
    let names = components(path.as_os_str().as_bytes(), false)?;
    let observe = |parent: &File, name: &std::ffi::CStr, kind: Option<u32>| -> Result<Identity> {
        let id = Identity::named(parent.as_raw_fd(), name, false)?;
        if lease.is_some_and(|lease| id.inode_pair() == lease)
            || kind.is_some_and(|k| k != id.kind)
            || id.mount != Identity::read(parent)?.mount
        {
            return Err(changed().into());
        }
        Ok(id)
    };
    let mut held = Vec::<File>::new();
    for (i, name) in names.iter().enumerate() {
        let parent = held.last().unwrap_or(dir);
        let expected = if i + 1 == names.len() {
            kind
        } else {
            libc::S_IFDIR
        };
        let n = CString::new(name.as_os_str().as_bytes())?;
        let before = observe(parent, &n, Some(expected))?;
        let f = pin_child_guarded(parent, name, lease, expected == libc::S_IFDIR)?;
        if Identity::read(&f)? != before {
            return Err(changed().into());
        }
        held.push(f);
    }
    for (i, (name, f)) in names.iter().zip(&held).enumerate() {
        let parent = if i == 0 { dir } else { &held[i - 1] };
        if observe(parent, &CString::new(name.as_os_str().as_bytes())?, None)? != Identity::read(f)?
        {
            return Err(changed().into());
        }
    }
    held.pop().ok_or_else(|| changed().into())
}

/// Only the genuine held numeric procfs magic link to the verified pin
/// may be followed. The actual target has been classified before a data
/// open, and is classified again before *any* failure can close it.
pub(crate) fn reopen_guarded(
    pin: &File,
    ctx: bus::Context,
    path: Option<&Path>,
    flags: i32,
    kind: u32,
) -> Result<File> {
    let lease = ctx.lease_inode().ok_or("missing live source exclusion")?;
    let proc = ctx.open_proc()?;
    reopen_protected(pin, &proc, lease, path, flags, kind)
}

/// Internal host/launch source helper. Host callers supply their frozen,
/// negative actual profile identity and already guarded Proc proof; no
/// LeaseExclusion or live runtime context can be minted from this pair.
pub(crate) fn reopen_protected(
    pin: &File,
    proc: &Proc,
    lease: Inode,
    path: Option<&Path>,
    flags: i32,
    kind: u32,
) -> Result<File> {
    let before = Identity::read(pin)?;
    if before.inode_pair() == lease
        || before.kind != kind
        || (flags & libc::O_PATH == 0 && kind != libc::S_IFREG)
    {
        return Err(changed().into());
    }
    proc.verify_named_anchors()?;
    let dir = proc.fd_dir()?;
    let n = CString::new(pin.as_raw_fd().to_string())?;
    let link = proc.link(&dir, &n)?;
    let spelling = read_link(&link)?;
    if path.is_some_and(|p| spelling != p.as_os_str().as_bytes()) {
        return Err(changed().into());
    }
    proc.verify_fd_target(&dir, &link, pin, &spelling)?;
    if named(dir.as_raw_fd(), &n, lease, Some(kind), true)? != before {
        return Err(changed().into());
    }
    let file = classify(
        open_at(dir.as_raw_fd(), &n, flags | libc::O_NONBLOCK)?,
        lease,
        before,
    )?;
    proc.verify_fd_target(&dir, &link, pin, &spelling)?;
    if Identity::read(pin)? != before || Identity::read(&file)? != before {
        return Err(changed().into());
    }
    Ok(file)
}

pub(crate) fn check_spelling_guarded(pin: &File, ctx: bus::Context, path: &Path) -> Result<()> {
    let lease = ctx.lease_inode().ok_or("missing live source exclusion")?;
    let proc = ctx.open_proc()?;
    check_spelling_protected(pin, &proc, lease, path)
}
pub(crate) fn check_spelling_protected(
    pin: &File,
    proc: &Proc,
    lease: Inode,
    path: &Path,
) -> Result<()> {
    if Identity::read(pin)?.inode_pair() == lease {
        return Err(changed().into());
    }
    let dir = proc.fd_dir()?;
    let link = proc.link(&dir, &CString::new(pin.as_raw_fd().to_string())?)?;
    proc.verify_fd_target(&dir, &link, pin, path.as_os_str().as_bytes())
}

pub fn mount(f: &File) -> Result<u64> {
    mount_guarded(f, None)
}

pub(crate) fn mount_guarded(f: &File, leased: Option<Inode>) -> Result<u64> {
    if let Some(lease) = leased {
        let id = Identity::read(f)?;
        if id.inode_pair() == lease {
            return Err(changed().into());
        }
        return Ok(id.mount);
    }
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    Ok(info
        .lines()
        .find_map(|s| s.strip_prefix("mnt_id:"))
        .ok_or("missing mount identity")?
        .trim()
        .parse()?)
}

pub struct Protection {
    prefix: PathBuf, // configured spelling of nearest existing directory
    real: PathBuf,   // canonical nearest *existing* directory
    anchor: File,
    missing: Vec<OsString>,
    leased: Option<Inode>,
    route: Option<NativeRoute>,
}
impl std::fmt::Debug for Protection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Protection").finish_non_exhaustive()
    }
}
impl Protection {
    // A store might not exist yet. Only peel a genuine ENOENT; dangling links,
    // non-directories, inaccessible or ambiguous components are not "absent".
    pub fn resolve(path: &Path) -> Result<Self> {
        Self::resolve_guarded(path, None)
    }

    pub(crate) fn resolve_guarded(path: &Path, leased: Option<Inode>) -> Result<Self> {
        if !path.is_absolute()
            || path.as_os_str().as_bytes().len() > 4096
            || path.components().count() > 128
        {
            return Err("unresolvable protected Bundle directory".into());
        }
        if let Some(lease) = leased {
            // Literal guarded route only. Peel only actual ENOENT reported
            // by a classified path walk, never an untrusted canonicalizer.
            let mut prefix = path;
            let mut missing = Vec::new();
            loop {
                match NativeRoute::open(prefix, lease) {
                    Ok(route) => {
                        let anchor = duplicate_guarded(route.end()?, Some(lease))?;
                        missing.reverse();
                        if let Some(first) = missing.first() {
                            let first: &OsString = first;
                            let n = CString::new(first.as_os_str().as_bytes())?;
                            match Identity::named(anchor.as_raw_fd(), &n, false) {
                                Err(e) if e.kind() == ErrorKind::NotFound => (),
                                _ => return Err(changed().into()),
                            }
                        }
                        return Ok(Self {
                            prefix: prefix.to_owned(),
                            real: prefix.to_owned(),
                            anchor,
                            missing,
                            leased,
                            route: Some(route),
                        });
                    }
                    Err(e)
                        if e.downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
                    {
                        ()
                    }
                    Err(e) => return Err(e),
                }
                missing.push(
                    prefix
                        .file_name()
                        .ok_or("missing protected parent")?
                        .to_owned(),
                );
                prefix = prefix.parent().ok_or("missing protected parent")?;
            }
        }
        let mut prefix = path;
        let mut missing = Vec::new();
        loop {
            match fs::canonicalize(prefix) {
                Ok(real) => {
                    if real.components().count() + missing.len() > 128 {
                        return Err("resolved protected Bundle path is too deep".into());
                    }
                    let anchor = absolute_dir_guarded(&real, leased)?;
                    missing.reverse();
                    return Ok(Self {
                        prefix: prefix.to_owned(),
                        real,
                        anchor,
                        missing,
                        leased,
                        route: None,
                    });
                }
                Err(e) if e.kind() == ErrorKind::NotFound => match prefix.symlink_metadata() {
                    Err(e) if e.kind() == ErrorKind::NotFound => (),
                    _ => return Err("ambiguous or dangling protected Bundle directory".into()),
                },
                Err(e) => return Err(e.into()),
            }
            let name = prefix
                .file_name()
                .ok_or("unresolvable protected Bundle directory")?;
            if missing.len() == 128 {
                return Err("protected Bundle path is too deep".into());
            }
            missing.push(name.to_owned());
            prefix = prefix
                .parent()
                .ok_or("missing protected Bundle directory parent")?;
        }
    }

    pub(crate) fn literal_witness(&self) -> (&Path, &File, &[OsString]) {
        (&self.real, &self.anchor, &self.missing)
    }

    pub fn still_current(&self) -> Result<()> {
        if let Some(route) = &self.route {
            route.check()?;
            if Identity::read(route.end()?)? != Identity::read(&self.anchor)? {
                return Err(changed().into());
            }
            if let Some(first) = self.missing.first() {
                match Identity::named(
                    self.anchor.as_raw_fd(),
                    &CString::new(first.as_os_str().as_bytes())?,
                    false,
                ) {
                    Err(e) if e.kind() == ErrorKind::NotFound => (),
                    _ => return Err(changed().into()),
                }
            }
            return route.check();
        }
        let real = if self.leased.is_some() {
            self.prefix.clone()
        } else {
            self.prefix.canonicalize()?
        };
        let now = absolute_dir_guarded(&real, self.leased)?;
        if real != self.real
            || inode(&now)? != inode(&self.anchor)?
            || mount_guarded(&now, self.leased)? != mount_guarded(&self.anchor, self.leased)?
        {
            return Err("protected Bundle location changed during exchange".into());
        }
        if let Some(first) = self.missing.first() {
            match pin_child_guarded(&now, first, self.leased, false) {
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                _ => return Err("protected Bundle location appeared or became inaccessible".into()),
            }
        }
        Ok(())
    }

    /// Consent management uses a literal XDG route: no symlink or parent
    /// traversal, even in a missing portion stripped by the generic resolver.
    pub(crate) fn resolve_consent_state(path: &Path) -> Result<Self> {
        if path
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .any(|p| p == b"..")
        {
            return Err("parent traversal in consent state path".into());
        }
        let location = Self::resolve(path)?;
        location.check_consent_authority()?;
        Ok(location)
    }

    // Permission withdrawal has a stricter authority contract than generic
    // path exclusion. Canonicalizing alone could conceal intermediate symlink
    // hops through attacker-writable directories. Open the configured spelling
    // literally using openat2 NO_SYMLINKS|NO_MAGICLINKS, and bind its identity
    // to the pinned canonical anchor. The actual state home must belong to
    // the target user. Root-owned secure ancestors are fine, but no
    // group/world-writable authority is accepted.
    fn check_consent_authority(&self) -> Result<()> {
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        let secure = |file: &File, user_owned: bool| -> Result<()> {
            let m = file.metadata()?;
            if !m.is_dir()
                || m.mode() & 0o022 != 0
                || (m.uid() != uid && (user_owned || m.uid() != 0))
            {
                return Err("unsafe state directory authority".into());
            }
            Ok(())
        };
        self.still_current()?;
        let literal_anchor = || -> Result<()> {
            let literal = absolute_dir(&self.prefix)?;
            secure(&literal, self.missing.is_empty())?;
            if inode(&literal)? != inode(&self.anchor)? || mount(&literal)? != mount(&self.anchor)?
            {
                return Err("consent state route changed".into());
            }
            Ok(())
        };
        literal_anchor()?;
        for path in self.prefix.ancestors() {
            // Never canonicalize here: the kernel must see the configured
            // ancestor and reject every symlink in that route.
            secure(&absolute_dir(path)?, false)?;
        }
        self.still_current()?;
        literal_anchor()
    }

    // Additional native-storage requirement for the new conditional portal
    // entry review, without changing the legacy withdrawal/exchange contract.
    // No directory is created, no file content is opened, and every observed
    // ancestor is the exact symlink-free protected consent route.
    pub(crate) fn native_consent_authority(&self) -> Result<()> {
        self.check_consent_authority()?;
        crate::system_profile::DirStamp::read(&self.anchor)?;
        for path in self.prefix.ancestors() {
            let pinned = absolute_dir(path)?;
            crate::system_profile::DirStamp::read(&pinned)?;
        }
        self.check_consent_authority()
    }

    /// Existing selected directory, or verified absence below an existing anchor.
    pub(crate) fn selected_directory(&self) -> Result<Option<File>> {
        self.check_consent_authority()?;
        if self.missing.is_empty() {
            Ok(Some(self.anchor.try_clone()?))
        } else {
            Ok(None)
        }
    }

    /// Provision only the missing XDG state-home components, from the same
    /// pinned existing parent seen by the read-only inspection. Never follow
    /// a newly materialized symlink or take over a concurrent creation.
    pub(crate) fn create_state_directory(&self, touched: &mut bool) -> Result<File> {
        use std::os::unix::fs::DirBuilderExt;
        self.check_consent_authority()?;
        let mut dir = self.anchor.try_clone()?;
        for name in &self.missing {
            let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
            fs::DirBuilder::new().mode(0o700).create(path.join(name))?;
            *touched = true;
            let next = pin_directory(&dir, name)?;
            super::check_private(&path.join(name), next.metadata()?)?;
            File::open(path)?.sync_all()?;
            dir = next;
        }
        Ok(dir)
    }

    /// Check a descriptor-pinned root, parent chain and leaf. The leaf may be
    /// absent for data export; callers that need a directory validate its pin.
    pub fn excludes(
        &self,
        root: &File,
        chain: &[(OsString, File)],
        parent: &File,
        name: &OsStr,
        selected: &Path,
        pinned_directory: Option<&File>,
    ) -> Result<()> {
        let reject =
            || -> Result<()> { Err("host path overlaps protected Bundle state or store".into()) };
        let projected: PathBuf = self
            .missing
            .iter()
            .fold(self.real.clone(), |p, n| p.join(n));
        if selected.starts_with(&projected) || projected.starts_with(selected) {
            return reject();
        }

        // Even when the paths are spelled differently, inode identity detects
        // aliases (e.g. casefolded directories). Different mounts of the same
        // filesystem could hide a bind/snapshot alias: don't speculate.
        let nearest = inode(&self.anchor)?;
        if nearest.0 == inode(root)?.0
            && mount_guarded(root, self.leased)? != mount_guarded(&self.anchor, self.leased)?
        {
            return Err("cannot exclude a mount alias of protected Bundle state or store".into());
        }
        let names: Vec<&OsStr> = chain
            .iter()
            .map(|(s, _)| s.as_os_str())
            .chain(std::iter::once(name))
            .collect();
        for (idx, dir) in std::iter::once(root)
            .chain(chain.iter().map(|(_, f)| f))
            .enumerate()
        {
            if inode(dir)? == nearest {
                // For a missing path only, conservatively refuse ambiguous
                // case/normalization aliases rather than assuming a filesystem
                // compares bytes. ASCII siblings with distinct names are fine.
                let possible_equal = |a: &OsStr, b: &OsStr| {
                    let (a, b) = (a.as_bytes(), b.as_bytes());
                    a.eq_ignore_ascii_case(b) || !a.is_ascii() || !b.is_ascii()
                };
                if names[idx..]
                    .iter()
                    .zip(&self.missing)
                    .all(|(a, b)| possible_equal(a, b))
                {
                    return reject();
                }
            }
        }
        // For folder sharing check the actual exported pin even if its name
        // temporarily disappears. Exchange may have no destination leaf yet.
        let chosen = if let Some(pin) = pinned_directory {
            inode(pin)?
        } else {
            match pin_child_guarded(parent, name, self.leased, false) {
                Ok(f) if f.metadata()?.is_dir() => inode(&f)?,
                Ok(_) => return Ok(()), // source's type/link count checked by copier
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        };
        // Check the opposite relationship by walking the protected directory's
        // ancestors. This also covers a selected directory containing hidden
        // state reachable through a symlinked XDG base.
        if let Some(route) = &self.route {
            route.check()?;
            for (ancestor, _) in &route.entries {
                if inode(ancestor)? == chosen {
                    return reject();
                }
            }
        } else {
            for ancestor in self.real.ancestors() {
                if inode(&absolute_dir_guarded(ancestor, self.leased)?)? == chosen {
                    return reject();
                }
            }
        }
        Ok(())
    }
}

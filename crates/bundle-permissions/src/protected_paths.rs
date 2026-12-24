//! Read-only host path primitives shared by data exchange and folder selection.
//! No canonical spelling alone authorizes an export. Hold the pins through
//! the operation and recheck protected locations at the point of use.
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

pub fn mount(f: &File) -> Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    Ok(info
        .lines()
        .find_map(|s| s.strip_prefix("mnt_id:"))
        .ok_or("missing mount identity")?
        .trim()
        .parse()?)
}

#[derive(Debug)]
pub struct Protection {
    prefix: PathBuf, // configured spelling of nearest existing directory
    real: PathBuf,   // canonical nearest *existing* directory
    anchor: File,
    missing: Vec<OsString>,
}

impl Protection {
    // A store might not exist yet. Only peel a genuine ENOENT; dangling links,
    // non-directories, inaccessible or ambiguous components are not "absent".
    pub fn resolve(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path.as_os_str().as_bytes().len() > 4096
            || path.components().count() > 128
        {
            return Err("unresolvable protected Bundle directory".into());
        }
        let mut prefix = path;
        let mut missing = Vec::new();
        loop {
            match fs::canonicalize(prefix) {
                Ok(real) => {
                    if real.components().count() + missing.len() > 128 {
                        return Err("resolved protected Bundle path is too deep".into());
                    }
                    let anchor = absolute_dir(&real)?;
                    missing.reverse();
                    return Ok(Self {
                        prefix: prefix.to_owned(),
                        real,
                        anchor,
                        missing,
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

    pub fn still_current(&self) -> Result<()> {
        let real = self.prefix.canonicalize()?;
        let now = absolute_dir(&real)?;
        if real != self.real
            || inode(&now)? != inode(&self.anchor)?
            || mount(&now)? != mount(&self.anchor)?
        {
            return Err("protected Bundle location changed during exchange".into());
        }
        if let Some(first) = self.missing.first() {
            match pin_child(&now, first) {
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
        if nearest.0 == inode(root)?.0 && mount(root)? != mount(&self.anchor)? {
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
            match pin_child(parent, name) {
                Ok(f) if f.metadata()?.is_dir() => inode(&f)?,
                Ok(_) => return Ok(()), // source's type/link count checked by copier
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        };
        // Check the opposite relationship by walking the protected directory's
        // ancestors. This also covers a selected directory containing hidden
        // state reachable through a symlinked XDG base.
        for ancestor in self.real.ancestors() {
            if inode(&absolute_dir(ancestor)?)? == chosen {
                return reject();
            }
        }
        Ok(())
    }
}

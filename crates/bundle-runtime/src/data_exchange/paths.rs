//! An endpoint is a pinned directory plus one name. Resolution never creates a
//! directory. In particular, resolving the store does not open its registry.
use crate::profile_transfer::{fd_path, pin_child};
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

fn uid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

// Split the raw bytes, not Path::components: the latter silently removes ".",
// trailing separators and repeated slashes. Do not lossy-convert user names.
fn components(raw: &[u8], visible: bool) -> Result<Vec<OsString>> {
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
fn absolute_dir(path: &Path) -> Result<File> {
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

fn safe_dir(f: &File) -> Result<()> {
    let m = f.metadata()?;
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o022 != 0 || m.nlink() == 0 {
        return Err("exchange requires owned directories not writable by group or others".into());
    }
    Ok(())
}

type Inode = (u64, u64);
fn inode(f: &File) -> io::Result<Inode> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}

fn mount(f: &File) -> Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    Ok(info
        .lines()
        .find_map(|s| s.strip_prefix("mnt_id:"))
        .ok_or("missing mount identity")?
        .trim()
        .parse()?)
}

struct Protection {
    prefix: PathBuf, // configured spelling of nearest existing directory
    real: PathBuf,   // canonical nearest *existing* directory
    anchor: File,
    missing: Vec<OsString>,
}

impl Protection {
    // A store might not exist yet. Only peel a genuine ENOENT; dangling links,
    // non-directories, inaccessible or ambiguous components are not "absent".
    fn resolve(path: &Path) -> Result<Self> {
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

    fn still_current(&self) -> Result<()> {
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

    fn excludes(&self, ep: &Endpoint, selected: &Path) -> Result<()> {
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
        if nearest.0 == inode(&ep.root)?.0 && mount(&ep.root)? != mount(&self.anchor)? {
            return Err("cannot exclude a mount alias of protected Bundle state or store".into());
        }
        let names: Vec<&OsStr> = ep
            .chain
            .iter()
            .map(|(s, _)| s.as_os_str())
            .chain(std::iter::once(ep.name.as_os_str()))
            .collect();
        for (idx, dir) in std::iter::once(&ep.root)
            .chain(ep.chain.iter().map(|(_, f)| f))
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
        let leaf = match pin_child(&ep.parent, &ep.name) {
            Ok(f) if f.metadata()?.is_dir() => f,
            Ok(_) => return Ok(()), // source's type/link count checked by copier
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        // Check the opposite relationship by walking the protected directory's
        // ancestors. This also covers a selected directory containing hidden
        // state reachable through a symlinked XDG base.
        let chosen = inode(&leaf)?;
        for ancestor in self.real.ancestors() {
            if inode(&absolute_dir(ancestor)?)? == chosen {
                return reject();
            }
        }
        Ok(())
    }
}

struct Host {
    home: PathBuf,
    selected: PathBuf,
    excluded: [Protection; 2],
}

pub(super) struct Endpoint {
    pub(super) parent: File,
    pub(super) name: OsString,
    root: File,
    chain: Vec<(OsString, File)>,
    host: Option<Host>,
}

impl Endpoint {
    pub(super) fn host(path: &Path, protected_state: &Path) -> Result<Self> {
        let home = bundle_permissions::account_home_path(uid())?;
        let raw = path.as_os_str().as_bytes();
        if raw.len() > 4096 {
            return Err("host path exceeds 4096 bytes".into());
        }
        let rel = raw
            .strip_prefix(home.as_os_str().as_bytes())
            .and_then(|s| s.strip_prefix(b"/"))
            .ok_or("choose an explicit absolute path below your real account home")?;
        let names = components(rel, true)?;
        let root = absolute_dir(&home)?;
        let host = Host {
            home,
            selected: path.to_owned(),
            excluded: [
                Protection::resolve(protected_state)?,
                Protection::resolve(
                    &bundle_permissions::managed_data_home()?.join("bundle-store"),
                )?,
            ],
        };
        Self::new(root, names, Some(host))
    }

    pub(super) fn inside(data: &File, path: &Path) -> Result<Self> {
        let names = components(path.as_os_str().as_bytes(), false)?;
        Self::new(data.try_clone()?, names, None)
    }

    fn new(root: File, mut names: Vec<OsString>, host: Option<Host>) -> Result<Self> {
        safe_dir(&root)?;
        let name = names.pop().ok_or("missing exchange entry name")?;
        let mut chain: Vec<(OsString, File)> = Vec::new();
        for n in names {
            let parent = chain.last().map_or(&root, |(_, d)| d);
            // pin_child uses NO_XDEV+BENEATH+NO_SYMLINKS (the latter implies
            // NO_MAGICLINKS); the returned descriptor may pin a symlink itself,
            // so only accept it after inspecting the inode type.
            let d = pin_child(parent, &n)?;
            safe_dir(&d)?;
            chain.push((n, d));
        }
        let pinned = chain.last().map_or(&root, |(_, d)| d);
        let parent = File::open(fd_path(pinned))?; // fsyncable directory
        let ep = Self {
            parent,
            name,
            root,
            chain,
            host,
        };
        ep.current()?;
        Ok(ep)
    }

    // Use current() for the complete exclusion check before entering the short
    // publisher-policy gate. Inside it only recheck this bounded set of pins;
    // do not scan the selected data tree or the protected roots' ancestors.
    pub(super) fn relinked(&self) -> Result<()> {
        safe_dir(&self.root)?;
        if let Some(h) = &self.host {
            let now = absolute_dir(&h.home)?;
            if inode(&now)? != inode(&self.root)? || mount(&now)? != mount(&self.root)? {
                return Err("account home identity changed during exchange".into());
            }
        }
        let mut dir = &self.root;
        for (name, expected) in &self.chain {
            let now = pin_child(dir, name)?;
            safe_dir(&now)?;
            if inode(&now)? != inode(expected)? {
                return Err("exchange path identity changed".into());
            }
            dir = expected;
        }
        if inode(dir)? != inode(&self.parent)? {
            return Err("exchange parent identity changed".into());
        }
        if let Some(h) = &self.host {
            for p in &h.excluded {
                p.still_current()?;
            }
        }
        Ok(())
    }

    pub(super) fn current(&self) -> Result<()> {
        self.relinked()?;
        if let Some(h) = &self.host {
            for p in &h.excluded {
                p.excludes(self, &h.selected)?;
            }
        }
        Ok(())
    }
}

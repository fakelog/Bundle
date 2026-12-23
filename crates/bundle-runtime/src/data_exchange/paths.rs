//! An endpoint is a pinned directory plus one name. Resolution never creates a
//! directory. In particular, resolving the store does not open its registry.
use crate::profile_transfer::{fd_path, pin_child};
use bundle_core::Result;
use bundle_permissions::protected_paths::{Protection, absolute_dir, components, inode, mount};
use std::{
    ffi::OsString,
    fs::File,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

fn uid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn safe_dir(f: &File) -> Result<()> {
    let m = f.metadata()?;
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o022 != 0 || m.nlink() == 0 {
        return Err("exchange requires owned directories not writable by group or others".into());
    }
    Ok(())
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
                p.excludes(
                    &self.root,
                    &self.chain,
                    &self.parent,
                    &self.name,
                    &h.selected,
                    None,
                )?;
            }
        }
        Ok(())
    }
}

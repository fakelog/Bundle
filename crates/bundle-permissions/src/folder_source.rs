//! Host-side authority for one explicit directory selection. Never send a
//! host path to the application or reopen it as a sandbox mount source.
use crate::{
    Policy, account_home_path, managed_data_home,
    protected_paths::{Protection, absolute_dir, components, inode, mount, pin_directory},
};
use bundle_core::Result;
use std::{
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

pub(crate) struct FolderSource {
    home: PathBuf,
    root: File,
    chain: Vec<(OsString, File)>, // strictly below root, excluding selected leaf
    leaf: OsString,
    selected: PathBuf,
    export: File, // O_PATH, *without* O_NOFOLLOW; see open()
    protected: [Protection; 2],
}

impl fmt::Debug for FolderSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // File's Debug can expose /proc/self/fd's host spelling too.
        f.debug_struct("FolderSource").finish_non_exhaustive()
    }
}

fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn fd_name(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

fn accessible(file: &File) -> Result<()> {
    let m = file.metadata()?;
    let uid = euid();
    if uid == 0 || !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 || m.nlink() == 0 {
        return Err("select an owned, linked directory not writable by group or others".into());
    }
    // SAFETY: AT_EMPTY_PATH checks the exact live inode. Do not enumerate it.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::R_OK | libc::X_OK,
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn same(current: &File, pinned: &File, exact: &Path) -> Result<()> {
    if inode(current)? != inode(pinned)?
        || mount(current)? != mount(pinned)?
        || fs::read_link(fd_name(pinned))?.as_os_str() != exact.as_os_str()
    {
        return Err("selected directory identity or spelling changed".into());
    }
    accessible(current)
}

// Linux mountinfo escapes space, tab, LF and backslash as octal. Compare
// pathname components, not byte prefixes. Never look inside the directory.
fn mountpoint(field: &[u8]) -> Result<PathBuf> {
    if !field.starts_with(b"/") {
        return Err("invalid mountpoint metadata".into());
    }
    let mut raw = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&c, next)) = rest.split_first() {
        rest = next;
        if c != b'\\' {
            raw.push(c);
        } else {
            let (escape, next) = rest
                .split_at_checked(3)
                .ok_or("invalid mountpoint escape")?;
            raw.push(match escape {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return Err("invalid mountpoint escape".into()),
            });
            rest = next;
        }
    }
    Ok(Path::new(OsStr::from_bytes(&raw)).to_owned())
}

fn no_nested_mounts(selected: &Path) -> Result<()> {
    // Fail closed on an oversized namespace or incomplete snapshot. This is
    // point-in-time metadata, not a promise about future nested mounts or links.
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    File::open("/proc/self/mountinfo")?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT || !bytes.ends_with(b"\n") {
        return Err("mount topology is unavailable or too large to verify".into());
    }
    for line in bytes[..bytes.len() - 1].split(|b| *b == b'\n') {
        let field = line
            .split(|b| *b == b' ')
            .nth(4)
            .ok_or("incomplete mountinfo")?;
        if mountpoint(field)?.starts_with(selected) {
            return Err("choose a folder without a mounted filesystem at or beneath it".into());
        }
    }
    Ok(())
}

impl FolderSource {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let uid = euid();
        if uid == 0 {
            return Err("folder selection is not available to root".into());
        }
        // Passwd, not $HOME. Refuse symlink spelling even for the anchor.
        let home = account_home_path(uid)?;
        let raw = path.as_os_str().as_bytes();
        if raw.len() > 4096 {
            return Err("folder path too long".into());
        }
        let rel = raw
            .strip_prefix(home.as_os_str().as_bytes())
            .and_then(|b| b.strip_prefix(b"/"))
            .ok_or("choose a visible subdirectory of your account home")?;
        let mut names = components(rel, true)?;
        for name in &names {
            crate::documents::writable::safe_basename(Path::new(name))?;
        }
        let leaf = names.pop().ok_or("cannot select the entire home")?;
        let root = absolute_dir(&home)?;
        accessible(&root)?;
        let mut chain: Vec<(OsString, File)> = Vec::with_capacity(names.len());
        for name in names {
            let parent = chain.last().map_or(&root, |(_, f)| f);
            let pin = pin_directory(parent, &name)?;
            accessible(&pin)?;
            chain.push((name, pin));
        }
        let parent = chain.last().map_or(&root, |(_, f)| f);
        let leaf_pin = pin_directory(parent, &leaf)?;
        accessible(&leaf_pin)?;
        // Documents.AddFull rejects descriptors carrying O_NOFOLLOW. Reopen
        // the *pin*, never the chooser pathname, then compare both identities.
        let export = File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(fd_name(&leaf_pin))?;
        same(&export, &leaf_pin, path)?;
        let source = Self {
            home,
            root,
            chain,
            leaf,
            export,
            selected: path.to_owned(),
            protected: [
                Protection::resolve(&Policy::state_home()?.join("bundle"))?,
                Protection::resolve(&managed_data_home()?.join("bundle-store"))?,
            ],
        };
        source.recheck()?;
        Ok(source)
    }

    pub(crate) fn file(&self) -> &File {
        &self.export
    }

    pub(crate) fn path(&self) -> &Path {
        &self.selected
    }

    pub(crate) fn recheck(&self) -> Result<()> {
        let now = absolute_dir(&self.home)?;
        same(&now, &self.root, &self.home)?;
        let mut path = self.home.clone();
        let mut parent = &self.root;
        for (name, expected) in &self.chain {
            path.push(name);
            same(&pin_directory(parent, name)?, expected, &path)?;
            parent = expected;
        }
        for p in &self.protected {
            p.still_current()?;
            p.excludes(
                &self.root,
                &self.chain,
                parent,
                &self.leaf,
                &self.selected,
                Some(&self.export),
            )?;
        }
        no_nested_mounts(&self.selected)?;
        same(
            &pin_directory(parent, &self.leaf)?,
            &self.export,
            &self.selected,
        )
    }
}

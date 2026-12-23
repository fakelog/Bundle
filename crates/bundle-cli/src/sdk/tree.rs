//! Traverse through directory descriptors; never use a display path for IO.
use super::elf;
use bundle_core::Result;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, copy},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

pub(super) const MAX_DEPTH: usize = 12;
pub(super) const MAX_ENTRIES: usize = 4096;
pub(super) const MAX_ELFS: usize = 128;
pub(super) const MAX_ELF_SIZE: u64 = 64 * 1024 * 1024;
pub(super) const MAX_TOTAL_ELF_SIZE: u64 = 256 * 1024 * 1024;
const PREFIX: u64 = 4097;
const MAX_SYMLINKS: usize = 12;

#[derive(Serialize)]
pub(super) struct Notice {
    pub code: &'static str,
    pub path: super::PathName,
}

pub(super) struct Scan {
    pub objects: BTreeMap<PathBuf, elf::Elf>,
    pub notices: Vec<Notice>,
    pub symlinks: BTreeMap<PathBuf, PathBuf>,
    pub partial: bool,
    entries: usize,
    bytes: u64,
    elfs: usize,
    pub entrypoint_kind: &'static str,
    pub script_interpreter: Option<String>,
}

pub(super) struct Root {
    pub path: PathBuf,
    dir: File,
}

impl Root {
    pub fn open(root: &Path) -> Result<Self> {
        let path = root.canonicalize()?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)?;
        Ok(Self { path, dir })
    }
    pub fn checked_entrypoint(&self, p: &str) -> Result<PathBuf> {
        let canonical = self.path.join(p).canonicalize()?;
        let rel = canonical
            .strip_prefix(&self.path)
            .map_err(|_| "entrypoint must remain inside AppDir")?;
        let file = self.regular(rel)?;
        if file.metadata()?.permissions().mode() & 0o111 == 0 {
            return Err("entrypoint is not executable".into());
        }
        Ok(rel.to_owned())
    }
    pub fn regular(&self, path: &Path) -> Result<File> {
        let file = open_beneath(&self.dir, path, false)?;
        if !file.metadata()?.is_file() {
            return Err("expected regular input file".into());
        }
        Ok(file)
    }
    pub fn auto_manifest(&self, id: &str) -> Result<bundle_core::Manifest> {
        let link = self.path.join("AppRun");
        if link.is_symlink() && link.read_link()?.is_absolute() {
            return Err("absolute AppRun link".into());
        }
        let entry = self.checked_entrypoint("AppRun")?;
        let mut prefix = Vec::new();
        self.regular(&entry)?
            .take(PREFIX)
            .read_to_end(&mut prefix)?;
        let target = if prefix.len() < PREFIX as usize {
            std::str::from_utf8(&prefix)
                .ok()
                .and_then(crate::appdir::simple_launcher)
        } else {
            None
        };
        let entrypoint = target.or_else(|| entry.to_str()).ok_or("non-UTF8 AppRun")?;
        let mut m = bundle_core::Manifest::new(id.into(), entrypoint.into(), Vec::new());
        let paths = match dir_names(&self.dir, MAX_ENTRIES) {
            Ok(v) => v,
            // A too-large AppDir can be scanned only partially. The caller reports
            // the limit; choose an explicit manifest to certify metadata.
            Err(DirError::Limit) => return Ok(m),
            Err(DirError::Io) => return Err("cannot read the AppDir root".into()),
        };
        let mut desktop = paths
            .iter()
            .filter(|p| p.extension().is_some_and(|ext| ext == "desktop"));
        if let Some(path) = desktop.next() {
            if desktop.next().is_some() {
                return Err(
                    "multiple root .desktop entries: choose metadata with --manifest".into(),
                );
            }
            let canonical = self.path.join(path).canonicalize()?;
            let relative = canonical
                .strip_prefix(&self.path)
                .map_err(|_| "desktop entry must remain inside AppDir")?;
            let mut bytes = Vec::new();
            self.regular(relative)?
                .take(crate::appdir::MAX_DESKTOP + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > crate::appdir::MAX_DESKTOP {
                return Err("desktop entry exceeds 256 KiB; use --manifest".into());
            }
            m.desktop = Some(crate::appdir::parse_desktop(std::str::from_utf8(&bytes)?)?);
        }
        Ok(m)
    }
    pub fn scan(&self, entry: &Path) -> Result<Scan> {
        let mut s = Scan {
            objects: BTreeMap::new(),
            notices: Vec::new(),
            symlinks: BTreeMap::new(),
            partial: false,
            entries: 0,
            bytes: 0,
            elfs: 0,
            entrypoint_kind: "other",
            script_interpreter: None,
        };
        s.file(self.regular(entry)?, entry, true)?;
        s.walk(&self.dir, Path::new(""), 0, entry);
        s.notices
            .sort_by(|a, b| (&a.path, &a.code).cmp(&(&b.path, &b.code)));
        Ok(s)
    }
}

// Anchored opens, no final or intermediate symlink traversal. Directory walking
// holds the descriptor it scans, so a concurrent rename cannot redirect reads.
fn open_beneath(parent: &File, path: &Path, directory: bool) -> std::io::Result<File> {
    if path
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(std::io::Error::other("invalid relative scan path"));
    }
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: Linux open_how is an extensible struct with required zero padding.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    how.flags = (libc::O_CLOEXEC
        | if directory {
            libc::O_RDONLY | libc::O_DIRECTORY
        } else {
            libc::O_PATH
        }) as u64;
    // SAFETY: descriptor is live; path is NUL-terminated; how remains live.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            path.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    if directory {
        return Ok(file);
    }
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("expected regular input file"));
    }
    // Reopen only the checked descriptor, never a name controlled by the tree.
    File::open(proc_path(&file))
}

fn proc_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

enum DirError {
    Limit,
    Io,
}
fn dir_names(dir: &File, limit: usize) -> std::result::Result<Vec<PathBuf>, DirError> {
    let mut names = Vec::new();
    for entry in fs::read_dir(proc_path(dir)).map_err(|_| DirError::Io)? {
        if names.len() >= limit {
            return Err(DirError::Limit);
        }
        names.push(PathBuf::from(entry.map_err(|_| DirError::Io)?.file_name()));
    }
    names.sort_unstable();
    Ok(names)
}

impl Scan {
    fn warn(&mut self, code: &'static str, p: &Path) {
        self.partial = true;
        self.notices.push(Notice {
            code,
            path: super::PathName::from(p),
        });
    }
    fn walk(&mut self, dir: &File, prefix: &Path, depth: usize, entry: &Path) {
        let subs = match dir_names(dir, MAX_ENTRIES.saturating_sub(self.entries)) {
            Ok(v) => v,
            Err(DirError::Limit) => {
                self.warn("entry_limit", prefix);
                self.entries = MAX_ENTRIES;
                return;
            }
            Err(DirError::Io) => {
                self.warn("unreadable_directory", prefix);
                return;
            }
        };
        self.entries += subs.len();
        let anchored = proc_path(dir);
        for sub in subs {
            let rel = prefix.join(&sub);
            let ty = match fs::symlink_metadata(anchored.join(&sub)) {
                Ok(x) => x.file_type(),
                Err(_) => {
                    self.warn("unreadable_entry", &rel);
                    continue;
                }
            };
            if ty.is_dir() {
                if depth >= MAX_DEPTH {
                    self.warn("depth_limit", &rel);
                    continue;
                }
                match open_beneath(dir, &sub, true) {
                    Ok(d) => self.walk(&d, &rel, depth + 1, entry),
                    Err(_) => self.warn("unreadable_directory", &rel),
                }
            } else if ty.is_symlink() {
                match fs::read_link(anchored.join(&sub)) {
                    Ok(target) => {
                        self.symlinks.insert(rel, target);
                    }
                    Err(_) => self.warn("unreadable_symlink", &rel),
                }
            } else if ty.is_file() && rel != entry {
                match open_beneath(dir, &sub, false) {
                    Ok(f) if f.metadata().is_ok_and(|m| m.is_file()) => {
                        if self.file(f, &rel, false).is_err() {
                            self.warn("unreadable_file", &rel);
                        }
                    }
                    _ => self.warn("unreadable_file", &rel),
                }
            }
        }
    }
    fn file(&mut self, mut file: File, path: &Path, entry: bool) -> Result<()> {
        let metadata = file.metadata()?;
        let mut prefix = Vec::new();
        (&mut file)
            .take(if entry { PREFIX } else { 4 })
            .read_to_end(&mut prefix)?;
        if prefix.starts_with(b"\x7fELF") {
            if entry {
                self.entrypoint_kind = "elf";
            }
            if self.elfs >= MAX_ELFS {
                self.warn("elf_count_limit", path);
                return Ok(());
            }
            if metadata.len() > MAX_ELF_SIZE {
                self.warn("elf_size_limit", path);
                return Ok(());
            }
            if self.bytes.saturating_add(metadata.len()) > MAX_TOTAL_ELF_SIZE {
                self.warn("elf_total_size_limit", path);
                return Ok(());
            }
            self.elfs += 1;
            self.bytes += metadata.len();
            file.rewind()?;
            let mut snapshot = tempfile::tempfile()?;
            let written = copy(&mut file.take(metadata.len() + 1), &mut snapshot)?;
            if written != metadata.len() {
                self.warn("elf_changed_during_read", path);
                return Ok(());
            }
            snapshot.rewind()?;
            match elf::inspect(snapshot) {
                Ok((parsed, warnings)) => {
                    if warnings {
                        self.warn("readelf_diagnostic", path);
                    }
                    if !parsed.version_requirements_complete {
                        self.warn("elf_version_requirements_unavailable", path);
                    }
                    self.objects.insert(path.to_owned(), parsed);
                }
                Err(_) => self.warn("elf_unreadable_or_reader_limit", path),
            }
        } else if entry && prefix.starts_with(b"#!") {
            self.entrypoint_kind = "script";
            let line = prefix.split(|&b| b == b'\n').next().unwrap_or_default();
            if line.len() > 255 || line.contains(&0) {
                self.warn("unreadable_shebang", path);
            } else if let Ok(interpreter) = std::str::from_utf8(&line[2..]) {
                self.script_interpreter = interpreter
                    .split_ascii_whitespace()
                    .next()
                    .map(str::to_owned);
                if self.script_interpreter.is_none() {
                    self.warn("unreadable_shebang", path);
                }
            } else {
                self.warn("unreadable_shebang", path);
            }
        }
        Ok(())
    }

    // A basename alias can point to an already inspected ELF. Symlinked
    // directories are deliberately not modeled as search paths.
    pub fn alias(&self, path: &Path) -> Option<&Path> {
        let mut path = path.to_owned();
        for _ in 0..=MAX_SYMLINKS {
            if let Some((actual, _)) = self.objects.get_key_value(&path) {
                return Some(actual);
            }
            let target = self.symlinks.get(&path)?;
            if target.is_absolute() {
                return None;
            }
            path = normalize(&path.parent()?.join(target))?;
        }
        None
    }
}

pub(super) fn normalize(path: &Path) -> Option<PathBuf> {
    let mut result = PathBuf::new();
    for item in path.components() {
        match item {
            Component::Normal(name) => result.push(name),
            Component::CurDir => (),
            Component::ParentDir if result.pop() => (),
            _ => return None,
        }
    }
    Some(result)
}

pub(super) fn read_explicit_manifest(p: &Path) -> Result<bundle_core::Manifest> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(p)?;
    if !file.metadata()?.is_file() {
        return Err("expected regular SDK manifest file".into());
    }
    crate::read_manifest_from(p, File::open(proc_path(&file))?)
}

//! A stage owns only its random wrapper and the inodes the copier recorded as
//! newly created beneath it. There is deliberately no deletion on Drop: after
//! rename the selected destination must never be visited by a cleanup path.
use crate::profile_transfer::{fd_path, pin_child};
use bundle_core::Result;
use std::{
    cell::RefCell,
    collections::{BTreeMap, btree_map::Entry},
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata, Permissions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

const CHANGED: &str = "exchange stage identity or contents changed; preserve it for inspection";
const ROOT: &str = "payload";
const MAX_ENTRIES: usize = 100_000;
const MAX_DEPTH: usize = 64;

#[derive(PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn from(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            links: m.nlink(),
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }

    fn dir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }

    fn shape(&self, b: &Self) -> bool {
        self.dev == b.dev
            && self.ino == b.ino
            && self.uid == b.uid
            && self.gid == b.gid
            && self.mode == b.mode
    }

    fn owned(&self, finished: bool) -> bool {
        // SAFETY: geteuid takes no arguments.
        let uid = unsafe { libc::geteuid() };
        let expected = if self.dir() { 0o700 } else { 0o600 };
        self.uid == uid
            && (self.dir() || self.mode & libc::S_IFMT == libc::S_IFREG && self.links == 1)
            && self.mode & 0o7077 == 0
            && (!finished || self.mode & 0o7777 == expected)
    }
}

struct Node {
    stamp: Stamp,
    sealed: bool,
    children: BTreeMap<OsString, Node>,
}

impl Node {
    fn check(&self, pin: &File) -> Result<()> {
        if self.stamp != Stamp::from(&pin.metadata()?) {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn validate(&self, pin: &File, complete: bool) -> Result<()> {
        if complete && !self.sealed {
            return Err(CHANGED.into());
        }
        self.check(pin)?;
        if self.stamp.dir() {
            exact_names(pin, &self.children)?;
            for (name, child) in &self.children {
                child.validate(&pin_child(pin, name)?, complete)?;
            }
            self.check(pin)?;
        }
        Ok(())
    }

    fn erase(&self, parent: &File, name: &OsStr, anchor: &dyn Fn() -> Result<()>) -> Result<()> {
        let pin = pin_child(parent, name)?;
        self.check(&pin)?;
        let mut expected = Stamp::from(&pin.metadata()?);
        if self.stamp.dir() {
            for (child_name, child) in &self.children {
                let here = || -> Result<()> {
                    anchor()?;
                    if expected != Stamp::from(&pin_child(parent, name)?.metadata()?) {
                        return Err(CHANGED.into());
                    }
                    Ok(())
                };
                child.erase(&pin, child_name, &here)?;
                let now = Stamp::from(&pin.metadata()?);
                if !self.stamp.shape(&now) {
                    return Err(CHANGED.into());
                }
                expected = now;
            }
            if !empty(&pin)? {
                return Err(CHANGED.into());
            }
            File::open(fd_path(&pin))?.sync_all()?;
        }
        anchor()?;
        if expected != Stamp::from(&pin_child(parent, name)?.metadata()?) {
            return Err(CHANGED.into());
        }
        unlink(parent, name, self.stamp.dir())
    }
}

fn exact_names(dir: &File, entries: &BTreeMap<OsString, Node>) -> Result<()> {
    let mut n = 0usize;
    for entry in fs::read_dir(fd_path(dir))? {
        if n == entries.len() || !entries.contains_key(&entry?.file_name()) {
            return Err(CHANGED.into());
        }
        n += 1;
    }
    if n != entries.len() {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn empty(dir: &File) -> io::Result<bool> {
    Ok(fs::read_dir(fd_path(dir))?.next().transpose()?.is_none())
}

fn unlink(dir: &File, name: &OsStr, directory: bool) -> Result<()> {
    let c = CString::new(name.as_bytes())?;
    // SAFETY: dir and the component C string are live. AT_REMOVEDIR atomically
    // refuses nonempty directories; neither flag follows links.
    let rc = unsafe {
        libc::unlinkat(
            dir.as_raw_fd(),
            c.as_ptr(),
            if directory { libc::AT_REMOVEDIR } else { 0 },
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[derive(Default)]
struct Journal {
    // Store each component once, never the absolute prefix for every entry.
    nodes: BTreeMap<OsString, Node>,
    count: usize,
}

fn components(path: &Path) -> Result<Vec<&OsStr>> {
    let mut parts = Vec::new();
    for s in path.as_os_str().as_bytes().split(|b| *b == b'/') {
        if s.is_empty()
            || s == b"."
            || s == b".."
            || s.len() > 255
            || s.contains(&0)
            || parts.len() == MAX_DEPTH
        {
            return Err(CHANGED.into());
        }
        parts.push(OsStr::from_bytes(s));
    }
    if parts.first().copied() != Some(OsStr::new(ROOT)) {
        return Err(CHANGED.into());
    }
    Ok(parts)
}

impl Journal {
    fn parent(&mut self, prefix: &[&OsStr]) -> Result<&mut BTreeMap<OsString, Node>> {
        let mut children = &mut self.nodes;
        for name in prefix {
            let entry = children.get_mut(*name).ok_or(CHANGED)?;
            if !entry.stamp.dir() || entry.sealed {
                return Err(CHANGED.into());
            }
            children = &mut entry.children;
        }
        Ok(children)
    }
}

pub(super) struct Stage {
    pub(super) name: String,
    pub(super) file: File,
    parent: File,
    journal: RefCell<Journal>,
}

impl Stage {
    pub(super) fn new(parent: &File) -> Result<Self> {
        let parent = parent.try_clone()?;
        for _ in 0..8 {
            let mut random = [0u8; 16];
            File::open("/dev/urandom")?.read_exact(&mut random)?;
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let name = format!(".bundle-exchange-{suffix}");
            let c = CString::new(name.as_bytes())?;
            // SAFETY: generated single component, pinned parent FD.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(e.into());
            }
            // After mkdir we never unlink a directory that we failed to pin.
            let setup = || -> Result<File> {
                let pin = pin_child(&parent, name.as_ref())?;
                let m = pin.metadata()?;
                // SAFETY: geteuid takes no arguments.
                if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
                    return Err(CHANGED.into());
                }
                // Reopen a pinned inode, not its user-writable original name.
                // First neutralize even a restrictive umask / inherited setgid.
                fs::set_permissions(fd_path(&pin), Permissions::from_mode(0o700))?;
                let file = File::open(fd_path(&pin))?;
                for attr in [c"system.posix_acl_access", c"system.posix_acl_default"] {
                    // SAFETY: live ordinary directory and static NUL-terminated xattr name.
                    if unsafe { libc::fremovexattr(file.as_raw_fd(), attr.as_ptr()) } != 0 {
                        let e = io::Error::last_os_error();
                        if !matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
                            return Err(e.into());
                        }
                    }
                }
                file.set_permissions(Permissions::from_mode(0o700))?;
                let stamp = Stamp::from(&file.metadata()?);
                if !stamp.dir()
                    || !stamp.owned(true)
                    || !empty(&file)?
                    || stamp != Stamp::from(&pin_child(&parent, name.as_ref())?.metadata()?)
                {
                    return Err(CHANGED.into());
                }
                file.sync_all()?;
                parent.sync_all()?;
                Ok(file)
            };
            let file = setup().map_err(|e| {
                let parent_label = fs::read_link(fd_path(&parent)).unwrap_or_else(|_| PathBuf::from("<selected staging parent>"));
                format!("could not initialize reserved exchange stage {:?}: {e}; inspect it before retrying", parent_label.join(&name))
            })?;
            return Ok(Self {
                name,
                file,
                parent,
                journal: Default::default(),
            });
        }
        Err("could not reserve a unique exchange stage".into())
    }

    pub(super) fn linked(&self) -> Result<()> {
        let m = Stamp::from(&self.file.metadata()?);
        let n = Stamp::from(&pin_child(&self.parent, self.name.as_ref())?.metadata()?);
        if !m.dir() || !m.owned(true) || !m.shape(&n) {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    pub(super) fn record(&self, path: &Path, file: &File) -> Result<()> {
        let parts = components(path)?;
        let (last, prefix) = parts.split_last().ok_or(CHANGED)?;
        let stamp = Stamp::from(&file.metadata()?);
        if !stamp.owned(false) {
            return Err(CHANGED.into());
        }
        let mut j = self.journal.borrow_mut();
        if j.count == MAX_ENTRIES {
            return Err("exchange stage exceeded entry budget".into());
        }
        match j.parent(prefix)?.entry((*last).to_owned()) {
            Entry::Vacant(v) => {
                v.insert(Node {
                    stamp,
                    sealed: false,
                    children: BTreeMap::new(),
                });
            }
            Entry::Occupied(_) => return Err(CHANGED.into()),
        }
        j.count += 1;
        Ok(())
    }

    pub(super) fn finish(&self, path: &Path, file: &File) -> Result<()> {
        let parts = components(path)?;
        let (last, prefix) = parts.split_last().ok_or(CHANGED)?;
        let mut j = self.journal.borrow_mut();
        let entry = j.parent(prefix)?.get_mut(*last).ok_or(CHANGED)?;
        let now = Stamp::from(&file.metadata()?);
        if entry.sealed
            || now.dev != entry.stamp.dev
            || now.ino != entry.stamp.ino
            || now.dir() != entry.stamp.dir()
            || !now.owned(true)
        {
            return Err(CHANGED.into());
        }
        entry.sealed = true;
        entry.stamp = now;
        Ok(())
    }

    /// A copy failed with the original creation descriptor still live. Match it
    /// to the actual name through recorded ancestors, and account for only the
    /// length written through that description or the exact recorded children.
    /// Keep sealed=false: this checkpoint permits cleanup, never publication.
    pub(super) fn checkpoint(&self, path: &Path, file: &File) -> Result<()> {
        self.linked()?;
        let parts = components(path)?;
        let (last, prefix) = parts.split_last().ok_or(CHANGED)?;
        let mut dir = self.file.try_clone()?;
        let mut j = self.journal.borrow_mut();
        let mut children = &mut j.nodes;
        for part in prefix {
            let saved = children.get_mut(*part).ok_or(CHANGED)?;
            let next = pin_child(&dir, part)?;
            let now = Stamp::from(&next.metadata()?);
            // Directory timestamps and nlink may have changed by our own creates.
            // Mode can only have narrowed/normalized from the creation umask.
            if !now.dir()
                || !now.owned(true)
                || now.dev != saved.stamp.dev
                || now.ino != saved.stamp.ino
                || now.gid != saved.stamp.gid
                || saved.sealed
            {
                return Err(CHANGED.into());
            }
            dir = next;
            children = &mut saved.children;
        }
        let node = children.get_mut(*last).ok_or(CHANGED)?;
        let now = Stamp::from(&file.metadata()?);
        if node.sealed
            || !now.owned(true)
            || now.dev != node.stamp.dev
            || now.ino != node.stamp.ino
            || now.gid != node.stamp.gid
            || now.dir() != node.stamp.dir()
            || now != Stamp::from(&pin_child(&dir, last)?.metadata()?)
        {
            return Err(CHANGED.into());
        }
        if now.dir() {
            exact_names(file, &node.children)?;
            for (name, child) in &node.children {
                child.check(&pin_child(file, name)?)?;
            }
        } else {
            // SAFETY: SEEK_CUR with offset zero only queries this description's
            // current position. It doesn't seek, change the file or read data.
            let end = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) };
            if end < 0 || end as u64 != now.len {
                return Err(CHANGED.into());
            }
        }
        self.linked()?;
        if now != Stamp::from(&pin_child(&dir, last)?.metadata()?) {
            return Err(CHANGED.into());
        }
        node.stamp = now;
        Ok(())
    }

    pub(super) fn validate_payload(&self) -> Result<()> {
        self.linked()?;
        let j = self.journal.borrow();
        exact_names(&self.file, &j.nodes)?;
        j.nodes
            .get(OsStr::new(ROOT))
            .ok_or(CHANGED)?
            .validate(&pin_child(&self.file, OsStr::new(ROOT))?, true)?;
        self.linked()
    }

    pub(super) fn root_unchanged(&self) -> Result<()> {
        self.linked()?;
        let j = self.journal.borrow();
        exact_names(&self.file, &j.nodes)?;
        let node = j.nodes.get(OsStr::new(ROOT)).ok_or(CHANGED)?;
        if !node.sealed {
            return Err(CHANGED.into());
        }
        node.check(&pin_child(&self.file, OsStr::new(ROOT))?)
    }

    /// Before publication only. A changed, unsealed partial write is retained,
    /// rather than guessing that the inode/name still denotes our work.
    pub(super) fn clean(&self) -> Result<()> {
        self.linked()?;
        let j = self.journal.borrow();
        exact_names(&self.file, &j.nodes)?;
        if let Some(node) = j.nodes.get(OsStr::new(ROOT)) {
            let name = OsStr::new(ROOT);
            node.validate(&pin_child(&self.file, name)?, false)?;
            node.erase(&self.file, name, &|| self.linked())?;
        }
        self.clean_empty()
    }

    /// After publication only the empty stage is eligible for removal.
    pub(super) fn clean_empty(&self) -> Result<()> {
        self.linked()?;
        if !empty(&self.file)? {
            return Err(CHANGED.into());
        }
        self.file.sync_all()?;
        self.linked()?;
        unlink(&self.parent, self.name.as_ref(), true)?;
        self.parent.sync_all()?;
        Ok(())
    }
}

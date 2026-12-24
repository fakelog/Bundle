//! Bounded metadata preflight for explicit cache operations. The retained plan
//! records names privately so a deletion never acts on a freshly discovered entry.
use crate::profile_transfer::{fd_path, pin_child};
use bundle_core::Result;
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata},
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
};

const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_PLAN_BYTES: usize = 256 * 1024 * 1024;
const CHANGED: &str = "cache tree changed; stop and inspect the selected hold";
const UNSUPPORTED: &str =
    "cache tree must contain only owned directories and singly linked regular files";

#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn of(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            links: m.nlink(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }

    fn dir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }

    fn check(&self, pin: &File, after_children: bool) -> Result<()> {
        let now = Self::of(&pin.metadata()?);
        // Child removals change the parent directory's timestamps, length,
        // and link count, but not its inode, type, owner or permissions.
        let matches = if after_children && self.dir() {
            self.dev == now.dev
                && self.ino == now.ino
                && self.mode == now.mode
                && self.uid == now.uid
                && self.gid == now.gid
        } else {
            self == &now
        };
        if !matches {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

// Check effective credentials (including ACL/LSM decisions), without opening
// a file or reading bytes. No pathname fallback on unsupported kernels.
fn access(pin: &File, mode: libc::c_int) -> Result<()> {
    // SAFETY: AT_EMPTY_PATH names the inode already pinned by the live fd.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            pin.as_raw_fd(),
            c"".as_ptr(),
            mode,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    };
    if rc == -1 {
        return Err(format!(
            "cache entry access check failed: {}",
            io::Error::last_os_error()
        )
        .into());
    }
    Ok(())
}

#[derive(Default)]
struct Budget {
    entries: usize,
    bytes: usize,
}

struct Node {
    stamp: Stamp,
    children: Vec<(OsString, Node)>,
}

impl Budget {
    fn charge(&mut self, depth: usize, name_len: usize) -> Result<()> {
        self.entries += 1;
        if depth > MAX_DEPTH || self.entries > MAX_ENTRIES {
            return Err("cache tree exceeds depth or entry limit".into());
        }
        self.add_bytes(name_len)
    }

    fn add_bytes(&mut self, extra: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(extra)
            .ok_or("cache plan size overflow")?;
        if self.bytes > MAX_PLAN_BYTES {
            return Err("cache tree exceeds metadata plan limit".into());
        }
        Ok(())
    }

    fn reserve_child(&mut self, children: &mut Vec<(OsString, Node)>) -> Result<()> {
        let old = children.capacity();
        if children.len() == old {
            let extra = old.max(1);
            let item = std::mem::size_of::<(OsString, Node)>();
            self.add_bytes(extra * item)?;
            children.try_reserve_exact(extra)?;
            // try_reserve_exact may round up on some allocators.
            self.add_bytes((children.capacity() - old - extra) * item)?;
        }
        Ok(())
    }
}

impl Node {
    fn inspect(pin: &File, depth: usize, budget: &mut Budget, name_len: usize) -> Result<Self> {
        budget.charge(depth, name_len)?;
        let meta = pin.metadata()?;
        // SAFETY: geteuid takes no arguments.
        if meta.uid() != unsafe { libc::geteuid() }
            || !(meta.is_dir() || meta.is_file() && meta.nlink() == 1)
        {
            return Err(UNSUPPORTED.into());
        }
        let stamp = Stamp::of(&meta);
        let mut children = Vec::new();
        if stamp.dir() {
            access(pin, libc::R_OK | libc::X_OK)?;
            for entry in fs::read_dir(fd_path(pin))? {
                let name = entry?.file_name();
                let child = pin_child(pin, &name)?;
                budget.reserve_child(&mut children)?;
                let node = Self::inspect(&child, depth + 1, budget, name.capacity())?;
                children.push((name, node));
            }
            children.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            if children.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(CHANGED.into());
            }
        } else {
            access(pin, libc::R_OK)?;
        }
        stamp.check(pin, false)?;
        Ok(Self { stamp, children })
    }

    fn validate(&self, pin: &File, for_erase: bool) -> Result<()> {
        self.stamp.check(pin, false)?;
        if !self.stamp.dir() {
            return access(pin, libc::R_OK);
        }
        let write = if for_erase && !self.children.is_empty() {
            libc::W_OK
        } else {
            0
        };
        access(pin, libc::R_OK | libc::X_OK | write)?;
        // Bounded enumeration plus a check of every expected label detects a
        // newly added name as well as replacement under an existing name.
        let mut count = 0;
        for entry in fs::read_dir(fd_path(pin))? {
            let name = entry?.file_name();
            if count == self.children.len()
                || self
                    .children
                    .binary_search_by(|(key, _)| key.cmp(&name))
                    .is_err()
            {
                return Err(CHANGED.into());
            }
            count += 1;
        }
        if count != self.children.len() {
            return Err(CHANGED.into());
        }
        for (name, node) in &self.children {
            node.validate(&pin_child(pin, name)?, for_erase)?;
        }
        self.stamp.check(pin, false)
    }

    fn erase(
        &self,
        parent: &File,
        name: &OsStr,
        removed: &mut u64,
        ancestors: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let pin = pin_child(parent, name)?;
        self.stamp.check(&pin, false)?;
        let mut expected = self.stamp.clone();
        if expected.dir() {
            let initial = *removed;
            let work = (|| -> Result<()> {
                for (child, node) in &self.children {
                    let here = || -> Result<()> {
                        ancestors()?;
                        expected.check(&pin_child(parent, name)?, false)
                    };
                    node.erase(&pin, child, removed, &here)?;
                    // Our direct unlink changed this directory. Adopt the new
                    // timestamps only on the same still-supported directory;
                    // check them on the next unlink through this ancestor.
                    self.stamp.check(&pin, true)?;
                    expected = Stamp::of(&pin.metadata()?);
                }
                // AT_REMOVEDIR also enforces emptiness atomically at unlink.
                if fs::read_dir(fd_path(&pin))?.next().transpose()?.is_some() {
                    return Err(CHANGED.into());
                }
                Ok(())
            })();
            if *removed != initial {
                // Preserve already-removed directory entries also on partial
                // failure. A surviving external writer or I/O error is not
                // recoverable by replaying the operation automatically.
                if let Err(e) = File::open(fd_path(&pin)).and_then(|f| f.sync_all()) {
                    return Err(match work {
                        Err(err) => format!("{err}; partial cache persistence unknown: {e}"),
                        Ok(()) => format!("partial cache persistence unknown: {e}"),
                    }
                    .into());
                }
            }
            work?;
        }
        // Check that the chain is still attached below the reviewed hold. A
        // noncooperating same-UID writer can still race the final name syscall.
        ancestors()?;
        let current = pin_child(parent, name)?;
        expected.check(&current, false)?;
        let name = CString::new(name.as_bytes())?;
        let flags = if self.stamp.dir() {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        // SAFETY: name is exactly one NUL-terminated component of this directory.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        *removed += 1;
        Ok(())
    }
}

pub(super) struct Plan(Node);

impl Plan {
    pub(super) fn inspect(pin: &File) -> Result<Self> {
        if !pin.metadata()?.is_dir() {
            return Err("cache root is not a directory".into());
        }
        Ok(Self(Node::inspect(pin, 0, &mut Budget::default(), 0)?))
    }

    pub(super) fn empty(&self) -> bool {
        self.0.children.is_empty()
    }

    pub(super) fn unchanged(&self, pin: &File) -> Result<()> {
        self.0.validate(pin, false)
    }

    // Constant-size check just before the rename, after the full validation
    // under the still-held profile lock.
    pub(super) fn root_unchanged(&self, pin: &File) -> Result<()> {
        self.0.stamp.check(pin, false)
    }

    pub(super) fn erase(
        &self,
        parent: &File,
        name: &OsStr,
        removed: &mut u64,
        anchor: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        if !name.to_str().is_some_and(super::valid_id) {
            return Err("expected a generated cache hold ID".into());
        }
        let root = pin_child(parent, name)?;
        access(parent, libc::W_OK | libc::X_OK)?;
        self.0.validate(&root, true)?;
        anchor()?;
        self.0.erase(parent, name, removed, anchor)
    }
}

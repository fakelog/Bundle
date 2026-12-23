//! Copy exactly one selected object. Receipts store names and stamps, never
//! source descriptors for every entry. This bounds memory as well as live FDs.
use super::stage::Stage;
use crate::profile_transfer::{fd_path, pin_child};
use bundle_core::Result;
use std::{
    ffi::{CStr, CString, OsStr, OsString},
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::Path,
};

const FILE_LIMIT: u64 = 4 << 30;
const TOTAL_LIMIT: u64 = 16 << 30;
const ENTRY_LIMIT: usize = 100_000;
const DEPTH_LIMIT: usize = 64;
const CHANGED: &str = "selected data changed during exchange; refusing publication";

#[derive(Eq, PartialEq)]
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

    fn check(&self, file: &File) -> Result<()> {
        if *self != Self::of(&file.metadata()?) {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn dir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }
}

fn component(name: &OsStr) -> Result<CString> {
    let s = name.as_bytes();
    if s.is_empty() || s.len() > 255 || s == b"." || s == b".." || s.contains(&b'/') {
        return Err("expected a single ordinary entry name".into());
    }
    Ok(CString::new(s)?)
}

#[derive(Default)]
struct Budget {
    count: usize,
    bytes: u64,
}

impl Budget {
    fn enter(&mut self, depth: usize, m: &Metadata) -> Result<()> {
        if depth > DEPTH_LIMIT || self.count >= ENTRY_LIMIT {
            return Err("exchange exceeds 64 levels or 100,000 entries".into());
        }
        self.count += 1;
        // SAFETY: geteuid takes no arguments.
        if m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o022 != 0
            || !(m.is_dir() || (m.is_file() && m.nlink() == 1))
        {
            return Err("exchange requires owned, non-group/world-writable directories or singly linked regular files; no symlinks or special objects".into());
        }
        if m.is_file() {
            self.bytes = self
                .bytes
                .checked_add(m.len())
                .ok_or("exchange byte count overflow")?;
            if m.len() > FILE_LIMIT || self.bytes > TOTAL_LIMIT {
                return Err("exchange exceeds 4 GiB per file or 16 GiB total".into());
            }
        }
        Ok(())
    }
}

// A new open-file description for each pass. O_NOATIME avoids needlessly
// changing source access times. Opening the procfs descriptor rather than the
// original name keeps the just-checked inode pinned through this transition.
fn reader(pin: &File, directory: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_NOATIME | libc::O_NONBLOCK | if directory { libc::O_DIRECTORY } else { 0 },
        )
        .open(fd_path(pin))
}

struct Listing(*mut libc::DIR);
impl Drop for Listing {
    fn drop(&mut self) {
        // SAFETY: fdopendir transferred the descriptor to this stream.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn names(pin: &File, mut visit: impl FnMut(&OsStr) -> Result<()>) -> Result<()> {
    // Check directory search access explicitly, including for an empty directory
    // where no child lookup would otherwise detect a missing search bit.
    // SAFETY: AT_EMPTY_PATH refers to the live, already pinned inode.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            pin.as_raw_fd(),
            c"".as_ptr(),
            libc::R_OK | libc::X_OK,
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let dir = reader(pin, true)?;
    // SAFETY: the descriptor is a readable directory. On error File still owns it.
    let raw = unsafe { libc::fdopendir(dir.as_raw_fd()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let _ = dir.into_raw_fd();
    let stream = Listing(raw);
    loop {
        // SAFETY: this thread owns the stream; the entry stays valid through
        // visit (recursive calls use different streams). A null entry with zero
        // errno is EOF. Dot entries are traversal syntax, not payload children.
        let entry = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(stream.0)
        };
        if entry.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(e.into())
            };
        }
        // SAFETY: readdir guarantees a NUL-terminated d_name.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            visit(OsStr::from_bytes(name))?;
        }
    }
}

fn clear_acl(file: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: valid FD and NUL-terminated POSIX ACL attribute name.
    if unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) } != 0 {
        let e = io::Error::last_os_error();
        if !matches!(
            e.raw_os_error(),
            Some(libc::ENODATA) | Some(libc::EOPNOTSUPP)
        ) {
            return Err(e);
        }
    }
    Ok(())
}

fn private_output(file: &File, directory: bool) -> Result<()> {
    // A host parent may supply POSIX default ACLs. Never propagate them into
    // staged data. Kernel-assigned security labels are not source attributes.
    if directory {
        clear_acl(file, c"system.posix_acl_default")?;
    }
    clear_acl(file, c"system.posix_acl_access")?;
    file.set_permissions(Permissions::from_mode(if directory {
        0o700
    } else {
        0o600
    }))?;
    Ok(())
}

fn output(
    parent: &File,
    name: &OsStr,
    directory: bool,
    stage: &Stage,
    path: &Path,
) -> Result<File> {
    let c = component(name)?;
    if directory {
        // SAFETY: parent is pinned and name is one validated component.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let pin = pin_child(parent, name)?;
        let m = pin.metadata()?;
        // SAFETY: geteuid takes no arguments. Refuse surprise objects.
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err("new exchange directory was replaced or is not private".into());
        }
        stage.record(path, &pin)?;
        // Owner may have a restrictive umask. Use the pinned inode to add
        // owner access before reopening it, not the mutable staging name.
        fs::set_permissions(fd_path(&pin), Permissions::from_mode(0o700))?;
        let out = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
            .open(fd_path(&pin))?;
        Ok(out)
    } else {
        // SAFETY: O_EXCL and O_NOFOLLOW require an unused component in the
        // pinned directory. Mode is explicit because O_CREAT is present.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful openat returned a newly owned descriptor.
        let out = unsafe { File::from_raw_fd(fd) };
        stage.record(path, &out)?;
        Ok(out)
    }
}

struct Node {
    source: Stamp,
    children: Vec<(OsString, Node)>,
}

impl Node {
    // Inspect the whole selection and its effective read/search access before
    // creating payload. A bad final child must not strand a multi-GiB copy.
    // Edits after preflight are detected rather than incorporated as new input.
    fn inspect(parent: &File, name: &OsStr, depth: usize, budget: &mut Budget) -> Result<Self> {
        component(name)?;
        let pin = pin_child(parent, name)?;
        let m = pin.metadata()?;
        budget.enter(depth, &m)?;
        let stamp = Stamp::of(&m);
        let mut children = Vec::new();
        if stamp.dir() {
            names(&pin, |child_name| {
                let child = Self::inspect(&pin, child_name, depth + 1, budget)?;
                children.push((child_name.to_os_string(), child));
                Ok(())
            })?;
            children.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            if children.windows(2).any(|p| p[0].0 == p[1].0) {
                return Err(CHANGED.into());
            }
        } else {
            // Read permission without consuming content or changing atime.
            stamp.check(&reader(&pin, false)?)?;
        }
        stamp.check(&pin)?;
        stamp.check(&pin_child(parent, name)?)?;
        Ok(Self {
            source: stamp,
            children,
        })
    }

    fn materialize(
        &self,
        source_parent: &File,
        source_name: &OsStr,
        out_parent: &File,
        out_name: &OsStr,
        stage: &Stage,
        path: &Path,
    ) -> Result<()> {
        let source = pin_child(source_parent, source_name)?;
        let stamp = &self.source;
        stamp.check(&source)?;
        let mut out = output(out_parent, out_name, stamp.dir(), stage, path)?;
        let mut populate = || -> Result<()> {
            private_output(&out, stamp.dir())?;
            if stamp.dir() {
                for (name, child) in &self.children {
                    child.materialize(&source, name, &out, name, stage, &path.join(name))?;
                }
            } else {
                let mut input = reader(&source, false)?;
                stamp.check(&input)?;
                let copied = io::copy(&mut (&mut input).take(stamp.size), &mut out)?;
                if copied != stamp.size
                    || input.read(&mut [0u8; 1])? != 0
                    || out.metadata()?.len() != copied
                {
                    return Err(CHANGED.into());
                }
            }
            out.sync_all()?;
            Stamp::of(&out.metadata()?).check(&pin_child(out_parent, out_name)?)?;
            stamp.check(&source)?;
            stamp.check(&pin_child(source_parent, source_name)?)?;
            stage.finish(path, &out)
        };
        // On a legitimate partial write, record the known output only for
        // cleanup, never publication. The journal independently verifies the
        // anchored chain and write offset / exact child stamps. If in doubt it
        // preserves the stage; the original copy error remains the cause.
        if let Err(e) = populate() {
            let _ = stage.checkpoint(path, &out);
            return Err(e);
        }
        Ok(())
    }

    fn verify(&self, pin: &File) -> Result<()> {
        let stamp = &self.source;
        stamp.check(pin)?;
        if stamp.dir() {
            let mut count = 0;
            names(pin, |name| {
                if count >= self.children.len()
                    || self
                        .children
                        .binary_search_by(|(expected, _)| expected.as_os_str().cmp(name))
                        .is_err()
                {
                    return Err(CHANGED.into());
                }
                count += 1;
                Ok(())
            })?;
            if count != self.children.len() {
                return Err(CHANGED.into());
            }
            for (name, node) in &self.children {
                node.verify(&pin_child(pin, name)?)?;
            }
        }
        stamp.check(pin)
    }
}

pub(super) struct Receipt(Node);
impl Receipt {
    pub(super) fn unchanged(&self, source_parent: &File, source_name: &OsStr) -> Result<()> {
        self.0.verify(&pin_child(source_parent, source_name)?)
    }
    pub(super) fn root_unchanged(&self, source_parent: &File, source_name: &OsStr) -> Result<()> {
        self.0.source.check(&pin_child(source_parent, source_name)?)
    }
}

pub(super) fn copy(source_parent: &File, source_name: &OsStr, stage: &Stage) -> Result<Receipt> {
    let plan = Node::inspect(source_parent, source_name, 1, &mut Budget::default())?;
    plan.materialize(
        source_parent,
        source_name,
        &stage.file,
        OsStr::new("payload"),
        stage,
        Path::new("payload"),
    )?;
    Ok(Receipt(plan))
}

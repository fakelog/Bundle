use bundle_core::Result;
use bundle_format::Package;
use bundle_fs::tree;
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Read, Seek},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) const MEMFD_THRESHOLD: u64 = 64 * 1024 * 1024;
pub(super) const SEALS: i32 =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const RAMFS_MAGIC: libc::c_long = 0x858458f6; // linux/magic.h

fn require_disk(file: &File) -> io::Result<()> {
    let mut info = std::mem::MaybeUninit::uninit();
    // SAFETY: fstatfs initializes the struct on success for this live fd.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded.
    let kind: libc::c_long = unsafe { info.assume_init() }.f_type as _;
    if matches!(kind, libc::TMPFS_MAGIC | RAMFS_MAGIC) {
        return Err(io::Error::other("snapshot needs disk storage"));
    }
    Ok(())
}

fn disk_file(dir: &Path) -> io::Result<File> {
    // No directory entry, including during construction. O_EXCL forbids linking.
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
        .mode(0o400)
        .open(dir)?;
    require_disk(&file)?;
    Ok(file)
}

/// Create an anonymous snapshot only inside the caller's already validated,
/// pinned scratch directory. Do not reopen its pathname or try another root.
fn pinned_disk_file(dir: &File) -> io::Result<File> {
    let dir_meta = dir.metadata()?;
    if !dir_meta.is_dir() {
        return Err(io::Error::other("snapshot scratch must be a directory"));
    }
    require_disk(dir)?;
    // SAFETY: dir is a live, borrowed FD for a directory, "." is a NUL-
    // terminated literal, and O_TMPFILE requires the supplied mode argument.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_WRONLY | libc::O_TMPFILE | libc::O_EXCL | libc::O_CLOEXEC,
            0o400 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat succeeded and returned a fresh owned FD.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 0 || meta.dev() != dir_meta.dev() {
        return Err(io::Error::other(
            "snapshot scratch did not yield an anonymous file",
        ));
    }
    require_disk(&file)?;
    Ok(file)
}

fn disk_snapshot(source: &mut File, len: u64) -> Result<File> {
    let copy = disk_file(Path::new("/var/tmp")).or_else(|err| {
        let home = std::env::home_dir().ok_or(err)?;
        disk_file(&home)
    })?;
    finish_disk_snapshot(source, len, copy)
}

fn finish_disk_snapshot(source: &mut File, len: u64, mut copy: File) -> Result<File> {
    copy_exact(source, &mut copy, len)?;
    copy.sync_data()?;
    // Reopen only the anonymous inode, not the original scratch directory.
    // Drop the sole write handle before passing the immutable read view on.
    let reader = File::open(format!("/proc/self/fd/{}", copy.as_raw_fd()))?;
    drop(copy);
    Ok(reader)
}

fn copy_exact(source: &mut File, copy: &mut File, len: u64) -> Result<()> {
    if io::copy(&mut source.take(len), copy)? != len {
        return Err("bundle truncated while copying".into());
    }
    Ok(())
}

pub(super) fn snapshot(source: &mut File) -> Result<File> {
    snapshot_with(source, None, None, None, disk_snapshot)
}

/// Small snapshots and all recognized bounded tree-v1 snapshots are sealed
/// in memory. Larger non-tree sources require a caller-pinned disk directory
/// and have no fallback to system or HOME paths.
pub(super) fn snapshot_pinned_scratch(source: &mut File, scratch: Option<&File>) -> Result<File> {
    snapshot_pinned_scratch_prepared(source, scratch, None)
}

pub(super) fn snapshot_pinned_scratch_prepared(
    source: &mut File,
    scratch: Option<&File>,
    preparation: Option<SnapshotPreparation>,
) -> Result<File> {
    snapshot_with(source, None, None, preparation, |source, len| {
        let dir = scratch.ok_or("large verification snapshot requires pinned disk scratch")?;
        finish_disk_snapshot(source, len, pinned_disk_file(dir)?)
    })
}

/// Hard bound for the selected system-slot diagnosis ONLY; ordinary launch,
/// verification, package generation and generic explanation remain unchanged.
pub(super) const SYSTEM_INSPECT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Use the same anonymous snapshot/copy/seal algorithm, but require the exact
/// previously observed root-slot length in the one metadata sample deciding
/// the copy size, before rewind, allocation, scratch creation or content read.
/// On the large path, also authenticate the anonymous inode's RO procfd view
/// before dropping the sole write handle. No name or HOME fallback.
pub(super) fn snapshot_pinned_scratch_for_slot(
    source: &mut File,
    scratch: Option<&File>,
    expected_len: u64,
    preparation: SnapshotPreparation,
) -> Result<File> {
    if !(64..=SYSTEM_INSPECT_MAX_BYTES).contains(&expected_len) {
        return Err("system slot outside diagnostic snapshot size bound".into());
    }
    snapshot_with(
        source,
        Some(expected_len),
        None,
        Some(preparation),
        |source, len| {
            let dir = scratch.ok_or("large verification snapshot requires pinned disk scratch")?;
            let mut copy = pinned_disk_file(dir)?;
            copy_exact(source, &mut copy, len)?;
            copy.sync_data()?;
            let reader = super::system_apps::reopen_anonymous_inspection_snapshot(&copy)?;
            if reader.metadata()?.len() != len {
                return Err("anonymous system slot snapshot length changed".into());
            }
            drop(copy);
            Ok(reader)
        },
    )
}

fn snapshot_with(
    source: &mut File,
    expected_len: Option<u64>,
    expected_tree: Option<&Package>,
    preparation: Option<SnapshotPreparation>,
    large: impl FnOnce(&mut File, u64) -> Result<File>,
) -> Result<File> {
    let metadata = source.metadata()?;
    let len = metadata.len();
    if !metadata.is_file() || len < 64 {
        return Err("expected regular bundle of at least 64 bytes".into());
    }
    if expected_len.is_some_and(|expected| expected != len) {
        return Err(if expected_tree.is_some() {
            "verified tree-v1 source length changed before snapshot"
        } else {
            "system slot length changed before diagnostic snapshot"
        }
        .into());
    }
    // Before creating a memory or disk snapshot, classify only a recognized
    // tree footer on this same held source and sampled length. No authority
    // comes from this observation; the copied package still needs verification.
    let preparation = match preparation {
        Some(preparation) => {
            preparation.check(&metadata)?;
            preparation
        }
        None => SnapshotPreparation::from_meta(source, &metadata)?,
    };
    let tree_layout = preparation.tree;
    if let Some(layout) = &tree_layout {
        layout.check_source(source)?;
    }
    if let Some(package) = expected_tree {
        tree_layout
            .as_ref()
            .ok_or("verified tree-v1 source changed before snapshot")?
            .check_verified(package)?;
    }
    source.rewind()?;
    if len > MEMFD_THRESHOLD && tree_layout.is_none() {
        return large(source, len);
    }
    // A recognized tree-v1 package is bounded above before allocation and
    // always uses a fully sealed memfd, including above the legacy 64 MiB
    // threshold. No disk fallback is permitted for this recognized tree.
    // An unrecognized mutable source can still change after sampling; actual
    // tree launch independently requires a fully sealed immutable snapshot.
    // SAFETY: the name is a NUL-terminated literal. The new fd is owned here.
    let fd = unsafe {
        libc::memfd_create(
            c"bundle".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful memfd_create returned a fresh descriptor.
    let mut copy = unsafe { File::from_raw_fd(fd) };
    if tree_layout.is_some() && copy.as_raw_fd() < 3 {
        // The new tree's original snapshot may later be advertised by
        // a supervisor lease; reserve stdio slots without changing the
        // legacy memfd path. No profile or POSIX lease exists here yet.
        let duplicate = unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful F_DUPFD_CLOEXEC returned a fresh owned fd.
        copy = unsafe { File::from_raw_fd(duplicate) };
    }
    copy_exact(source, &mut copy, len)?;
    if let Some(layout) = &tree_layout {
        layout.check_source_end(source)?;
    }

    // SAFETY: F_ADD_SEALS takes an integer mask on a live descriptor.
    if unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if let Some(layout) = tree_layout {
        // Check the actual now-sealed output, never a reopened pathname.
        layout.check_copy(&mut copy)?;
    }
    copy.rewind()?;
    Ok(copy)
}

/// A single exact source observation for lazy pinned scratch selection and
/// the subsequent copy. Recognition is not package verification or trust.
/// Holding the sampled tree footer makes a later legacy substitution fail
/// even for small inputs which never need scratch.
pub struct SnapshotPreparation {
    dev: u64,
    ino: u64,
    len: u64,
    tree: Option<bundle_format::TreeCopyLayout>,
}
impl SnapshotPreparation {
    fn from_meta(source: &mut File, meta: &Metadata) -> Result<Self> {
        if !meta.is_file() || meta.len() < 64 {
            return Err("expected regular bundle of at least 64 bytes".into());
        }
        let tree = bundle_format::preflight_tree_copy(source, meta)?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            tree,
        })
    }

    fn check(&self, meta: &Metadata) -> Result<()> {
        if !meta.is_file() || (meta.dev(), meta.ino(), meta.len()) != (self.dev, self.ino, self.len)
        {
            return Err("snapshot source changed before copying".into());
        }
        Ok(())
    }

    pub fn needs_disk_scratch(&self) -> bool {
        self.len > MEMFD_THRESHOLD && self.tree.is_none()
    }

    /// Read only the retained bounded footer classification. This is not
    /// verification or trust, and does not sample the source again.
    #[doc(hidden)]
    pub fn recognized_tree(&self) -> bool {
        self.tree.is_some()
    }

    pub(super) fn check_slot_length(&self, expected: u64) -> Result<()> {
        if self.len != expected {
            return Err("system slot length changed before diagnostic snapshot".into());
        }
        Ok(())
    }
}

pub(super) fn prepare(source: &mut File) -> Result<SnapshotPreparation> {
    let meta = source.metadata()?;
    SnapshotPreparation::from_meta(source, &meta)
}

/// A fully verified tree source cannot switch to legacy/disk copying after
/// verification, including if its footer changes before the copy begins.
pub(super) fn verified_tree(source: &mut File, len: u64, package: &Package) -> Result<File> {
    if package.filesystem != tree::NAME {
        return Err("expected verified tree-v1 package".into());
    }
    snapshot_with(source, Some(len), Some(package), None, |_, _| {
        Err("tree-v1 requires an all-size sealed snapshot".into())
    })
}

/// The observation binds the actual original sealed file, not merely its
/// length or a peer's claimed format. Its immutable bytes still need full
/// package verification. Keep the witness when observing a running tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TreeSnapshotStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    flags: i32,
    fd_flags: i32,
}
impl TreeSnapshotStamp {
    fn sample(meta: &Metadata, flags: i32, fd_flags: i32) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            nlink: meta.nlink(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            flags,
            fd_flags,
        }
    }

    pub(super) fn matches_pin(&self, pin: &File) -> Result<bool> {
        let meta = pin.metadata()?;
        Ok(Self::sample(&meta, self.flags, self.fd_flags) == *self)
    }

    pub(super) fn read(file: &File) -> Result<Self> {
        let invalid = "tree-v1 requires an anonymous fully sealed memory snapshot";
        let meta = file.metadata()?;
        // SAFETY: these calls inspect only the original live descriptor.
        let (flags, fd_flags, seals) = unsafe {
            (
                libc::fcntl(file.as_raw_fd(), libc::F_GETFL),
                libc::fcntl(file.as_raw_fd(), libc::F_GETFD),
                libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS),
            )
        };
        let mut info = std::mem::MaybeUninit::uninit();
        // SAFETY: fstatfs initializes info on success.
        if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: fstatfs succeeded.
        let fs = unsafe { info.assume_init() }.f_type;
        if !meta.is_file()
            || meta.nlink() != 0
            || meta.uid() != unsafe { libc::geteuid() }
            || !(64..=tree::MAX_PACKAGE_BYTES).contains(&meta.len())
            || fs as libc::c_long != libc::TMPFS_MAGIC
            || flags < 0
            || flags & libc::O_PATH != 0
            || !matches!(flags & libc::O_ACCMODE, libc::O_RDONLY | libc::O_RDWR)
            || fd_flags < 0
            || fd_flags & libc::FD_CLOEXEC == 0
            || seals < 0
            || seals & SEALS != SEALS
        {
            return Err(invalid.into());
        }
        let stamp = Self::sample(&meta, flags, fd_flags);
        if stamp
            != Self::sample(
                &file.metadata()?,
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) },
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) },
            )
        {
            return Err(invalid.into());
        }
        Ok(stamp)
    }

    pub(super) fn require_package(&self, package: &Package) -> Result<()> {
        if package.filesystem != tree::NAME {
            return Err("expected tree-v1 snapshot".into());
        }
        tree::check_layout(package.offset, package.size, self.len)?;
        Ok(())
    }
}

/// All actual verified tree snapshots must have strict all-size custody.
/// A mutable source whose earlier footer was not recognized may have taken
/// the old disk copy path; never admit the actual tree in that case.
pub(super) fn require_actual_custody(file: &File, package: &Package) -> Result<()> {
    if package.filesystem == tree::NAME {
        TreeSnapshotStamp::read(file)?.require_package(package)?;
    }
    Ok(())
}

#[test]
fn sealed_after_source_changes() {
    use std::io::Write;
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&[7; 100]).unwrap();
    let mut file = snapshot(&mut source).unwrap();
    source.set_len(0).unwrap();
    assert!(file.write_all(b"x").is_err());
    assert!(file.set_len(0).is_err());
    assert!(file.set_len(101).is_err());
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, [7; 100]);
}

#[test]
fn disk_copy_is_anonymous_and_read_only() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&[7; 100]).unwrap();
    source.rewind().unwrap();
    let mut file = disk_snapshot(&mut source, 100).unwrap();
    source.set_len(0).unwrap();
    assert_eq!(file.metadata().unwrap().nlink(), 0);
    assert!(file.write_all(b"x").is_err());
    assert!(file.set_len(0).is_err());
    let mut bytes = [0; 100];
    file.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [7; 100]);
    assert!(disk_snapshot(&mut source, 100).is_err());
}

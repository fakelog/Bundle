use bundle_core::Result;
use std::{
    fs::{File, OpenOptions},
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
    snapshot_with(source, None, disk_snapshot)
}

/// The small-snapshot path stays sealed in memory. A larger source requires
/// a caller-pinned disk directory and has no fallback to system or HOME paths.
pub(super) fn snapshot_pinned_scratch(source: &mut File, scratch: Option<&File>) -> Result<File> {
    snapshot_with(source, None, |source, len| {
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
) -> Result<File> {
    if !(64..=SYSTEM_INSPECT_MAX_BYTES).contains(&expected_len) {
        return Err("system slot outside diagnostic snapshot size bound".into());
    }
    snapshot_with(source, Some(expected_len), |source, len| {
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
    })
}

fn snapshot_with(
    source: &mut File,
    expected_len: Option<u64>,
    large: impl FnOnce(&mut File, u64) -> Result<File>,
) -> Result<File> {
    let metadata = source.metadata()?;
    let len = metadata.len();
    if !metadata.is_file() || len < 64 {
        return Err("expected regular bundle of at least 64 bytes".into());
    }
    if expected_len.is_some_and(|expected| expected != len) {
        return Err("system slot length changed before diagnostic snapshot".into());
    }
    source.rewind()?;
    if len > MEMFD_THRESHOLD {
        return large(source, len);
    }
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
    copy_exact(source, &mut copy, len)?;

    // SAFETY: F_ADD_SEALS takes an integer mask on a live descriptor.
    if unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    copy.rewind()?;
    Ok(copy)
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

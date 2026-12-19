use bundle_core::Result;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

pub(super) const MEMFD_THRESHOLD: u64 = 64 * 1024 * 1024;
pub(super) const SEALS: i32 =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const RAMFS_MAGIC: libc::c_long = 0x858458f6; // linux/magic.h

fn disk_file(dir: &Path) -> io::Result<File> {
    // No directory entry, including during construction. O_EXCL forbids linking.
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
        .mode(0o400)
        .open(dir)?;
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
    Ok(file)
}

fn disk_snapshot(source: &mut File, len: u64) -> Result<File> {
    let mut copy = disk_file(Path::new("/var/tmp")).or_else(|err| {
        let home = std::env::home_dir().ok_or(err)?;
        disk_file(&home)
    })?;
    copy_exact(source, &mut copy, len)?;
    copy.sync_data()?;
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
    let metadata = source.metadata()?;
    let len = metadata.len();
    if !metadata.is_file() || len < 64 {
        return Err("expected regular bundle of at least 64 bytes".into());
    }
    source.rewind()?;
    if len > MEMFD_THRESHOLD {
        return disk_snapshot(source, len);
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

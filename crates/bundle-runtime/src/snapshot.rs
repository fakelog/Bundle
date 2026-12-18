use bundle_core::Result;
use std::{
    fs::File,
    io::{self, Read, Seek},
    os::fd::{AsRawFd, FromRawFd},
};

// Limit allocations until we have a disk-backed snapshot strategy.
pub const LIMIT: u64 = 512 * 1024 * 1024;

pub(super) fn snapshot(source: &mut File) -> Result<File> {
    let metadata = source.metadata()?;
    let len = metadata.len();
    if !metadata.is_file() || !(64..=LIMIT).contains(&len) {
        return Err("expected regular bundle between 64 bytes and 512 MiB".into());
    }
    source.rewind()?;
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
    if io::copy(&mut source.take(len), &mut copy)? != len {
        return Err("bundle truncated while copying".into());
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: F_ADD_SEALS takes an integer mask on a live descriptor.
    if unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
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

//! Effective account identity, shared by document grants, font snapshots and
//! explicit offline data exchange. HOME is never an authority for these paths.
use bundle_core::Result;
use std::{
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

fn lookup(uid: libc::uid_t) -> Result<PathBuf> {
    use std::ffi::{CStr, OsStr};
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 65536];
    let mut found = std::ptr::null_mut();
    // SAFETY: getpwuid_r initializes entry on success, with strings in buf.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() {
        return Err("cannot determine account home".into());
    }
    // SAFETY: success with non-null found as above; buf remains in scope.
    let ptr = unsafe { entry.assume_init().pw_dir };
    if ptr.is_null() {
        return Err("account home unavailable".into());
    }
    let raw = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    let home = Path::new(OsStr::from_bytes(raw));
    if !home.is_absolute() {
        return Err("account home unavailable".into());
    }
    Ok(home.to_owned())
}

/// A canonical, non-root account home for callers whose contract follows the
/// OS-configured home. Retains existing portal and font snapshot semantics.
pub fn account_home(uid: libc::uid_t) -> Result<PathBuf> {
    let home = lookup(uid)?.canonicalize()?;
    if home.parent().is_none() {
        return Err("account home unsuitable for folder sharing".into());
    }
    Ok(home)
}

/// Literal passwd home for callers that require a symlink-free absolute anchor.
/// Never canonicalize it here: the caller opens this exact spelling atomically.
pub fn account_home_path(uid: libc::uid_t) -> Result<PathBuf> {
    let home = lookup(uid)?;
    let bytes = home.as_os_str().as_bytes();
    if bytes.len() > 4096
        || bytes[1..]
            .split(|b| *b == b'/')
            .any(|part| part.is_empty() || part == b"." || part == b".." || part.len() > 255)
    {
        return Err("expected a non-root, normalized absolute account home".into());
    }
    Ok(home)
}

/// Read-only base of the CLI managed store. Used by exchange only to exclude
/// that store, never as the authority for selecting user files.
pub fn managed_data_home() -> Result<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/share"))
        })
        .ok_or_else(|| "missing XDG data home".into())
}

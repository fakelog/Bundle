use bundle_core::Result;
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

pub fn socket() -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR missing")?;
    validate(Path::new(&dir)).map_err(|e| format!("PulseAudio socket unavailable: {e}").into())
}

fn validate(runtime: &Path) -> Result<PathBuf> {
    if !runtime.is_absolute() {
        return Err("expected an absolute XDG_RUNTIME_DIR".into());
    }
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let pulse = runtime.join("pulse");
    for path in [runtime, &pulse] {
        let dir = path.symlink_metadata()?;
        if !dir.is_dir() || dir.uid() != uid {
            return Err("expected a runtime directory owned by the current user".into());
        }
    }
    let socket = pulse.join("native");
    let meta = socket.symlink_metadata()?;
    if !meta.file_type().is_socket() || meta.uid() != uid {
        return Err("expected a socket owned by the current user".into());
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::{fs::symlink, net::UnixListener},
    };

    #[test]
    fn only_standard_socket_without_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path();
        let pulse = runtime.join("pulse");
        let path = pulse.join("native");
        assert!(validate(Path::new("relative")).is_err());
        assert!(validate(runtime).is_err());
        fs::create_dir(&pulse).unwrap();
        fs::write(&path, []).unwrap();
        assert!(validate(runtime).is_err());
        fs::remove_file(&path).unwrap();
        let _listener = UnixListener::bind(&path).unwrap();
        assert_eq!(validate(runtime).unwrap(), path);
        fs::rename(&path, pulse.join("other")).unwrap();
        symlink("other", &path).unwrap();
        assert!(validate(runtime).is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(pulse.join("other"), &path).unwrap();
        fs::rename(&pulse, runtime.join("redirect")).unwrap();
        symlink("redirect", &pulse).unwrap();
        assert!(validate(runtime).is_err());
    }
}

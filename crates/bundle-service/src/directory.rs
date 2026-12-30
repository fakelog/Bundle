//! Private account directory transactions; same-UID host code is trusted.
use bundle_core::Result;
use bundle_deploy::native::{Identity, open_at, reopen_inspection_input};
use bundle_format::service::require_native_filesystem;
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
};

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) struct Dir(pub File);
impl Dir {
    pub(crate) fn check(&self, uid: u32, root_ok: bool, private: bool) -> Result<()> {
        require_native_filesystem(&self.0)?;
        let m = self.0.metadata()?;
        if !m.is_dir()
            || !(m.uid() == uid || root_ok && m.uid() == 0)
            || m.mode() & 0o7022 != 0
            || (private && m.mode() & 0o777 != 0o700)
        {
            return Err("unsafe personal service directory".into());
        }
        Ok(())
    }
    pub(crate) fn child(
        &self,
        name: &OsStr,
        uid: u32,
        create: bool,
        root_ok: bool,
        private: bool,
    ) -> Result<Option<Self>> {
        let raw = name.as_bytes();
        if raw.is_empty() || raw == b"." || raw == b".." || raw.contains(&b'/') {
            return Err("invalid personal service directory component".into());
        }
        let name = CString::new(raw)?;
        let open = || {
            open_at(
                self.0.as_raw_fd(),
                &name,
                libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        let file = match open() {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                // SAFETY: one checked component, live pinned directory, no symlink traversal.
                if unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e.into());
                    }
                }
                self.0.sync_all()?;
                open()?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let dir = Self(file);
        dir.check(uid, root_ok, private)?;
        Ok(Some(dir))
    }
    pub(crate) fn read(&self, name: &str, uid: u32) -> Result<Option<File>> {
        let name = CString::new(name)?;
        let pin = match open_at(self.0.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let good = |file: &File| -> Result<()> {
            require_native_filesystem(file)?;
            let m = file.metadata()?;
            if !m.is_file() || m.uid() != uid || m.mode() & 0o7777 != 0o600 || m.nlink() != 1 {
                return Err("unsafe personal service record".into());
            }
            Ok(())
        };
        good(&pin)?;
        let data = reopen_inspection_input(&pin)?;
        good(&data)?;
        if Identity::read(&pin)? != Identity::read(&data)? {
            return Err("personal service record changed".into());
        }
        Ok(Some(data))
    }
    pub(crate) fn publish(
        &self,
        name: &str,
        replace: bool,
        write: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<()> {
        let dest = CString::new(name)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| "kernel random source unavailable")?;
        let temp = CString::new(format!(".tmp-{}", hex(&random)))?;
        let dir = self.0.as_raw_fd();
        // SAFETY: exclusive creation of a fresh ordinary file in the pinned private directory.
        let fd = unsafe {
            libc::openat(
                dir,
                temp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let result = (|| {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            write(&mut file)?;
            file.sync_all()?;
            // SAFETY: both names are fixed children of the same held and locked directory.
            if unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    dir,
                    temp.as_ptr(),
                    dir,
                    dest.as_ptr(),
                    if replace { 0 } else { libc::RENAME_NOREPLACE },
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            self.0.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            // Only the fresh temporary name allocated above can be removed.
            unsafe {
                libc::unlinkat(dir, temp.as_ptr(), 0);
            }
        }
        result
    }
}

pub(crate) struct LockedDir(pub Dir);
impl LockedDir {
    pub(crate) fn acquire(dir: Dir) -> Result<Self> {
        // SAFETY: live directory FD; no privilege or system-wide lock.
        if unsafe { libc::flock(dir.0.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self(dir))
    }
}
impl Drop for LockedDir {
    fn drop(&mut self) {
        // Release the transaction's flock even if another thread briefly forked
        // and inherited the same open description before close-on-exec.
        unsafe {
            libc::flock(self.0.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn publish_preserves_existing_record_without_replace() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Dir(File::open(temp.path()).unwrap());
        let path = temp.path().join("record");
        dir.publish("record", false, |file| {
            file.write_all(b"first")?;
            Ok(())
        })
        .unwrap();
        assert!(
            dir.publish("record", false, |file| {
                file.write_all(b"second")?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        dir.publish("record", true, |file| {
            file.write_all(b"third")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"third");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }
}

//! Metadata proof for the fixed system xdg-dbus-proxy executable. No
//! executable contents, version probe, service or account data are read here.
use super::{PIN, down};
use crate::system_profile::{
    DirStamp, FileStamp, Proc, User, directory, open_at, read_link, require_proc,
};
use bundle_core::Result;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    sync::Arc,
};

pub const PROXY_PATH: &str = "/usr/bin/xdg-dbus-proxy";
const BAD: &str = "cannot authenticate the fixed system D-Bus proxy executable";
const CHANGED: &str = "the checked system D-Bus proxy executable changed";

struct Chain {
    dirs: Vec<(File, DirStamp)>,
    file: Arc<File>,
    stamp: FileStamp,
}

impl Chain {
    fn open() -> Result<Self> {
        let root = directory(libc::AT_FDCWD, c"/")?;
        let root_stamp = DirStamp::read(&root)?.require(0, false, None)?;
        let mut dirs = vec![(root, root_stamp)];
        // Native root-administered mounts at /usr and /usr/bin are allowed;
        // neither an ancestor symlink nor a substitute mounted leaf is.
        for name in [c"usr", c"bin"] {
            let (parent, _) = dirs.last().ok_or(BAD)?;
            let dir = down(parent, name, libc::O_DIRECTORY, true)?;
            let stamp = DirStamp::read(&dir)?.require(0, false, None)?;
            dirs.push((dir, stamp));
        }
        let (parent, bin) = dirs.last().ok_or(BAD)?;
        let file = down(parent, c"xdg-dbus-proxy", 0, false)?;
        // Do not let later stdin/stdout/stderr setup replace this pin.
        let file = if file.as_raw_fd() < 3 {
            let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if raw < 0 {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: successful F_DUPFD_CLOEXEC returns an owned descriptor.
            unsafe { File::from_raw_fd(raw) }
        } else {
            file
        };
        let stamp = FileStamp::read(&file)?;
        let meta = file.metadata()?;
        if stamp.id.kind != libc::S_IFREG
            || stamp.id.mount != bin.id.mount
            || stamp.uid != 0
            || stamp.links != 1
            || !meta.is_file()
            || meta.uid() != 0
            || meta.nlink() != 1
            || meta.mode() & 0o6022 != 0
            || meta.mode() & 0o111 == 0
        {
            return Err(BAD.into());
        }
        if FileStamp::read(&file)? != stamp {
            return Err(CHANGED.into());
        }
        Ok(Self {
            dirs,
            file: Arc::new(file),
            stamp,
        })
    }

    fn recheck(&self) -> Result<()> {
        let now = Self::open()?;
        if self.dirs.len() != now.dirs.len()
            || self.stamp != now.stamp
            || FileStamp::read(&self.file)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        for ((old, saved), (new, fresh)) in self.dirs.iter().zip(&now.dirs) {
            if saved != fresh || DirStamp::read(old)? != *saved || DirStamp::read(new)? != *saved {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
}

/// A live, exact executable inode. Its name and metadata are rechecked
/// at checkpoints; root/package-manager mutations outside those checks
/// remain part of the trusted host boundary.
pub struct ProxyExecutableProof {
    user: User,
    proc: Proc,
    chain: Chain,
}

impl ProxyExecutableProof {
    pub fn open() -> Result<Self> {
        let proof = Self {
            user: User::read()?,
            proc: Proc::open()?,
            chain: Chain::open()?,
        };
        proof.recheck()?;
        Ok(proof)
    }

    pub fn file(&self) -> &Arc<File> {
        &self.chain.file
    }

    // Reopen for metadata only (xattr). The authenticated numeric magic
    // link must identify exactly our protected regular inode before O_RDONLY.
    // Never open a possibly substituted /usr/bin leaf for data.
    fn check_capabilities(&self) -> Result<()> {
        let dir = self.proc.fd_dir()?;
        let mount = Some(self.proc.mount_id());
        let dir_id = require_proc(&dir, mount, libc::S_IFDIR)?;
        let name = CString::new(self.chain.file.as_raw_fd().to_string())?;
        let link = self.proc.link(&dir, &name)?;
        let link_id = require_proc(&link, mount, libc::S_IFLNK)?;
        let actual = open_at(dir.as_raw_fd(), &name, PIN)?;
        if read_link(&link)? != PROXY_PATH.as_bytes()
            || FileStamp::read(&actual)? != self.chain.stamp
            || FileStamp::read(&self.chain.file)? != self.chain.stamp
        {
            return Err(CHANGED.into());
        }
        // SAFETY: X_OK on the exact O_PATH FD incl. caller DAC/ACL/noexec.
        if unsafe {
            libc::syscall(
                libc::SYS_faccessat2,
                self.chain.file.as_raw_fd(),
                c"".as_ptr(),
                libc::X_OK,
                libc::AT_EMPTY_PATH | libc::AT_EACCESS,
            )
        } != 0
        {
            return Err(BAD.into());
        }
        let read = open_at(dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let again = self.proc.link(&dir, &name)?;
        if FileStamp::read(&read)? != self.chain.stamp
            || require_proc(&again, mount, libc::S_IFLNK)? != link_id
            || read_link(&again)? != PROXY_PATH.as_bytes()
            || read_link(&link)? != PROXY_PATH.as_bytes()
            || require_proc(&self.proc.fd_dir()?, mount, libc::S_IFDIR)? != dir_id
        {
            return Err(CHANGED.into());
        }
        // SAFETY: query only the size of this exact file's capability xattr.
        let n = unsafe {
            libc::fgetxattr(
                read.as_raw_fd(),
                c"security.capability".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if n >= 0
            || !matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENODATA) | Some(libc::ENOTSUP)
            )
        {
            return Err(BAD.into());
        }
        if FileStamp::read(&read)? != self.chain.stamp {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    pub fn recheck(&self) -> Result<()> {
        self.recheck_metadata()?;
        self.proc.full_maps()?;
        self.check_capabilities()?;
        self.recheck_metadata()
    }

    /// Short final checkpoint for the already established full proof.
    pub fn recheck_metadata(&self) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        self.proc.revalidate_proc()?;
        self.chain.recheck()?;
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

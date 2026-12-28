//! Metadata proof for the fixed system xdg-dbus-proxy executable. No
//! executable contents, version probe, service or account data are read here.
use super::{
    LeaseExclusion, PIN, dir_stamp, followed_target, open_down, open_proc, open_root, setup_fd,
};
use crate::system_profile::{DirStamp, FileStamp, Identity, Proc, User, read_link, require_proc};
use bundle_core::Result;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::Arc,
};

pub const PROXY_PATH: &str = "/usr/bin/xdg-dbus-proxy";
// Fixed second executable, used only for an isolated per-instance bus with
// a sealed configuration. It is never allowed to relay traffic to the host.
pub(crate) const PRIVATE_BUS_PATH: &str = "/usr/bin/dbus-daemon";
#[derive(Clone, Copy)]
enum Kind {
    Proxy,
    PrivateBus,
}
impl Kind {
    fn leaf(self) -> &'static std::ffi::CStr {
        match self {
            Self::Proxy => c"xdg-dbus-proxy",
            Self::PrivateBus => c"dbus-daemon",
        }
    }
    fn path(self) -> &'static str {
        match self {
            Self::Proxy => PROXY_PATH,
            Self::PrivateBus => PRIVATE_BUS_PATH,
        }
    }
}
const BAD: &str = "cannot authenticate the fixed system D-Bus proxy executable";
const CHANGED: &str = "the checked system D-Bus proxy executable changed";

struct Chain {
    kind: Kind,
    dirs: Vec<(File, DirStamp)>,
    file: Arc<File>,
    stamp: FileStamp,
}

impl Chain {
    fn open(x: Option<LeaseExclusion>, kind: Kind) -> Result<Self> {
        let root = open_root(x)?;
        let root_stamp = dir_stamp(&root, x)?.require(0, false, None)?;
        let mut dirs = vec![(root, root_stamp)];
        // Native root-administered mounts at /usr and /usr/bin are allowed;
        // neither an ancestor symlink nor a substitute mounted leaf is.
        for name in [c"usr", c"bin"] {
            let (parent, _) = dirs.last().ok_or(BAD)?;
            let dir = open_down(parent, name, libc::O_DIRECTORY, true, libc::S_IFDIR, x)?;
            let stamp = dir_stamp(&dir, x)?.require(0, false, None)?;
            dirs.push((dir, stamp));
        }
        let (parent, bin) = dirs.last().ok_or(BAD)?;
        // Keep the selected inode distinct from stdio setup.
        let file = setup_fd(
            open_down(parent, kind.leaf(), 0, false, libc::S_IFREG, x)?,
            x,
        )?;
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
            kind,
            dirs,
            file: Arc::new(file),
            stamp,
        })
    }

    fn named(&self) -> Result<()> {
        let (root, stamp) = self.dirs.first().ok_or(CHANGED)?;
        if Identity::named(libc::AT_FDCWD, c"/", false)? != stamp.id
            || DirStamp::read_launch(root)? != *stamp
        {
            return Err(CHANGED.into());
        }
        for (pair, name) in self.dirs.windows(2).zip([c"usr", c"bin"]) {
            let (dir, saved) = &pair[1];
            if DirStamp::at(&pair[0].0, name)? != Some(*saved)
                || DirStamp::read_launch(dir)? != *saved
            {
                return Err(CHANGED.into());
            }
        }
        let (bin, _) = self.dirs.last().ok_or(CHANGED)?;
        if FileStamp::at(bin, self.kind.leaf())? != Some(self.stamp)
            || FileStamp::read(&self.file)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn recheck(&self) -> Result<()> {
        let now = Self::open(None, self.kind)?;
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
    exclusion: Option<LeaseExclusion>,
    user: User,
    proc: Proc,
    chain: Chain,
}

impl ProxyExecutableProof {
    pub fn open() -> Result<Self> {
        Self::open_with_exclusion(None)
    }

    #[doc(hidden)]
    pub fn open_with_exclusion(exclusion: Option<LeaseExclusion>) -> Result<Self> {
        Self::open_kind(exclusion, Kind::Proxy)
    }

    pub(crate) fn open_private_bus(exclusion: LeaseExclusion) -> Result<Self> {
        Self::open_kind(Some(exclusion), Kind::PrivateBus)
    }

    fn open_kind(exclusion: Option<LeaseExclusion>, kind: Kind) -> Result<Self> {
        let proof = Self {
            exclusion,
            user: User::read()?,
            proc: open_proc(exclusion)?,
            chain: Chain::open(exclusion, kind)?,
        };
        proof.recheck()?;
        Ok(proof)
    }

    pub fn file(&self) -> &Arc<File> {
        &self.chain.file
    }

    /// std::process can prepare Stdio::null() in the parent. Under a
    /// POSIX lease give it an already checked fd instead. O_PATH first:
    /// an unqualified device is never opened for I/O.
    #[doc(hidden)]
    pub fn null_stdio(&self) -> Result<std::process::Stdio> {
        let Some(x) = self.exclusion else {
            return Ok(std::process::Stdio::null());
        };
        let root = open_root(Some(x))?;
        DirStamp::read_launch(&root)?.require(0, false, None)?;
        let dev = open_down(
            &root,
            c"dev",
            libc::O_DIRECTORY,
            true,
            libc::S_IFDIR,
            Some(x),
        )?;
        let ds = DirStamp::read_launch(&dev)?.require(0, false, None)?;
        let check_fs = |file: &File| -> Result<()> {
            let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
            // SAFETY: live fd and properly sized writable statfs.
            if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            if unsafe { stat.assume_init() }.f_type as libc::c_long
                != libc::TMPFS_MAGIC as libc::c_long
            {
                return Err(BAD.into());
            }
            Ok(())
        };
        check_fs(&dev)?;
        let pin = open_down(&dev, c"null", 0, false, libc::S_IFCHR, Some(x))?;
        let stamp = FileStamp::read(&pin)?;
        let meta = pin.metadata()?;
        if stamp.id.mount != ds.id.mount
            || stamp.uid != 0
            || stamp.links != 1
            || libc::major(meta.rdev()) != 1
            || libc::minor(meta.rdev()) != 3
        {
            return Err(BAD.into());
        }
        let dir = self.proc.fd_dir()?;
        let number = CString::new(pin.as_raw_fd().to_string())?;
        let link = self.proc.link(&dir, &number)?;
        self.proc
            .verify_fd_target(&dir, &link, &pin, b"/dev/null")?;
        let file = followed_target(
            &dir,
            &number,
            libc::O_RDWR | libc::O_NONBLOCK,
            stamp.id,
            Some(x),
        )?;
        if FileStamp::read(&file)? != stamp
            || FileStamp::at(&dev, c"null")? != Some(stamp)
            || DirStamp::at(&root, c"dev")? != Some(ds)
            || DirStamp::read_launch(&dev)? != ds
            || Identity::named(libc::AT_FDCWD, c"/", false)? != Identity::read(&root)?
        {
            return Err(CHANGED.into());
        }
        self.proc
            .verify_fd_target(&dir, &link, &pin, b"/dev/null")?;
        Ok(std::process::Stdio::from(setup_fd(file, Some(x))?))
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
        let actual = followed_target(&dir, &name, PIN, self.chain.stamp.id, self.exclusion)?;
        if read_link(&link)? != self.chain.kind.path().as_bytes()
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
        let read = followed_target(
            &dir,
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK,
            self.chain.stamp.id,
            self.exclusion,
        )?;
        let again = self.proc.link(&dir, &name)?;
        if FileStamp::read(&read)? != self.chain.stamp
            || require_proc(&again, mount, libc::S_IFLNK)? != link_id
            || read_link(&again)? != self.chain.kind.path().as_bytes()
            || read_link(&link)? != self.chain.kind.path().as_bytes()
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
        if self.exclusion.is_some() {
            self.proc.verify_named_anchors()?;
            self.chain.named()?;
        } else {
            self.proc.revalidate_proc()?;
            self.chain.recheck()?;
        }
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

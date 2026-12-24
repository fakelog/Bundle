//! The installed CLI selects an active revision once under its registry lock.
//! A launch never reopens the store or interprets payload arguments.

use crate::{Action, Launch, desktop_session, launch, require_trust};
use bundle_core::Result;
use bundle_format::Package;
use std::{ffi::OsString, fs::File, io, mem::MaybeUninit};

/// Read-only observation of inherited stdin, *not* proof of who launched us.
/// Kept opaque so the ordinary CLI passes the observation, not an override.
#[doc(hidden)]
pub struct ManagedInput(bool);

impl ManagedInput {
    /// Call before opening anything that could reuse a closed fd 0. Do not
    /// acquire, duplicate, reopen, read, or issue an ioctl on this descriptor.
    pub fn capture() -> Self {
        let fd = libc::STDIN_FILENO;
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: stat is writable; fstat only inspects the inherited fd.
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            return Self(io::Error::last_os_error().raw_os_error() == Some(libc::EBADF));
        }
        // SAFETY: the successful fstat initialized the output.
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFCHR {
            return Self(false);
        }
        // devtmpfs shares TMPFS_MAGIC. A devpts slave is not an arbitrary tty.
        let fs_magic = match (libc::major(stat.st_rdev), libc::minor(stat.st_rdev)) {
            (1, 3) => libc::TMPFS_MAGIC,
            (136..=143, _) => 0x1cd1, // DEVPTS_SUPER_MAGIC
            _ => return Self(false),
        };
        // SAFETY: F_GETFL inspects flags and does not change or duplicate fd.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0
            || flags & libc::O_PATH != 0
            || !matches!(flags & libc::O_ACCMODE, libc::O_RDONLY | libc::O_RDWR)
        {
            return Self(false);
        }
        let mut fs = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fs is writable and is read only after successful fstatfs.
        if unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } != 0 {
            return Self(false);
        }
        // SAFETY: fstatfs succeeded. Linux libc targets differ in signedness.
        let kind: libc::c_long = unsafe { fs.assume_init() }.f_type as _;
        Self(kind == fs_magic)
    }

    pub(super) fn interactive(&self) -> bool {
        // SAFETY: these credential queries have no preconditions. Actual portal
        // authentication and explicit per-build decisions are independent.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        self.0 && uid != 0 && uid == euid && desktop_session()
    }
}

pub(super) struct Managed<'a> {
    pub(super) args: &'a [OsString],
    pub(super) input: ManagedInput,
    id: &'a str,
    digest: [u8; 32],
    publisher: Option<[u8; 32]>,
}

impl Managed<'_> {
    pub(super) fn check(&self, package: &Package) -> Result<()> {
        if package.manifest.id != self.id
            || package.digest != self.digest
            || package.publisher != self.publisher
        {
            return Err("installed revision identity changed; reopen the application".into());
        }
        require_trust(package)
    }
}

/// Internal managed launcher ABI. The selected package was verified from this
/// descriptor under the registry lock. An unsigned selection means exactly
/// unsigned, never “do not check the publisher”. No publisher enrollment.
#[doc(hidden)]
pub fn run_managed_pinned(
    file: &mut File,
    args: &[OsString],
    selected: &Package,
    input: ManagedInput,
) -> Result<i32> {
    let managed = Managed {
        args,
        input,
        id: &selected.manifest.id,
        digest: selected.digest,
        publisher: selected.publisher,
    };
    launch(file, Action::Launch(Launch::Managed(managed)), None, None)
}

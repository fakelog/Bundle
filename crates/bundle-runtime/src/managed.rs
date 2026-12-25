//! The installed CLI selects an active revision once under its registry lock.
//! A launch never reopens the store. Only an explicitly opted-in verified
//! manifest reserves the managed control prefix; all other argv stay opaque.

use crate::{Action, Launch, desktop_session, launch, require_trust};
use bundle_core::{DocumentRecipientMode, ManagedLaunchActions, Manifest, Permission, Result};
use bundle_format::Package;
use std::{ffi::OsString, fs::File, io, mem::MaybeUninit, os::unix::ffi::OsStrExt};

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

    pub(super) fn require_interactive(&self) -> Result<()> {
        if !self.interactive() {
            return Err("managed optional permission request requires eligible inherited stdin and a non-root graphical session".into());
        }
        Ok(())
    }
}

/// The only recognized managed intent is scoped to an exact selected build.
/// It never becomes an embedded or standalone RequestOptional action.
#[derive(Clone, Copy)]
pub(super) enum ManagedIntent<'a> {
    Application(&'a [OsString]),
    RequestOptional(Permission),
}
impl<'a> ManagedIntent<'a> {
    fn parse(manifest: &Manifest, args: &'a [OsString]) -> Result<Self> {
        if !manifest.managed_permission_v1() {
            // Legacy managed launches preserve every user argv byte, even
            // a leading -- or an embedded-looking control.
            return Ok(Self::Application(args));
        }
        if let [delimiter, rest @ ..] = args
            && delimiter == "--"
        {
            // Consume precisely one leading escape, never parse the rest.
            return Ok(Self::Application(rest));
        }
        if !args
            .iter()
            .any(|arg| arg.as_bytes().starts_with(b"--bundle-"))
        {
            return Ok(Self::Application(args));
        }
        // Any reserved-looking raw byte prefix anywhere makes this a control
        // candidate. The one supported control must stand alone, exactly.
        let [arg] = args else {
            return Err("use exactly --bundle-request-permission=SCOPE, or a leading -- for literal application arguments".into());
        };
        let key = arg.as_bytes()
            .strip_prefix(b"--bundle-request-permission=")
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or("use exactly --bundle-request-permission=SCOPE, or a leading -- for literal application arguments")?;
        let scope = bundle_permissions::validate_optional_scope(manifest, key)?;
        Ok(Self::RequestOptional(scope))
    }

    pub(super) fn optional(self) -> Option<Permission> {
        match self {
            Self::Application(_) => None,
            Self::RequestOptional(scope) => Some(scope),
        }
    }
}

pub(super) struct Managed<'a> {
    pub(super) intent: ManagedIntent<'a>,
    pub(super) input: ManagedInput,
    id: &'a str,
    digest: [u8; 32],
    publisher: Option<[u8; 32]>,
    launch_actions: Option<ManagedLaunchActions>,
    document_recipient: Option<DocumentRecipientMode>,
}

impl Managed<'_> {
    pub(super) fn check(&self, package: &Package) -> Result<()> {
        if package.manifest.id != self.id
            || package.digest != self.digest
            || package.publisher != self.publisher
            || package.manifest.managed_launch_actions != self.launch_actions
            || package.manifest.document_recipient != self.document_recipient
        {
            return Err("installed revision identity changed; reopen the application".into());
        }
        if let Some(scope) = self.intent.optional() {
            // Both actual source and immutable snapshot pass this callback.
            // Reject missing opt-in, undeclared/invalid scopes, or impossible
            // unsigned launches before even acquiring the digest profile.
            if !package.manifest.managed_permission_v1()
                || bundle_permissions::validate_optional_scope(&package.manifest, scope.name())?
                    != scope
            {
                return Err(
                    "managed optional permission not declared by the verified build".into(),
                );
            }
            if package.publisher.is_none() {
                for signed in [Permission::X11, Permission::Cups, Permission::Pcsc] {
                    if scope == signed || package.manifest.required(signed) {
                        return Err(format!(
                            "{} requires a signed, locally trusted publisher",
                            signed.name()
                        )
                        .into());
                    }
                }
            }
            self.input.require_interactive()?;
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
    // The selected manifest was verified on this original installed FD.
    // Reject invalid requests or missing graphical eligibility before shared
    // acquisition can create state, even if a permission was already saved.
    let intent = ManagedIntent::parse(&selected.manifest, args)?;
    if intent.optional().is_some() {
        input.require_interactive()?;
    }
    let managed = Managed {
        intent,
        input,
        id: &selected.manifest.id,
        digest: selected.digest,
        publisher: selected.publisher,
        launch_actions: selected.manifest.managed_launch_actions,
        document_recipient: selected.manifest.document_recipient,
    };
    launch(file, Action::Launch(Launch::Managed(managed)), None, None)
}

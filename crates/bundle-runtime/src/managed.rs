//! The installed CLI selects an active revision once under its registry lock.
//! A launch never reopens the store. Only an explicitly opted-in verified
//! manifest reserves the managed control prefix; all other argv stay opaque.

use crate::{Action, Launch, desktop_session, launch, require_trust};
use bundle_core::{
    DocumentRecipientMode, ManagedLaunchActions, Manifest, Permission, ProfileContract, Result,
};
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

/// The recognized managed intents are scoped to an exact selected build.
/// They never become embedded or standalone launch variants.
#[derive(Clone, Copy)]
pub(super) enum ManagedIntent<'a> {
    Application(&'a [OsString]),
    RequestOptional(Permission),
    ReadFile,
    ReadFiles,
    ReadFolder,
    EditExisting,
    CopyOne,
    CopyMany,
}

/// Retain the exact receipt cardinality contract independently of the
/// chooser result, through the final mandatory LaunchAccess handoff.
#[derive(Clone, Copy)]
pub(super) enum ReadSelection {
    One,
    Many,
}
impl ReadSelection {
    pub(super) fn check_count(self, count: usize) -> Result<()> {
        let valid = match self {
            Self::One => count == 1,
            Self::Many => (1..=16).contains(&count),
        };
        if !valid {
            return Err(
                "managed document selection count not confirmed; inspect saved document grants"
                    .into(),
            );
        }
        Ok(())
    }
}
/// The sealed-copy contract is distinct from persistent document exports
/// and survives independently of the returned selection's cardinality.
#[derive(Clone, Copy)]
pub(super) enum CopySelection {
    One,
    Many,
}
impl CopySelection {
    pub(super) fn check_count(self, count: usize) -> Result<()> {
        let valid = match self {
            Self::One => count == 1,
            Self::Many => (1..=16).contains(&count),
        };
        if !valid {
            return Err("managed sealed copy selection count not confirmed".into());
        }
        Ok(())
    }
}

fn declared_optional_document(manifest: &Manifest, scope: Permission) -> bool {
    manifest.permission.as_ref().is_some_and(|r| {
        !manifest.required(scope)
            && match scope {
                Permission::Documents => r.optional.documents,
                Permission::DocumentFolders => r.optional.document_folders,
                Permission::DocumentsWrite => r.optional.documents_write,
                _ => false,
            }
    })
}

impl<'a> ManagedIntent<'a> {
    fn parse(manifest: &Manifest, args: &'a [OsString]) -> Result<Self> {
        let documents = manifest.managed_permission_documents_v1();
        let folders = manifest.managed_permission_documents_folders_v1();
        let write = manifest.managed_permission_documents_folders_write_v1();
        let copy = manifest.managed_permission_documents_folders_write_copy_v1();
        if !manifest.managed_permission_v1() && !documents && !folders && !write && !copy {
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
        // candidate. Each supported control must stand alone, exactly. Keep
        // the permission-v1 grammar and its diagnostic unchanged.
        let usage = if copy {
            "use exactly --bundle-request-permission=SCOPE, --bundle-open-file, --bundle-open-files, --bundle-open-folder, --bundle-edit-file, --bundle-open-file-copy or --bundle-open-files-copy, or a leading -- for literal application arguments"
        } else if write {
            "use exactly --bundle-request-permission=SCOPE, --bundle-open-file, --bundle-open-files, --bundle-open-folder or --bundle-edit-file, or a leading -- for literal application arguments"
        } else if folders {
            "use exactly --bundle-request-permission=SCOPE, --bundle-open-file, --bundle-open-files or --bundle-open-folder, or a leading -- for literal application arguments"
        } else if documents {
            "use exactly --bundle-request-permission=SCOPE, --bundle-open-file or --bundle-open-files, or a leading -- for literal application arguments"
        } else {
            "use exactly --bundle-request-permission=SCOPE, or a leading -- for literal application arguments"
        };
        let [arg] = args else {
            return Err(usage.into());
        };
        if documents || folders || write || copy {
            match arg.as_bytes() {
                b"--bundle-open-file" | b"--bundle-open-files" => {
                    // Folder/write-only manifests are valid, but do not make the
                    // separate read-file lane meaningful. Reject undeclared
                    // files here before shared::acquire as well as on the two
                    // actual package checks.
                    if (folders || write || copy)
                        && !declared_optional_document(manifest, Permission::Documents)
                    {
                        return Err("managed file selection requires separately declared grouped optional documents".into());
                    }
                    return Ok(if arg.as_bytes() == b"--bundle-open-file" {
                        Self::ReadFile
                    } else {
                        Self::ReadFiles
                    });
                }
                b"--bundle-open-folder" if folders || write || copy => {
                    if !manifest.document_recipient_profile_v2()
                        || !declared_optional_document(manifest, Permission::DocumentFolders)
                    {
                        return Err("managed folder selection requires profile-v2 and grouped optional document-folders".into());
                    }
                    return Ok(Self::ReadFolder);
                }
                b"--bundle-edit-file" if write || copy => {
                    if !manifest.document_recipient_profile_v2()
                        || !declared_optional_document(manifest, Permission::DocumentsWrite)
                    {
                        return Err("managed existing-file edit requires profile-v2 and grouped optional documents-write".into());
                    }
                    // No =PATH or URI, new filename, or other edit action.
                    return Ok(Self::EditExisting);
                }
                b"--bundle-open-file-copy" | b"--bundle-open-files-copy" if copy => {
                    if !manifest.document_recipient_profile_v2()
                        || !declared_optional_document(manifest, Permission::Documents)
                    {
                        return Err("managed sealed copy selection requires profile-v2 and grouped optional documents".into());
                    }
                    // Only a fresh explicit chooser, no path proposal, media
                    // source, or prior Documents grant as copy authority.
                    return Ok(if arg.as_bytes() == b"--bundle-open-file-copy" {
                        Self::CopyOne
                    } else {
                        Self::CopyMany
                    });
                }
                _ => (),
            }
        }
        let key = arg
            .as_bytes()
            .strip_prefix(b"--bundle-request-permission=")
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(usage)?;
        let scope = bundle_permissions::validate_optional_scope(manifest, key)?;
        Ok(Self::RequestOptional(scope))
    }

    pub(super) fn optional(self) -> Option<Permission> {
        match self {
            Self::RequestOptional(scope) => Some(scope),
            _ => None,
        }
    }

    pub(super) fn read_selection(self) -> Option<ReadSelection> {
        match self {
            Self::ReadFile => Some(ReadSelection::One),
            Self::ReadFiles => Some(ReadSelection::Many),
            _ => None,
        }
    }

    pub(super) fn folder_selection(self) -> bool {
        matches!(self, Self::ReadFolder)
    }

    pub(super) fn edit_existing(self) -> bool {
        matches!(self, Self::EditExisting)
    }

    pub(super) fn copy_selection(self) -> Option<CopySelection> {
        match self {
            Self::CopyOne => Some(CopySelection::One),
            Self::CopyMany => Some(CopySelection::Many),
            _ => None,
        }
    }

    pub(super) fn explicit(self) -> bool {
        !matches!(self, Self::Application(_))
    }

    pub(super) fn require_interactive(self, input: &ManagedInput) -> Result<()> {
        match self {
            Self::RequestOptional(_) => input.require_interactive(),
            Self::ReadFile | Self::ReadFiles => {
                if !input.interactive() {
                    return Err("managed document selection requires eligible inherited stdin and a non-root graphical session".into());
                }
                Ok(())
            }
            Self::ReadFolder => {
                if !input.interactive() {
                    return Err("managed folder selection requires eligible inherited stdin and a non-root graphical session".into());
                }
                Ok(())
            }
            Self::EditExisting => {
                if !input.interactive() {
                    return Err("managed existing-file edit requires eligible inherited stdin and a non-root graphical session".into());
                }
                Ok(())
            }
            Self::CopyOne | Self::CopyMany => {
                if !input.interactive() {
                    return Err("managed sealed copy selection requires eligible inherited stdin and a non-root graphical session".into());
                }
                Ok(())
            }
            Self::Application(_) => Err("expected explicit managed action".into()),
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
    profile_contract: ProfileContract,
}

impl Managed<'_> {
    pub(super) fn check(&self, package: &Package) -> Result<()> {
        if package.manifest.id != self.id
            || package.digest != self.digest
            || package.publisher != self.publisher
            || package.manifest.managed_launch_actions != self.launch_actions
            || package.manifest.document_recipient != self.document_recipient
            || package.manifest.profile_contract() != self.profile_contract
        {
            return Err("installed revision identity changed; reopen the application".into());
        }
        if let Some(scope) = self.intent.optional() {
            // Both actual source and immutable snapshot pass this callback.
            // Reject missing opt-in, undeclared/invalid scopes, or impossible
            // unsigned launches before even acquiring the digest profile.
            if (!package.manifest.managed_permission_v1()
                && !package.manifest.managed_permission_documents_v1()
                && !package.manifest.managed_permission_documents_folders_v1()
                && !package
                    .manifest
                    .managed_permission_documents_folders_write_v1()
                && !package
                    .manifest
                    .managed_permission_documents_folders_write_copy_v1())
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
        } else if self.intent.read_selection().is_some() {
            // Strict, separately opted-in positive read lane. Both actual
            // source and snapshot must have this exact native declaration.
            // A signed publisher is required here even though the existing
            // portable read chooser has its own older contract.
            let folders = package.manifest.managed_permission_documents_folders_v1();
            let write = package
                .manifest
                .managed_permission_documents_folders_write_v1();
            let copy = package
                .manifest
                .managed_permission_documents_folders_write_copy_v1();
            if (!package.manifest.managed_permission_documents_v1() && !folders && !write && !copy)
                || !package.manifest.document_recipient_profile_v2()
                || !declared_optional_document(&package.manifest, Permission::Documents)
            {
                let reason = if copy {
                    "managed file selection requires permission-documents-folders-write-copy-v1, profile-v2 and grouped optional documents"
                } else if write {
                    "managed file selection requires permission-documents-folders-write-v1, profile-v2 and separately declared grouped optional documents"
                } else if folders {
                    "managed file selection requires permission-documents-folders-v1, profile-v2 and separately declared grouped optional documents"
                } else {
                    "managed document selection requires permission-documents-v1, profile-v2 and grouped optional documents"
                };
                return Err(reason.into());
            }
            if package.publisher.is_none() {
                return Err(
                    "managed document selection requires a signed, locally trusted publisher"
                        .into(),
                );
            }
        } else if self.intent.folder_selection() {
            // The signed managed folder lane must retain exactly the new
            // opt-in and native declared folder scope on the original source
            // and the actual snapshot. Never imply the file scope or fall
            // back to an embedded or classical recipient.
            let write = package
                .manifest
                .managed_permission_documents_folders_write_v1();
            let copy = package
                .manifest
                .managed_permission_documents_folders_write_copy_v1();
            if (!package.manifest.managed_permission_documents_folders_v1() && !write && !copy)
                || !package.manifest.document_recipient_profile_v2()
                || !declared_optional_document(&package.manifest, Permission::DocumentFolders)
            {
                let reason = if copy {
                    "managed folder selection requires permission-documents-folders-write-copy-v1, profile-v2 and separately declared grouped optional document-folders"
                } else if write {
                    "managed folder selection requires permission-documents-folders-write-v1, profile-v2 and separately declared grouped optional document-folders"
                } else {
                    "managed folder selection requires permission-documents-folders-v1, profile-v2 and grouped optional document-folders"
                };
                return Err(reason.into());
            }
            if package.publisher.is_none() {
                return Err(
                    "managed folder selection requires a signed, locally trusted publisher".into(),
                );
            }
        } else if self.intent.edit_existing() {
            // A separate signed existing-file edit. Both actual source and
            // snapshot must opt in and declare the exact native write scope;
            // neither reads nor folders imply it, and it implies neither.
            let copy = package
                .manifest
                .managed_permission_documents_folders_write_copy_v1();
            if (!package
                .manifest
                .managed_permission_documents_folders_write_v1()
                && !copy)
                || !package.manifest.document_recipient_profile_v2()
                || !declared_optional_document(&package.manifest, Permission::DocumentsWrite)
            {
                let reason = if copy {
                    "managed existing-file edit requires permission-documents-folders-write-copy-v1, profile-v2 and separately declared grouped optional documents-write"
                } else {
                    "managed existing-file edit requires permission-documents-folders-write-v1, profile-v2 and grouped optional documents-write"
                };
                return Err(reason.into());
            }
            if package.publisher.is_none() {
                return Err(
                    "managed existing-file edit requires a signed, locally trusted publisher"
                        .into(),
                );
            }
        } else if self.intent.copy_selection().is_some() {
            // Both actual source and immutable snapshot must declare the
            // separate signed native copy lane. No existing marker, portable
            // selection, or persistent read grant substitutes for consent.
            if !package
                .manifest
                .managed_permission_documents_folders_write_copy_v1()
                || !package.manifest.document_recipient_profile_v2()
                || !declared_optional_document(&package.manifest, Permission::Documents)
            {
                return Err("managed sealed copy selection requires permission-documents-folders-write-copy-v1, profile-v2 and grouped optional documents".into());
            }
            if package.publisher.is_none() {
                return Err(
                    "managed sealed copy selection requires a signed, locally trusted publisher"
                        .into(),
                );
            }
        }
        if self.intent.explicit() {
            self.intent.require_interactive(&self.input)?;
        }
        if package.filesystem == bundle_fs::tree::NAME
            && package.manifest.profile_contract().requires_native_local()
        {
            // Actual tree's ordinary native publisher is checked against
            // the same rooted profile before digest provisioning in Shared.
            // A legacy path observation cannot replace that authority.
            // Managed identity/opt-in checks above still run on both source
            // and exact sealed snapshot and no enrollment is permitted.
            Ok(())
        } else {
            require_trust(package)
        }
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
    if intent.explicit() {
        intent.require_interactive(&input)?;
    }
    let managed = Managed {
        intent,
        input,
        id: &selected.manifest.id,
        digest: selected.digest,
        publisher: selected.publisher,
        launch_actions: selected.manifest.managed_launch_actions,
        document_recipient: selected.manifest.document_recipient,
        profile_contract: selected.manifest.profile_contract(),
    };
    launch(file, Action::Launch(Launch::Managed(managed)), None, None)
}

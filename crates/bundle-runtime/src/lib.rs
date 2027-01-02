mod device_access;
pub use bundle_permissions::{
    AuditError, DeviceGrantMode, PersistentAuditRow, PersistentAuditSnapshot, WithdrawalReport,
    check_candidate_publisher, valid_device_path,
};
#[doc(hidden)]
pub use bundle_permissions::{
    ManagedRequiredReason, ManagedRequiredReview, ManagedRequiredReviewStatus,
    ManagedRequiredRevoke, ManagedRequiredRevokeStatus, ManagedRequiredState, ManagedRequiredStep,
};
pub use device_access::{
    DeviceCandidate, DeviceInventory, change_named_device, device_inventory,
    device_inventory_pinned, grant_device_paths, grant_device_paths_conditional,
};
mod embedded_direct;
mod explain;
#[doc(hidden)]
pub use embedded_direct::EmbeddedDirectInput;
mod publisher_enrollment;
#[doc(hidden)]
pub use publisher_enrollment::ensure_reviewed_portable_publisher;
mod managed;
mod portal_open;
#[doc(hidden)]
pub use managed::{ManagedInput, run_managed_pinned};
#[doc(hidden)]
pub use portal_open::{PortalOpenInput, ReviewedPortalOpen};
mod system_apps;
use bundle_core::{Permission, Result};
use bundle_format::Package;
use bundle_fs::{FilesystemBackend, tree};
use bundle_fs_dwarfs::Dwarfs;
use bundle_fs_erofs::Erofs;
use bundle_fs_squashfs::Squashfs;
use bundle_fs_tree::Tree;
pub use bundle_permissions::{
    BatchFailure, BatchOutcome, ReviewedState, ReviewedStates, batch_scope_allowed, set_publisher,
    with_existing_publisher_lock,
};
pub use bundle_sandbox::{
    BWRAP, CheckedBwrap, FuseDriverError, FuseKind, PROXY_PATH, enter_if_helper,
    host_abi_layout_status, passive_driver_path, proxy_version,
};
pub use explain::{
    LaunchExplanation, explain_permissions, explain_permissions_with_scratch, open_explain_input,
};
pub use system_apps::diagnosis::{RequiredObservation, SystemAppExplanation, SystemRule};
pub use system_apps::{
    DeclaredBuiltin, InspectedArtifact, MAX_SYSTEM_POLICY_BYTES, SlotList, SlotRow,
    SystemOptionalPermissionReview, SystemOptionalPermissionRevoke, SystemOptionalReductionRequest,
    SystemPolicy, SystemPolicyBuild, SystemRequiredGrantReceipt, SystemRequiredGrantRequest,
    SystemRequiredGrantReview, SystemRequiredPermissionReview, SystemRequiredPermissionRevoke,
    SystemRequiredReaffirmReceipt, SystemRequiredReaffirmRequest, SystemRequiredReaffirmReview,
    SystemRequiredReductionRequest, SystemRequiredRetryReceipt, SystemRequiredRetryRequest,
    SystemRequiredRetryReview, SystemSlotInspection, check_system_policy,
    grant_system_required_permission, inspect_system_slot_with_scratch, list_system_slots,
    parse_system_policy, reaffirm_system_required_denied_revision,
    retry_system_required_permission, review_system_optional_permission,
    review_system_required_grant, review_system_required_permission,
    review_system_required_reaffirm, review_system_required_retry,
    revoke_system_optional_permission, revoke_system_required_permission,
    validate_system_optional_reduction_scope, validate_system_reduction_scope,
    validate_system_slot_id,
};

/// Explicit system-policy draft inputs do not accept path aliases or special
/// files. The ordinary explain/launch path is deliberately separate.
pub fn open_system_policy_candidate_input(path: &std::path::Path) -> Result<std::fs::File> {
    system_apps::open_candidate_input(path)
}

use std::io::{Read, Seek};

const BACKENDS: &[&dyn FilesystemBackend] = &[&Erofs, &Squashfs, &Dwarfs, &Tree];

pub fn filesystem(name: &str) -> Result<&'static dyn FilesystemBackend> {
    BACKENDS
        .iter()
        .copied()
        .find(|backend| backend.name() == name)
        .ok_or("filesystem not registered".into())
}

fn driver_kind(filesystem: &str) -> Result<FuseKind> {
    Ok(match filesystem {
        "erofs" => FuseKind::Erofs,
        "dwarfs" => FuseKind::Dwarfs,
        "squashfs" => FuseKind::Squashfs,
        _ => return Err("no runtime for filesystem".into()),
    })
}

/// Passive diagnostic path and format only. Actual launch accepts a format
/// and independently qualifies/pins its fixed system driver.
pub fn driver(filesystem: &str) -> Result<(std::path::PathBuf, FuseKind)> {
    let kind = driver_kind(filesystem)?;
    Ok((passive_driver_path(kind)?, kind))
}

pub fn sign(
    source: &mut std::fs::File,
    private: &std::path::Path,
    output: &std::path::Path,
) -> Result<()> {
    bundle_format::sign(source, private, output, BACKENDS)
}

pub fn verify(file: &mut (impl Read + Seek)) -> Result<Package> {
    bundle_format::verify(file, BACKENDS)
}

/// Format verification on the caller's exact bounded reader, with only
/// fixed-size sealed anonymous signature inputs and no named scratch or
/// fallback. This does not create an immutable whole-image snapshot;
/// the caller must independently retain and recheck its source identity.
#[doc(hidden)]
pub fn verify_memory_signature(file: &mut (impl Read + Seek)) -> Result<Package> {
    bundle_format::verify_memory_signature(file, BACKENDS)
}

/// Verify an immutable snapshot without opening permission or publisher state.
pub fn verify_snapshot(file: &mut std::fs::File) -> Result<Package> {
    verify_immutable_image(&mut snapshot::snapshot(file)?, false)
}

/// Verification of an actual immutable image, not a generic input reader.
/// Keep structural verification independent of execution trust.
fn verify_immutable_image(image: &mut std::fs::File, memory_signature: bool) -> Result<Package> {
    let package = if memory_signature {
        verify_memory_signature(image)?
    } else {
        verify(image)?
    };
    snapshot::require_actual_custody(image, &package)?;
    Ok(package)
}

/// Capture a single bounded footer observation before selecting disk scratch.
/// The prepared verifier consumes it on the same exact source, so a
/// recognized tree cannot fall back to a legacy copy.
#[doc(hidden)]
pub use snapshot::SnapshotPreparation;

#[doc(hidden)]
pub fn prepare_snapshot(file: &mut std::fs::File) -> Result<SnapshotPreparation> {
    snapshot::prepare(file)
}

#[doc(hidden)]
pub fn verify_snapshot_pinned_scratch_prepared(
    file: &mut std::fs::File,
    scratch: Option<&std::fs::File>,
    preparation: SnapshotPreparation,
) -> Result<Package> {
    verify_immutable_image(
        &mut snapshot::snapshot_pinned_scratch_prepared(file, scratch, Some(preparation))?,
        true,
    )
}

/// Verify a package without choosing a disk scratch path implicitly.
/// Snapshots up to 64 MiB and all recognized bounded tree-v1 snapshots
/// use a sealed memfd. Larger non-tree snapshots require an already pinned,
/// caller-validated disk directory; there is no fallback.
/// Signature verification itself does not create temporary files.
pub fn verify_snapshot_pinned_scratch(
    file: &mut std::fs::File,
    scratch: Option<&std::fs::File>,
) -> Result<Package> {
    verify_immutable_image(&mut snapshot::snapshot_pinned_scratch(file, scratch)?, true)
}

/// Without an expected digest, this operation is strictly plan-only. A caller
/// applying the plan must supply the build digest the user actually reviewed.
/// Verification uses the same immutable package snapshot in both modes. Never
/// require publisher trust to *withdraw* access, and never open a launch policy.
pub fn withdraw_permissions(
    file: &mut std::fs::File,
    expected: Option<&str>,
) -> Result<WithdrawalReport> {
    // SAFETY: getuid and geteuid have no preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("permission withdrawal must run as the target non-root user".into());
    }
    let package = verify_snapshot(file).map_err(|_| "cannot verify bundle snapshot")?;
    if expected.is_some_and(|digest| digest != package.key()) {
        return Err("package SHA-256 does not match the reviewed build".into());
    }
    bundle_permissions::revoke_all_permissions(
        &package.manifest,
        &package.digest,
        expected.is_some(),
    )
}

/// Private managed-store bridge. The host CLI retains and rechecks the
/// exact active revision and original registry; this function observes only
/// the corresponding local saved required choice, never publisher trust.
#[doc(hidden)]
pub fn managed_required_review(
    package: &Package,
    scope: &str,
    store_context: &[u8; 32],
) -> ManagedRequiredReview {
    bundle_permissions::managed_required_review(
        &package.manifest,
        &package.digest,
        package.publisher.as_ref(),
        scope,
        store_context,
    )
}

/// Apply only a separately reviewed exact local row. The host CLI owns the
/// original shared Store lock and rechecks its exact retained authority
/// before each mutation and final confirmation via the supplied callback.
#[doc(hidden)]
pub fn managed_required_revoke(
    package: &Package,
    scope: &str,
    store_context: &[u8; 32],
    expected_token: &[u8; 32],
    current: impl Fn() -> Result<()>,
) -> ManagedRequiredRevoke {
    bundle_permissions::managed_required_revoke(
        &package.manifest,
        &package.digest,
        package.publisher.as_ref(),
        scope,
        store_context,
        expected_token,
        current,
    )
}

/// Observe persistent decisions for an already verified package. No application
/// is launched and no state or trust directories are created.
pub fn audit_persistent_permissions(
    package: &Package,
) -> std::result::Result<PersistentAuditSnapshot, AuditError> {
    bundle_permissions::persistent_permission_snapshot(
        &package.digest,
        &package.manifest,
        package.publisher.as_ref(),
    )
}

pub fn publisher_status(package: &Package) -> Result<&'static str> {
    bundle_permissions::publisher_status(&package.manifest.id, package.publisher.as_ref())
}

pub fn require_trust(package: &Package) -> Result<()> {
    bundle_permissions::require_publisher(&package.manifest.id, package.publisher.as_ref())
}

/// Executable activation of the explicit tree backend requires an already
/// trusted signing key. This does not enroll publishers or change the
/// structural verify/sign/inspect contract, nor legacy activation policy.
#[doc(hidden)]
pub fn require_tree_execution(package: &Package) -> Result<()> {
    if package.filesystem == tree::NAME {
        if package.publisher.is_none() {
            return Err("tree-v1 execution requires a signed, locally trusted publisher".into());
        }
        require_trust(package)?;
    }
    Ok(())
}

fn require_tree_launch_credentials() -> Result<()> {
    let (mut uid, mut euid, mut suid) = (0, 0, 0);
    let (mut gid, mut egid, mut sgid) = (0, 0, 0);
    // SAFETY: distinct initialized live output pointers.
    if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
        || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
        || uid == 0
        || uid != euid
        || uid != suid
        || gid != egid
        || gid != sgid
    {
        return Err("tree-v1 execution requires unchanged non-root user credentials".into());
    }
    Ok(())
}

fn verified_permission_package(
    file: &mut std::fs::File,
    expected: Option<&str>,
    document_operation: bool,
) -> Result<Package> {
    let package = verify_snapshot(file)?;
    if expected.is_some_and(|key| key != package.key()) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    if document_operation && package.manifest.live_file_chooser_files_v1() {
        return Err("files-v1 uses only in-app per-request FileChooser; persistent document operations are unavailable".into());
    }
    if document_operation && package.manifest.profile_contract().documents_disabled() {
        return Err("document recipient unavailable".into());
    }
    Ok(package)
}

pub fn inspect_permissions(
    file: &mut std::fs::File,
) -> Result<(Package, bundle_permissions::PermissionView)> {
    inspect_permissions_inner(file, false)
}

/// Refuse unavailable document operations before inspecting a local profile.
#[doc(hidden)]
pub fn inspect_document_permissions(
    file: &mut std::fs::File,
) -> Result<(Package, bundle_permissions::PermissionView)> {
    inspect_permissions_inner(file, true)
}

fn inspect_permissions_inner(
    file: &mut std::fs::File,
    document_operation: bool,
) -> Result<(Package, bundle_permissions::PermissionView)> {
    let package = verified_permission_package(file, None, document_operation)?;
    let view = bundle_permissions::PermissionView::open(&package.digest, &package.manifest)?;
    Ok((package, view))
}

/// Commit only decisions independently reviewed and authorized by the caller.
pub fn grant_reviewed_required(
    file: &mut std::fs::File,
    digest: &str,
    publisher: &[u8; 32],
    expected: &ReviewedStates,
) -> Result<BatchOutcome> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err("approved permission grants must run as the target non-root user".into());
    }
    let package = verify_snapshot(file)?;
    if package.key() != digest || package.publisher.as_ref() != Some(publisher) {
        return Err("verified build or signing key changed; review a fresh plan".into());
    }
    if package.manifest.live_file_chooser_shared_network_v1() {
        return Err("shared-network FileChooser requires interactive network consent; reviewed bulk grants are unavailable".into());
    }
    if package.manifest.profile_contract().requires_native_local() {
        // No host-route acquisitions beneath a publisher lock. A reviewed
        // no-op can use the same exact rooted read-only audit, without
        // provisioning any digest profile or mutating any marker.
        if expected.is_empty() {
            let audit = audit_persistent_permissions(&package)?;
            if audit.trust != "trusted" || audit.rows.iter().any(|row| row.kind == "required") {
                return Err("publisher or required permission set changed".into());
            }
            return Ok(BatchOutcome::default());
        }
        let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
        return policy.grant_reviewed_required_verified(expected, publisher);
    }
    bundle_permissions::with_pinned_publisher(&package.manifest.id, publisher, || {
        if expected.is_empty() {
            // Even a no-op cannot assert a different set of required keys.
            let view =
                bundle_permissions::PermissionView::open(&package.digest, &package.manifest)?;
            if !view.reviewed_required()?.is_empty() {
                return Err("required permission set changed".into());
            }
            return Ok(BatchOutcome::default());
        }
        let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
        policy.grant_reviewed_required(expected)
    })
}

/// Open a writable profile. Use inspect_permissions for read-only reporting.
pub fn policy(file: &mut std::fs::File) -> Result<(Package, bundle_permissions::Policy)> {
    policy_pinned(file, None)
}

pub fn policy_pinned(
    file: &mut std::fs::File,
    expected: Option<&str>,
) -> Result<(Package, bundle_permissions::Policy)> {
    policy_pinned_inner(file, expected, false)
}

/// Reject a compatibility-mode network pregrant before provisioning any
/// writable profile. Ordinary manifests retain the same explicit grant path.
#[doc(hidden)]
pub fn network_grant_policy_pinned(
    file: &mut std::fs::File,
    expected: Option<&str>,
) -> Result<(Package, bundle_permissions::Policy)> {
    let package = verified_permission_package(file, expected, false)?;
    if package.manifest.live_file_chooser_shared_network_v1() {
        return Err("shared-network FileChooser requires interactive network consent; explicit network grant is unavailable".into());
    }
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
    Ok((package, policy))
}

/// Verify the package and document scheme before creating a document profile.
#[doc(hidden)]
pub fn document_policy_pinned(
    file: &mut std::fs::File,
    expected: Option<&str>,
) -> Result<(Package, bundle_permissions::Policy)> {
    policy_pinned_inner(file, expected, true)
}

fn policy_pinned_inner(
    file: &mut std::fs::File,
    expected: Option<&str>,
    document_operation: bool,
) -> Result<(Package, bundle_permissions::Policy)> {
    let package = verified_permission_package(file, expected, document_operation)?;
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
    Ok((package, policy))
}

/// Save permission to ask for an HTTPS handoff, not permission to open a URL.
pub fn grant_open_uri_pinned(file: &mut std::fs::File, expected: Option<&str>) -> Result<()> {
    grant_private_portal_pinned(file, expected, Permission::OpenUriHttps)
}

pub fn grant_portal_notifications_pinned(
    file: &mut std::fs::File,
    expected: Option<&str>,
) -> Result<()> {
    grant_private_portal_pinned(file, expected, Permission::PortalNotifications)
}

fn grant_private_portal_pinned(
    file: &mut std::fs::File,
    expected: Option<&str>,
    scope: Permission,
) -> Result<()> {
    // SAFETY: getuid and geteuid have no preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err(format!("{} grant requires the target non-root user", scope.name()).into());
    }
    let package = verified_permission_package(file, expected, false)?;
    let declared = match scope {
        Permission::OpenUriHttps => package.manifest.open_uri_https(),
        Permission::PortalNotifications => package.manifest.portal_notifications(),
        _ => false,
    };
    if !declared || !package.manifest.profile_contract().requires_native_local() {
        return Err(format!(
            "{} must be declared as a grouped optional native permission",
            scope.name()
        )
        .into());
    }
    let publisher = package.publisher.as_ref().ok_or_else(|| {
        format!(
            "{} requires a signed, locally trusted publisher",
            scope.name()
        )
    })?;
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
    policy.change_verified(scope.name(), Some(publisher))
}

/// Explicitly grant PC/SC only to the immutable verified build and its
/// already trusted signing key. Check before opening a writable profile.
pub fn grant_pcsc_pinned(file: &mut std::fs::File, expected: Option<&str>) -> Result<()> {
    // SAFETY: getuid and geteuid require no arguments.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("PC/SC grant requires the target non-root user".into());
    }
    let package = verify_snapshot(file)?;
    if expected.is_some_and(|digest| digest != package.key()) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    if !package.manifest.builtins().any(|p| p == Permission::Pcsc) {
        return Err("pcsc was not requested".into());
    }
    let publisher = package
        .publisher
        .as_ref()
        .ok_or("pcsc requires a signed, locally trusted publisher")?;
    if !package.manifest.profile_contract().requires_native_local() {
        require_trust(&package)?;
    }
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
    policy.grant_pcsc(publisher)
}

/// Authorize a future interactive re-prompt, not execution or access.
pub fn retry_permission(
    file: &mut std::fs::File,
    expected: Option<&str>,
    scope: &str,
) -> Result<()> {
    // PC/SC retry never grants access, but an unsigned build cannot
    // enter its interactive consent flow. Refuse before opening profile.
    if scope == Permission::Pcsc.name() {
        // SAFETY: credential queries have no preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid {
            return Err("PC/SC retry requires the target non-root user".into());
        }
        let package = verify_snapshot(file)?;
        if expected.is_some_and(|digest| digest != package.key()) {
            return Err("package SHA-256 does not match expected digest".into());
        }
        if !package.manifest.required(Permission::Pcsc) || package.publisher.is_none() {
            return Err("PC/SC retry requires a declared required scope and a signed, locally trusted publisher".into());
        }
        if !package.manifest.profile_contract().requires_native_local() {
            require_trust(&package)?;
        }
        let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
        if package.manifest.profile_contract().requires_native_local() {
            return policy.retry_required_verified(scope, package.publisher.as_ref());
        }
        return bundle_permissions::with_publisher_policy(
            &package.manifest.id,
            package.publisher.as_ref(),
            || policy.retry_required(scope),
        );
    }
    let document_operation = matches!(
        scope,
        "documents" | "document-folders" | "documents-write" | "document-folders-write"
    );
    let (package, policy) = policy_pinned_inner(file, expected, document_operation)?;
    if package.manifest.profile_contract().requires_native_local() {
        return policy.retry_required_verified(scope, package.publisher.as_ref());
    }
    bundle_permissions::with_publisher_policy(
        &package.manifest.id,
        package.publisher.as_ref(),
        || policy.retry_required(scope),
    )
}

pub fn run_pinned(
    file: &mut std::fs::File,
    args: &[std::ffi::OsString],
    expected: Option<&str>,
) -> Result<i32> {
    launch(file, Action::Launch(Launch::Run(args)), expected, None)
}

// Only Launch variants can enter the sandbox. State-only actions remain
// available even on a host that cannot run an application.
enum Action<'a> {
    Launch(Launch<'a>),
    GrantRequired,
    RevokeDocuments,
}

enum Launch<'a> {
    Run(&'a [std::ffi::OsString]),
    Managed(managed::Managed<'a>),
    Desktop(&'a [std::ffi::OsString]),
    PortalOpen(&'a ReviewedPortalOpen),
    EmbeddedDirect(&'a embedded_direct::ReviewedEmbeddedDirect),
    ChooseFile,
    OpenFile,
    OpenFilePath(Option<&'a std::ffi::OsStr>),
    OpenFileCopy,
    // None records a malformed/mixed reserved copy action. Only an exact
    // single absolute path may be proposed, never ordinary app argv.
    OpenFileCopyPath(Option<&'a std::ffi::OsStr>),
    // Separate narrow one-file copy from an already mounted native media
    // volume. Never route an invalid/incompatible proposal to HOME copy.
    OpenMediaFileCopy,
    OpenMediaFileCopyPath(Option<&'a std::ffi::OsStr>),
    // False means a malformed/mixed reserved batch copy switch. The only
    // accepted spelling is a single bare switch, with no path proposal.
    OpenFilesCopy(bool),
    EditFile,
    EditFilePath(Option<&'a std::ffi::OsStr>),
    ReopenDocument(Option<&'a str>),
    OpenFiles,
    OpenFolder,
    RequestOptional(Option<&'a str>),
}

pub fn run_desktop(file: &mut std::fs::File) -> Result<i32> {
    launch(file, Action::Launch(Launch::Desktop(&[])), None, None)
}

/// Open the reviewed exact artifact through the trusted installed runtime.
/// A changed file must not silently replace the verified build.
pub fn run_desktop_expected(file: &mut std::fs::File, digest: &str) -> Result<i32> {
    launch(
        file,
        Action::Launch(Launch::Desktop(&[])),
        Some(digest),
        None,
    )
}

fn desktop_session() -> bool {
    let present = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    // The consent transport resolves and validates the local session bus itself.
    present("WAYLAND_DISPLAY") || present("DISPLAY")
}

/// Private portal authority is normally confined to an installed managed
/// launch. Only shared-network directory mode also accepts the distinct
/// trusted host portal opener or exact ordinary autonomous embedded origin;
/// generic Desktop/Run and system origins stay excluded.
fn check_live_chooser_origin(
    package: &bundle_format::Package,
    action: &Action<'_>,
    admitted: bool,
) -> Result<()> {
    if package.manifest.live_file_chooser_shared_network_v1()
        && matches!(action, Action::GrantRequired)
    {
        return Err("shared-network FileChooser requires interactive network consent; bulk/default grants are unavailable".into());
    }
    if let Action::Launch(Launch::PortalOpen(open)) = action {
        return open.check(package, admitted);
    }
    if let Action::Launch(Launch::EmbeddedDirect(open)) = action {
        return open.check(package, admitted);
    }
    if !package.manifest.private_portal_enabled() || !matches!(action, Action::Launch(_)) {
        return Ok(());
    }
    let interface = if package.manifest.live_file_chooser_enabled() {
        "live FileChooser"
    } else if package.manifest.portal_notifications() {
        "Notification"
    } else {
        "OpenURI"
    };
    let Action::Launch(Launch::Managed(managed)) = action else {
        return Err(format!("{interface} requires the ordinary installed managed launcher").into());
    };
    if admitted || !matches!(managed.intent, managed::ManagedIntent::Application(_)) {
        return Err(
            format!("{interface} cannot use system-slot or another managed selection").into(),
        );
    }
    if package.publisher.is_none() {
        return Err(format!("{interface} requires a signed, locally trusted publisher").into());
    }
    if !managed.input.interactive() {
        return Err(format!(
            "{interface} requires eligible inherited stdin and a non-root graphical session"
        )
        .into());
    }
    Ok(())
}

fn copy_files_switch(arg: &std::ffi::OsStr) -> bool {
    arg == "--bundle-open-files-copy"
        || arg
            .as_encoded_bytes()
            .starts_with(b"--bundle-open-files-copy=")
}

fn copy_file_switch(arg: &std::ffi::OsStr) -> bool {
    arg == "--bundle-open-file-copy"
        || arg
            .as_encoded_bytes()
            .starts_with(b"--bundle-open-file-copy=")
}

fn copy_media_file_switch(arg: &std::ffi::OsStr) -> bool {
    arg == "--bundle-open-media-file-copy"
        || arg
            .as_encoded_bytes()
            .starts_with(b"--bundle-open-media-file-copy=")
}

fn edit_file_switch(arg: &std::ffi::OsStr) -> bool {
    arg == "--bundle-edit-file" || arg.as_encoded_bytes().starts_with(b"--bundle-edit-file=")
}

fn reopen_document_switch(arg: &std::ffi::OsStr) -> bool {
    arg == "--bundle-open-document"
        || arg
            .as_encoded_bytes()
            .starts_with(b"--bundle-open-document=")
}

fn existing_document_argument(value: &str) -> Result<(&str, &str)> {
    let (digest, id) = value.split_once(':').ok_or("expected SHA-256:DOC_ID")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected exactly 64 lowercase hexadecimal SHA-256 digits".into());
    }
    bundle_permissions::validate_existing_document_id(id)?;
    Ok((digest, id))
}

// Embedded controls are independent of the opt-in managed parser. After `--`,
// every argument belongs to the application, even if it is a control switch.
fn embedded_action(args: &[std::ffi::OsString]) -> Action<'_> {
    match args {
        [delimiter, rest @ ..] if delimiter == "--" => Action::Launch(Launch::Desktop(rest)),
        [arg] if arg == "--bundle-open-media-file-copy" => {
            Action::Launch(Launch::OpenMediaFileCopy)
        }
        [arg] if copy_media_file_switch(arg) => {
            use std::os::unix::ffi::OsStrExt;
            let path = arg
                .as_bytes()
                .strip_prefix(b"--bundle-open-media-file-copy=")
                .map(std::ffi::OsStr::from_bytes);
            Action::Launch(Launch::OpenMediaFileCopyPath(path))
        }
        args if args.iter().any(|arg| copy_media_file_switch(arg)) => {
            Action::Launch(Launch::OpenMediaFileCopyPath(None))
        }
        [arg] if arg == "--bundle-open-files-copy" => Action::Launch(Launch::OpenFilesCopy(true)),
        args if args.iter().any(|arg| copy_files_switch(arg)) => {
            Action::Launch(Launch::OpenFilesCopy(false))
        }
        [arg] if arg == "--bundle-open-file-copy" => Action::Launch(Launch::OpenFileCopy),
        [arg] if copy_file_switch(arg) => {
            use std::os::unix::ffi::OsStrExt;
            let path = arg
                .as_bytes()
                .strip_prefix(b"--bundle-open-file-copy=")
                .map(std::ffi::OsStr::from_bytes);
            Action::Launch(Launch::OpenFileCopyPath(path))
        }
        args if args.iter().any(|arg| copy_file_switch(arg)) => {
            Action::Launch(Launch::OpenFileCopyPath(None))
        }
        [arg] if arg == "--bundle-edit-file" => Action::Launch(Launch::EditFile),
        [arg] if edit_file_switch(arg) => {
            use std::os::unix::ffi::OsStrExt;
            let path = arg
                .as_bytes()
                .strip_prefix(b"--bundle-edit-file=")
                .map(std::ffi::OsStr::from_bytes);
            Action::Launch(Launch::EditFilePath(path))
        }
        // Unlike app argv, unescaped write selection is a single control.
        // Never combine it with other arguments or another control switch.
        args if args.iter().any(|arg| edit_file_switch(arg)) => {
            Action::Launch(Launch::EditFilePath(None))
        }
        [arg] if reopen_document_switch(arg) => Action::Launch(Launch::ReopenDocument(
            arg.to_str()
                .and_then(|s| s.strip_prefix("--bundle-open-document=")),
        )),
        // A reserved reopen control argument cannot be mixed with ordinary
        // argv or another action. The leading -- escape remains literal.
        args if args.iter().any(|arg| reopen_document_switch(arg)) => {
            Action::Launch(Launch::ReopenDocument(None))
        }
        [arg] if arg == "--bundle-choose-file" => Action::Launch(Launch::ChooseFile),
        [arg] if arg == "--bundle-open-file" => Action::Launch(Launch::OpenFile),
        [arg, rest @ ..]
            if arg == "--bundle-open-file"
                || arg.as_encoded_bytes().starts_with(b"--bundle-open-file=") =>
        {
            use std::os::unix::ffi::OsStrExt;
            let path = if rest.is_empty() {
                arg.as_bytes()
                    .strip_prefix(b"--bundle-open-file=")
                    .map(std::ffi::OsStr::from_bytes)
            } else {
                None
            };
            Action::Launch(Launch::OpenFilePath(path))
        }
        [arg] if arg == "--bundle-open-files" => Action::Launch(Launch::OpenFiles),
        [arg] if arg == "--bundle-open-folder" => Action::Launch(Launch::OpenFolder),
        [arg] if arg == "--bundle-revoke-documents" => Action::RevokeDocuments,
        [arg] if arg == "--bundle-grant-required" => Action::GrantRequired,
        [arg, rest @ ..]
            if arg == "--bundle-request-permission"
                || arg
                    .as_encoded_bytes()
                    .starts_with(b"--bundle-request-permission=") =>
        {
            let scope = if rest.is_empty() {
                arg.to_str()
                    .and_then(|s| s.strip_prefix("--bundle-request-permission="))
            } else {
                None
            };
            Action::Launch(Launch::RequestOptional(scope))
        }
        _ => Action::Launch(Launch::Desktop(args)),
    }
}

/// Actual binary entrypoint: only a plain invocation of its own held ELF
/// may select the new embedded lane. Keep all special/application arguments
/// and other manifest modes on the preexisting generic route.
#[doc(hidden)]
pub fn run_embedded_entrypoint(
    args: &[std::ffi::OsString],
    direct: Option<EmbeddedDirectInput>,
) -> Result<i32> {
    let mut file = std::fs::File::open("/proc/self/exe")?;
    if args.is_empty()
        && let Some(input) = direct
    {
        let admission = system_apps::Admission::prepare(&file)?;
        if admission.is_none() {
            let observed = verify(&mut file)?;
            if observed.manifest.live_file_chooser_shared_network_v1() {
                return input.run(&mut file, &observed);
            }
        }
        return launch(&mut file, embedded_action(args), None, admission.as_ref());
    }
    run_embedded(&mut file, args)
}

pub fn run_embedded(file: &mut std::fs::File, args: &[std::ffi::OsString]) -> Result<i32> {
    let action = embedded_action(args);
    // Admission is an execution boundary, not a restriction on withdrawal
    // or other explicit state-only operations. Do not derive it from argv0.
    let admission = if matches!(&action, Action::Launch(_)) {
        system_apps::Admission::prepare(file)?
    } else {
        None
    };
    launch(file, action, None, admission.as_ref())
}

fn launch(
    file: &mut std::fs::File,
    action: Action<'_>,
    expected: Option<&str>,
    admission: Option<&system_apps::Admission>,
) -> Result<i32> {
    if admission.is_some()
        && matches!(
            &action,
            Action::Launch(Launch::Managed(_) | Launch::PortalOpen(_) | Launch::EmbeddedDirect(_))
        )
    {
        return Err("managed applications cannot use system-slot admission".into());
    }
    // Capture genuine existing output before opening any snapshot/profile or
    // resource descriptors. Only a later actual typed serial stage uses it.
    let mut serial_stdio =
        matches!(&action, Action::Launch(_)).then(bundle_sandbox::SerialStdio::capture);
    // An argv pathname is a proposed selection, never proof of user consent.
    // Reject malformed explicit modes before acquiring a profile or prompting.
    if let Action::Launch(Launch::OpenFilePath(path)) = &action {
        let path = path.ok_or("use exactly --bundle-open-file=/absolute/path")?;
        bundle_permissions::validate_exact_read_path(std::path::Path::new(path))?;
        // SAFETY: identity queries have no preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || !desktop_session() {
            return Err("explicit file open requires a non-root graphical session".into());
        }
    }
    let copy = match &action {
        Action::Launch(Launch::OpenFileCopy) => Some(None),
        Action::Launch(Launch::OpenFileCopyPath(path)) => {
            let path = std::path::Path::new(path.ok_or(
                "use exactly --bundle-open-file-copy or --bundle-open-file-copy=/absolute/path",
            )?);
            // A proposed pathname is not consent or source access. Reject
            // malformed/mixed controls before any profile or consent work.
            bundle_permissions::validate_exact_copy_path(path)?;
            Some(Some(path))
        }
        _ => None,
    };
    let media_copy = match &action {
        Action::Launch(Launch::OpenMediaFileCopy) => Some(None),
        Action::Launch(Launch::OpenMediaFileCopyPath(path)) => {
            let path = std::path::Path::new(path.ok_or(
                "use exactly --bundle-open-media-file-copy or --bundle-open-media-file-copy=/run/media/account/volume/file",
            )?);
            // Lexical shape only. The typed media source verifies the
            // actual local account, native mounted volume and original path.
            bundle_permissions::validate_exact_media_copy_path(path)?;
            Some(Some(path))
        }
        _ => None,
    };
    let copies = match &action {
        Action::Launch(Launch::OpenFilesCopy(valid)) => {
            if !*valid {
                return Err(
                    "use exactly --bundle-open-files-copy without paths or extra arguments".into(),
                );
            }
            true
        }
        _ => false,
    };
    if media_copy.is_some() {
        // The narrow native media path requires the actual stable
        // non-root credentials, not only an effective UID alias. Reject
        // mixed/saved credentials before any profile or consent work.
        let (mut uid, mut euid, mut suid) = (0, 0, 0);
        let (mut gid, mut egid, mut sgid) = (0, 0, 0);
        // SAFETY: credential queries receive distinct live output pointers.
        if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
            || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
            || uid == 0
            || uid != euid
            || uid != suid
            || gid != egid
            || gid != sgid
        {
            return Err("explicit media copy requires unchanged non-root user credentials".into());
        }
    }
    if copy.is_some() || media_copy.is_some() || copies {
        // SAFETY: identity queries take no arguments. The new host chooser
        // additionally authenticates the actual native non-root session.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || !desktop_session() {
            return Err("explicit file copy requires a non-root graphical session".into());
        }
    }
    let edit = match &action {
        Action::Launch(Launch::EditFile) => Some(None),
        Action::Launch(Launch::EditFilePath(path)) => {
            let path = std::path::Path::new(
                path.ok_or("use exactly --bundle-edit-file or --bundle-edit-file=/absolute/path")?,
            );
            bundle_permissions::validate_exact_write_path(path)?;
            Some(Some(path))
        }
        _ => None,
    };
    if edit.is_some() {
        // SAFETY: identity queries have no preconditions. The selected-write
        // transport additionally verifies the exact native account and bus.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || !desktop_session() {
            return Err("explicit document editing requires a non-root graphical session".into());
        }
    }
    let reopen = match &action {
        Action::Launch(Launch::ReopenDocument(value)) => {
            let value = value.ok_or("use exactly --bundle-open-document=SHA256:DOC_ID")?;
            let selected = existing_document_argument(value)?;
            // SAFETY: identity queries have no preconditions. This is a
            // noninteractive per-user operation, not a desktop picker.
            let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
            if uid == 0 || uid != euid {
                return Err("existing document open requires the non-root user".into());
            }
            Some(selected)
        }
        _ => None,
    };
    let optional_key = match &action {
        Action::Launch(Launch::RequestOptional(scope)) => {
            let key = scope.ok_or("use exactly --bundle-request-permission=SCOPE")?;
            // SAFETY: identity queries have no preconditions.
            let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
            if uid == 0 || uid != euid || !desktop_session() {
                return Err(
                    "explicit optional permission request requires a non-root graphical session"
                        .into(),
                );
            }
            Some(key)
        }
        _ => None,
    };
    // Explicit state-only actions retain their preexisting ordinary local
    // consent semantics. The legacy choose-file action is refused for a
    // nonempty system rule rather than falling into an alternate profile.
    let use_preapproval = admission.is_some()
        && matches!(&action, Action::Launch(mode) if !matches!(mode, Launch::Run(_) | Launch::Managed(_) | Launch::PortalOpen(_) | Launch::EmbeddedDirect(_) | Launch::ChooseFile));
    let mut shared = shared::acquire(
        file,
        |source, package| {
            // Called on the source before opening a profile, and on the actual
            // immutable image before publishing its lease. No UI in either pass.
            let contract = package.manifest.profile_contract();
            let native_local = contract.requires_native_local();
            check_live_chooser_origin(package, &action, admission.is_some())?;
            if let Action::Launch(Launch::EmbeddedDirect(open)) = &action {
                open.check_source(source)?;
            }
            if let Action::Launch(Launch::Managed(selected)) = &action {
                selected.check(package)?;
            }
            if package.filesystem == tree::NAME && matches!(&action, Action::Launch(_)) {
                require_tree_launch_credentials()?;
                if package.publisher.is_none() {
                    return Err(
                        "tree-v1 execution requires a signed, locally trusted publisher".into(),
                    );
                }
                if expected.is_some_and(|key| key != package.key()) {
                    return Err("desktop package changed".into());
                }
            }
            if contract.documents_disabled() {
                match &action {
                    Action::RevokeDocuments
                    | Action::Launch(
                        Launch::ChooseFile
                        | Launch::OpenFile
                        | Launch::OpenFilePath(_)
                        | Launch::OpenFileCopy
                        | Launch::OpenFileCopyPath(_)
                        | Launch::OpenMediaFileCopy
                        | Launch::OpenMediaFileCopyPath(_)
                        | Launch::OpenFilesCopy(_)
                        | Launch::EditFile
                        | Launch::EditFilePath(_)
                        | Launch::ReopenDocument(_)
                        | Launch::OpenFiles
                        | Launch::OpenFolder,
                    ) => return Err("document recipient unavailable".into()),
                    Action::GrantRequired
                    | Action::Launch(
                        Launch::Run(_)
                        | Launch::Managed(_)
                        | Launch::Desktop(_)
                        | Launch::PortalOpen(_)
                        | Launch::EmbeddedDirect(_)
                        | Launch::RequestOptional(_),
                    ) => {}
                }
                if let Some(key) = optional_key {
                    bundle_permissions::validate_optional_scope(&package.manifest, key)?;
                }
            }
            // All origins: reject missing/unsigned write declaration before
            // acquiring a digest profile or allowing any consent. A system
            // canonical trust proof is still acquired by shared::acquire for
            // an eligible root preapproval rule, not replaced by an alternate
            // HOME/XDG publisher lookup.
            if edit.is_some() {
                if package.publisher.is_none() {
                    return Err(
                        "explicit document editing requires a signed, locally trusted publisher"
                            .into(),
                    );
                }
                if !package
                    .manifest
                    .permission
                    .as_ref()
                    .is_some_and(|requests| {
                        requests
                            .optional
                            .builtins()
                            .any(|p| p == Permission::DocumentsWrite)
                            && !package.manifest.required(Permission::DocumentsWrite)
                    })
                {
                    return Err(
                        "explicit document editing requires optional documents-write".into(),
                    );
                }
                if admission.is_none() && !native_local {
                    require_trust(package)?;
                }
            }
            if copy.is_some() || media_copy.is_some() || copies {
                // All actual origins reject an unsigned package or anything
                // other than a grouped optional documents declaration before
                // acquiring the digest profile or asking for any consent.
                if package.publisher.is_none() {
                    return Err(
                        "explicit file copy requires a signed, locally trusted publisher".into(),
                    );
                }
                if !package
                    .manifest
                    .permission
                    .as_ref()
                    .is_some_and(|requests| {
                        requests
                            .optional
                            .builtins()
                            .any(|p| p == Permission::Documents)
                            && !package.manifest.required(Permission::Documents)
                    })
                {
                    return Err("explicit file copy requires optional documents".into());
                }
                if admission.is_none() && !native_local {
                    require_trust(package)?;
                }
            }
            if let Some(admission) = admission {
                let scopes = admission.admit(source, package)?;
                if !scopes.is_empty() && matches!(&action, Action::Launch(Launch::ChooseFile)) {
                    return Err("legacy --bundle-choose-file is unavailable with system preapproval; use --bundle-open-file or an empty administrator preapproval rule".into());
                }
                if !use_preapproval || scopes.is_empty() {
                    if !native_local {
                        require_trust(package)?;
                    }
                } else {
                    // Reject explicit invalid launch arguments/declarations before
                    // creating even the canonical digest directory.
                    if reopen.is_some_and(|(digest, _)| digest != package.key()) {
                        return Err(
                            "document receipt SHA-256 does not match the verified build".into()
                        );
                    }
                    if let Some(key) = optional_key {
                        bundle_permissions::validate_optional_scope(&package.manifest, key)?;
                    }
                    let needed = match &action {
                        Action::Launch(
                            Launch::OpenFile
                            | Launch::OpenFiles
                            | Launch::OpenFilePath(_)
                            | Launch::OpenFileCopy
                            | Launch::OpenFileCopyPath(_)
                            | Launch::OpenMediaFileCopy
                            | Launch::OpenMediaFileCopyPath(_)
                            | Launch::OpenFilesCopy(_)
                            | Launch::ReopenDocument(_),
                        ) => Some(Permission::Documents),
                        Action::Launch(Launch::OpenFolder) => Some(Permission::DocumentFolders),
                        Action::Launch(Launch::EditFile | Launch::EditFilePath(_)) => {
                            Some(Permission::DocumentsWrite)
                        }
                        _ => None,
                    };
                    if let Some(scope) = needed
                        && (!package.manifest.builtins().any(|p| p == scope)
                            || package.manifest.required(scope))
                    {
                        return Err(
                            "required document scope for explicit open was not declared optional"
                                .into(),
                        );
                    }
                }
                Ok(scopes)
            } else {
                Ok(Vec::new())
            }
        },
        use_preapproval,
        matches!(&action, Action::Launch(_)),
    )?;
    let package = &shared.package;
    let native_local = package.manifest.profile_contract().requires_native_local();
    // Recheck the actual source-context boundary before any consent or
    // resource setup as well as on the source and immutable snapshot.
    check_live_chooser_origin(
        package,
        &action,
        admission.is_some() || shared.system.is_some(),
    )?;
    if !package
        .manifest
        .devices()
        .any(|(_, selector, _)| selector.is_serial())
    {
        drop(serial_stdio.take());
    }
    if let Some(proof) = &shared.system {
        proof.revalidate()?;
    } else if !native_local {
        require_trust(package)?;
    }
    if expected.is_some_and(|key| key != package.key()) {
        return Err("desktop package changed".into());
    }
    if let Some((digest, _)) = reopen {
        if digest != package.key() {
            return Err("document receipt SHA-256 does not match the verified build".into());
        }
        if package.publisher.is_none() {
            return Err("existing document open requires a signed, trusted build".into());
        }
        if !package
            .manifest
            .builtins()
            .any(|p| p == Permission::Documents)
            || package.manifest.required(Permission::Documents)
        {
            return Err("existing document open requires declared read documents".into());
        }
    }
    // Reject an undeclared, unsupported or non-exact optional scope before
    // asking for *any* consent, including the required scopes.
    let optional = match &action {
        // The typed managed request was independently checked on the actual
        // source and immutable snapshot before entering this path.
        Action::Launch(Launch::Managed(m)) => m.intent.optional(),
        _ => optional_key
            .map(|key| bundle_permissions::validate_optional_scope(&package.manifest, key))
            .transpose()?,
    };
    // A local display credential is only transferred to a signed, locally
    // trusted build. Do not ask the user to approve an impossible required
    // or explicitly requested X11 launch. Existing unsigned optional apps
    // may still run without this resource, and state-only withdrawal remains.
    if matches!(&action, Action::Launch(_))
        && package.publisher.is_none()
        && (package.manifest.required(Permission::X11) || optional == Some(Permission::X11))
    {
        return Err("x11 requires a signed, locally trusted publisher".into());
    }
    // The local scheduler and account projection are also signed-only.
    // Refuse required/explicit CUPS before any prompt; ordinary optional
    // unsigned launch can continue without exposing either resource.
    if matches!(&action, Action::Launch(_))
        && package.publisher.is_none()
        && (package.manifest.required(Permission::Cups) || optional == Some(Permission::Cups))
    {
        return Err("cups requires a signed, locally trusted publisher".into());
    }
    // A raw local smart-card service can be exposed only to a signed build.
    // Required/explicit unsigned requests must never reach a consent prompt.
    if matches!(&action, Action::Launch(_))
        && package.publisher.is_none()
        && (package.manifest.required(Permission::Pcsc) || optional == Some(Permission::Pcsc))
    {
        return Err("pcsc requires a signed, locally trusted publisher".into());
    }
    if matches!(&action, Action::Launch(Launch::OpenFilePath(_)))
        && !package
            .manifest
            .builtins()
            .any(|p| p == Permission::Documents)
    {
        return Err("documents was not requested".into());
    }
    // The actual image has passed the same root ceiling as the source.
    // Check again before any user consent or resource preparation.
    if !native_local && let Some(admission) = admission {
        admission.revalidate(file)?;
        if let Some(proof) = &shared.system {
            proof.revalidate()?;
        } else {
            require_trust(package)?;
        }
    }
    let policy = if native_local {
        shared
            .native_local_policy
            .take()
            .ok_or("missing pre-lease profile-v2 policy")?
    } else if let Some(proof) = &shared.system {
        bundle_permissions::Policy::open_system(
            &package.digest,
            &package.manifest,
            package
                .publisher
                .as_ref()
                .ok_or("system application must be signed")?,
            std::sync::Arc::clone(proof),
        )?
    } else {
        bundle_permissions::Policy::open_acquired(
            &package.digest,
            &package.manifest,
            shared
                .ordinary
                .take()
                .ok_or("missing ordinary profile acquisition")?,
        )?
    };
    let launching_tree = package.filesystem == tree::NAME && matches!(&action, Action::Launch(_));
    let portal_open = match &action {
        Action::Launch(Launch::PortalOpen(open)) => Some(*open),
        _ => None,
    };
    let embedded_direct = match &action {
        Action::Launch(Launch::EmbeddedDirect(open)) => Some(*open),
        _ => None,
    };
    let check_system = || -> Result<()> {
        if let Some(open) = embedded_direct {
            open.check_source(file)?;
            open.check(package, admission.is_some() || shared.system.is_some())?;
        }
        if let Some(open) = portal_open {
            open.check(package, admission.is_some() || shared.system.is_some())?;
        }
        if launching_tree {
            require_tree_launch_credentials()?;
            if shared.system.is_none() && !native_local {
                require_tree_execution(package)?;
            }
        }
        if let Some(admission) = admission {
            admission.revalidate(file)?;
            if let Some(proof) = &shared.system {
                proof.revalidate()?;
            } else if !native_local {
                require_trust(package)?;
            }
        }
        if native_local {
            policy.recheck_runtime_trust(package.publisher.as_ref())?;
        }
        Ok(())
    };
    if native_local {
        check_system()?;
    }
    let action = match action {
        Action::Launch(action) => action,
        Action::GrantRequired => {
            policy.grant_required_defaults_verified(package.publisher.as_ref())?;
            policy.check_required()?;
            return Ok(0); // Explicit state-only action, never start the application.
        }
        Action::RevokeDocuments => {
            policy.set(Permission::Documents, false)?;
            return Ok(0);
        }
    };
    // Non-interactive ordinary launches cannot obtain new required grants.
    // A read-only diagnostic can reject missing grants before qualifying the
    // host sandbox; every actual launch still goes through qualification and
    // the later authenticated launch-access check under the choices lock.
    let managed_ui = matches!(&action, Launch::Managed(m) if m.input.interactive());
    if let Launch::Managed(m) = &action
        && m.intent.explicit()
    {
        // Explicit managed actions never fall through to saved-only launch,
        // even if the requested permission already has a persistent grant.
        m.intent.require_interactive(&m.input)?;
    } else if matches!(&action, Launch::Managed(_)) && !managed_ui {
        policy.check_required().map_err(|err| {
            format!(
                "managed launch uses saved permissions only in this context ({} · {}): {err}",
                package.manifest.id,
                package.key()
            )
        })?;
    } else if shared.system.is_none()
        && (matches!(&action, Launch::Run(_))
            || (matches!(&action, Launch::Desktop(_)) && !desktop_session()))
    {
        policy.check_required()?;
    }
    // Keep this exact executable pinned across desktop interaction; never
    // request permissions or open a picker for an unsupported sandbox.
    let (bwrap, tree_preflight) = if package.filesystem == tree::NAME {
        // No FUSE qualification, extraction, or fallback for tree-v1.
        // Retain this exact verified original Shared.image borrow until
        // the common launch transaction consumes it.
        require_tree_launch_credentials()?;
        let bwrap = CheckedBwrap::qualify_tree()?;
        let preflight = bundle_sandbox::TreePreflight::open(
            &shared.image,
            (package.offset, package.size),
            &package.manifest.entrypoint,
        )?;
        (bwrap, Some(preflight))
    } else {
        (CheckedBwrap::qualify()?, None)
    };
    let launch_consent =
        |interactive: bool,
         managed_request: Option<(&managed::ManagedInput, managed::ManagedIntent<'_>)>|
         -> Result<_> {
            check_system()?;
            if let Some((input, intent)) = managed_request {
                if shared.system.is_some() {
                    let reason = if intent.copy_selection().is_some() {
                        "managed sealed copy selection cannot use system-slot approval"
                    } else if intent.edit_existing() {
                        "managed existing-file edit cannot use system-slot approval"
                    } else if intent.folder_selection().is_some() {
                        "managed folder selection cannot use system-slot approval"
                    } else if intent.read_selection().is_some() {
                        "managed document selection cannot use system-slot approval"
                    } else {
                        "managed optional request cannot use system-slot approval"
                    };
                    return Err(reason.into());
                }
                // Actual consent boundary: recheck the original inherited stdin
                // cue and current credentials/display, never a saved-only
                // fallback. The authenticated prompt independently proves consent.
                intent.require_interactive(input)?;
            }
            let once = if shared.system.is_some() {
                Some(
                    policy.request_system_required(
                        &package.manifest,
                        &package.digest,
                        package
                            .publisher
                            .as_ref()
                            .ok_or("system application must be signed")?,
                        &shared.preapproved,
                        interactive && desktop_session(),
                    )?,
                )
            } else if managed_request.is_some() || (interactive && desktop_session()) {
                let once = policy.request_required(
                    &package.manifest,
                    &package.digest,
                    package.publisher.as_ref(),
                )?;
                if !native_local {
                    require_trust(package)?;
                }
                once
            } else {
                None
            };
            // A root change during required consent must stop the next explicit
            // optional request or document picker as well as the eventual spawn.
            check_system()?;
            Ok(once)
        };
    let desktop_consent = || launch_consent(true, None);
    // Keep the managed read cardinality contract independent of its chooser
    // output. The final access stage must receive a concrete receipt, not
    // accidentally fall back to an ordinary saved Documents view.
    let managed_read = match &action {
        Launch::Managed(m) => m.intent.read_selection(),
        _ => None,
    };
    let managed_folder_scope = match &action {
        Launch::Managed(m) => m.intent.folder_selection(),
        _ => None,
    };
    let managed_folder_expected = managed_folder_scope.is_some();
    let managed_edit_expected = matches!(&action, Launch::Managed(m) if m.intent.edit_existing());
    // Copy authority is a different selection from persistent read exports.
    // Retain its exact one-versus-batch intent even if no receipt was returned.
    let managed_copy_selection = match &action {
        Launch::Managed(m) => m.intent.copy_selection(),
        _ => None,
    };
    let mut managed_copy = None;
    let mut managed_copies = None;
    let mut managed_edit = None;
    let mut managed_folder = None;
    let mut managed_selected = None;
    let mut selected = None;
    let mut chosen_document = None;
    let mut folder = None;
    let mut writable_selected = None;
    let mut copy_selected = None;
    let mut copies_selected = None;
    let mut existing = None;
    let (args, once) = match action {
        Launch::Run(args) => (args, None),
        Launch::Managed(m) => match m.intent {
            managed::ManagedIntent::Application(args) => {
                // Plain managed launches keep the legacy saved-only fallback.
                if managed_ui && m.input.interactive() {
                    (args, desktop_consent()?)
                } else {
                    (args, None)
                }
            }
            managed::ManagedIntent::RequestOptional(scope) => {
                // Remain the original ordinary managed launch. Required
                // native consent and its exact once token come first.
                let required_once = launch_consent(true, Some((&m.input, m.intent)))?;
                // In particular, loss of eligibility during a required
                // dialog must not proceed to another dialog or a saved grant.
                m.input.require_interactive()?;
                let token = policy.request_optional_for_launch(
                    &package.manifest,
                    &package.digest,
                    package.publisher.as_ref(),
                    required_once,
                    scope,
                )?;
                m.input.require_interactive()?;
                // The explicit control switch is not application argv. Only
                // user argv is empty; the manifest-authored argv is untouched.
                (&[][..], Some(token))
            }
            managed::ManagedIntent::ReadFile | managed::ManagedIntent::ReadFiles => {
                // Never switch to the embedded OpenFile/Files path. This is
                // the same signed ordinary profile-v2 managed selection and
                // the original exact required once token stays with it.
                let count = m
                    .intent
                    .read_selection()
                    .ok_or("missing managed read selection")?;
                let once = launch_consent(true, Some((&m.input, m.intent)))?;
                m.intent.require_interactive(&m.input)?;
                if once.is_none() {
                    policy.check_required()?;
                }
                check_system()?;
                let publisher = package
                    .publisher
                    .as_ref()
                    .ok_or("managed document selection requires the verified publisher")?;
                m.intent.require_interactive(&m.input)?;
                let batch: bundle_permissions::ReadDocumentBatch<'_> = match count {
                    managed::ReadSelection::One => policy
                        .choose_read_document(&package.manifest, &package.digest, Some(publisher))?
                        .into(),
                    managed::ReadSelection::Many => policy.choose_read_documents(
                        &package.manifest,
                        &package.digest,
                        Some(publisher),
                    )?,
                };
                // A confirmed chooser grant may remain persistent if a later
                // check fails; never retry or undo it speculatively. No user
                // pathname or control switch is passed to the child.
                m.intent.require_interactive(&m.input)?;
                check_system()?;
                count.check_count(batch.documents().len())?;
                managed_selected = Some(batch);
                (&[][..], once)
            }
            managed::ManagedIntent::ReadFolder | managed::ManagedIntent::EditFolder => {
                // Separate signed ordinary profile-v2 folder action, never
                // an embedded OpenFolder or an ordinary saved-folder launch.
                let once = launch_consent(true, Some((&m.input, m.intent)))?;
                m.intent.require_interactive(&m.input)?;
                if once.is_none() {
                    policy.check_required()?;
                }
                check_system()?;
                let publisher = package
                    .publisher
                    .as_ref()
                    .ok_or("managed folder selection requires the verified publisher")?;
                m.intent.require_interactive(&m.input)?;
                let receipt = if matches!(m.intent, managed::ManagedIntent::EditFolder) {
                    policy.choose_writable_folder(&package.manifest, &package.digest, publisher)?
                } else {
                    policy.choose_read_folder(
                        &package.manifest,
                        &package.digest,
                        Some(publisher),
                    )?
                };
                // Rights already confirmed by the chooser can survive a
                // later failed launch. Keep its actual opaque receipt and
                // record only its confirmed virtual path, never a host path.
                m.intent.require_interactive(&m.input)?;
                check_system()?;
                let virtual_path = receipt.info().sandbox_path.clone();
                managed_folder = Some((receipt, virtual_path));
                (&[][..], once)
            }
            managed::ManagedIntent::EditExisting => {
                // Own executable, signed ordinary profile-v2 existing-file
                // edit. Keep the exact required once token and do not route
                // through embedded EditFile or accept a proposed host path.
                let once = launch_consent(true, Some((&m.input, m.intent)))?;
                m.intent.require_interactive(&m.input)?;
                if once.is_none() {
                    policy.check_required()?;
                }
                check_system()?;
                let publisher = package
                    .publisher
                    .as_ref()
                    .ok_or("managed existing-file edit requires the verified publisher")?;
                m.intent.require_interactive(&m.input)?;
                let receipt = policy.choose_writable_selected(
                    &package.manifest,
                    &package.digest,
                    publisher,
                    None,
                    || {
                        // Existing selected-write backend calls this before
                        // each mutation outside its short publisher guard.
                        // Never reopen raw publisher state after the lease.
                        m.intent.require_interactive(&m.input)?;
                        check_system()
                    },
                )?;
                m.intent.require_interactive(&m.input)?;
                check_system()?;
                // A confirmed persistent grant may survive subsequent failure.
                // Keep the exact opaque receipt and only its virtual identity.
                let (id, path) = receipt.selected_identity();
                let expected_id = id.to_owned();
                let expected_path = path.to_owned();
                managed_edit = Some((receipt, expected_id, expected_path));
                (&[][..], once)
            }
            managed::ManagedIntent::CopyOne | managed::ManagedIntent::CopyMany => {
                // The installed executable retains the same signed ordinary
                // profile-v2 authority through required consent and a fresh
                // independent FileChooser. Never route through portable path
                // proposals, media copy, or persistent Documents exports.
                let count = m
                    .intent
                    .copy_selection()
                    .ok_or("missing managed sealed copy selection")?;
                let once = launch_consent(true, Some((&m.input, m.intent)))?;
                m.intent.require_interactive(&m.input)?;
                if once.is_none() {
                    policy.check_required()?;
                }
                check_system()?;
                let publisher = package
                    .publisher
                    .as_ref()
                    .ok_or("managed sealed copy selection requires the verified publisher")?;
                m.intent.require_interactive(&m.input)?;
                let before_commit = || {
                    // The existing copy backend invokes this before the
                    // picker, after the complete metadata preparation and
                    // before content reads, and after sealing. Keep trust
                    // rooted in the captured native policy, never reopen it
                    // after acquiring the lease or hold a global lock over IO.
                    m.intent.require_interactive(&m.input)?;
                    check_system()
                };
                match count {
                    managed::CopySelection::One => {
                        let receipt = policy.choose_copy_document(
                            &package.manifest,
                            &package.digest,
                            publisher,
                            before_commit,
                        )?;
                        m.intent.require_interactive(&m.input)?;
                        check_system()?;
                        let expected_path = receipt.sandbox_path().to_owned();
                        managed_copy = Some((receipt, expected_path));
                    }
                    managed::CopySelection::Many => {
                        let receipt = policy.choose_copy_documents(
                            &package.manifest,
                            &package.digest,
                            publisher,
                            before_commit,
                        )?;
                        m.intent.require_interactive(&m.input)?;
                        check_system()?;
                        count.check_count(receipt.sandbox_paths().len())?;
                        let expected_paths = receipt.sandbox_paths().to_vec();
                        managed_copies = Some((receipt, expected_paths));
                    }
                }
                // No user argv or original host descriptor survives. Earlier
                // required decisions may persist, but no copy grants do.
                (&[][..], once)
            }
        },
        Launch::Desktop(args) => (args, desktop_consent()?),
        Launch::PortalOpen(open) => {
            // A portable host open never becomes saved-only when the initial
            // interactive context disappears. Recheck around the real dialog.
            open.check(package, shared.system.is_some())?;
            let once = desktop_consent()?;
            open.check(package, shared.system.is_some())?;
            (&[][..], once)
        }
        Launch::EmbeddedDirect(open) => {
            open.check(package, shared.system.is_some())?;
            let once = desktop_consent()?;
            open.check(package, shared.system.is_some())?;
            (&[][..], once)
        }
        Launch::RequestOptional(_) => {
            let scope = optional.ok_or("missing validated optional permission")?;
            let required_once = desktop_consent()?;
            let token = policy.request_optional_for_launch(
                &package.manifest,
                &package.digest,
                package.publisher.as_ref(),
                required_once,
                scope,
            )?;
            (&[][..], Some(token))
        }
        Launch::ReopenDocument(_) => {
            check_system()?;
            // This mode cannot prompt or modify permission state. Required
            // access is either saved or an eligible root-approved overlay.
            let (_, id) = reopen.ok_or("missing verified document receipt selection")?;
            let publisher = package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?;
            let consent = launch_consent(false, None)?;
            existing = Some(policy.launch_access_with_existing_document_and_consent(
                &package.manifest,
                &package.digest,
                publisher,
                id,
                consent,
            )?);
            (&[][..], None)
        }
        Launch::OpenFileCopy | Launch::OpenFileCopyPath(_) => {
            // Normal required consent and any canonical administrator
            // overlay precede a separate, explicit one-launch copy picker.
            // A proposed path requires the same held inode and exact user
            // selection; it never grants access by itself. No saved grant.
            let once = desktop_consent()?;
            if once.is_none() {
                policy.check_required()?;
            }
            check_system()?;
            let publisher = package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?;
            copy_selected = Some(match copy.ok_or("missing explicit file copy request")? {
                Some(path) => policy.choose_copy_document_path(
                    &package.manifest,
                    &package.digest,
                    publisher,
                    path,
                    check_system,
                )?,
                None => policy.choose_copy_document(
                    &package.manifest,
                    &package.digest,
                    publisher,
                    check_system,
                )?,
            });
            (&[][..], once)
        }
        Launch::OpenMediaFileCopy | Launch::OpenMediaFileCopyPath(_) => {
            // The separate narrow media picker uses the same required
            // decisions/root admission and signed optional Documents
            // authority. It returns only the sealed copy, never an original
            // media descriptor, persistent grant or mount.
            let once = desktop_consent()?;
            if once.is_none() {
                policy.check_required()?;
            }
            check_system()?;
            let publisher = package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?;
            copy_selected = Some(
                match media_copy.ok_or("missing explicit media file copy request")? {
                    Some(path) => policy.choose_media_copy_document_path(
                        &package.manifest,
                        &package.digest,
                        publisher,
                        path,
                        check_system,
                    )?,
                    None => policy.choose_media_copy_document(
                        &package.manifest,
                        &package.digest,
                        publisher,
                        check_system,
                    )?,
                },
            );
            // Existing SelectedCopy suppresses the ordinary saved Documents
            // view for this launch and stages just the virtual basename.
            (&[][..], once)
        }
        Launch::OpenFilesCopy(_) => {
            // Exactly one authenticated multi-selection. Normal required
            // decisions precede this independent copy consent; the batch
            // receipt is returned only when every selected file is sealed.
            let once = desktop_consent()?;
            if once.is_none() {
                policy.check_required()?;
            }
            check_system()?;
            let publisher = package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?;
            copies_selected = Some(policy.choose_copy_documents(
                &package.manifest,
                &package.digest,
                publisher,
                check_system,
            )?);
            (&[][..], once)
        }
        Launch::EditFile | Launch::EditFilePath(_) => {
            // Required consent (including the existing root overlay when
            // eligible) precedes the independent, persistent SaveFile
            // selection. The proposed host path alone is never consent.
            let once = desktop_consent()?;
            if once.is_none() {
                policy.check_required()?;
            }
            check_system()?;
            let publisher = package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?;
            writable_selected = Some(policy.choose_writable_selected(
                &package.manifest,
                &package.digest,
                publisher,
                edit.ok_or("missing explicit document edit request")?,
                check_system,
            )?);
            (&[][..], once)
        }
        Launch::OpenFilePath(path) => {
            // This mode cannot be combined with another embedded switch or
            // arbitrary application arguments. The portal's selected view
            // will supply its sole positional path below.
            let once = desktop_consent()?;
            if once.is_none() {
                policy.check_required()?;
            }
            selected = Some(policy.choose_read_document_path(
                &package.manifest,
                &package.digest,
                package.publisher.as_ref(),
                std::path::Path::new(path.ok_or("missing explicit file path")?),
            )?);
            (&[][..], once)
        }
        Launch::OpenFile | Launch::OpenFiles | Launch::OpenFolder => {
            // Required consent precedes every explicit Open picker.
            // A one-time grant remains private to the resulting single launch.
            let once = desktop_consent()?;
            if once.is_none() {
                policy.check_required()?;
            }
            let manifest = &package.manifest;
            let digest = &package.digest;
            let publisher = package.publisher.as_ref();
            if matches!(action, Launch::OpenFolder) {
                folder = Some(policy.choose_read_folder(manifest, digest, publisher)?);
            } else {
                selected = Some(if matches!(action, Launch::OpenFiles) {
                    policy.choose_read_documents(manifest, digest, publisher)?
                } else {
                    policy
                        .choose_read_document(manifest, digest, publisher)?
                        .into()
                });
            }
            (&[][..], once)
        }
        Launch::ChooseFile => {
            check_system()?;
            if package.manifest.document_recipient_profile_v2() {
                // Preserve the legacy no-argv launch contract, but this mode
                // may not register the recipient or export implicitly. Use
                // the same verified host selection as explicit read opens.
                policy.check_required()?;
                chosen_document = Some(policy.choose_read_document(
                    &package.manifest,
                    &package.digest,
                    package.publisher.as_ref(),
                )?);
            } else {
                policy.set(Permission::Documents, true)?;
                require_trust(package)?;
            }
            (&[][..], None)
        }
    };
    // Consent might take minutes. Do not stage a sandbox from a superseded
    // slot or policy, even if every saved user permission still allows it.
    check_system()?;
    let access = if let Some(expected) = managed_copy_selection {
        // Distinct mandatory typed receipt paths. Never fall back to any
        // saved aggregate read view or another explicit selection. Separately
        // saved folder/write/etc. scopes retain their ordinary semantics.
        if managed_edit_expected
            || managed_edit.is_some()
            || managed_folder_expected
            || managed_folder.is_some()
            || managed_read.is_some()
            || managed_selected.is_some()
            || selected.is_some()
            || folder.is_some()
            || chosen_document.is_some()
            || existing.is_some()
            || copies_selected.is_some()
            || copy_selected.is_some()
            || writable_selected.is_some()
            || !args.is_empty()
        {
            return Err("mixed managed sealed copy selection".into());
        }
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("managed sealed copy selection requires the verified publisher")?;
        let access = match expected {
            managed::CopySelection::One => {
                if managed_copies.is_some() {
                    return Err("unexpected managed sealed copy batch".into());
                }
                let (receipt, expected_path) =
                    managed_copy.ok_or("missing confirmed managed sealed copy")?;
                let access = policy.launch_access_with_selected_copy(
                    &package.manifest,
                    &package.digest,
                    publisher,
                    once,
                    receipt,
                )?;
                let (_, path) = access
                    .selected_copy()
                    .ok_or("missing confirmed managed sealed copy view")?;
                if access.selected_copies().is_some() || path != expected_path.as_path() {
                    return Err(
                        "managed sealed copy view differs from the confirmed selection".into(),
                    );
                }
                expected.check_count(1)?;
                access
            }
            managed::CopySelection::Many => {
                if managed_copy.is_some() {
                    return Err("unexpected single managed sealed copy".into());
                }
                let (receipt, expected_paths) =
                    managed_copies.ok_or("missing confirmed managed sealed copy batch")?;
                expected.check_count(expected_paths.len())?;
                let access = policy.launch_access_with_selected_copies(
                    &package.manifest,
                    &package.digest,
                    publisher,
                    once,
                    receipt,
                )?;
                let actual = access
                    .selected_copies()
                    .ok_or("missing confirmed managed sealed copy batch view")?;
                expected.check_count(actual.len())?;
                // Check both exact lengths before comparing the original
                // ordered virtual paths; zip must never hide a partial set.
                if access.selected_copy().is_some()
                    || actual.len() != expected_paths.len()
                    || actual
                        .iter()
                        .zip(&expected_paths)
                        .any(|((_, path), expected_path)| *path != expected_path.as_path())
                {
                    return Err(
                        "managed sealed copy batch view differs from the confirmed selection"
                            .into(),
                    );
                }
                access
            }
        };
        if !access.document_recipient_profile_v2()
            || access.explicit_optional_scope().is_some()
            || access.selected_document_view().is_some()
            || access.selected_folder().is_some()
            || access.selected_workspace().is_some()
            || access.selected_writable().is_some()
        {
            return Err(
                "missing exclusive confirmed managed profile-v2 sealed copy selection".into(),
            );
        }
        // The existing receipt rechecks sealed identity, offsets, sizes and
        // full count during staging and Phase1/2; sandbox mounts only copies.
        access
    } else if managed_copy.is_some() || managed_copies.is_some() {
        return Err("unexpected managed sealed copy selection".into());
    } else if managed_edit_expected {
        let (receipt, expected_id, expected_path) =
            managed_edit.ok_or("missing confirmed managed existing-file edit selection")?;
        // Exclusive explicit *selection*, not a change to independently
        // saved scopes. Only one concrete writable receipt can enter this
        // path; no broad saved writable fallback, other action, or user argv.
        if managed_folder_expected
            || managed_folder.is_some()
            || managed_read.is_some()
            || managed_selected.is_some()
            || selected.is_some()
            || folder.is_some()
            || chosen_document.is_some()
            || existing.is_some()
            || copies_selected.is_some()
            || copy_selected.is_some()
            || writable_selected.is_some()
            || !args.is_empty()
        {
            return Err("mixed managed existing-file edit selection".into());
        }
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("managed existing-file edit requires the verified publisher")?;
        let access = policy.launch_access_with_selected_writable(
            &package.manifest,
            &package.digest,
            publisher,
            once,
            receipt,
        )?;
        // Same native marker, custody, epoch, exact writable ID-directory,
        // and final Phase1/2 checks as the existing backend. Require the
        // chosen virtual ID/path and a concrete selected writable view.
        let (_, id, path) = access
            .selected_writable()
            .ok_or("missing confirmed managed writable view")?;
        if !access.document_recipient_profile_v2()
            || access.selected_document_view().is_some()
            || access.selected_folder().is_some()
            || access.selected_workspace().is_some()
            || id != expected_id.as_str()
            || path != expected_path.as_path()
        {
            return Err("managed writable view differs from the confirmed selection".into());
        }
        access
    } else if managed_edit.is_some() {
        return Err("unexpected managed existing-file edit selection".into());
    } else if let Some(scope) = managed_folder_scope {
        let (receipt, expected_path) =
            managed_folder.ok_or("missing confirmed managed folder selection")?;
        // A managed folder action has precisely its one concrete receipt.
        // Refuse any accidental mixing or fallback to ordinary launches.
        if managed_read.is_some()
            || managed_selected.is_some()
            || selected.is_some()
            || folder.is_some()
            || chosen_document.is_some()
            || existing.is_some()
            || copies_selected.is_some()
            || copy_selected.is_some()
            || writable_selected.is_some()
            || !args.is_empty()
        {
            return Err("mixed managed folder selection".into());
        }
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("managed folder selection requires the verified publisher")?;
        let access = policy.launch_access_with_folder(
            &package.manifest,
            &package.digest,
            Some(publisher),
            once,
            receipt,
        )?;
        // Existing LaunchAccess verifies receipt/marker/root/publisher and
        // the authenticated FUSE view and phase guards. Explicitly require
        // that exact selected virtual folder, not an aggregate fallback.
        let (_, path) = match (scope, access.selected_folder(), access.selected_workspace()) {
            (Permission::DocumentFolders, Some(folder), None) => folder,
            (Permission::DocumentFoldersWrite, None, Some(workspace)) => workspace,
            _ => return Err("missing exclusive confirmed managed folder view".into()),
        };
        if !access.document_recipient_profile_v2()
            || access.selected_document_view().is_some()
            || access.selected_writable().is_some()
            || access.explicit_optional_scope().is_some()
            || access.selected_copy().is_some()
            || access.selected_copies().is_some()
            || path != std::path::Path::new(&expected_path)
        {
            return Err("managed folder view differs from the confirmed selection".into());
        }
        access
    } else if managed_folder.is_some() {
        return Err("unexpected managed folder selection".into());
    } else if let Some(expected) = managed_read {
        let receipt = managed_selected.ok_or("missing confirmed managed document selection")?;
        expected.check_count(receipt.documents().len())?;
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("managed document selection requires the verified publisher")?;
        // Concrete mandatory receipt, using the existing exact local marker,
        // publisher, epoch, FUSE view, per-file pins and final launch guards.
        // Never call this path with None or aggregate saved-only authority.
        let access = policy.launch_access_with_documents(
            &package.manifest,
            &package.digest,
            Some(publisher),
            once,
            Some(receipt),
        )?;
        if !access.document_recipient_profile_v2()
            || access.selected_document_view().is_none()
            || access.selected_document_without_args()
        {
            return Err("missing confirmed managed profile-v2 document view".into());
        }
        expected.check_count(access.selected_document_paths().count())?;
        access
    } else if managed_selected.is_some() {
        return Err("unexpected managed document selection".into());
    } else if let Some(existing) = existing {
        existing
    } else if let Some(chosen) = chosen_document {
        policy.launch_access_with_chosen_document_no_args(
            &package.manifest,
            &package.digest,
            package.publisher.as_ref(),
            chosen,
        )?
    } else if let Some(copies) = copies_selected {
        policy.launch_access_with_selected_copies(
            &package.manifest,
            &package.digest,
            package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?,
            once,
            copies,
        )?
    } else if let Some(copy) = copy_selected {
        policy.launch_access_with_selected_copy(
            &package.manifest,
            &package.digest,
            package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?,
            once,
            copy,
        )?
    } else if let Some(writable) = writable_selected {
        policy.launch_access_with_selected_writable(
            &package.manifest,
            &package.digest,
            package
                .publisher
                .as_ref()
                .ok_or("missing verified publisher")?,
            once,
            writable,
        )?
    } else {
        match folder {
            Some(folder) => policy.launch_access_with_folder(
                &package.manifest,
                &package.digest,
                package.publisher.as_ref(),
                once,
                folder,
            )?,
            None => policy.launch_access_with_documents(
                &package.manifest,
                &package.digest,
                package.publisher.as_ref(),
                once,
                selected,
            )?,
        }
    };
    check_system()?;
    let required_signer = if admission.is_some()
        || tree_preflight.is_some()
        || package.manifest.private_portal_enabled()
    {
        Some(
            package
                .publisher
                .as_ref()
                .ok_or("system application must be signed")?,
        )
    } else {
        None
    };
    if let Some(tree) = tree_preflight {
        return bundle_sandbox::launch_tree_checked_with_serial_stdio(
            &bwrap,
            tree,
            (shared.profile.as_ref(), &shared.image),
            access,
            args,
            serial_stdio,
            bundle_sandbox::LaunchChecks {
                required_signer,
                before_publisher: check_system,
                before_spawn: || {
                    if let Some(open) = embedded_direct {
                        open.check_eligible()?;
                    }
                    if let Some(open) = portal_open {
                        open.check_eligible()?;
                    }
                    require_tree_launch_credentials()?;
                    if let Some(admission) = admission {
                        admission.revalidate_metadata(file)?;
                    }
                    Ok(())
                },
            },
        );
    }
    bundle_sandbox::launch_checked_with_serial_stdio(
        &bwrap,
        driver_kind(package.filesystem)?,
        shared.image.try_clone()?,
        (shared.profile.as_ref(), &shared.image),
        (package.offset, package.size),
        access,
        args,
        required_signer,
        serial_stdio,
        check_system,
        || {
            if let Some(open) = embedded_direct {
                open.check_eligible()?;
            }
            if let Some(open) = portal_open {
                open.check_eligible()?;
            }
            if let Some(admission) = admission {
                admission.revalidate_metadata(file)?;
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_file_chooser_does_not_enter_direct_or_embedded_launch() {
        let manifest: bundle_core::Manifest = serde_json::from_value(serde_json::json!({
            "version": 1,
            "id": "org.example.LiveChooser",
            "entrypoint": "bin/app",
            "document_recipient": "profile-v2",
            "live_file_chooser": "directory-write-v1",
            "permission": {"optional": {"document-folders-write": true}}
        }))
        .unwrap();
        manifest.validate().unwrap();
        let mut package = bundle_format::Package {
            publisher: Some([7; 32]),
            digest: [11; 32],
            filesystem: "tree-v1",
            offset: 0,
            size: 0,
            manifest,
        };
        for action in [
            Action::Launch(Launch::Run(&[])),
            Action::Launch(Launch::Desktop(&[])),
            Action::Launch(Launch::ChooseFile),
            Action::Launch(Launch::OpenFolder),
            Action::Launch(Launch::RequestOptional(None)),
        ] {
            for admitted in [false, true] {
                assert!(
                    check_live_chooser_origin(&package, &action, admitted)
                        .unwrap_err()
                        .to_string()
                        .contains("installed managed launcher")
                );
            }
        }
        // A state-only host action is not a launch or a portal request.
        check_live_chooser_origin(&package, &Action::GrantRequired, false).unwrap();
        package.manifest.live_file_chooser = None;
        check_live_chooser_origin(&package, &Action::Launch(Launch::Run(&[])), false).unwrap();
    }

    #[test]
    fn shared_network_file_chooser_does_not_enable_direct_or_bulk_launch() {
        let manifest: bundle_core::Manifest = serde_json::from_value(serde_json::json!({
            "version": 1,
            "id": "org.example.SharedNetworkChooser",
            "entrypoint": "bin/app",
            "document_recipient": "profile-v2",
            "live_file_chooser": "directory-write-shared-network-v1",
            "permission": {"required": {"network": true},
                           "optional": {"document-folders-write": true}}
        }))
        .unwrap();
        manifest.validate().unwrap();
        let package = bundle_format::Package {
            publisher: Some([7; 32]),
            digest: [11; 32],
            filesystem: "tree-v1",
            offset: 0,
            size: 0,
            manifest,
        };
        for action in [
            Action::Launch(Launch::Run(&[])),
            Action::Launch(Launch::Desktop(&[])),
            Action::Launch(Launch::OpenFolder),
        ] {
            assert!(
                check_live_chooser_origin(&package, &action, false)
                    .unwrap_err()
                    .to_string()
                    .contains("installed managed launcher")
            );
        }
        assert!(
            check_live_chooser_origin(&package, &Action::GrantRequired, false)
                .unwrap_err()
                .to_string()
                .contains("interactive network consent")
        );
    }

    #[test]
    fn embedded_execution_preserves_application_arguments_and_control_switches() {
        let ordinary = ["--workspace".into(), "project".into()];
        assert!(
            matches!(embedded_action(&ordinary), Action::Launch(Launch::Desktop(args)) if args == &ordinary)
        );
        assert!(matches!(
            embedded_action(&[]),
            Action::Launch(Launch::Desktop([]))
        ));
        for flag in [
            "--bundle-grant-required",
            "--bundle-choose-file",
            "--bundle-revoke-documents",
        ] {
            let args = ["--".into(), flag.into()];
            assert!(
                matches!(embedded_action(&args), Action::Launch(Launch::Desktop(a)) if a == &args[1..])
            );
        }
        let literal = vec!["--".into(), "--".into(), "".into()];
        assert!(
            matches!(embedded_action(&literal), Action::Launch(Launch::Desktop(a)) if a == &literal[1..])
        );
        assert!(matches!(
            embedded_action(&["--".into()]),
            Action::Launch(Launch::Desktop([]))
        ));
        assert!(matches!(
            embedded_action(&["--bundle-grant-required".into()]),
            Action::GrantRequired
        ));
    }
}

pub mod data_exchange;
mod profile_lock;
pub use bundle_permissions::managed_data_home;
mod profile_backup;
pub use profile_backup::{backup_profile, restore_profile, restore_profile_to};

mod profile_cache;
pub use profile_cache::{Usage, cache_usage, purge_cache, reset_cache, restore_cache};

mod profile_transfer;
pub use profile_transfer::transfer_profile;

mod instances;
mod shared;
mod snapshot;
pub use instances::{
    InstanceReport, InstanceTarget, LiveInspectReport, LiveInventoryReport, LiveRevokeReport,
    StopReport, instances, live_files_inspect, live_files_inventory, live_files_revoke,
    stop_instances,
};

pub fn check(file: &mut std::fs::File) -> Result<&'static str> {
    let mut image = snapshot::snapshot(file)?;
    let package = verify_immutable_image(&mut image, false)?;
    require_trust(&package)?;
    image.rewind()?;
    if package.filesystem == tree::NAME {
        require_tree_execution(&package)?;
        bundle_sandbox::check_tree(
            image,
            package.offset,
            package.size,
            &package.manifest.entrypoint,
        )?;
        return Ok(package.filesystem);
    }
    filesystem(package.filesystem)?.check_entry(
        image,
        package.offset,
        package.size,
        &package.manifest.entrypoint,
    )?;
    Ok(package.filesystem)
}

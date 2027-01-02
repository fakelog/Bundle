//! Per-content grants and separate publisher pins for validated application IDs.
use bundle_core::{Manifest, Permission, ProfileContract, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::CString,
    fs,
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::Arc,
};

mod withdraw;
mod withdraw_local;
pub use withdraw::{
    DocumentInspectReport, DocumentInventoryReport, DocumentRevokeReport, WithdrawalReport,
    document_inspect, document_inventory, document_revoke_if, revoke_all_permissions,
};

mod audit;
pub use audit::{
    AuditError, PersistentAuditRow, PersistentAuditSnapshot, check_candidate_publisher,
    inspect_native_device, persistent_permission_snapshot,
};
mod batch;
pub use batch::{BatchOutcome, ReviewedState, ReviewedStates, batch_scope_allowed};

mod device_grants;
pub use device_grants::{DeviceGrantMode, revoke_serial_paths, valid_device_path};
mod serial_state;
#[doc(hidden)]
pub use serial_state::native_profile::{
    NativeSerialGrant, observe as observe_native_serial_state,
    observe_with as observe_native_serial_state_with, prepare_grant as prepare_native_serial_grant,
    revoke as revoke_native_serial_paths,
};
pub use serial_state::{
    SerialObservation, check_trusted_publisher as check_serial_publisher,
    observe as observe_serial_state,
};

mod bus;
pub mod session_bus;
pub use bus::consent_address_available;
/// Canonical home directory of an OS account, independent of the process environment.
mod account;
mod private_home;
#[doc(hidden)]
pub use system_profile::required_revision::{
    ManagedRequiredReason, ManagedRequiredReview, ManagedRequiredReviewStatus,
    ManagedRequiredRevoke, ManagedRequiredRevokeStatus, ManagedRequiredState, ManagedRequiredStep,
    managed_required_review, managed_required_revoke,
};
mod system_profile;
pub use private_home::PrivateHome;
pub use system_profile::{
    CanonicalGrantBinding, CanonicalGrantReceipt, CanonicalGrantReview, CanonicalInspection,
    CanonicalOptionalReductionBinding, CanonicalOptionalReductionReceipt,
    CanonicalOptionalReductionReview, CanonicalReaffirmBinding, CanonicalReaffirmReceipt,
    CanonicalReaffirmReview, CanonicalReductionBinding, CanonicalReductionReceipt,
    CanonicalReductionReview, CanonicalRetryBinding, CanonicalRetryReceipt, CanonicalRetryReview,
    SystemProfile, grant_required_conditionally, inspect_system_profile, reaffirm_denied_revision,
    retry_required_conditionally, review_optional_reduction, review_required_grant,
    review_required_reaffirm, review_required_reduction, review_required_retry,
    revoke_optional_reduction, revoke_required_reduction,
};
mod document_markers;
mod document_recipient;
mod document_root;
mod native_choice;
mod profile_route;
use document_recipient::{DocumentBinding, DocumentScope};
mod documents;
pub use documents::read::recovery::{
    RecoveryInventory, RecoveryReview, live_recovery_cleanup, live_recovery_inspect,
    live_recovery_inventory,
};
pub use documents::read::{validate_exact_read_path, validate_existing_document_id};
mod folder_source;
#[doc(hidden)]
pub mod protected_paths;
pub use account::{account_home, account_home_path, managed_data_home};
pub mod instances;
pub mod live_control;
mod portal;
pub use portal::confirm_publisher;
#[cfg(feature = "portal-service")]
pub use portal::serve_portal;
mod prompt;
#[doc(hidden)]
pub use prompt::live_file_chooser;
pub use prompt::{
    BatchFailure, LaunchAccess, OnceConsent, ReadDocumentBatch, ReadDocumentPath, ReadFolderPath,
    SelectedCopies, SelectedCopy, SelectedDocument, SelectedFolder, SelectedWritable,
    validate_optional_scope,
};

/// Lexical validation only for one explicitly proposed file-copy path. No
/// source pin, content open or consent is acquired by this check.
pub fn validate_exact_copy_path(path: &Path) -> Result<()> {
    documents::read_copy::validate_exact_copy_path(path)
}

/// Lexical preflight for the separate one-file native media copy lane.
/// No source/account/mount observation or persistent consent is acquired.
pub fn validate_exact_media_copy_path(path: &Path) -> Result<()> {
    documents::read_copy::validate_exact_media_copy_path(path)
}

/// Lexical validation for the embedded exact existing-file edit control.
/// This does not open a file, export a document or establish write consent.
pub fn validate_exact_write_path(path: &Path) -> Result<()> {
    documents::writable::selected::validate_path(path)
}

#[derive(Debug)]
struct MarkerDurabilityUnknown(String);
impl std::fmt::Display for MarkerDurabilityUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "required permission decision durability not confirmed: {}; inspect saved rights",
            self.0
        )
    }
}
impl std::error::Error for MarkerDurabilityUnknown {}

#[derive(Debug)]
struct RequiredRevisionUnknown;
impl std::fmt::Display for RequiredRevisionUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("required decision revision not confirmed; inspect current permissions before another action")
    }
}
impl std::error::Error for RequiredRevisionUnknown {}

/// The original ordinary profile descriptors, acquired before any runtime
/// snapshot lease. A profile-v2 selection carries its private route proof.
#[doc(hidden)]
pub struct OrdinaryProfile {
    profile: Arc<fs::File>,
    root: Arc<fs::File>,
    document_root: Option<document_root::DocumentRootProof>,
}

impl OrdinaryProfile {
    pub fn profile(&self) -> &Arc<fs::File> {
        &self.profile
    }
}

pub struct Policy {
    digest: [u8; 32],
    app_id: String,
    base: PathBuf,
    requested: Vec<Permission>,
    devices: Vec<String>,
    // Exact typed declaration comes from the verified manifest, never from
    // the spelling or contents of a historical named-device marker.
    serial_devices: BTreeSet<String>,
    required: Vec<String>,
    profile_contract: ProfileContract,
    shared_network_chooser: bool,
    document_binding: DocumentBinding,
    document_root: Option<document_root::DocumentRootProof>,
    document_runtime: bool,
    runtime_publisher: Option<Arc<prompt::launch_authority::Ordinary>>,
    host_administration: bool,
    system: Option<Arc<SystemProfile>>,
    profile: Option<Arc<fs::File>>,
    profile_parent: Option<Arc<fs::File>>,
}

/// Effective grant and eligibility for a *future* desktop consent request
/// are separate. Pending never authorizes launch or any sandbox resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequiredDecision {
    Granted,
    Denied,
    Pending,
}

impl RequiredDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::Pending => "pending",
        }
    }

    pub fn granted(self) -> bool {
        self == Self::Granted
    }
}

fn required_keys(manifest: &Manifest) -> Vec<String> {
    manifest
        .builtins()
        .filter(|p| manifest.required(*p))
        .map(|p| p.name().to_owned())
        .chain(
            manifest
                .devices()
                .filter(|(_, _, required)| *required)
                .map(|(name, _, _)| format!("device={name}")),
        )
        .collect()
}

/// Call only with an exact validated manifest key; never construct a profile
/// path from an unchecked CLI argument.
fn required_decision(base: &Path, key: &str) -> Result<RequiredDecision> {
    if device_grants::named(key) {
        return Ok(device_grants::observe(Some(base), key)?.decision());
    }
    let grant = checked_marker(base, key)?;
    // Tombstones survive re-arming; observing retry first also keeps a
    // lock-free report from seeing a spurious orphan during a concurrent edit.
    let retry = checked_marker(base, &format!("retry-{key}"))?;
    let decided = checked_marker(base, &format!("decided-{key}"))?;
    if retry && !decided {
        return Err("invalid permission profile: retry without prior decision".into());
    }
    Ok(if grant {
        RequiredDecision::Granted
    } else if decided && !retry {
        RequiredDecision::Denied
    } else {
        RequiredDecision::Pending
    })
}

fn private_dir(dir: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    check_private(dir, dir.symlink_metadata()?)
}

fn check_private(dir: &Path, meta: fs::Metadata) -> Result<()> {
    // SAFETY: geteuid has no arguments and no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(format!("expected private directory: {}", dir.display()).into());
    }
    Ok(())
}

fn digest_key(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

impl Policy {
    fn state_home() -> Result<PathBuf> {
        env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .map(|p| p.join(".local/state"))
            })
            .ok_or_else(|| "missing home directory".into())
    }

    fn root() -> Result<PathBuf> {
        let root = Self::state_home()?;
        fs::create_dir_all(&root)?;
        let parent = root.canonicalize()?.join("bundle");
        private_dir(&parent)?;
        Ok(parent)
    }

    /// Returns the canonical private parent without creating a per-build profile.
    pub fn profiles_root() -> Result<PathBuf> {
        Self::root()
    }

    /// Locate an existing private profile without creating any directories.
    pub fn existing_profile(digest: &[u8; 32]) -> Result<Option<PathBuf>> {
        let root = Self::state_home()?.join("bundle");
        let profile = root.join(digest_key(digest));
        for path in [&root, &profile] {
            match path.symlink_metadata() {
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                meta => check_private(path, meta?)?,
            }
        }
        Ok(Some(profile))
    }

    pub fn profile_dir(digest: &[u8; 32]) -> Result<PathBuf> {
        let base = Self::root()?.join(digest_key(digest));
        private_dir(&base)?;
        Ok(base)
    }

    /// Open the ordinary profile and its distinct parent *before* any POSIX
    /// lease. Keep both descriptors; required decisions can sync the parent
    /// entry without opening a directory anew during a live launch.
    pub fn ordinary_profile_files(digest: &[u8; 32]) -> Result<(Arc<fs::File>, Arc<fs::File>)> {
        let base = Self::profile_dir(digest)?;
        let parent = base.parent().ok_or("missing profile parent")?;
        let root = Arc::new(
            fs::File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(parent)?,
        );
        let profile = Arc::new(
            fs::File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&base)?,
        );
        Self::check_ordinary_profile(&base, &profile, &root)?;
        Ok((profile, root))
    }

    #[doc(hidden)]
    pub fn acquire_ordinary(digest: &[u8; 32], manifest: &Manifest) -> Result<OrdinaryProfile> {
        if manifest.profile_contract().requires_native_local() {
            manifest.validate()?;
            return withdraw::acquire_document_profile(digest, true);
        }
        let (profile, root) = Self::ordinary_profile_files(digest)?;
        Ok(OrdinaryProfile {
            profile,
            root,
            document_root: None,
        })
    }

    /// Pre-profile authority for an actual signed tree launch. Native
    /// profile-v2 trust is tied to the exact existing held root, not a
    /// separately selected legacy publisher pathname.
    #[doc(hidden)]
    pub fn acquire_trusted_tree_ordinary(
        digest: &[u8; 32],
        manifest: &Manifest,
        publisher: &[u8; 32],
    ) -> Result<OrdinaryProfile> {
        manifest.validate()?;
        if !manifest.profile_contract().requires_native_local() {
            return Err("expected native profile-v2 tree launch".into());
        }
        withdraw::NativeDocumentChain::acquire_trusted_tree_ordinary(
            digest,
            &manifest.id,
            publisher,
        )
    }

    pub fn open(digest: &[u8; 32], manifest: &Manifest) -> Result<Self> {
        let acquired = if manifest.profile_contract().requires_native_local() {
            manifest.validate()?;
            // Host reduction must never invent a profile under an alias.
            withdraw::acquire_document_profile(digest, false)?
        } else {
            Self::acquire_ordinary(digest, manifest)?
        };
        Self::open_acquired_inner(digest, manifest, acquired, false)
    }

    /// Consume exactly the acquisition used by the runtime snapshot or a
    /// managing policy. No independent state path selection after the lease.
    #[doc(hidden)]
    pub fn open_acquired(
        digest: &[u8; 32],
        manifest: &Manifest,
        acquired: OrdinaryProfile,
    ) -> Result<Self> {
        Self::open_acquired_inner(digest, manifest, acquired, true)
    }

    fn open_acquired_inner(
        digest: &[u8; 32],
        manifest: &Manifest,
        acquired: OrdinaryProfile,
        runtime: bool,
    ) -> Result<Self> {
        let OrdinaryProfile {
            profile,
            root,
            document_root,
        } = acquired;
        if !manifest.profile_contract().requires_native_local() {
            if document_root.is_some() {
                return Err("unexpected document profile proof".into());
            }
            let mut policy = Self::open_launch(digest, manifest, profile, root)?;
            policy.host_administration = !runtime;
            return Ok(policy);
        }
        manifest.validate()?;
        let proof = document_root.ok_or("missing document profile proof")?;
        let binding =
            DocumentBinding::for_contract(manifest.profile_contract(), Some(&proof), digest)?;
        let mut policy = Self::from_profile(proof.base(), digest, manifest);
        policy.profile = Some(profile);
        policy.profile_parent = Some(root);
        policy.document_binding = binding;
        policy.document_root = Some(proof);
        policy.document_runtime = runtime;
        policy.host_administration = !runtime;
        policy.revalidate_document_root()?;
        Ok(policy)
    }

    /// The runtime passes the original snapshot lease directory, not a dup
    /// or a second open of that inode. Management callers have no such lease.
    pub fn open_launch(
        digest: &[u8; 32],
        manifest: &Manifest,
        profile: Arc<fs::File>,
        root: Arc<fs::File>,
    ) -> Result<Self> {
        if manifest.profile_contract().requires_native_local() {
            return Err("profile-v2 requires the original native profile acquisition".into());
        }
        // The typed variant must never be interpreted as an ordinary named
        // selector by a direct library caller with an unvalidated manifest.
        if manifest
            .devices()
            .any(|(_, selector, _)| selector.is_serial())
        {
            manifest.validate()?;
        }
        let base = Self::root()?.join(digest_key(digest));
        Self::check_ordinary_profile(&base, &profile, &root)?;
        let mut policy = Self::from_profile(base, digest, manifest);
        policy.profile = Some(profile);
        policy.profile_parent = Some(root);
        Ok(policy)
    }

    fn check_ordinary_profile(base: &Path, profile: &fs::File, root: &fs::File) -> Result<()> {
        let parent = base.parent().ok_or("missing profile parent")?;
        let a = profile.metadata()?;
        let b = base.symlink_metadata()?;
        let r = root.metadata()?;
        let s = parent.symlink_metadata()?;
        check_private(base, a.clone())?;
        check_private(base, b.clone())?;
        check_private(parent, r.clone())?;
        check_private(parent, s.clone())?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino())
            || (r.dev(), r.ino()) != (s.dev(), s.ino())
            || (a.dev(), a.ino()) == (r.dev(), r.ino())
        {
            return Err("permission profile or its distinct parent changed".into());
        }
        Ok(())
    }

    fn from_profile(base: PathBuf, digest: &[u8; 32], manifest: &Manifest) -> Self {
        let contract = manifest.profile_contract();
        Self {
            digest: *digest,
            app_id: manifest.id.clone(),
            base,
            requested: manifest.builtins().collect(),
            required: required_keys(manifest),
            devices: manifest
                .devices()
                .map(|(name, _, _)| format!("device={name}"))
                .collect(),
            serial_devices: device_grants::serial_keys(manifest),
            profile_contract: contract,
            shared_network_chooser: manifest.live_file_chooser_shared_network_v1(),
            document_binding: if contract.documents_disabled() {
                DocumentBinding::no_documents()
            } else {
                // The scoped binding is installed once its native proof has
                // been acquired, as before. A disabled scheme needs no IDs.
                DocumentBinding::legacy(digest)
            },
            document_root: None,
            document_runtime: false,
            runtime_publisher: None,
            host_administration: false,
            system: None,
            profile: None,
            profile_parent: None,
        }
    }

    /// Use the already acquired canonical profile; the Arc contains the very
    /// same directory FD on which the runtime has acquired its snapshot lease.
    pub fn open_system(
        digest: &[u8; 32],
        manifest: &Manifest,
        publisher: &[u8; 32],
        proof: Arc<SystemProfile>,
    ) -> Result<Self> {
        if proof.base().file_name().and_then(|n| n.to_str()) != Some(digest_key(digest).as_str())
            || !proof.publisher_matches(&manifest.id, publisher)
        {
            return Err("canonical profile does not match the verified system build".into());
        }
        proof.revalidate()?;
        let mut policy = Self::from_profile(proof.fd_path().to_owned(), digest, manifest);
        policy.profile = Some(Arc::clone(proof.profile()));
        policy.system = Some(proof);
        if manifest.profile_contract().requires_native_local() {
            manifest.validate()?;
            let root = document_root::DocumentRootProof::for_policy(&policy)?;
            policy.document_binding =
                DocumentBinding::for_contract(policy.profile_contract, Some(&root), digest)?;
            policy.document_root = Some(root);
            policy.document_runtime = true;
            policy.revalidate_document_root()?;
        }
        Ok(policy)
    }

    // Old accepted manifest modes retain their exact calling contract.
    // The native document-free lane must not borrow a supplied manifest
    // with a different meaning, even from a direct library caller.
    fn validate_native_manifest_contract(&self, manifest: &Manifest) -> Result<()> {
        if self.shared_network_chooser != manifest.live_file_chooser_shared_network_v1() {
            return Err("permission policy does not match verified package".into());
        }
        if self.shared_network_chooser {
            manifest.validate()?;
        }
        let supplied = manifest.profile_contract();
        if self.profile_contract.documents_disabled() || supplied.documents_disabled() {
            if supplied != self.profile_contract {
                return Err("permission policy does not match verified package".into());
            }
            manifest.validate()?;
        }
        Ok(())
    }

    fn documents_disabled_for(&self, manifest: &Manifest) -> bool {
        self.profile_contract.documents_disabled()
            || manifest.profile_contract().documents_disabled()
    }

    fn held_profile_root(&self) -> Result<Option<&document_root::DocumentRootProof>> {
        let native = self.profile_contract.requires_native_local();
        let scoped = self.profile_contract.uses_scoped_documents();
        let disabled = self.profile_contract.documents_disabled();
        if native != (scoped || disabled)
            || native != self.document_root.is_some()
            || scoped != self.document_binding.is_profile_v2()
            || disabled != self.document_binding.is_no_documents()
        {
            return Err("document profile proof missing or unexpected".into());
        }
        Ok(self.document_root.as_ref())
    }

    fn validate_document_root(&self) -> Result<()> {
        if let Some(proof) = self.held_profile_root()? {
            proof.validate_policy(self)?;
        }
        Ok(())
    }

    fn revalidate_document_root(&self) -> Result<()> {
        if let Some(proof) = self.held_profile_root()? {
            proof.revalidate_policy(self)?;
        }
        Ok(())
    }

    fn document_logical_root(&self) -> Option<PathBuf> {
        self.document_root
            .as_ref()
            .map(|proof| proof.logical_root().to_owned())
    }

    fn bus_exclusion(&self) -> Result<Option<session_bus::LeaseExclusion>> {
        if !self.document_runtime || !self.profile_contract.requires_native_local() {
            return Ok(None);
        }
        self.validate_document_root()?;
        let profile = self.profile.as_deref().ok_or("missing document profile")?;
        Ok(Some(session_bus::LeaseExclusion::from_profile(profile)?))
    }

    fn bus_context(&self) -> Result<bus::Context> {
        if self.document_binding.is_no_documents() {
            return Err("document recipient unavailable".into());
        }
        if !self.document_binding.is_profile_v2() {
            return Ok(bus::Context::host());
        }
        self.validate_document_root()?;
        if self.document_runtime {
            return Ok(bus::Context::profile_v2_launch(
                self.bus_exclusion()?
                    .ok_or("missing acquired profile lease")?,
            ));
        }
        if !self.host_administration {
            return Err("profile-v2 host context requires explicit administration".into());
        }
        Ok(bus::Context::profile_v2_host())
    }

    /// Interactive consent always keeps a strict socket/owner epoch, even
    /// for the original document schema. A runtime may hold a POSIX lease:
    /// derive its negative exclusion from the *original* acquired profile
    /// FD, never by reopening a path or duplicating the leased directory.
    fn consent_context(&self) -> Result<bus::Context> {
        self.validate_document_root()?;
        if self.host_administration {
            return Ok(bus::Context::profile_v2_host());
        }
        self.validate_system_metadata()?;
        let profile = self
            .profile
            .as_deref()
            .ok_or("missing acquired consent profile")?;
        let exclusion = if self.system.is_some() || self.profile_contract.requires_native_local() {
            session_bus::LeaseExclusion::from_profile(profile)?
        } else {
            session_bus::LeaseExclusion::from_legacy_consent_profile(self)?
        };
        Ok(bus::Context::profile_v2_launch(exclusion))
    }

    fn document_host_source(
        &self,
        ctx: bus::Context,
    ) -> Result<Option<documents::writable::selected::HostSourceWitness>> {
        if self.document_binding.is_no_documents() {
            return Err("document recipient unavailable".into());
        }
        if ctx == bus::Context::profile_v2_host() {
            if self.bus_context()? != ctx {
                return Err("document host policy context changed".into());
            }
            return documents::writable::selected::HostSourceWitness::new(self).map(Some);
        }
        Ok(None)
    }

    fn document_source_lease(&self) -> Result<Option<protected_paths::Inode>> {
        // Only a genuine acquired runtime profile supplies a lease exclusion.
        // Explicit host administration is separately authenticated, not an
        // invented lease or a downgrade to the legacy source path.
        Ok(self.bus_context()?.lease_inode())
    }

    pub fn revalidate_system_profile(&self) -> Result<()> {
        if let Some(proof) = &self.system {
            proof.revalidate()?;
        }
        Ok(())
    }

    fn validate_system_metadata(&self) -> Result<()> {
        if let Some(proof) = &self.system {
            proof.revalidate_metadata()?;
        }
        Ok(())
    }

    fn validate_lock(&self, name: &str, lock: &fs::File) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            document_markers::validate_lock(self, name, lock)?;
        }
        if let Some(proof) = &self.system {
            proof.validate_lock(name, lock)?;
        }
        Ok(())
    }

    fn reopen_native_choice(
        &self,
        fd: &fs::File,
        stamp: system_profile::FileStamp,
        flags: i32,
    ) -> Result<fs::File> {
        self.validate_document_root()?;
        let file = self
            .document_root
            .as_ref()
            .ok_or("missing native profile authority")?
            .reopen_choice(fd, stamp, flags)?;
        self.validate_document_root()?;
        Ok(file)
    }

    fn cancel_optional_choice(&self, key: &str) -> Result<bool> {
        if self.profile_contract.requires_native_local() {
            if !prompt::optional_request_key(key) {
                return Ok(false);
            }
            return native_choice::remove(self, &format!("optional-request-{key}"));
        }
        prompt::cancel_optional_request(&self.base, key)
    }

    fn current_required_decision(&self, key: &str) -> Result<RequiredDecision> {
        if !self.profile_contract.requires_native_local() {
            return required_decision(&self.base, key);
        }
        Ok(match self.reviewed_launch_state(key)? {
            ReviewedState::Granted => RequiredDecision::Granted,
            ReviewedState::Denied => RequiredDecision::Denied,
            ReviewedState::Undecided | ReviewedState::RetryPending => RequiredDecision::Pending,
        })
    }

    fn checked_local_marker(&self, name: &str) -> Result<bool> {
        let name = self.document_binding.marker_name(name)?;
        let doc_leaf = self.document_binding.contains_marker(name);
        if doc_leaf && self.document_binding.is_profile_v2() {
            return document_markers::observe(self, name);
        }
        if !doc_leaf && self.profile_contract.requires_native_local() {
            return native_choice::marker(self, name);
        }
        if let Some(proof) = &self.system {
            proof.marker(name)
        } else {
            checked_marker(&self.base, name)
        }
    }

    fn reviewed_launch_state(&self, scope: &str) -> Result<ReviewedState> {
        let ordinary = if self.profile_contract.requires_native_local() {
            if device_grants::named(scope) {
                batch::device_state(&self.observe_device_choice(scope)?)
            } else {
                batch::from_markers(
                    self.checked_local_marker(scope)?,
                    self.checked_local_marker(&format!("retry-{scope}"))?,
                    self.checked_local_marker(&format!("decided-{scope}"))?,
                )?
            }
        } else {
            batch::inspect(Some(&self.base), scope)?
        };
        if let Some(proof) = &self.system {
            let observed = proof.required_state(scope)?;
            if ordinary != observed {
                return Err(
                    "anchored system permission state disagrees with local decisions".into(),
                );
            }
        }
        Ok(ordinary)
    }

    // Host launch transactions lock the authenticated publishers inode for
    // system mode. Full account/passwd reads always precede that lock.
    fn launch_publisher_guard(
        &self,
        publisher: Option<&[u8; 32]>,
        try_only: bool,
    ) -> Result<fs::File> {
        if self.profile_contract.requires_native_local() && self.system.is_none() {
            return Err("profile-v2 publisher requires its exact captured witness".into());
        }
        if let Some(proof) = &self.system {
            self.revalidate_document_root()?;
            let key = publisher.ok_or("system application must be signed")?;
            if !proof.publisher_matches(&self.app_id, key) {
                return Err("system publisher does not match canonical profile proof".into());
            }
            proof.revalidate()?;
            let guard = if try_only {
                proof.try_publisher_guard()?
            } else {
                proof.publisher_guard()?
            };
            self.validate_document_root()?;
            Ok(guard)
        } else if try_only {
            try_publisher_guard(&self.app_id, publisher)
        } else {
            let lock = publisher_policy_lock(&self.app_id, publisher)?;
            lock.lock_shared()?;
            require_publisher(&self.app_id, publisher)?;
            Ok(lock)
        }
    }

    fn with_launch_publisher<T>(
        &self,
        publisher: Option<&[u8; 32]>,
        try_only: bool,
        commit: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if self.profile_contract.requires_native_local() && self.system.is_none() {
            return self.with_captured_publisher(publisher, |_stamp| commit());
        }
        let _guard = self.launch_publisher_guard(publisher, try_only)?;
        commit()
    }

    pub fn directory(&self, name: Directory) -> Result<PathBuf> {
        if self.profile_contract.requires_native_local() {
            return Err("profile-v2 private storage requires its held launch pins".into());
        }
        let name = match name {
            Directory::Data => "data",
            Directory::Cache => "cache",
            Directory::Config => "config",
        };
        if let Some(proof) = &self.system {
            return proof.directory(name);
        }
        let path = self.base.join(name);
        private_dir(&path)?;
        Ok(path)
    }

    pub fn allows(&self, p: Permission) -> Result<bool> {
        if !self.requested.contains(&p) {
            return Ok(false);
        }
        self.marker(p.name())
    }

    pub fn check_required(&self) -> Result<()> {
        for key in &self.required {
            let detail = match self.current_required_decision(key)? {
                RequiredDecision::Granted => continue,
                RequiredDecision::Denied => {
                    "previously denied or revoked; grant explicitly or use bundle permissions retry"
                }
                RequiredDecision::Pending => {
                    "awaiting consent; open the package file from a graphical session with an AccessDialog backend, or grant access explicitly"
                }
            };
            return Err(format!("required permission not granted: {key} ({detail})").into());
        }
        Ok(())
    }

    fn needs_launch_choices(&self) -> bool {
        !self.required.is_empty() || !self.devices.is_empty() || !self.requested.is_empty()
    }

    // Legacy management-facing helper; every actual LaunchAccess uses the
    // stricter held-profile ChoicesGuard, even for optional-only launches.
    pub fn lock_required_for_launch(&self) -> Result<Option<fs::File>> {
        if !self.needs_launch_choices() {
            return Ok(None);
        }
        let lock = self.choices_lock()?;
        self.check_required()?;
        Ok(Some(lock))
    }

    #[doc(hidden)]
    pub fn grant_required_defaults_verified(&self, publisher: Option<&[u8; 32]>) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            let stamp = self.with_captured_publisher(publisher, Ok)?;
            return self.grant_required_defaults_inner(Some((&stamp, publisher)));
        }
        with_publisher_policy(&self.app_id, publisher, || self.grant_required_defaults())
    }

    // Only the embedded launcher opts into manifest defaults. Serialize with
    // explicit changes so a concurrent revoke always wins over a default.
    pub fn grant_required_defaults(&self) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            return Err("profile-v2 requires the verified publisher for required grants".into());
        }
        self.grant_required_defaults_inner(None)
    }

    fn grant_required_defaults_inner(
        &self,
        native: Option<(&prompt::PublisherStamp, Option<&[u8; 32]>)>,
    ) -> Result<()> {
        if self.shared_network_chooser {
            return Err("shared-network FileChooser requires interactive network consent; bulk/default grants are unavailable".into());
        }
        // X11, CUPS and PC/SC are intentionally not eligible for the bulk/default operation.
        // Refuse the whole operation before writing even another scope.
        if self
            .required
            .iter()
            .any(|key| key == Permission::X11.name())
        {
            return Err(
                "required X11 must be granted individually or through its own consent prompt"
                    .into(),
            );
        }
        if self
            .required
            .iter()
            .any(|key| key == Permission::Cups.name())
        {
            return Err(
                "required CUPS must be granted individually or through its own consent prompt"
                    .into(),
            );
        }
        if self
            .required
            .iter()
            .any(|key| key == Permission::Pcsc.name())
        {
            return Err(
                "required PC/SC must be granted individually or through its own consent prompt"
                    .into(),
            );
        }
        if self
            .required
            .iter()
            .any(|key| self.serial_devices.contains(key))
        {
            return Err("typed serial may only be optional and selected explicitly".into());
        }
        if self.required.is_empty() {
            return Ok(());
        }
        let choices = if self.profile_contract.requires_native_local() {
            let file = self.private_lock_file("permission-choices.lock")?;
            file.try_lock().map_err(|_| "permission choices busy")?;
            self.validate_lock("permission-choices.lock", &file)?;
            file
        } else {
            self.choices_lock()?
        };
        let grant = |key: &str| -> Result<()> {
            if let Some((stamp, publisher)) = native {
                native_choice::grant(self, key, || {
                    self.native_choice_guard(stamp, publisher, &choices)
                })
            } else {
                self.store_required(key, true, &choices)
            }
        };
        for key in &self.required {
            if device_grants::named(key) {
                // Validate the complete mode even for a decided scope; old
                // defaults must never manufacture a broad grant from a path list.
                let observation = self.observe_device_choice(key)?;
                if !observation.decided {
                    grant(key)?;
                }
                continue;
            }
            // A pending retry must never re-enable bulk/default grants. Old
            // runtimes see the preserved tombstone; reject orphan retry state.
            let decided = if self.profile_contract.requires_native_local() {
                self.checked_local_marker(&format!("decided-{key}"))?
            } else {
                checked_marker(&self.base, &format!("decided-{key}"))?
            };
            let retry = if self.profile_contract.requires_native_local() {
                self.checked_local_marker(&format!("retry-{key}"))?
            } else {
                checked_marker(&self.base, &format!("retry-{key}"))?
            };
            if retry && !decided {
                return Err("invalid permission profile: retry without prior decision".into());
            }
            if !decided {
                grant(key)?;
            }
        }
        if let Some((stamp, publisher)) = native {
            drop(self.native_choice_guard(stamp, publisher, &choices)?);
        }
        Ok(())
    }

    pub fn allows_device(&self, key: &str) -> Result<bool> {
        Ok(self.device_mode(key)?.granted())
    }

    pub fn change(&self, name: &str, grant: bool) -> Result<()> {
        let key = name.strip_prefix("--").unwrap_or(name);
        if self.devices.iter().any(|d| d == key) {
            return self.change_device(key, grant);
        }
        self.set(Permission::parse(name)?, grant)
    }

    /// Verified host change for ordinary non-document permission markers.
    /// The choices lock is acquired before the short root-bound publisher
    /// lock; this does not enter the separate document chooser lane.
    #[doc(hidden)]
    pub fn change_verified(&self, name: &str, publisher: Option<&[u8; 32]>) -> Result<()> {
        if !self.profile_contract.requires_native_local() {
            return self.change(name, true);
        }
        let key = name.strip_prefix("--").unwrap_or(name);
        if self.devices.iter().any(|d| d == key) {
            return self.change_native_device_verified(key, publisher);
        }
        let p = Permission::parse(name)?;
        if self.shared_network_chooser && p == Permission::Network {
            return Err("shared-network FileChooser requires interactive network consent; explicit network grant is unavailable".into());
        }
        if !self.requested.contains(&p)
            || matches!(
                p,
                Permission::Documents
                    | Permission::DocumentFolders
                    | Permission::DocumentFoldersWrite
                    | Permission::DocumentsWrite
                    | Permission::Cups
                    | Permission::Pcsc
            )
            || (matches!(
                p,
                Permission::X11 | Permission::OpenUriHttps | Permission::PortalNotifications
            ) && publisher.is_none())
        {
            return Err("expected verified non-document scope for explicit grant".into());
        }
        let stamp = self.with_captured_publisher(publisher, Ok)?;
        let choices = self.choices_lock()?;
        native_choice::grant(self, p.name(), || {
            self.native_choice_guard(&stamp, publisher, &choices)
        })
    }

    fn native_choice_guard(
        &self,
        stamp: &prompt::PublisherStamp,
        publisher: Option<&[u8; 32]>,
        choices: &fs::File,
    ) -> Result<fs::File> {
        let held = stamp.guard(self, publisher, true)?;
        self.validate_lock("permission-choices.lock", choices)?;
        Ok(held)
    }

    #[doc(hidden)]
    pub fn retry_required_verified(&self, scope: &str, publisher: Option<&[u8; 32]>) -> Result<()> {
        if !self.profile_contract.requires_native_local() {
            return self.retry_required(scope);
        }
        let key = self.retry_key(scope)?;
        let choices = self.choices_lock()?;
        let stamp = self.with_captured_publisher(publisher, Ok)?;
        native_choice::retry(self, key, || {
            self.native_choice_guard(&stamp, publisher, &choices)
        })
    }

    /// Re-arm only the interactive prompt for one exact required scope. Keep
    /// the original denial in place for older embedded and non-interactive paths.
    pub fn retry_required(&self, scope: &str) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            return Err("profile-v2 retry requires verified publisher".into());
        }
        self.retry_key(scope)?;
        let choices = self.choices_lock()?;
        self.retry_required_locked(scope, &choices)
    }

    fn retry_key(&self, scope: &str) -> Result<&String> {
        let name = match scope.strip_prefix("--") {
            Some(key) if key.starts_with("device=") => key,
            _ => scope,
        };
        self.required
            .iter()
            .find(|k| k.as_str() == name)
            .ok_or_else(|| "scope is not a declared required permission".into())
    }

    fn retry_required_locked(&self, scope: &str, choices: &fs::File) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            self.validate_lock("permission-choices.lock", choices)?;
        }
        let key = self.retry_key(scope)?;
        match self.current_required_decision(key)? {
            RequiredDecision::Granted => Err("permission already granted; revoke it first".into()),
            // An explicit valid retry supersedes any earlier reviewed
            // state even if it otherwise has no marker transition.
            RequiredDecision::Pending => self.bump_required_revision(key, choices),
            RequiredDecision::Denied => {
                // Do not let a deny→retry pair resurrect an answer to an older
                // in-flight request for the same scopes. Never block a prompt
                // waiting to acquire choices or publisher locks.
                let prompt = self.private_lock_file("permission-prompt.lock")?;
                match prompt.try_lock() {
                    Ok(()) => {}
                    Err(std::fs::TryLockError::WouldBlock) => {
                        return Err("finish the active permission prompt before re-arming".into());
                    }
                    Err(error) => return Err(error.into()),
                }
                self.validate_lock("permission-prompt.lock", &prompt)?;
                self.bump_required_revision(key, choices)?;
                if self.profile_contract.requires_native_local() {
                    self.validate_lock("permission-prompt.lock", &prompt)?;
                }
                self.write_required_choice(choices, &format!("retry-{key}"), true)
            }
        }
    }

    fn marker(&self, name: &str) -> Result<bool> {
        let name = self.document_binding.marker_name(name)?;
        let doc_leaf = self.document_binding.contains_marker(name);
        if doc_leaf && self.document_binding.is_profile_v2() {
            return document_markers::observe(self, name);
        }
        if !doc_leaf && self.profile_contract.requires_native_local() {
            return native_choice::marker(self, name);
        }
        if let Some(proof) = &self.system {
            proof.marker(name)
        } else {
            marker(&self.base, name)
        }
    }

    fn portal(&self, operation: &str, p: Permission) -> Result<()> {
        if self.document_binding.is_profile_v2() {
            return Err("profile-v2 requires its exact guarded portal operation".into());
        }
        let recipient = self.document_binding.for_permission(p)?;
        documents::portal(operation, recipient.id(), recipient.selection())
    }

    pub fn documents(&self) -> Result<Option<PathBuf>> {
        self.portal_view(Permission::Documents)
    }

    pub fn folder_view(&self) -> Result<Option<PathBuf>> {
        self.portal_view(Permission::DocumentFolders)
    }

    /// A checked descriptor for the digest-specific writable portal view, never a host file path.
    pub fn writable_document_view(&self) -> Result<Option<fs::File>> {
        let p = Permission::DocumentsWrite;
        if !self.allows(p)? {
            return Ok(None);
        }
        self.writable_view_enabled().map(Some)
    }

    // Only for an already enabled management/launch choice. No fresh grant
    // observation: actual LaunchAccess supplies its frozen recipient mode.
    fn writable_view_enabled(&self) -> Result<fs::File> {
        let recipient = self.document_binding.for_scope(DocumentScope::Write)?;
        if self.document_binding.is_profile_v2() {
            return self.pinned_document_view_enabled(Permission::DocumentsWrite);
        }
        documents::writable_view(recipient.id())
    }

    fn pinned_document_view_enabled(&self, p: Permission) -> Result<fs::File> {
        if !self.document_binding.is_profile_v2() {
            return Err("pinned document view requires the profile binding".into());
        }
        self.validate_document_root()?;
        let recipient = self.document_binding.for_permission(p)?;
        let ctx = self.bus_context()?;
        if ctx.exclusion().is_none() {
            return Err("profile-v2 aggregate view requires an acquired launch".into());
        }
        let view = documents::profile_view(recipient, ctx)?;
        self.validate_document_root()?;
        Ok(view)
    }

    /// Interactive host operation. Never wait on the chooser while holding
    /// the publisher lock. A concurrent revoke cancels this particular chooser.
    pub fn choose_writable_document(&self, publisher: Option<&[u8; 32]>) -> Result<()> {
        if self.document_binding.is_profile_v2() {
            return Err("profile-v2 requires the verified package's explicit write chooser".into());
        }
        let (id, _) = self.choose_writable(publisher, false)?;
        println!("Document: {id}");
        Ok(())
    }

    /// Explicitly select a currently absent filename. No file is created by Bundle.
    pub fn reserve_writable_document(
        &self,
        publisher: Option<&[u8; 32]>,
    ) -> Result<(String, String)> {
        if self.document_binding.is_profile_v2() {
            return Err(
                "profile-v2 requires the verified package's explicit SaveFile chooser".into(),
            );
        }
        let (id, name) = self.choose_writable(publisher, true)?;
        Ok((id, name.ok_or("missing confirmed reserved filename")?))
    }

    #[doc(hidden)]
    pub fn choose_writable_document_verified(
        &self,
        manifest: &Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<()> {
        if self.documents_disabled_for(manifest) {
            return Err("document recipient unavailable".into());
        }
        if !manifest.document_recipient_profile_v2() {
            return self.choose_writable_document(publisher);
        }
        let (id, _) = self.choose_writable_profile_v2(manifest, digest, publisher, false)?;
        println!("Document: {id}");
        Ok(())
    }

    #[doc(hidden)]
    pub fn reserve_writable_document_verified(
        &self,
        manifest: &Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<(String, String)> {
        if self.documents_disabled_for(manifest) {
            return Err("document recipient unavailable".into());
        }
        if !manifest.document_recipient_profile_v2() {
            return self.reserve_writable_document(publisher);
        }
        let (id, name) = self.choose_writable_profile_v2(manifest, digest, publisher, true)?;
        Ok((id, name.ok_or("missing confirmed reserved filename")?))
    }

    fn choose_writable_profile_v2(
        &self,
        manifest: &Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        reserve: bool,
    ) -> Result<(String, Option<String>)> {
        manifest.validate()?;
        let p = Permission::DocumentsWrite;
        // This is the ordinary managing CLI lane, not the leased embedded
        // runtime or a system-slot permission path.
        if !self.host_administration
            || self.document_runtime
            || self.system.is_some()
            || !manifest.document_recipient_profile_v2()
            || !self.document_binding.is_profile_v2()
            || self.app_id != manifest.id
            || &self.digest != digest
            || !self.requested.contains(&p)
            || !manifest
                .permission
                .as_ref()
                .is_some_and(|r| r.optional.documents_write)
            || manifest.required(p)
        {
            return Err(
                "expected the exact verified ordinary package's optional write scope".into(),
            );
        }
        self.revalidate_document_root()?;
        let host = documents::HostWritableProfile::new(self)?;
        let recipient = self.document_binding.for_permission(p)?;
        let active = self.document_binding.choosing_marker()?;
        let stamp = self.with_captured_publisher(publisher, Ok)?;
        let picker = self.private_lock_file("documents-write-picker.lock")?;
        picker
            .try_lock()
            .map_err(|_| "another writable document chooser is active")?;
        self.validate_lock("documents-write-picker.lock", &picker)?;
        // Prepare/open both locks and retain exact witnesses outside the
        // global publisher guard. Release only the scope flock during the UI
        // so a revocation can cancel this chooser; retain its original FD.
        let scope = self.document_lock(p)?;
        let prior = document_markers::MarkerWitness::capture(self, recipient.marker())?;
        let check_locks = || -> Result<()> {
            self.validate_document_root()?;
            self.validate_lock("documents-write-picker.lock", &picker)?;
            self.validate_lock(recipient.lock(), &scope)
        };
        stamp.with_current(self, publisher, true, || {
            check_locks()?;
            prior.validate(self)
        })?;
        self.write_marker(active, false)?;
        let absent = document_markers::MarkerWitness::capture(self, active)?;
        let active_witness = absent.publish(self)?;
        active_witness.sync_published(self)?;
        stamp.with_current(self, publisher, true, || {
            check_locks()?;
            prior.validate(self)?;
            active_witness.validate(self)
        })?;
        scope.unlock()?;
        let mut scope_held = false;
        let identity = publisher.map_or_else(
            || "Без подписи".to_owned(),
            |key| format!("Доверенный ключ издателя {}", digest_key(key)),
        );
        let label = format!(
            "{} · {identity} · Сборка SHA-256: {}",
            self.app_id,
            digest_key(digest)
        );
        let result = (|| -> Result<_> {
            let selected =
                documents::select_writable_profile_v2(&label, &host, recipient, reserve)?;
            self.revalidate_document_root()?;
            scope
                .try_lock()
                .map_err(|_| "writable document scope is busy")?;
            scope_held = true;
            let current = || -> Result<()> {
                check_locks()?;
                active_witness.validate(self)?;
                prior.validate(self)
            };
            current()?;
            let first = !prior.enabled();
            let entry = documents::add_writable_profile_v2(
                first,
                &host,
                recipient,
                selected,
                current,
                || {
                    let guard = stamp.guard(self, publisher, true)?;
                    current()?;
                    Ok(guard)
                },
            )?;
            // Hold the exact write scope through publication and durability.
            // No compensation after a possibly visible marker.
            let confirmed = (|| -> Result<()> {
                let published = stamp.with_current(self, publisher, true, || {
                    current()?;
                    active_witness.remove(self)?;
                    if first {
                        prior.publish(self).map(Some)
                    } else {
                        Ok(None)
                    }
                })?;
                if let Some(marker) = &published {
                    marker.sync_published(self)?;
                }
                document_markers::sync(self, active, false)?;
                stamp.with_current(self, publisher, true, || {
                    check_locks()?;
                    if let Some(marker) = &published {
                        marker.validate(self)?;
                    } else {
                        prior.validate(self)?;
                    }
                    if self.checked_local_marker(active)? {
                        return Err("writable chooser state not confirmed".into());
                    }
                    Ok(())
                })
            })();
            confirmed.map_err(|_| "portal export succeeded but the local grant was not confirmed; inspect or revoke this build's writable grants")?;
            Ok(entry)
        })();
        // The original picker is still held. Best-effort cancellation of
        // only this selection, under the same exact profile/scope proof.
        // A cancelled/unavailable chooser never becomes saved denial/grant.
        let cleanup = (|| -> Result<()> {
            if !scope_held {
                scope
                    .try_lock()
                    .map_err(|_| "writable document scope is busy")?;
            }
            check_locks()?;
            if self.checked_local_marker(active)? {
                active_witness.remove(self)?;
            }
            document_markers::sync(self, active, false)
        })();
        match (result, cleanup) {
            (Ok(entry), Ok(())) => Ok(entry),
            (Err(error), Ok(())) => Err(error),
            (_, Err(_)) => Err(
                "writable chooser cleanup not confirmed; inspect this build before another request"
                    .into(),
            ),
        }
    }

    fn choose_writable(
        &self,
        publisher: Option<&[u8; 32]>,
        reserve: bool,
    ) -> Result<(String, Option<String>)> {
        let p = Permission::DocumentsWrite;
        if !self.requested.contains(&p) {
            return Err("documents-write was not requested".into());
        }
        require_publisher(&self.app_id, publisher)?;
        let recipient = self.document_binding.for_permission(p)?;
        let active = self.document_binding.choosing_marker()?;
        let picker = self.private_lock_file("documents-write-picker.lock")?;
        picker
            .try_lock()
            .map_err(|_| "another writable document chooser is active")?;
        {
            let _lock = self.document_lock(p)?;
            self.write_marker(active, false)?;
            self.write_marker(active, true)?;
        }
        let result = (|| {
            let literal = self
                .system
                .as_ref()
                .map_or(self.base.as_path(), |proof| proof.base());
            let state_root = literal.parent().ok_or("missing profile root")?.to_owned();
            let selected = documents::select_writable(&self.app_id, state_root, reserve)?;
            with_publisher_policy(&self.app_id, publisher, || {
                let _lock = self.document_lock(p)?;
                if !checked_marker(&self.base, active)? {
                    return Err("file selection superseded by revocation".into());
                }
                self.write_marker(active, false)?;
                let entry = documents::add_writable(!self.allows(p)?, recipient.id(), selected)?;
                self.set_marker(p, true).map_err(|e| format!(
                    "portal export succeeded but the local grant was not confirmed ({e}); inspect or revoke this build's writable grants"
                ))?;
                Ok(entry)
            })
        })();
        // The picker lock prevents removing a later chooser's token. A stale
        // token cannot commit anything without a live chooser and its file fd.
        self.write_marker(active, false)?;
        result
    }

    fn portal_view(&self, p: Permission) -> Result<Option<PathBuf>> {
        if !self.allows(p)? {
            return Ok(None);
        }
        self.portal_view_enabled(p).map(Some)
    }

    // The gate above remains for Policy callers; actual launch uses its
    // frozen local marker/recipient transaction, not another live lookup.
    fn portal_view_enabled(&self, p: Permission) -> Result<PathBuf> {
        if self.document_binding.is_profile_v2() {
            return Err("profile-v2 requires a verified pinned document view".into());
        }
        if !matches!(p, Permission::Documents | Permission::DocumentFolders) {
            return Err("expected enabled read document or folder view".into());
        }
        self.portal("mount", p)?;
        let runtime = env::var_os("XDG_RUNTIME_DIR").ok_or("missing XDG_RUNTIME_DIR")?;
        let recipient = self.document_binding.for_permission(p)?;
        Ok(PathBuf::from(runtime)
            .join("doc/by-app")
            .join(recipient.id()))
    }

    /// Explicit grant of the one CUPS scope for a verified signed build.
    /// Acquire choices before the nonblocking publisher guard; a manager
    /// waiting behind a staged launch must not hold up trust revocation.
    pub fn grant_cups(&self, publisher: &[u8; 32]) -> Result<()> {
        // SAFETY: credential queries require no arguments or preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || !self.requested.contains(&Permission::Cups) {
            return Err("CUPS grant requires a non-root user and a declared permission".into());
        }
        self.revalidate_system_profile()?;
        let choices = self.choices_lock()?;
        let key = Permission::Cups.name();
        if self.profile_contract.requires_native_local() {
            let stamp = self.with_captured_publisher(Some(publisher), Ok)?;
            return native_choice::grant(self, key, || {
                self.native_choice_guard(&stamp, Some(publisher), &choices)
            });
        }
        self.with_launch_publisher(Some(publisher), true, || {
            self.validate_system_metadata()?;
            self.validate_lock("permission-choices.lock", &choices)?;
            if self.required.iter().any(|name| name == key) {
                self.store_required(key, true, &choices)
            } else {
                self.cancel_optional_choice(key)?;
                self.write_required_choice(&choices, key, true)
            }
        })
    }

    /// Explicit PC/SC grant for the verified exact signed artifact only.
    /// No trust record is created; the existing pin is checked under the
    /// same short publisher guard used by the launch decision.
    pub fn grant_pcsc(&self, publisher: &[u8; 32]) -> Result<()> {
        // SAFETY: credential queries require no arguments or preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || !self.requested.contains(&Permission::Pcsc) {
            return Err("PC/SC grant requires a non-root user and a declared permission".into());
        }
        self.revalidate_system_profile()?;
        let choices = self.choices_lock()?;
        let key = Permission::Pcsc.name();
        if self.profile_contract.requires_native_local() {
            let stamp = self.with_captured_publisher(Some(publisher), Ok)?;
            return native_choice::grant(self, key, || {
                self.native_choice_guard(&stamp, Some(publisher), &choices)
            });
        }
        self.with_launch_publisher(Some(publisher), true, || {
            self.validate_system_metadata()?;
            self.validate_lock("permission-choices.lock", &choices)?;
            if self.required.iter().any(|name| name == key) {
                self.store_required(key, true, &choices)
            } else {
                self.cancel_optional_choice(key)?;
                self.write_required_choice(&choices, key, true)
            }
        })
    }

    pub fn set(&self, p: Permission, grant: bool) -> Result<()> {
        if grant && self.shared_network_chooser && p == Permission::Network {
            return Err("shared-network FileChooser requires interactive network consent; explicit network grant is unavailable".into());
        }
        if p == Permission::PortalNotifications && grant {
            return Err("use the signed private notification portal grant".into());
        }
        if p == Permission::Pcsc && grant {
            return Err("use the publisher-checked PC/SC grant".into());
        }
        if p == Permission::Cups && grant {
            return Err("use the publisher-checked CUPS grant".into());
        }
        if p == Permission::DocumentFoldersWrite && grant {
            return Err("workspace requires a verified managed folder selection".into());
        }
        if p == Permission::DocumentsWrite && grant {
            return Err("use the publisher-checked writable file chooser".into());
        }
        if !matches!(
            p,
            Permission::Documents
                | Permission::DocumentFolders
                | Permission::DocumentFoldersWrite
                | Permission::DocumentsWrite
        ) {
            return self.set_marker(p, grant);
        }
        if !self.requested.contains(&p) {
            return Err("portal permission not requested".into());
        }
        if self.document_binding.is_profile_v2() {
            if grant {
                return Err(
                    "profile-v2 requires the verified package's explicit host document chooser"
                        .into(),
                );
            }
            let recipient = self.document_binding.for_permission(p)?;
            let active = (p == Permission::DocumentsWrite)
                .then(|| self.document_binding.choosing_marker())
                .transpose()?;
            let lock = self.document_lock(p)?;
            let current = || -> Result<()> {
                self.validate_document_root()?;
                self.validate_lock(recipient.lock(), &lock)
            };
            current()?;
            let local = (|| -> Result<()> {
                self.set_marker(p, false)?;
                if let Some(active) = active {
                    self.write_marker(active, false)?;
                }
                document_markers::sync(self, recipient.marker(), false)?;
                if let Some(active) = active {
                    document_markers::sync(self, active, false)?;
                }
                current()
            })();
            // A local failure is not proof that the external grant is gone.
            // Reduce the same recipient if the original authority still holds.
            let remote = documents::withdraw::withdraw_recipient_guarded_in(
                recipient.id(),
                &current,
                self.bus_context()?,
            );
            if local.is_err() || remote.status != "confirmed" {
                return Err("document withdrawal not fully confirmed; inspect this profile's saved grants before retrying".into());
            }
            return current();
        }
        let active = (p == Permission::DocumentsWrite && !grant)
            .then(|| self.document_binding.choosing_marker())
            .transpose()?;
        let _lock = self.document_lock(p)?;
        if grant {
            self.portal(if self.allows(p)? { "add" } else { "first" }, p)?;
            self.set_marker(p, true)
        } else {
            self.set_marker(p, false)?;
            if let Some(active) = active {
                self.write_marker(active, false)?;
            }
            self.portal("revoke", p)
        }
    }

    fn document_lock(&self, p: Permission) -> Result<fs::File> {
        let name = self.document_binding.for_permission(p)?.lock();
        let lock = self.private_lock_file(name)?;
        lock.try_lock()
            .map_err(|e| format!("cannot lock document permissions: {e}"))?;
        self.validate_lock(name, &lock)?;
        Ok(lock)
    }

    /// Withdraw one portal read grant. Do not change the aggregate marker.
    pub fn revoke_document(&self, id: &str) -> Result<()> {
        self.revoke_portal_item(Permission::Documents, id)
    }

    pub fn revoke_portal_item(&self, p: Permission, id: &str) -> Result<()> {
        if self.document_binding.is_profile_v2() && !self.host_administration {
            return Err("profile-v2 item revocation requires host administration".into());
        }
        let recipient = self.document_binding.for_permission(p)?;
        if !self.requested.contains(&p) {
            return Err("portal permission not requested".into());
        }
        let active = (p == Permission::DocumentsWrite)
            .then(|| self.document_binding.choosing_marker())
            .transpose()?;
        let lock = self.document_lock(p)?;
        if let Some(active) = active {
            self.write_marker(active, false)?;
        }
        if self.document_binding.is_profile_v2() {
            if let Some(active) = active {
                document_markers::sync(self, active, false)?;
            }
            let current = || -> Result<()> {
                self.validate_document_root()?;
                self.validate_lock(recipient.lock(), &lock)
            };
            let before = documents::review::inspect_guarded(&self.app_id, recipient, id, &current)?
                .ok_or("document ID not listed for this profile")?;
            let outcome = documents::review::revoke_if_guarded(
                &self.app_id,
                recipient,
                id,
                &before.entry_state_sha256,
                &current,
                current,
                current,
            );
            if outcome.status != "confirmed" {
                return Err(
                    "document item withdrawal not confirmed; inspect before retrying".into(),
                );
            }
            return current();
        }
        documents::revoke_one_for_build(recipient.id(), id, recipient.selection())
    }

    fn set_marker(&self, p: Permission, grant: bool) -> Result<()> {
        if grant && !self.requested.contains(&p) {
            return Err("permission not requested".into());
        }
        self.record_choice(self.document_binding.marker_name(p.name())?, grant)
    }

    fn record_choice(&self, key: &str, grant: bool) -> Result<()> {
        if self.profile_contract.requires_native_local()
            && !self.document_binding.contains_marker(key)
        {
            if grant {
                return Err("profile-v2 grant requires verified publisher".into());
            }
            let choices = self.choices_lock()?;
            return self.record_choice_locked(key, grant, &choices);
        }
        if !self.required.iter().any(|name| name == key) {
            // Only explicit non-portal optional requests use choices. Portal
            // writers retain their separate document lock ordering.
            if prompt::optional_request_key(key) {
                let _lock = self.choices_lock()?;
                let cancel = self.cancel_optional_choice(key);
                // Withdraw even if cancellation encountered an error. A
                // failed cancellation must never be reported as success.
                if !grant {
                    self.write_marker(key, false)?;
                    return cancel.map(|_| ());
                }
                cancel?;
                return self.write_marker(key, true);
            }
            return self.write_marker(key, grant);
        }
        let choices = self.choices_lock()?;
        self.store_required(key, grant, &choices)
    }

    fn record_choice_locked(&self, key: &str, grant: bool, choices: &fs::File) -> Result<()> {
        self.validate_lock("permission-choices.lock", choices)?;
        if self.required.iter().any(|name| name == key) {
            self.store_required(key, grant, choices)?;
        } else {
            let cancel = self.cancel_optional_choice(key);
            if !grant {
                self.write_required_choice(choices, key, false)?;
                cancel?;
            } else {
                cancel?;
                self.write_required_choice(choices, key, true)?;
            }
        }
        self.validate_lock("permission-choices.lock", choices)
    }

    // Never open and close the digest-directory inode to lock choices: even
    // an unrelated close by this process would drop its POSIX snapshot lease.
    fn choices_lock(&self) -> Result<fs::File> {
        let file = self.private_lock_file("permission-choices.lock")?;
        file.lock()?;
        self.validate_lock("permission-choices.lock", &file)?;
        Ok(file)
    }

    fn private_lock_file(&self, name: &str) -> Result<fs::File> {
        if self.profile_contract.requires_native_local() {
            let file = document_markers::lock_file(self, name)?;
            self.validate_lock(name, &file)?;
            return Ok(file);
        }
        if let Some(proof) = &self.system {
            return proof.lock_file(name);
        }
        let file = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.base.join(name))?;
        let meta = file.metadata()?;
        // SAFETY: geteuid has no arguments and no preconditions.
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
        {
            return Err("expected private permission choice lock".into());
        }
        Ok(file)
    }

    // Revision metadata is not a permission or an admission receipt. Only
    // current persistent REQUIRED builtins participate, never an optional/
    // legacy/named choice or an ephemeral administrator/once overlay.
    fn check_revision_profile(&self, profile: &fs::File) -> Result<()> {
        self.validate_held_profile(profile)?;
        if self.system.is_some() {
            return Ok(()); // SystemProfile already authenticates the exact native anchors.
        }
        // Ordinary portable/managed writers may address the same canonical
        // digest inode. Authenticate the *held* actual root/profile, not the
        // spelling of HOME/XDG, and never acquire another profile descriptor.
        use system_profile::DirStamp;
        let root = self
            .profile_parent
            .as_deref()
            .ok_or("missing held profile parent")?;
        // SAFETY: geteuid takes no arguments.
        let uid = unsafe { libc::geteuid() };
        let root_stamp = DirStamp::read(root)?.require(uid, true, None)?;
        let stamp = DirStamp::read(profile)?.require(uid, true, Some(root_stamp.id.mount))?;
        let parent = self.base.parent().ok_or("missing profile parent")?;
        let parent_path = CString::new(parent.as_os_str().as_bytes())?;
        let base_path = CString::new(self.base.as_os_str().as_bytes())?;
        let digest = CString::new(digest_key(&self.digest))?;
        if root_stamp.id == stamp.id
            || DirStamp::at(root, &parent_path)? != Some(root_stamp)
            || DirStamp::at(root, &digest)? != Some(stamp)
            || DirStamp::at(root, &base_path)? != Some(stamp)
        {
            return Err("required revision profile authority changed".into());
        }
        self.validate_held_profile(profile)
    }

    fn bump_required_revision(&self, key: &str, choices: &fs::File) -> Result<()> {
        use system_profile::required_revision;
        if !required_revision::eligible(key) || !self.required.iter().any(|name| name == key) {
            return Ok(());
        }
        if self.profile_contract.requires_native_local() {
            return Err("profile-v2 requires staged native revision publication".into());
        }
        // Ambiguous/unavailable revision authority must not permit a
        // positive write. Do not infer a separate ordinary profile from
        // HOME/XDG spelling or a failed canonical check.
        let profile = self.profile.as_deref().ok_or(RequiredRevisionUnknown)?;
        required_revision::bump(
            profile,
            choices,
            key,
            || {
                self.check_revision_profile(profile)?;
                self.validate_lock("permission-choices.lock", choices)
            },
            || {
                // Sync only the already held distinct parent (canonical
                // SystemProfile has its own pinned parent helper).
                self.sync_required_parent(profile)
            },
        )
        .map_err(|_| RequiredRevisionUnknown.into())
    }

    // Format remains readable by earlier runtimes: grant exists => granted;
    // decided without grant => revoked; neither => no decision. During first
    // grant, grant-only is already effective and can be completed on retry.
    // During revoke, persist the tombstone before removing the effective
    // grant. A process interruption therefore leaves a valid old/new choice.
    // All callers already hold the exact exclusive choices lock.
    fn write_required_choice(&self, choices: &fs::File, name: &str, grant: bool) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            self.validate_lock("permission-choices.lock", choices)?;
            let result = self.write_marker(name, grant);
            self.validate_lock("permission-choices.lock", choices)
                .map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
            result
        } else {
            self.write_marker(name, grant)
        }
    }

    fn store_required(&self, key: &str, grant: bool, choices: &fs::File) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            self.validate_lock("permission-choices.lock", choices)?;
            if grant {
                return Err("profile-v2 requires a publisher-checked staged grant".into());
            }
            return native_choice::deny(self, key, || {
                self.validate_lock("permission-choices.lock", choices)
            });
        }
        if self.serial_devices.contains(key) && grant {
            return Err("typed serial requires explicit signed path selection".into());
        }
        let decided = format!("decided-{key}");
        let retry = format!("retry-{key}");
        if grant {
            // A new explicit choice supersedes eligibility to ask again. Do
            // not grant if the decision files are malformed.
            self.current_required_decision(key)?;
            if device_grants::named(key)
                && matches!(self.device_mode(key)?, DeviceGrantMode::SelectedPaths(_))
            {
                return Err("explicit all-matching grant required to widen device access".into());
            }
            self.bump_required_revision(key, choices)?;
            self.write_required_choice(choices, &retry, false)?;
            let existing = self.marker(key)?;
            self.write_required_choice(choices, key, true)?;
            if let Err(error) = self.write_required_choice(choices, &decided, true) {
                // An fsync failure has an uncertain persistent outcome. Do
                // not pretend to undo an acknowledged explicit user choice.
                // Preserve earlier behavior on a normal, definite failure.
                if !existing && !error.is::<MarkerDurabilityUnknown>() {
                    self.write_required_choice(choices, key, false)?;
                }
                return Err(error);
            }
            Ok(())
        } else {
            // Even repeated explicit denials supersede old reviewed state.
            // Failure of this auxiliary revision is not a reason to retain
            // an otherwise safely revocable right. Preserve the existing
            // durable marker transition, but do not report full success.
            let revision = self.bump_required_revision(key, choices);
            let withdrawal = (|| -> Result<()> {
                let tombstone = self.write_required_choice(choices, &decided, true);
                if tombstone
                    .as_ref()
                    .is_err_and(|e| !e.is::<MarkerDurabilityUnknown>())
                {
                    return tombstone;
                }
                // If the tombstone is visible but its fsync was uncertain,
                // still withdraw the effective grant. Do not report a durable denial.
                let cleanup = self.write_required_choice(choices, &retry, false);
                let grant = self.write_required_choice(choices, key, false);
                tombstone?;
                cleanup?;
                grant
            })();
            match (withdrawal, revision) {
                (Ok(()), revision) => revision,
                (Err(error), Ok(())) => Err(error),
                (Err(error), Err(_)) => Err(format!(
                    "required denial unconfirmed ({error}); decision revision also unconfirmed"
                )
                .into()),
            }
        }
    }

    fn validate_held_profile(&self, profile: &fs::File) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            if !self
                .profile
                .as_deref()
                .is_some_and(|held| std::ptr::eq(held, profile))
            {
                return Err("document profile descriptor changed".into());
            }
            return self.validate_document_root();
        }
        if let Some(proof) = &self.system {
            return proof.revalidate_metadata();
        }
        let root = self
            .profile_parent
            .as_ref()
            .ok_or("missing held profile parent")?;
        Self::check_ordinary_profile(&self.base, profile, root)
    }

    fn sync_required_directory(&self, profile: &fs::File) -> Result<()> {
        profile.sync_all()?;
        self.sync_required_parent(profile)
    }

    fn sync_required_parent(&self, profile: &fs::File) -> Result<()> {
        if let Some(proof) = &self.system {
            proof.sync_profile_parent()?;
        } else {
            self.profile_parent
                .as_ref()
                .ok_or("missing held profile parent")?
                .sync_all()?;
        }
        self.validate_held_profile(profile)
    }

    fn write_marker(&self, name: &str, grant: bool) -> Result<()> {
        let doc_leaf = self.document_binding.contains_marker(name);
        if doc_leaf && self.document_binding.is_profile_v2() {
            return document_markers::change(self, name, grant);
        }
        if !doc_leaf && self.profile_contract.requires_native_local() {
            return native_choice::change_marker(self, name, grant);
        }
        let marker = self.base.join(name);
        // Required consent/denial/retry must survive a successful operation.
        // In a live runtime sync the *held* lease descriptor; never open and
        // close the digest directory for this purpose. Portal marker publication
        // keeps its prior semantics (no new fallible step after publication).
        let durable = self.profile.as_ref().filter(|_| {
            self.required.iter().any(|key| {
                name == key || name == format!("decided-{key}") || name == format!("retry-{key}")
            })
        });
        if let Some(dir) = durable {
            self.validate_held_profile(dir)?;
        }
        let uncertain = |e: std::io::Error| MarkerDurabilityUnknown(e.to_string());
        if grant {
            let file = if !self.marker(name)? {
                Some(
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&marker)?,
                )
            } else if durable.is_some() {
                let pin = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(&marker)?;
                let meta = pin.metadata()?;
                if !meta.is_file() || meta.len() != 0
                    // SAFETY: geteuid has no preconditions.
                    || meta.uid() != unsafe { libc::geteuid() }
                    || meta.nlink() != 1 || meta.mode() & 0o077 != 0
                {
                    return Err("invalid required permission marker".into());
                }
                // Reopen the checked regular inode, not a possibly replaced
                // leaf which could be a device. In system mode the procfd
                // namespace was independently authenticated.
                let file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
                let current = file.metadata()?;
                let named = marker.symlink_metadata()?;
                if (meta.dev(), meta.ino()) != (current.dev(), current.ino())
                    || (meta.dev(), meta.ino()) != (named.dev(), named.ino())
                {
                    return Err("required permission marker changed".into());
                }
                Some(file)
            } else {
                None
            };
            if let Some(dir) = durable {
                if let Some(file) = file {
                    file.sync_all().map_err(uncertain)?;
                }
                self.sync_required_directory(dir)
                    .map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
            }
        } else {
            if let Err(e) = fs::remove_file(marker)
                && e.kind() != ErrorKind::NotFound
            {
                return Err(e.into());
            }
            if let Some(dir) = durable {
                self.sync_required_directory(dir)
                    .map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
            }
        }
        Ok(())
    }
}

fn marker(base: &Path, name: &str) -> Result<bool> {
    match base.join(name).symlink_metadata() {
        Ok(m) => Ok(m.is_file() && m.len() == 0),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn checked_marker(base: &Path, name: &str) -> Result<bool> {
    match base.join(name).symlink_metadata() {
        Ok(m) if m.is_file() && m.len() == 0 => Ok(true),
        Ok(_) => Err("invalid permission marker in profile".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Inspect grants without requiring, creating or mutating a profile.
pub struct PermissionView {
    app_id: String,
    digest: [u8; 32],
    document_binding: DocumentBinding,
    document_host: Option<withdraw::NativeDocumentChain>,
    base: Option<PathBuf>,
    requested: Vec<Permission>,
    devices: BTreeMap<String, std::result::Result<device_grants::Observation, String>>,
    required: Vec<String>,
    serial_devices: BTreeSet<String>,
}

// A view must not create a lock or a profile. If the first observation has
// no lock yet, recheck after reading: a concurrent modern writer may have
// created it in the meantime. Older optional-marker writers are not locked.
fn existing_choices_lock(base: &Path) -> Result<Option<fs::File>> {
    let pin = match fs::File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(base.join("permission-choices.lock"))
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let private_lock = |meta: &fs::Metadata| {
        // SAFETY: geteuid takes no arguments and has no preconditions.
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1
    };
    let initial = pin.metadata()?;
    if !private_lock(&initial) {
        return Err("expected private permission choice lock".into());
    }
    let lock = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    let meta = lock.metadata()?;
    if !private_lock(&meta) || initial.dev() != meta.dev() || initial.ino() != meta.ino() {
        return Err("invalid or changed permission choice lock".into());
    }
    lock.lock_shared()?;
    Ok(Some(lock))
}

impl PermissionView {
    pub fn open(digest: &[u8; 32], manifest: &Manifest) -> Result<Self> {
        let contract = manifest.profile_contract();
        if contract.documents_disabled() {
            manifest.validate()?;
        }
        let host = contract
            .requires_native_local()
            .then(|| withdraw::NativeDocumentChain::passive(digest))
            .transpose()?;
        let binding =
            DocumentBinding::for_contract(contract, host.as_ref().map(|h| h.proof()), digest)?;
        let base = if let Some(host) = &host {
            host.profile_fd()
                .map(|fd| PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd())))
        } else {
            Policy::existing_profile(digest)?
        };
        let capture = |base: Option<&Path>| {
            manifest
                .devices()
                .map(|(name, selector, _)| {
                    let key = format!("device={name}");
                    let observed = if let Some(host) = &host {
                        let seen = device_grants::observe_at(host.profile_fd(), &key, host.proof());
                        if selector.is_serial() {
                            seen.and_then(device_grants::validate_serial_observation)
                        } else {
                            seen
                        }
                    } else if selector.is_serial() {
                        device_grants::observe_serial(base, &key)
                    } else {
                        device_grants::observe(base, &key)
                    };
                    (key, observed.map_err(|e| e.to_string()))
                })
                .collect()
        };
        let devices = if manifest.devices().next().is_none() {
            BTreeMap::new()
        } else if let Some(host) = &host {
            let guard = host
                .read_guard("permission-choices.lock")
                .map_err(|_| "device choices unavailable")?;
            let seen = capture(base.as_deref());
            guard.current(host).map_err(|_| "device choices changed")?;
            seen
        } else if let Some(base) = base.as_deref() {
            let lock = existing_choices_lock(base)?;
            let initial = capture(Some(base));
            if lock.is_none() {
                if let Some(_lock) = existing_choices_lock(base)? {
                    capture(Some(base))
                } else {
                    initial
                }
            } else {
                initial
            }
        } else {
            capture(None)
        };
        if let Some(host) = &host {
            host.held_current()?;
        }
        Ok(Self {
            app_id: manifest.id.clone(),
            digest: *digest,
            document_binding: binding,
            document_host: host,
            base,
            requested: manifest.builtins().collect(),
            required: required_keys(manifest),
            serial_devices: device_grants::serial_keys(manifest),
            devices,
        })
    }

    /// Confirm this passive snapshot still names the held native profile. No new path walk.
    pub fn validate_held(&self) -> Result<()> {
        self.document_host
            .as_ref()
            .map_or(Ok(()), |h| h.held_current())
    }

    fn document_operation<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.validate_held()?;
        let result = operation();
        self.validate_held()?;
        result
    }

    fn held_document_marker(&self, scope: DocumentScope) -> Result<bool> {
        if !self.document_binding.is_profile_v2() {
            return Err("native document profile unavailable".into());
        }
        let host = self
            .document_host
            .as_ref()
            .ok_or("native document profile unavailable")?;
        let recipient = self.document_binding.for_scope(scope)?;
        host.profile_fd()
            .map(|dir| document_markers::observe_at(dir, recipient.marker()))
            .transpose()
            .map(|v| v.unwrap_or(false))
    }

    fn document_scope_operation<T>(
        &self,
        p: Permission,
        operation: impl FnOnce(&dyn Fn() -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        if self.document_binding.is_no_documents() {
            return Err("document recipient unavailable".into());
        }
        if !self.document_binding.is_profile_v2() {
            return operation(&|| Ok(()));
        }
        let host = self
            .document_host
            .as_ref()
            .ok_or("native document profile unavailable")?;
        let recipient = self.document_binding.for_permission(p)?;
        let guard = host
            .read_guard(recipient.lock())
            .map_err(|_| "document scope unavailable")?;
        let current = || -> Result<()> {
            guard
                .current(host)
                .map_err(|_| "document scope changed".into())
        };
        current()?;
        let result = operation(&current);
        current()?;
        result
    }

    /// Return the portal's recorded document IDs for this exact build.
    /// This is independent of the local marker (which controls the mount).
    pub fn document_ids(&self) -> Result<Vec<String>> {
        self.portal_item_ids(Permission::Documents)
    }

    /// Return only the basename of an exact read/write entry for this build.
    /// A portal entry may persist even while the local scope is disabled.
    pub fn writable_document_basename(&self, id: &str) -> Result<String> {
        let p = Permission::DocumentsWrite;
        if !self.requested.contains(&p) {
            return Err("documents-write was not requested".into());
        }
        let recipient = self.document_binding.for_permission(p)?;
        if self.document_binding.is_profile_v2() {
            return self.document_scope_operation(p, |current| {
                documents::review::writable_name_guarded(&self.app_id, recipient, id, current)
            });
        }
        documents::writable_basename(recipient.id(), id)
    }

    pub fn portal_item_ids(&self, p: Permission) -> Result<Vec<String>> {
        let recipient = self.document_binding.for_permission(p)?;
        if !self.requested.contains(&p) {
            return Err("portal permission not requested".into());
        }
        if self.document_binding.is_profile_v2() {
            return self.document_scope_operation(p, |current| {
                Ok(
                    documents::review::inventory_guarded(&self.app_id, recipient, current)?
                        .into_iter()
                        .map(|row| row.document_id)
                        .collect(),
                )
            });
        }
        documents::list_for_build(recipient.id())
    }

    pub fn allows(&self, p: Permission) -> Result<bool> {
        if !self.requested.contains(&p) {
            return Ok(false);
        }
        self.marker(p.name())
    }

    pub fn allows_device(&self, key: &str) -> Result<bool> {
        Ok(self.device_mode(key)?.granted())
    }

    fn native_device_observation(
        &self,
        host: &withdraw::NativeDocumentChain,
        key: &str,
    ) -> Result<device_grants::Observation> {
        let seen = device_grants::observe_at(host.profile_fd(), key, host.proof())?;
        if self.serial_devices.contains(key) {
            device_grants::validate_serial_observation(seen)
        } else {
            Ok(seen)
        }
    }

    fn device_observation(&self, key: &str) -> Result<device_grants::Observation> {
        self.validate_held()?;
        let observed = self.devices.get(key).ok_or("device not requested")?;
        if let Some(host) = &self.document_host {
            let guard = host
                .read_guard("permission-choices.lock")
                .map_err(|_| "native choices unavailable")?;
            let result = self.native_device_observation(host, key);
            guard.current(host).map_err(|_| "native choices changed")?;
            result
        } else {
            observed.as_ref().cloned().map_err(|e| e.clone().into())
        }
    }

    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        Ok(self.device_observation(key)?.mode)
    }

    /// Read effective access and (only for required scopes) consent state from
    /// the same grant observation. Reading a missing profile never creates it.
    pub fn scope_status(&self, name: &str) -> Result<(bool, Option<RequiredDecision>)> {
        self.validate_held()?;
        if self.devices.contains_key(name) {
            let state = self.device_observation(name)?;
            return Ok((
                state.mode.granted(),
                self.required
                    .iter()
                    .any(|key| key == name)
                    .then(|| state.decision()),
            ));
        }
        if let Some(key) = self.required.iter().find(|k| k.as_str() == name) {
            let decision = if let Some(host) = &self.document_host {
                let guard = host
                    .read_guard("permission-choices.lock")
                    .map_err(|_| "native choices unavailable")?;
                let seen = batch::from_markers(
                    self.marker(key)?,
                    self.marker(&format!("retry-{key}"))?,
                    self.marker(&format!("decided-{key}"))?,
                )?;
                guard.current(host).map_err(|_| "native choices changed")?;
                match seen {
                    ReviewedState::Granted => RequiredDecision::Granted,
                    ReviewedState::Denied => RequiredDecision::Denied,
                    _ => RequiredDecision::Pending,
                }
            } else {
                match &self.base {
                    Some(base) => self.document_operation(|| required_decision(base, key))?,
                    None => RequiredDecision::Pending,
                }
            };
            return Ok((decision.granted(), Some(decision)));
        }
        if !self.requested.iter().any(|p| p.name() == name) {
            return Err("permission not requested".into());
        }
        Ok((self.marker(name)?, None))
    }

    fn marker(&self, name: &str) -> Result<bool> {
        if self.document_binding.is_profile_v2() {
            self.document_host
                .as_ref()
                .ok_or("native document profile unavailable")?;
            if let Some(scope) = DocumentScope::ALL
                .into_iter()
                .find(|scope| scope.permission().name() == name)
            {
                return self.document_scope_operation(scope.permission(), |_| {
                    self.held_document_marker(scope)
                });
            }
        }
        let name = self.document_binding.marker_name(name)?;
        if let Some(host) = &self.document_host
            && (self.document_binding.is_profile_v2()
                || !self.document_binding.contains_marker(name))
        {
            return self.document_operation(|| {
                host.profile_fd()
                    .map(|dir| native_choice::marker_at(dir, name))
                    .transpose()
                    .map(|m| m.unwrap_or(false))
            });
        }
        self.document_operation(|| match &self.base {
            Some(base) => checked_marker(base, name),
            None => Ok(false),
        })
    }
}

pub enum Directory {
    Data,
    Cache,
    Config,
}

fn current_publisher(id: &str) -> Result<Option<Vec<u8>>> {
    bundle_core::validate_id(id)?;
    let root = Policy::state_home()?.join("bundle");
    let dir = root.join("publishers");
    for path in [&root, &dir] {
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            meta => check_private(path, meta?)?,
        }
    }
    pin(&dir.join(id))
}

fn pin(path: &Path) -> Result<Option<Vec<u8>>> {
    Ok(open_pin(path)?.map(|(_, bytes)| bytes))
}

// Keep the checked descriptor alive when a consent transaction must detect
// revocation followed by a fresh pin of the same key (inode reuse included).
fn open_pin(path: &Path) -> Result<Option<(fs::File, Vec<u8>)>> {
    use std::io::Read;
    let file = match fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 {
        return Err("invalid publisher pin".into());
    }
    let mut bytes = Vec::new();
    (&file).take(33).read_to_end(&mut bytes)?;
    if !matches!(bytes.len(), 0 | 32) {
        return Err("invalid publisher pin".into());
    }
    Ok(Some((file, bytes)))
}

/// Independent local policy decision; it says nothing about package integrity.
pub fn publisher_status(id: &str, publisher: Option<&[u8; 32]>) -> Result<&'static str> {
    Ok(pin_status(current_publisher(id)?.as_deref(), publisher))
}

fn pin_status(pin: Option<&[u8]>, publisher: Option<&[u8; 32]>) -> &'static str {
    match (pin, publisher) {
        (None, None) => "unsigned_allowed",
        (Some([]), _) => "revoked",
        (Some(bytes), Some(key)) if bytes == key.as_slice() => "trusted",
        (Some(_), None) => "signature_required",
        _ => "untrusted",
    }
}

pub fn require_publisher(id: &str, publisher: Option<&[u8; 32]>) -> Result<()> {
    match publisher_status(id, publisher)? {
        "trusted" | "unsigned_allowed" => Ok(()),
        "revoked" => Err("publisher trust revoked".into()),
        "signature_required" => Err("signature required for this application".into()),
        _ => Err("untrusted publisher for this application".into()),
    }
}

/// Serialize a short local commit with publisher revocation or replacement.
/// The callback must not call set_publisher, and should not perform slow I/O.
pub fn with_pinned_publisher<T>(
    id: &str,
    publisher: &[u8; 32],
    commit: impl FnOnce() -> Result<T>,
) -> Result<T> {
    with_publisher_policy(id, Some(publisher), commit)
}

/// Hold the existing publisher directory lock across a short commit that
/// rechecks several publisher pins at once. Never create trust state here.
pub fn with_existing_publisher_lock<T>(commit: impl FnOnce() -> Result<T>) -> Result<T> {
    let root = Policy::state_home()?.join("bundle");
    let dir = root.join("publishers");
    check_private(&root, root.symlink_metadata()?)?;
    let lock = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)?;
    check_private(&dir, lock.metadata()?)?;
    lock.lock_shared()?;
    commit()
}

/// Serialize a short local commit with publisher changes, including an
/// explicit choice to operate on an unsigned revision of an unpinned ID.
pub fn with_publisher_policy<T>(
    id: &str,
    publisher: Option<&[u8; 32]>,
    commit: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let lock = publisher_policy_lock(id, publisher)?;
    lock.lock_shared()?;
    require_publisher(id, publisher)?;
    commit()
}

/// Try to serialize a short policy-checked commit without waiting. This is
/// appropriate when the caller already owns another exclusive lock, such as
/// a profile lock, and cannot safely wait for the publisher lock.
pub fn try_with_publisher_policy<T>(
    id: &str,
    publisher: Option<&[u8; 32]>,
    commit: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let _lock = try_publisher_guard(id, publisher)?;
    commit()
}

// Private so a portal can hold the existing policy lock for just one bounded
// committing method call, not its chooser, inventory, FUSE, or confirmation.
fn try_publisher_guard(id: &str, publisher: Option<&[u8; 32]>) -> Result<fs::File> {
    let lock = publisher_policy_lock(id, publisher)?;
    lock.try_lock_shared()
        .map_err(|e| format!("publisher policy busy or unavailable: {e}"))?;
    require_publisher(id, publisher)?;
    Ok(lock)
}

fn publisher_policy_lock(id: &str, publisher: Option<&[u8; 32]>) -> Result<fs::File> {
    bundle_core::validate_id(id)?;
    let dir = Policy::root()?.join("publishers");
    if publisher.is_none() {
        private_dir(&dir)?;
    }
    let lock = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)?;
    check_private(&dir, lock.metadata()?)?;
    Ok(lock)
}

/// Enroll a previously unpinned publisher only after an explicit graphical
/// decision. Unlike the CLI's deliberate key-replacement flow, this cannot
/// overwrite an existing pin or revive a revoked publisher.
pub fn enroll_publisher_if_absent(id: &str, publisher: &[u8; 32]) -> Result<()> {
    let dir = Policy::root()?.join("publishers");
    private_dir(&dir)?;
    enroll_publisher_in(&dir, id, publisher)
}

fn enroll_publisher_in(dir: &Path, id: &str, publisher: &[u8; 32]) -> Result<()> {
    use std::io::Write;
    bundle_core::validate_id(id)?;
    let lock = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    check_private(dir, lock.metadata()?)?;
    lock.lock()?;
    let path = dir.join(id);
    if pin(&path)?.is_some() {
        return Err("publisher decision already exists; reopen the verified package".into());
    }
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(publisher)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    lock.sync_all()?;
    Ok(())
}

// A zero-length pin is a revocation, never a return to unsigned mode.
pub fn set_publisher(id: &str, publisher: Option<&[u8; 32]>) -> Result<()> {
    use std::io::Write;
    bundle_core::validate_id(id)?;
    let dir = Policy::root()?.join("publishers");
    private_dir(&dir)?;
    let lock = fs::File::open(&dir)?;
    lock.lock()?;
    let path = dir.join(id);
    let current = pin(&path)?;
    if let Some(key) = publisher {
        if current.is_some_and(|p| !p.is_empty() && p != key) {
            return Err("untrust the current publisher before changing keys".into());
        }
    } else if current.is_none() {
        return Err("no publisher pin for this application".into());
    }
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    if let Some(key) = publisher {
        file.write_all(key)?;
    }
    file.as_file().sync_all()?;
    file.persist(path)?;
    lock.sync_all()?;
    Ok(())
}

#[cfg(test)]
fn test_profile(parent: &Path, digest: &[u8; 32], manifest: &Manifest) -> Result<Policy> {
    let parent = parent.canonicalize()?.join("bundle");
    private_dir(&parent)?;
    let base = parent.join(digest_key(digest));
    private_dir(&base)?;
    let profile = Arc::new(fs::File::open(&base)?);
    let root = Arc::new(fs::File::open(&parent)?);
    Policy::check_ordinary_profile(&base, &profile, &root)?;
    let mut policy = Policy::from_profile(base, digest, manifest);
    policy.profile = Some(profile);
    policy.profile_parent = Some(root);
    Ok(policy)
}

#[cfg(test)]
mod decision_tests {
    use super::*;
    use std::{io, os::fd::AsRawFd, process::Command};

    fn policy(parent: &Path) -> Policy {
        let mut requests = bundle_core::Requests::default();
        requests.required.network = true;
        requests.optional.audio = true;
        // This intentionally tests the historical, non-typed marker path.
        let mut manifest = Manifest::new("org.example.Test".into(), "app".into(), vec![]);
        manifest.permission = Some(requests);
        let mut p = test_profile(parent, &[0; 32], &manifest).unwrap();
        p.devices.push("device=reader".into());
        p.required.push("device=reader".into());
        p
    }

    #[test]
    fn interrupted_first_grant_is_recoverable_without_reviving_revocations() {
        let temp = tempfile::tempdir().unwrap();
        let p = policy(temp.path());
        // Grant-only is both an older explicit choice and the intermediate
        // point reached by an interrupted new first grant.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p.base.join("network"))
            .unwrap();
        p.grant_required_defaults().unwrap();
        p.grant_required_defaults().unwrap();
        p.check_required().unwrap();
        assert!(p.marker("decided-network").unwrap());
        assert!(p.allows_device("device=reader").unwrap());
        assert!(!p.allows(Permission::Audio).unwrap());

        // Both a new explicit revoke and an older client's unlink must stick.
        p.change("device=reader", false).unwrap();
        fs::remove_file(p.base.join("network")).unwrap();
        p.grant_required_defaults().unwrap();
        assert!(!p.allows_device("device=reader").unwrap());
        assert!(!p.allows(Permission::Network).unwrap());
        assert!(p.check_required().is_err());
        p.change("network", true).unwrap();
        assert!(p.allows(Permission::Network).unwrap());
    }

    #[test]
    fn failed_first_write_does_not_manufacture_a_revocation() {
        let temp = tempfile::tempdir().unwrap();
        let p = policy(temp.path());
        let key = p.base.join("network");
        fs::create_dir(&key).unwrap();
        assert!(p.grant_required_defaults().is_err());
        assert!(!p.marker("decided-network").unwrap());
        fs::remove_dir(&key).unwrap();

        // Fail the second write, not the first. An explicit call failure
        // does not grant a new right or delete an existing one.
        let decided = p.base.join("decided-network");
        fs::create_dir(&decided).unwrap();
        assert!(p.change("network", true).is_err());
        assert!(!p.marker("network").unwrap());
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key)
            .unwrap();
        assert!(p.change("network", true).is_err());
        assert!(p.marker("network").unwrap());
        fs::remove_dir(&decided).unwrap();
        p.grant_required_defaults().unwrap();
        p.check_required().unwrap();
    }

    // Regression for Linux POSIX record locks: closing *any* fd for the
    // directory inode within the owner process drops its snapshot lease.
    #[test]
    fn choices_do_not_release_directory_lease() {
        const PROBE: &str = "BUNDLE_TEST_QUERY_PARENT_CHOICE_LEASE";
        let flock = |kind: i32| libc::flock {
            l_type: kind as _,
            l_whence: libc::SEEK_SET as _,
            l_start: 7,
            l_len: 1,
            l_pid: 0,
        };
        if let Some(path) = env::var_os(PROBE) {
            let fd = fs::File::open(path).unwrap();
            let mut query = flock(libc::F_WRLCK);
            // SAFETY: fd and flock outlive this fcntl call.
            assert_eq!(
                unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETLK, &mut query) },
                0
            );
            assert_eq!(i32::from(query.l_type), libc::F_RDLCK);
            // SAFETY: getppid has no preconditions.
            assert_eq!(query.l_pid, unsafe { libc::getppid() });
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let p = policy(temp.path());
        let fd = p.profile.as_ref().unwrap();
        let mut lease = flock(libc::F_RDLCK);
        // SAFETY: fd and flock outlive this fcntl call.
        let status = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETLK, &mut lease) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        p.grant_required_defaults().unwrap();
        p.change("network", false).unwrap();
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "decision_tests::choices_do_not_release_directory_lease",
            ])
            .env(PROBE, &p.base)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    }
}

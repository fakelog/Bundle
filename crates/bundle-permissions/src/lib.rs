//! Per-content grants and separate publisher pins for validated application IDs.
use bundle_core::{Manifest, Permission, Result};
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
    persistent_permission_snapshot,
};
mod batch;
pub use batch::{BatchOutcome, ReviewedState, ReviewedStates, batch_scope_allowed};

mod device_grants;
pub use device_grants::{DeviceGrantMode, revoke_serial_paths, valid_device_path};
mod serial_state;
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
mod documents;
pub use documents::read::{validate_exact_read_path, validate_existing_document_id};
mod folder_source;
#[doc(hidden)]
pub mod protected_paths;
pub use account::{account_home, account_home_path, managed_data_home};
pub mod instances;
mod portal;
#[cfg(feature = "portal-service")]
pub use portal::{confirm_publisher, serve_portal};
mod prompt;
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
    portal_id: String,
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

fn document_portal_id(digest: &[u8; 32]) -> String {
    format!("os.medusa.Bundle.h{}", digest_key(digest))
}

// Never mix old per-file grants with folder exports. Existing runtimes and
// their portal callers continue to use the unchanged "h<digest>" identity.
fn portal_scope(file_id: &str, permission: Permission) -> Result<(String, documents::Selection)> {
    match permission {
        Permission::Documents => Ok((file_id.to_owned(), documents::Selection::File)),
        Permission::DocumentFolders | Permission::DocumentsWrite => {
            let digest = file_id
                .strip_prefix("os.medusa.Bundle.h")
                .ok_or("invalid portal identity")?;
            Ok(if permission == Permission::DocumentsWrite {
                (
                    format!("os.medusa.Bundle.w{digest}"),
                    documents::Selection::WritableFile,
                )
            } else {
                (
                    format!("os.medusa.Bundle.f{digest}"),
                    documents::Selection::Folder,
                )
            })
        }
        _ => Err("expected file or folder permission".into()),
    }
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

    pub fn open(digest: &[u8; 32], manifest: &Manifest) -> Result<Self> {
        let (profile, root) = Self::ordinary_profile_files(digest)?;
        Self::open_launch(digest, manifest, profile, root)
    }

    /// The runtime passes the original snapshot lease directory, not a dup
    /// or a second open of that inode. Management callers have no such lease.
    pub fn open_launch(
        digest: &[u8; 32],
        manifest: &Manifest,
        profile: Arc<fs::File>,
        root: Arc<fs::File>,
    ) -> Result<Self> {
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
            portal_id: document_portal_id(digest),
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
        Ok(policy)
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
        if let Some(proof) = &self.system {
            proof.validate_lock(name, lock)?;
        }
        Ok(())
    }

    fn checked_local_marker(&self, name: &str) -> Result<bool> {
        if let Some(proof) = &self.system {
            proof.marker(name)
        } else {
            checked_marker(&self.base, name)
        }
    }

    fn reviewed_launch_state(&self, scope: &str) -> Result<ReviewedState> {
        let ordinary = batch::inspect(Some(&self.base), scope)?;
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
        if let Some(proof) = &self.system {
            let key = publisher.ok_or("system application must be signed")?;
            if !proof.publisher_matches(&self.app_id, key) {
                return Err("system publisher does not match canonical profile proof".into());
            }
            proof.revalidate()?;
            if try_only {
                proof.try_publisher_guard()
            } else {
                proof.publisher_guard()
            }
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
        let _guard = self.launch_publisher_guard(publisher, try_only)?;
        commit()
    }

    pub fn directory(&self, name: Directory) -> Result<PathBuf> {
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
            let detail = match required_decision(&self.base, key)? {
                RequiredDecision::Granted => continue,
                RequiredDecision::Denied => {
                    "previously denied or revoked; grant explicitly or use bundle permissions retry"
                }
                RequiredDecision::Pending => {
                    "awaiting consent; open the package file from a graphical session with bundle-portal, or grant access explicitly"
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

    // Only the embedded launcher opts into manifest defaults. Serialize with
    // explicit changes so a concurrent revoke always wins over a default.
    pub fn grant_required_defaults(&self) -> Result<()> {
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
        let choices = self.choices_lock()?;
        for key in &self.required {
            if device_grants::named(key) {
                // Validate the complete mode even for a decided scope; old
                // defaults must never manufacture a broad grant from a path list.
                let observation = device_grants::observe(Some(&self.base), key)?;
                if !observation.decided {
                    self.store_required(key, true, &choices)?;
                }
                continue;
            }
            // A pending retry must never re-enable bulk/default grants. Old
            // runtimes see the preserved tombstone; reject orphan retry state.
            let decided = checked_marker(&self.base, &format!("decided-{key}"))?;
            let retry = checked_marker(&self.base, &format!("retry-{key}"))?;
            if retry && !decided {
                return Err("invalid permission profile: retry without prior decision".into());
            }
            if !decided {
                self.store_required(key, true, &choices)?;
            }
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

    /// Re-arm only the interactive prompt for one exact required scope. Keep
    /// the original denial in place for older embedded and non-interactive paths.
    pub fn retry_required(&self, scope: &str) -> Result<()> {
        let name = match scope.strip_prefix("--") {
            Some(key) if key.starts_with("device=") => key,
            _ => scope,
        };
        let key = self
            .required
            .iter()
            .find(|k| k.as_str() == name)
            .ok_or("scope is not a declared required permission")?;
        let choices = self.choices_lock()?;
        match required_decision(&self.base, key)? {
            RequiredDecision::Granted => Err("permission already granted; revoke it first".into()),
            // An explicit valid retry supersedes any earlier reviewed
            // state even if it otherwise has no marker transition.
            RequiredDecision::Pending => self.bump_required_revision(key, &choices),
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
                self.bump_required_revision(key, &choices)?;
                self.write_marker(&format!("retry-{key}"), true)
            }
        }
    }

    fn marker(&self, name: &str) -> Result<bool> {
        if let Some(proof) = &self.system {
            proof.marker(name)
        } else {
            marker(&self.base, name)
        }
    }

    fn portal(&self, operation: &str, p: Permission) -> Result<()> {
        let (id, selection) = portal_scope(&self.portal_id, p)?;
        documents::portal(operation, &id, selection)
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
        let (app, _) = portal_scope(&self.portal_id, Permission::DocumentsWrite)?;
        documents::writable_view(&app)
    }

    /// Interactive host operation. Never wait on the chooser while holding
    /// the publisher lock. A concurrent revoke cancels this particular chooser.
    pub fn choose_writable_document(&self, publisher: Option<&[u8; 32]>) -> Result<()> {
        let (id, _) = self.choose_writable(publisher, false)?;
        println!("Document: {id}");
        Ok(())
    }

    /// Explicitly select a currently absent filename. No file is created by Bundle.
    pub fn reserve_writable_document(
        &self,
        publisher: Option<&[u8; 32]>,
    ) -> Result<(String, String)> {
        let (id, name) = self.choose_writable(publisher, true)?;
        Ok((id, name.ok_or("missing confirmed reserved filename")?))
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
        let (recipient, _) = portal_scope(&self.portal_id, p)?;
        let picker = self.private_lock_file("documents-write-picker.lock")?;
        picker
            .try_lock()
            .map_err(|_| "another writable document chooser is active")?;
        const ACTIVE: &str = "documents-write-choosing";
        {
            let _lock = self.document_lock(p)?;
            self.write_marker(ACTIVE, false)?;
            self.write_marker(ACTIVE, true)?;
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
                if !checked_marker(&self.base, ACTIVE)? {
                    return Err("file selection superseded by revocation".into());
                }
                self.write_marker(ACTIVE, false)?;
                let entry = documents::add_writable(!self.allows(p)?, &recipient, selected)?;
                self.set_marker(p, true).map_err(|e| format!(
                    "portal export succeeded but the local grant was not confirmed ({e}); inspect or revoke this build's writable grants"
                ))?;
                Ok(entry)
            })
        })();
        // The picker lock prevents removing a later chooser's token. A stale
        // token cannot commit anything without a live chooser and its file fd.
        self.write_marker(ACTIVE, false)?;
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
        if !matches!(p, Permission::Documents | Permission::DocumentFolders) {
            return Err("expected enabled read document or folder view".into());
        }
        self.portal("mount", p)?;
        let runtime = env::var_os("XDG_RUNTIME_DIR").ok_or("missing XDG_RUNTIME_DIR")?;
        let (id, _) = portal_scope(&self.portal_id, p)?;
        Ok(PathBuf::from(runtime).join("doc/by-app").join(id))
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
        self.with_launch_publisher(Some(publisher), true, || {
            self.validate_system_metadata()?;
            self.validate_lock("permission-choices.lock", &choices)?;
            if self.required.iter().any(|name| name == key) {
                self.store_required(key, true, &choices)
            } else {
                prompt::cancel_optional_request(&self.base, key)?;
                self.write_marker(key, true)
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
        self.with_launch_publisher(Some(publisher), true, || {
            self.validate_system_metadata()?;
            self.validate_lock("permission-choices.lock", &choices)?;
            if self.required.iter().any(|name| name == key) {
                self.store_required(key, true, &choices)
            } else {
                prompt::cancel_optional_request(&self.base, key)?;
                self.write_marker(key, true)
            }
        })
    }

    pub fn set(&self, p: Permission, grant: bool) -> Result<()> {
        if p == Permission::Pcsc && grant {
            return Err("use the publisher-checked PC/SC grant".into());
        }
        if p == Permission::Cups && grant {
            return Err("use the publisher-checked CUPS grant".into());
        }
        if p == Permission::DocumentsWrite && grant {
            return Err("use the publisher-checked writable file chooser".into());
        }
        if !matches!(
            p,
            Permission::Documents | Permission::DocumentFolders | Permission::DocumentsWrite
        ) {
            return self.set_marker(p, grant);
        }
        if !self.requested.contains(&p) {
            return Err("portal permission not requested".into());
        }
        let _lock = self.document_lock(p)?;
        if grant {
            self.portal(if self.allows(p)? { "add" } else { "first" }, p)?;
            self.set_marker(p, true)
        } else {
            self.set_marker(p, false)?;
            if p == Permission::DocumentsWrite {
                self.write_marker("documents-write-choosing", false)?;
            }
            self.portal("revoke", p)
        }
    }

    fn document_lock(&self, p: Permission) -> Result<fs::File> {
        let lock = self.private_lock_file(match p {
            Permission::Documents => "documents.lock",
            Permission::DocumentFolders => "document-folders.lock",
            Permission::DocumentsWrite => "documents-write.lock",
            _ => return Err("expected file or folder permission".into()),
        })?;
        lock.try_lock()
            .map_err(|e| format!("cannot lock document permissions: {e}"))?;
        self.validate_lock(
            match p {
                Permission::Documents => "documents.lock",
                Permission::DocumentFolders => "document-folders.lock",
                Permission::DocumentsWrite => "documents-write.lock",
                _ => return Err("expected file or folder permission".into()),
            },
            &lock,
        )?;
        Ok(lock)
    }

    /// Withdraw one portal read grant. Do not change the aggregate marker.
    pub fn revoke_document(&self, id: &str) -> Result<()> {
        self.revoke_portal_item(Permission::Documents, id)
    }

    pub fn revoke_portal_item(&self, p: Permission, id: &str) -> Result<()> {
        let (app, selection) = portal_scope(&self.portal_id, p)?;
        if !self.requested.contains(&p) {
            return Err("portal permission not requested".into());
        }
        let _lock = self.document_lock(p)?;
        if p == Permission::DocumentsWrite {
            self.write_marker("documents-write-choosing", false)?;
        }
        documents::revoke_one_for_build(&app, id, selection)
    }

    fn set_marker(&self, p: Permission, grant: bool) -> Result<()> {
        if grant && !self.requested.contains(&p) {
            return Err("permission not requested".into());
        }
        self.record_choice(p.name(), grant)
    }

    fn record_choice(&self, key: &str, grant: bool) -> Result<()> {
        if !self.required.iter().any(|name| name == key) {
            // Only explicit non-portal optional requests use choices. Portal
            // writers retain their separate document lock ordering.
            if prompt::optional_request_key(key) {
                let _lock = self.choices_lock()?;
                let cancel = prompt::cancel_optional_request(&self.base, key);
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

    // Never open and close the digest-directory inode to lock choices: even
    // an unrelated close by this process would drop its POSIX snapshot lease.
    fn choices_lock(&self) -> Result<fs::File> {
        let file = self.private_lock_file("permission-choices.lock")?;
        file.lock()?;
        self.validate_lock("permission-choices.lock", &file)?;
        Ok(file)
    }

    fn private_lock_file(&self, name: &str) -> Result<fs::File> {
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
    fn store_required(&self, key: &str, grant: bool, choices: &fs::File) -> Result<()> {
        if self.serial_devices.contains(key) && grant {
            return Err("typed serial requires explicit signed path selection".into());
        }
        let decided = format!("decided-{key}");
        let retry = format!("retry-{key}");
        if grant {
            // A new explicit choice supersedes eligibility to ask again. Do
            // not grant if the decision files are malformed.
            required_decision(&self.base, key)?;
            if device_grants::named(key)
                && matches!(self.device_mode(key)?, DeviceGrantMode::SelectedPaths(_))
            {
                return Err("explicit all-matching grant required to widen device access".into());
            }
            self.bump_required_revision(key, choices)?;
            self.write_marker(&retry, false)?;
            let existing = self.marker(key)?;
            self.write_marker(key, true)?;
            if let Err(error) = self.write_marker(&decided, true) {
                // An fsync failure has an uncertain persistent outcome. Do
                // not pretend to undo an acknowledged explicit user choice.
                // Preserve earlier behavior on a normal, definite failure.
                if !existing && !error.is::<MarkerDurabilityUnknown>() {
                    self.write_marker(key, false)?;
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
                let tombstone = self.write_marker(&decided, true);
                if tombstone
                    .as_ref()
                    .is_err_and(|e| !e.is::<MarkerDurabilityUnknown>())
                {
                    return tombstone;
                }
                // If the tombstone is visible but its fsync was uncertain,
                // still withdraw the effective grant. Do not report a durable denial.
                let cleanup = self.write_marker(&retry, false);
                let grant = self.write_marker(key, false);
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
    portal_id: String,
    base: Option<PathBuf>,
    requested: Vec<Permission>,
    devices: BTreeMap<String, std::result::Result<device_grants::Observation, String>>,
    required: Vec<String>,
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
        let base = Policy::existing_profile(digest)?;
        let capture = |base: Option<&Path>| {
            manifest
                .devices()
                .map(|(name, selector, _)| {
                    let key = format!("device={name}");
                    let observed = if selector.is_serial() {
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
        Ok(Self {
            app_id: manifest.id.clone(),
            digest: *digest,
            portal_id: document_portal_id(digest),
            base,
            requested: manifest.builtins().collect(),
            required: required_keys(manifest),
            devices,
        })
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
        let (app, _) = portal_scope(&self.portal_id, p)?;
        documents::writable_basename(&app, id)
    }

    pub fn portal_item_ids(&self, p: Permission) -> Result<Vec<String>> {
        let (app, _) = portal_scope(&self.portal_id, p)?;
        if !self.requested.contains(&p) {
            return Err("portal permission not requested".into());
        }
        documents::list_for_build(&app)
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

    fn device_observation(&self, key: &str) -> Result<&device_grants::Observation> {
        self.devices
            .get(key)
            .ok_or("device not requested")?
            .as_ref()
            .map_err(|e| e.clone().into())
    }

    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        Ok(self.device_observation(key)?.mode.clone())
    }

    /// Read effective access and (only for required scopes) consent state from
    /// the same grant observation. Reading a missing profile never creates it.
    pub fn scope_status(&self, name: &str) -> Result<(bool, Option<RequiredDecision>)> {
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
            let decision = match &self.base {
                Some(base) => required_decision(base, key)?,
                None => RequiredDecision::Pending,
            };
            return Ok((decision.granted(), Some(decision)));
        }
        if !self.requested.iter().any(|p| p.name() == name) {
            return Err("permission not requested".into());
        }
        Ok((self.marker(name)?, None))
    }

    fn marker(&self, name: &str) -> Result<bool> {
        match &self.base {
            Some(base) => checked_marker(base, name),
            None => Ok(false),
        }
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

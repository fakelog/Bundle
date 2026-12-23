//! Per-content grants and separate publisher pins for validated application IDs.
use bundle_core::{Manifest, Permission, Result};
use std::{
    collections::BTreeMap,
    env, fs,
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

mod withdraw;
mod withdraw_local;
pub use withdraw::{WithdrawalReport, revoke_all_permissions};

mod audit;
pub use audit::{
    AuditError, PersistentAuditRow, PersistentAuditSnapshot, persistent_permission_snapshot,
};
mod batch;
pub use batch::{BatchOutcome, ReviewedState, ReviewedStates, batch_scope_allowed};

mod device_grants;
pub use device_grants::{DeviceGrantMode, valid_device_path};

mod bus;
pub use bus::consent_address_available;
/// Canonical home directory of an OS account, independent of the process environment.
mod account;
mod documents;
pub use documents::read::{validate_exact_read_path, validate_existing_document_id};
mod folder_source;
#[doc(hidden)]
pub mod protected_paths;
pub use account::{account_home, account_home_path, managed_data_home};
pub mod instances;
mod notify;
mod prompt;
pub use prompt::{
    BatchFailure, LaunchAccess, OnceConsent, ReadDocumentBatch, ReadDocumentPath, ReadFolderPath,
    SelectedDocument, SelectedFolder, validate_optional_scope,
};

pub struct Policy {
    digest: [u8; 32],
    app_id: String,
    base: PathBuf,
    requested: Vec<Permission>,
    devices: Vec<String>,
    required: Vec<String>,
    portal_id: String,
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

    pub fn open(digest: &[u8; 32], manifest: &Manifest) -> Result<Self> {
        Ok(Self::from_profile(
            Self::profile_dir(digest)?,
            digest,
            manifest,
        ))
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
            portal_id: document_portal_id(digest),
        }
    }

    pub fn directory(&self, name: Directory) -> Result<PathBuf> {
        let path = self.base.join(match name {
            Directory::Data => "data",
            Directory::Cache => "cache",
            Directory::Config => "config",
        });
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
                    "awaiting consent; open the package file from a graphical session with desktop notifications, or grant access explicitly"
                }
            };
            return Err(format!("required permission not granted: {key} ({detail})").into());
        }
        Ok(())
    }

    pub fn lock_required_for_launch(&self) -> Result<Option<fs::File>> {
        if self.required.is_empty() && self.devices.is_empty() {
            return Ok(None);
        }
        let lock = self.choices_lock()?;
        self.check_required()?;
        Ok(Some(lock))
    }

    // Only the embedded launcher opts into manifest defaults. Serialize with
    // explicit changes so a concurrent revoke always wins over a default.
    pub fn grant_required_defaults(&self) -> Result<()> {
        if self.required.is_empty() {
            return Ok(());
        }
        let _lock = self.choices_lock()?;
        for key in &self.required {
            if device_grants::named(key) {
                // Validate the complete mode even for a decided scope; old
                // defaults must never manufacture a broad grant from a path list.
                let observation = device_grants::observe(Some(&self.base), key)?;
                if !observation.decided {
                    self.store_required(key, true)?;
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
                self.store_required(key, true)?;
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
        let _choices = self.choices_lock()?;
        match required_decision(&self.base, key)? {
            RequiredDecision::Granted => Err("permission already granted; revoke it first".into()),
            RequiredDecision::Pending => Ok(()),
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
                self.write_marker(&format!("retry-{key}"), true)
            }
        }
    }

    fn marker(&self, name: &str) -> Result<bool> {
        marker(&self.base, name)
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
        let (app, _) = portal_scope(&self.portal_id, p)?;
        documents::writable_view(&app).map(Some)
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
            let state_root = self.base.parent().ok_or("missing profile root")?.to_owned();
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
        self.portal("mount", p)?;
        let runtime = env::var_os("XDG_RUNTIME_DIR").ok_or("missing XDG_RUNTIME_DIR")?;
        let (id, _) = portal_scope(&self.portal_id, p)?;
        Ok(Some(PathBuf::from(runtime).join("doc/by-app").join(id)))
    }

    pub fn set(&self, p: Permission, grant: bool) -> Result<()> {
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
        let _lock = self.choices_lock()?;
        self.store_required(key, grant)
    }

    // Never open and close the digest-directory inode to lock choices: even
    // an unrelated close by this process would drop its POSIX snapshot lease.
    fn choices_lock(&self) -> Result<fs::File> {
        let file = self.private_lock_file("permission-choices.lock")?;
        file.lock()?;
        Ok(file)
    }

    fn private_lock_file(&self, name: &str) -> Result<fs::File> {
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

    // Format remains readable by earlier runtimes: grant exists => granted;
    // decided without grant => revoked; neither => no decision. During first
    // grant, grant-only is already effective and can be completed on retry.
    // During revoke, persist the tombstone before removing the effective
    // grant. A process interruption therefore leaves a valid old/new choice.
    fn store_required(&self, key: &str, grant: bool) -> Result<()> {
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
            self.write_marker(&retry, false)?;
            let existing = self.marker(key)?;
            self.write_marker(key, true)?;
            if let Err(error) = self.write_marker(&decided, true) {
                // Preserve any old grant. Reject a failed first decision
                // without leaving a newly granted right after a normal error.
                if !existing {
                    self.write_marker(key, false)?;
                }
                return Err(error);
            }
            Ok(())
        } else {
            self.write_marker(&decided, true)?;
            // Even if retry cleanup fails, still withdraw the effective grant.
            let cleanup = self.write_marker(&retry, false);
            self.write_marker(key, false)?;
            cleanup
        }
    }

    fn write_marker(&self, name: &str, grant: bool) -> Result<()> {
        let marker = self.base.join(name);
        if grant {
            if !self.marker(name)? {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(marker)?;
            }
        } else if let Err(e) = fs::remove_file(marker)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e.into());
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
                .map(|(name, _, _)| {
                    let key = format!("device={name}");
                    let state = device_grants::observe(base, &key).map_err(|e| e.to_string());
                    (key, state)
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
mod decision_tests {
    use super::*;
    use std::{io, os::fd::AsRawFd, process::Command};

    fn policy(base: &Path) -> Policy {
        Policy {
            digest: [0; 32],
            app_id: "org.example.Test".into(),
            base: base.to_path_buf(),
            requested: vec![Permission::Network, Permission::Audio],
            devices: vec!["device=reader".into()],
            required: vec!["network".into(), "device=reader".into()],
            portal_id: String::new(),
        }
    }

    #[test]
    fn interrupted_first_grant_is_recoverable_without_reviving_revocations() {
        let temp = tempfile::tempdir().unwrap();
        let p = policy(temp.path());
        // Grant-only is both an older explicit choice and the intermediate
        // point reached by an interrupted new first grant.
        fs::File::create(temp.path().join("network")).unwrap();
        p.grant_required_defaults().unwrap();
        p.grant_required_defaults().unwrap();
        p.check_required().unwrap();
        assert!(p.marker("decided-network").unwrap());
        assert!(p.allows_device("device=reader").unwrap());
        assert!(!p.allows(Permission::Audio).unwrap());

        // Both a new explicit revoke and an older client's unlink must stick.
        p.change("device=reader", false).unwrap();
        fs::remove_file(temp.path().join("network")).unwrap();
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
        let key = temp.path().join("network");
        fs::create_dir(&key).unwrap();
        assert!(p.grant_required_defaults().is_err());
        assert!(!p.marker("decided-network").unwrap());
        fs::remove_dir(&key).unwrap();

        // Fail the second write, not the first. An explicit call failure
        // does not grant a new right or delete an existing one.
        let decided = temp.path().join("decided-network");
        fs::create_dir(&decided).unwrap();
        assert!(p.change("network", true).is_err());
        assert!(!p.marker("network").unwrap());
        fs::File::create(&key).unwrap();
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
        let fd = fs::File::open(temp.path()).unwrap();
        let mut lease = flock(libc::F_RDLCK);
        // SAFETY: fd and flock outlive this fcntl call.
        let status = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETLK, &mut lease) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        let p = policy(temp.path());
        p.grant_required_defaults().unwrap();
        p.change("network", false).unwrap();
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "decision_tests::choices_do_not_release_directory_lease",
            ])
            .env(PROBE, temp.path())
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

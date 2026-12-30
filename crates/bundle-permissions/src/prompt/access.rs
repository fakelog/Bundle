use super::{
    OnceConsent, Policy, PublisherStamp, ReadDocumentBatch, ReadDocumentPath, SelectedCopies,
    SelectedCopy, SelectedDocument, SelectedFolder, SelectedWritable,
};
use super::{
    launch_authority::{ChoicesGuard, LaunchPublisher, Profile},
    launch_decisions::Decisions,
    launch_portals::{PortalDecisions, SelectionKind},
};
use crate::{DeviceGrantMode, Directory, documents::read};
use bundle_core::{Manifest, Permission, Result};
use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Effective rights during resource staging and one spawn only. Management
/// APIs deliberately accept Policy/PermissionView, never this type.
pub struct LaunchAccess<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    once: Option<OnceConsent<'p>>,
    // None is an explicitly verified unsigned package, never "skip trust".
    publisher: Option<[u8; 32]>,
    trust: LaunchPublisher,
    profile_authority: Arc<Profile>,
    _choices: Option<ChoicesGuard>,
    decisions: Decisions,
    portals: PortalDecisions,
    selected: Option<StagedSelection<'p>>,
}

struct StagedSelection<'p> {
    receipt: Receipt<'p>,
    view: File,
    virtual_files: Vec<File>,
}

// The file and folder recipients are disjoint. ExistingRead carries only
// observed read authority, not the picker export/rollback capability.
enum Receipt<'p> {
    Documents(ReadDocumentBatch<'p>),
    // Historical --bundle-choose-file carries one exact confirmed document
    // and mandatory live view, but never appends its path to application argv.
    ChosenDocument(ReadDocumentBatch<'p>),
    Existing(ExistingRead<'p>),
    Folder(SelectedFolder<'p>),
    Writable(SelectedWritable<'p>),
    Copy(SelectedCopy<'p>),
    Copies(SelectedCopies<'p>),
}

struct ExistingRead<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    publisher: [u8; 32],
    observed: read::Existing,
    info: ReadDocumentPath,
}

impl<'p> Receipt<'p> {
    fn kind(&self) -> SelectionKind {
        match self {
            Self::Documents(_) => SelectionKind::ReadBatch,
            Self::ChosenDocument(_) => SelectionKind::ChosenRead,
            Self::Existing(_) => SelectionKind::ExistingRead,
            Self::Folder(f) if f.is_workspace() => SelectionKind::Workspace,
            Self::Folder(_) => SelectionKind::Folder,
            Self::Writable(_) => SelectionKind::Edit,
            Self::Copy(_) => SelectionKind::Copy,
            Self::Copies(_) => SelectionKind::Copies,
        }
    }

    fn scope(&self) -> Permission {
        match self {
            Self::Documents(_)
            | Self::ChosenDocument(_)
            | Self::Existing(_)
            | Self::Copy(_)
            | Self::Copies(_) => Permission::Documents,
            Self::Folder(f) if f.is_workspace() => Permission::DocumentFoldersWrite,
            Self::Folder(_) => Permission::DocumentFolders,
            Self::Writable(_) => Permission::DocumentsWrite,
        }
    }

    fn authority(
        &self,
    ) -> (
        &'p Policy,
        &'p Manifest,
        Option<&[u8; 32]>,
        Option<&PublisherStamp>,
    ) {
        match self {
            Self::Documents(s) | Self::ChosenDocument(s) => {
                (s.policy, s.manifest, s.publisher.as_ref(), Some(&s.stamp))
            }
            Self::Existing(s) => (s.policy, s.manifest, Some(&s.publisher), None),
            Self::Folder(s) => (s.policy, s.manifest, s.publisher.as_ref(), Some(&s.stamp)),
            Self::Writable(s) => (s.policy, s.manifest, Some(&s.publisher), Some(&s.stamp)),
            Self::Copy(s) => (s.policy, s.manifest, Some(&s.publisher), Some(&s.stamp)),
            Self::Copies(s) => (s.policy, s.manifest, Some(&s.publisher), Some(&s.stamp)),
        }
    }

    fn documents(&self) -> Option<&[ReadDocumentPath]> {
        match self {
            Self::Documents(s) | Self::ChosenDocument(s) => Some(s.documents()),
            Self::Existing(s) => Some(std::slice::from_ref(&s.info)),
            Self::Folder(_) | Self::Writable(_) | Self::Copy(_) | Self::Copies(_) => None,
        }
    }

    fn verified_view(&self) -> Result<(File, Vec<File>)> {
        match self {
            Self::Documents(documents) | Self::ChosenDocument(documents) => {
                documents.check_receipts()?;
                let (view, files) = read::launch_views(&documents.exports, &|| {
                    documents.check_receipts()?;
                    documents.policy.validate_document_root()
                })?;
                if files.len() != documents.documents().len() {
                    return Err("incomplete staged document set".into());
                }
                Ok((view, files))
            }
            Self::Existing(existing) => {
                if existing.observed.recipient_id()
                    != existing
                        .policy
                        .document_binding
                        .for_permission(Permission::Documents)?
                        .id()
                {
                    return Err("existing document recipient changed".into());
                }
                let (view, file) = existing
                    .observed
                    .launch_view(&|| existing.policy.validate_document_root())?;
                Ok((view, vec![file]))
            }
            Self::Folder(folder) => {
                folder.check_receipt()?;
                let (view, selected) = folder.export.launch_view(&|| {
                    folder.check_receipt()?;
                    folder.policy.validate_document_root()
                })?;
                Ok((view, vec![selected]))
            }
            Self::Writable(writable) => {
                writable.check_receipt()?;
                let (id_dir, file) = writable.export.launch_view(&|| {
                    writable.check_receipt()?;
                    writable.policy.validate_document_root()
                })?;
                Ok((id_dir, vec![file]))
            }
            Self::Copy(copy) => {
                // One exact memfd, not a portal view or a host directory.
                Ok((copy.verified_file()?, Vec::new()))
            }
            Self::Copies(copies) => {
                // Reuse the storage tuple only: first exact staged memfd
                // and ordered tail. Neither element denotes a portal view.
                copies.verified_files()
            }
        }
    }
}

impl Policy {
    pub fn launch_access<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
    ) -> Result<LaunchAccess<'p>> {
        self.launch_access_with_document(manifest, digest, publisher, once, None)
    }

    pub fn launch_access_with_document<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
        selected: Option<SelectedDocument<'p>>,
    ) -> Result<LaunchAccess<'p>> {
        self.launch_access_with_documents(
            manifest,
            digest,
            publisher,
            once,
            selected.map(Into::into),
        )
    }

    pub fn launch_access_with_documents<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
        selected: Option<ReadDocumentBatch<'p>>,
    ) -> Result<LaunchAccess<'p>> {
        self.launch_access_selected(
            manifest,
            digest,
            publisher,
            once,
            selected.map(Receipt::Documents),
        )
    }

    /// Only the verified embedded profile-v2 legacy chooser may carry an
    /// explicit receipt without transmitting its virtual path as argv.
    #[doc(hidden)]
    pub fn launch_access_with_chosen_document_no_args<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        selected: SelectedDocument<'p>,
    ) -> Result<LaunchAccess<'p>> {
        if !self.document_runtime
            || !self.document_binding.is_profile_v2()
            || !manifest.document_recipient_profile_v2()
        {
            return Err("expected verified profile-v2 runtime chooser receipt".into());
        }
        let selected: ReadDocumentBatch<'p> = selected.into();
        if selected.documents().len() != 1 {
            return Err("legacy chooser requires one confirmed document".into());
        }
        self.launch_access_selected(
            manifest,
            digest,
            publisher,
            None,
            Some(Receipt::ChosenDocument(selected)),
        )
    }

    pub fn launch_access_with_folder<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
        selected: SelectedFolder<'p>,
    ) -> Result<LaunchAccess<'p>> {
        self.launch_access_selected(
            manifest,
            digest,
            publisher,
            once,
            Some(Receipt::Folder(selected)),
        )
    }

    /// Launch from the opaque, exact, explicitly selected writable export.
    /// The original picker locks have already been released. Reacquire
    /// choices -> try documents-write, check the same marker and trust,
    /// then stage only the authenticated portal ID directory and file.
    pub fn launch_access_with_selected_writable<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        once: Option<OnceConsent<'p>>,
        selected: SelectedWritable<'p>,
    ) -> Result<LaunchAccess<'p>> {
        self.launch_access_selected(
            manifest,
            digest,
            Some(publisher),
            once,
            Some(Receipt::Writable(selected)),
        )
    }

    /// Launch from one explicitly selected sealed copy, without granting
    /// the ordinary Documents Portal view. Normal required consent and
    /// canonical system overlays remain distinct; no optional one-shot
    /// action may be combined with this specific user selection.
    pub fn launch_access_with_selected_copy<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        once: Option<OnceConsent<'p>>,
        selected: SelectedCopy<'p>,
    ) -> Result<LaunchAccess<'p>> {
        if once.as_ref().is_some_and(|t| t.optional.is_some()) {
            return Err("document copy is an exclusive explicit action".into());
        }
        self.launch_access_selected(
            manifest,
            digest,
            Some(publisher),
            once,
            Some(Receipt::Copy(selected)),
        )
    }

    /// Launch the complete ordered sealed-copy batch. Never mix an optional
    /// consent action with this separate user selection, and never fall back
    /// to an ordinary saved Documents view.
    pub fn launch_access_with_selected_copies<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        once: Option<OnceConsent<'p>>,
        selected: SelectedCopies<'p>,
    ) -> Result<LaunchAccess<'p>> {
        if once.as_ref().is_some_and(|t| t.optional.is_some()) {
            return Err("document copies are an exclusive explicit action".into());
        }
        self.launch_access_selected(
            manifest,
            digest,
            Some(publisher),
            once,
            Some(Receipt::Copies(selected)),
        )
    }

    /// Reopen exactly one existing read grant. No prompt, permission mutation,
    /// source-path access or picker. Keep choices and the exact document lock
    /// from the first observation through the final trusted spawn.
    pub fn launch_access_with_existing_document<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        id: &str,
    ) -> Result<LaunchAccess<'p>> {
        self.launch_access_with_existing_document_and_consent(manifest, digest, publisher, id, None)
    }

    /// Reopen may carry a canonical administrator overlay, never a user
    /// one-shot or an optional consent. All other required grants are saved.
    pub fn launch_access_with_existing_document_and_consent<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        id: &str,
        consent: Option<OnceConsent<'p>>,
    ) -> Result<LaunchAccess<'p>> {
        // SAFETY: credential lookups have no preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        let scope = Permission::Documents;
        if uid == 0
            || uid != euid
            || self.app_id != manifest.id
            || &self.digest != digest
            || !self.requested.contains(&scope)
            || !manifest.builtins().any(|p| p == scope)
            || manifest.required(scope)
        {
            return Err(
                "existing document requires a verified, signed non-root build declaring read documents"
                    .into(),
            );
        }
        read::validate_existing_document_id(id)?;
        self.validate_launch_token(manifest, digest, Some(publisher), consent.as_ref())?;
        if let Some(token) = &consent
            && (token.system.is_none() || !token.scopes.is_empty() || token.optional.is_some())
        {
            return Err(
                "existing document open accepts only saved grants or canonical system approval"
                    .into(),
            );
        }
        // ExistingRead has no separate chooser token. This same anchored
        // publisher witness and choices guard precede the first portal read
        // and remain the authority through the actual outer child spawn.
        let mut access = self.prepare_launch(
            manifest,
            Some(publisher),
            consent,
            SelectionKind::ExistingRead,
        )?;
        access.portals.validate(self)?;
        let recipient = self
            .document_binding
            .for_scope(crate::DocumentScope::Read)?;
        let observed = read::open_existing(
            recipient.id(),
            id,
            self.document_source_lease()?,
            &|| self.validate_document_root(),
            self.bus_context()?,
        )?;
        self.validate_document_root()?;
        let info = ReadDocumentPath::new(
            &self.app_id,
            digest,
            observed.id(),
            observed.relative_path(),
            true,
        )?;
        let (view, file) = observed.pins()?;
        let receipt = Receipt::Existing(ExistingRead {
            policy: self,
            manifest,
            publisher: *publisher,
            observed,
            info,
        });
        access.selected = Some(StagedSelection {
            receipt,
            view,
            virtual_files: vec![file],
        });
        access.with_trust(None, || {
            access.check_required()?;
            access.check_optional()?;
            access.validate_portal_local()
        })?;
        Ok(access)
    }

    fn validate_launch_token(
        &self,
        manifest: &Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<&OnceConsent<'_>>,
    ) -> Result<()> {
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        self.validate_native_manifest_contract(manifest)?;
        if let Some(t) = once
            && (!std::ptr::eq(self, t.policy)
                || !std::ptr::eq(manifest, t.manifest)
                || &t.digest != digest
                || t.publisher.as_ref() != publisher)
        {
            return Err("one-time consent does not match the verified launch".into());
        }
        if self.system.is_some() != once.is_some_and(|t| t.system.is_some()) {
            return Err("system launch approval proof missing or unexpected".into());
        }
        Ok(())
    }

    fn prepare_launch<'p>(
        &'p self,
        manifest: &'p Manifest,
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
        selection: SelectionKind,
    ) -> Result<LaunchAccess<'p>> {
        self.revalidate_system_profile()?;
        self.revalidate_document_root()?;
        let profile_authority = Arc::new(Profile::read(self)?);
        let needs_choices =
            selection != SelectionKind::None || once.is_some() || self.needs_launch_choices();
        let choices = if needs_choices {
            Some(ChoicesGuard::acquire_for_consent(
                self,
                Arc::clone(&profile_authority),
                once.as_ref(),
            )?)
        } else {
            None
        };
        // Trust capture takes only a short nonblocking publisher lock. No
        // global guard while observing variable-length named device records.
        let trust = LaunchPublisher::capture(self, Arc::clone(&profile_authority), publisher)?;
        let decisions = Decisions::capture(self, manifest, once.as_ref())?;
        let portals = PortalDecisions::capture(
            self,
            manifest,
            Arc::clone(&profile_authority),
            choices.as_ref(),
            selection,
        )?;
        let access = LaunchAccess {
            policy: self,
            manifest,
            publisher: publisher.copied(),
            once,
            trust,
            profile_authority,
            decisions,
            portals,
            _choices: choices,
            selected: None,
        };
        // The intended selected receipt may not be assembled yet. Internal
        // metadata proof only; never expose this temporary access to staging.
        access.with_trust(None, || {
            access.check_required()?;
            access.check_optional()?;
            access.portals.validate(self)
        })?;
        Ok(access)
    }

    fn launch_access_selected<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
        selected: Option<Receipt<'p>>,
    ) -> Result<LaunchAccess<'p>> {
        self.validate_launch_token(manifest, digest, publisher, once.as_ref())?;
        if let Some(s) = &selected {
            let (policy, declared, key, _) = s.authority();
            if !std::ptr::eq(self, policy) || !std::ptr::eq(manifest, declared) || key != publisher
            {
                return Err("selected portal entry does not match the verified launch".into());
            }
        }
        let selection = selected.as_ref().map_or(SelectionKind::None, Receipt::kind);
        let mut access = self.prepare_launch(manifest, publisher, once, selection)?;
        if let Some(receipt) = selected {
            let scope = receipt.scope();
            access
                .portals
                .check_selection(Some((receipt.kind(), scope)))?;
            // This exact row already owns the recipient lock; never reacquire
            // it through an independent file description or nested flock.
            let lock = access.portals.recipient(scope)?;
            access.with_trust(receipt.authority().3, || {
                let choices = access
                    ._choices
                    .as_ref()
                    .ok_or("missing selected choices guard")?
                    .file();
                match &receipt {
                    Receipt::Writable(w) => {
                        w.check_launch_local(choices, lock.file())?;
                        w.check_receipt()?;
                    }
                    Receipt::Copy(c) => {
                        c.check_launch_local(choices, lock.file())?;
                        c.check_receipt()?;
                    }
                    Receipt::Copies(c) => {
                        c.check_launch_local(choices, lock.file())?;
                        c.check_receipts()?;
                    }
                    Receipt::Documents(d) | Receipt::ChosenDocument(d) => {
                        d.check_receipts()?;
                        access.check_selection_marker(scope)?;
                    }
                    Receipt::Folder(f) => {
                        f.check_receipt()?;
                        access.check_selection_marker(scope)?;
                    }
                    _ => access.check_selection_marker(scope)?,
                }
                access.check_required()?;
                access.check_optional()?;
                access.portals.validate(self)
            })?;
            // Full external portal/FUSE revalidation is never under publisher.
            let (view, files) = receipt.verified_view()?;
            access.selected = Some(StagedSelection {
                receipt,
                view,
                virtual_files: files,
            });
        }
        // Return only a complete, exact receipt (or exactly no selection).
        access.with_trust(
            access
                .selected
                .as_ref()
                .and_then(|s| s.receipt.authority().3),
            || {
                access.check_required()?;
                access.check_optional()?;
                access.validate_portal_local()
            },
        )?;
        Ok(access)
    }
}

impl<'p> LaunchAccess<'p> {
    /// Staging only for a separately verified ordinary managed launch.
    /// The runtime owns the admission proof; this constructor additionally
    /// checks the exact signed profile and rejects any selected launch lane.
    #[doc(hidden)]
    pub fn prepare_live_file_chooser(&self) -> Result<super::live_file_chooser::Broker<'p>> {
        if self.selected.is_some() || !self.manifest.private_portal_enabled() {
            return Err("expected an ordinary opt-in live FileChooser launch".into());
        }
        self.validate_portal_local()?;
        self.with_trust(None, || Ok(()))?;
        let settings = self
            .decisions
            .saved_portal_grant(self.policy, Permission::DesktopSettings)?;
        super::live_file_chooser::Broker::prepare(
            self.policy,
            self.manifest,
            self.publisher
                .ok_or("live FileChooser requires a signed build")?,
            settings,
            self.decisions
                .saved_portal_grant(self.policy, Permission::OpenUriHttps)?,
            self.decisions
                .saved_portal_grant(self.policy, Permission::PortalNotifications)?,
        )
    }

    #[doc(hidden)]
    pub fn bus_exclusion(&self) -> Result<Option<crate::session_bus::LeaseExclusion>> {
        self.policy.bus_exclusion()
    }

    fn with_trust<T>(
        &self,
        receipt: Option<&PublisherStamp>,
        action: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let prior: Vec<_> = self.once.iter().map(|t| &t.stamp).chain(receipt).collect();
        self.trust
            .with_current(self.policy, self.publisher.as_ref(), &prior, action)
    }
    fn check_required(&self) -> Result<()> {
        self.profile_authority.validate(self.policy)?;
        if let Some(choices) = &self._choices {
            choices.validate(self.policy)?;
        }
        self.decisions
            .validate_quick(self.policy, self.once.as_ref())
    }

    fn check_optional(&self) -> Result<()> {
        if let Some(optional) = self.once.as_ref().and_then(|t| t.optional.as_ref()) {
            optional.validate(
                self.policy
                    .profile
                    .as_deref()
                    .ok_or("missing held launch profile")?,
            )?;
            // Strict mode observes the selected marker through the held
            // profile FD, including a cancellation rendezvous if it exists.
            if self.policy.system.is_some()
                && (!self.policy.checked_local_marker(&format!(
                    "optional-request-{}",
                    optional.scope().name()
                ))? || self.policy.checked_local_marker(optional.scope().name())?
                    == optional.is_once())
            {
                return Err("optional permission state changed".into());
            }
        }
        Ok(())
    }

    /// An explicit user-selected optional scope must be available during this
    /// launch's resource staging. It does not change the package declaration.
    pub fn explicit_optional_scope(&self) -> Option<Permission> {
        self.once.as_ref()?.optional.as_ref().map(|c| c.scope())
    }

    fn check_selection_marker(&self, scope: Permission) -> Result<()> {
        super::launch_authority::check_selection_marker(self.policy, scope, false)
    }

    fn check_receipt_marker(&self, selection: &StagedSelection<'_>) -> Result<()> {
        let receipt = &selection.receipt;
        let lock = self.portals.recipient(receipt.scope())?;
        lock.validate(self.policy)?;
        if let Receipt::Writable(writable) = receipt {
            writable.check_receipt()?;
            let choices = self
                ._choices
                .as_ref()
                .ok_or("missing selected writable choices guard")?;
            writable.check_launch_local(choices, lock.file())
        } else if let Receipt::Copy(copy) = receipt {
            let choices = self
                ._choices
                .as_ref()
                .ok_or("missing selected copy choices guard")?;
            copy.check_launch_local(choices, lock.file())?;
            if !selection.virtual_files.is_empty() {
                return Err("document copy cannot carry a portal view".into());
            }
            // Only local metadata and the sealed inode, including the final
            // check under the publisher guard. No source/portal revalidation.
            copy.check_staged(&selection.view)
        } else if let Receipt::Copies(copies) = receipt {
            let choices = self
                ._choices
                .as_ref()
                .ok_or("missing selected copies choices guard")?;
            copies.check_launch_local(choices, lock.file())?;
            // Under the final short publisher guard as well as before it,
            // require the entire ordered set of exact sealed clones.
            copies.check_staged(&selection.view, &selection.virtual_files)
        } else if matches!(receipt, Receipt::Existing(_)) {
            super::launch_authority::check_selection_marker(
                self.policy,
                Permission::Documents,
                true,
            )
        } else {
            if let Receipt::Documents(d) | Receipt::ChosenDocument(d) = receipt {
                d.check_receipts()?;
            } else if let Receipt::Folder(f) = receipt {
                f.check_receipt()?;
            }
            self.check_selection_marker(receipt.scope())
        }
    }

    /// Mandatory local proof, kept outside any optional external-resource
    /// fallback. No portal calls, FUSE filesystem exchange or data reads.
    /// The actual selected discriminant and scope must match captured intent.
    pub fn validate_portal_local(&self) -> Result<()> {
        self.profile_authority.validate(self.policy)?;
        if let Some(choices) = &self._choices {
            choices.validate(self.policy)?;
        } else if self.portals.requires_choices() {
            return Err("missing portal choices guard".into());
        }
        self.portals.validate(self.policy)?;
        self.portals.check_selection(
            self.selected
                .as_ref()
                .map(|s| (s.receipt.kind(), s.receipt.scope())),
        )?;
        if let Some(selection) = &self.selected {
            self.check_receipt_marker(selection)?;
        }
        Ok(())
    }

    /// Only the validated recipient view and its sandbox path leave the
    /// permissions crate; neither the host name nor source descriptor does.
    pub fn selected_document(&self) -> Option<(&File, &Path)> {
        let selected = self.selected.as_ref()?;
        let [info] = selected.receipt.documents()? else {
            return None;
        };
        Some((&selected.view, Path::new(&info.sandbox_path)))
    }

    pub fn selected_document_view(&self) -> Option<&File> {
        self.selected
            .as_ref()
            .and_then(|s| s.receipt.documents().map(|_| &s.view))
    }

    /// True only for the internal profile-v2 legacy one-file chooser mode.
    #[doc(hidden)]
    pub fn selected_document_without_args(&self) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|selected| matches!(&selected.receipt, Receipt::ChosenDocument(_)))
    }

    pub fn selected_document_paths(&self) -> impl Iterator<Item = &str> {
        self.selected
            .iter()
            .filter_map(|s| s.receipt.documents())
            .flat_map(|d| d.iter().map(|info| info.sandbox_path.as_str()))
    }

    /// The descriptor denotes the authenticated by-app folder view, not the
    /// original host directory. The path is in the sandbox's own namespace.
    pub fn selected_folder(&self) -> Option<(&File, &Path)> {
        let s = self.selected.as_ref()?;
        match &s.receipt {
            Receipt::Folder(folder) if !folder.is_workspace() => {
                Some((&s.view, Path::new(&folder.info().sandbox_path)))
            }
            Receipt::Folder(_) => None,
            Receipt::Documents(_)
            | Receipt::ChosenDocument(_)
            | Receipt::Existing(_)
            | Receipt::Writable(_)
            | Receipt::Copy(_)
            | Receipt::Copies(_) => None,
        }
    }

    /// Only the selected FUSE directory itself; a by-app view, host parent
    /// or original source descriptor is never a writable workspace handle.
    pub fn selected_workspace(&self) -> Option<(&File, &Path)> {
        let staged = self.selected.as_ref()?;
        let Receipt::Folder(folder) = &staged.receipt else {
            return None;
        };
        if !folder.is_workspace() {
            return None;
        }
        let [directory] = staged.virtual_files.as_slice() else {
            return None;
        };
        Some((directory, Path::new(&folder.info().sandbox_path)))
    }

    /// Exact selected virtual ID directory, opaque document ID, and sandbox
    /// filename. A selected edit must not expose the recipient's broad
    /// writable directory or any source/host descriptor.
    pub fn selected_writable(&self) -> Option<(&File, &str, &Path)> {
        let selection = self.selected.as_ref()?;
        match &selection.receipt {
            Receipt::Writable(writable) => Some((
                &selection.view,
                writable.export.id(),
                writable.sandbox_path(),
            )),
            _ => None,
        }
    }

    /// Exact anonymous sealed copy and one virtual sandbox path, never an
    /// ordinary Documents Portal or source descriptor.
    pub fn selected_copy(&self) -> Option<(&File, &Path)> {
        let selection = self.selected.as_ref()?;
        match &selection.receipt {
            Receipt::Copy(copy) => Some((&selection.view, copy.sandbox_path())),
            _ => None,
        }
    }

    /// Ordered exact anonymous sealed copies and numbered virtual paths.
    /// Only the batch receipt implements this accessor. It never returns
    /// a portal view or a partial subset of the staged files.
    pub fn selected_copies(&self) -> Option<Vec<(&File, &Path)>> {
        let selection = self.selected.as_ref()?;
        match &selection.receipt {
            Receipt::Copies(copies) => {
                let paths = copies.sandbox_paths();
                // Construction and revalidation already require exact
                // lengths. In an internally inconsistent state, retain
                // the explicit batch discriminant with an invalid empty
                // vector (rejected by sandbox), never fall back to None.
                if !(1..=16).contains(&paths.len())
                    || selection.virtual_files.len().checked_add(1) != Some(paths.len())
                {
                    return Some(Vec::new());
                }
                Some(
                    std::iter::once(&selection.view)
                        .chain(&selection.virtual_files)
                        .zip(paths)
                        .map(|(file, path)| (file, path.as_path()))
                        .collect(),
                )
            }
            _ => None,
        }
    }

    pub fn manifest(&self) -> &Manifest {
        self.manifest
    }

    fn signed_for(&self, scope: Permission) -> bool {
        self.publisher.is_some() && self.manifest.builtins().any(|p| p == scope)
    }
    pub fn x11_has_signed_publisher(&self) -> bool {
        self.signed_for(Permission::X11)
    }
    pub fn cups_has_signed_publisher(&self) -> bool {
        self.signed_for(Permission::Cups)
    }
    pub fn pcsc_has_signed_publisher(&self) -> bool {
        self.signed_for(Permission::Pcsc)
    }
    pub fn serial_has_signed_publisher(&self) -> bool {
        self.publisher.is_some()
            && self
                .manifest
                .devices()
                .any(|(_, selector, _)| selector.is_serial())
    }
    pub fn allows(&self, p: Permission) -> Result<bool> {
        match p {
            Permission::Documents
            | Permission::DocumentFolders
            | Permission::DocumentFoldersWrite
            | Permission::DocumentsWrite => Ok(self.portals.allows(p)),
            _ => Ok(self.decisions.builtin(p)),
        }
    }
    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        self.decisions.device(key)
    }

    /// Provision exact private storage only for an actual consent-checked
    /// launch. Profile-v2 always pins its existing fixed directories; XDG
    /// aliases remain an independent opt-in. Legacy unset keeps its path.
    pub fn private_home(&self) -> Result<Option<crate::PrivateHome<'p>>> {
        let xdg_aliases = match self.manifest.home_layout.as_ref() {
            None => false,
            Some(bundle_core::HomeLayout::XdgV1) => true,
        };
        let native_local = self.policy.profile_contract.requires_native_local();
        if !native_local && !xdg_aliases {
            return Ok(None);
        }
        self.manifest.validate()?;
        if native_local {
            self.policy.validate_document_root()?;
        } else {
            crate::private_home::preflight(self.policy)?;
        }
        self.check_required()?;
        crate::PrivateHome::prepare(self.policy, xdg_aliases).map(Some)
    }

    pub fn directory(&self, which: Directory) -> Result<PathBuf> {
        self.policy.directory(which)
    }
    /// Local storage requirements come from the captured Policy contract,
    /// independently of the Documents Portal recipient scheme.
    #[doc(hidden)]
    pub fn requires_native_local_profile(&self) -> bool {
        self.policy.profile_contract.requires_native_local()
    }

    // These return only the external backend outcome for a frozen
    // Aggregate mode. Local witness changes abort via validate_portal_local,
    // never through the sandbox's optional-resource failure handling.
    #[doc(hidden)]
    pub fn document_recipient_profile_v2(&self) -> bool {
        self.policy.document_binding.is_profile_v2()
    }

    #[doc(hidden)]
    pub fn pinned_read_portal_view(&self, scope: Permission) -> Result<Option<File>> {
        if !matches!(scope, Permission::Documents | Permission::DocumentFolders)
            || !self.document_recipient_profile_v2()
        {
            return Err("expected profile-v2 read-only document scope".into());
        }
        if !self.portals.aggregate(scope) {
            return Ok(None);
        }
        self.policy.pinned_document_view_enabled(scope).map(Some)
    }

    pub fn documents(&self) -> Result<Option<PathBuf>> {
        if !self.portals.aggregate(Permission::Documents) {
            return Ok(None);
        }
        self.policy
            .portal_view_enabled(Permission::Documents)
            .map(Some)
    }
    pub fn folder_view(&self) -> Result<Option<PathBuf>> {
        if !self.portals.aggregate(Permission::DocumentFolders) {
            return Ok(None);
        }
        self.policy
            .portal_view_enabled(Permission::DocumentFolders)
            .map(Some)
    }
    pub fn writable_document_view(&self) -> Result<Option<File>> {
        if !self.portals.aggregate(Permission::DocumentsWrite) {
            return Ok(None);
        }
        self.policy.writable_view_enabled().map(Some)
    }

    /// Keep choices, recipient and prompt guards through spawn, never through supervision.
    pub fn start<T>(self, spawn: impl FnOnce() -> Result<T>) -> Result<T> {
        self.start_with_publisher(None, spawn)
    }

    /// A root-admitted launch still needs the ordinary local publisher pin.
    /// Apply the same short, nonblocking final lock even when this launch
    /// carries neither one-shot consent nor a selected document.
    pub fn start_with_publisher<T>(
        self,
        required_signer: Option<&[u8; 32]>,
        spawn: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.start_checked(required_signer, || Ok(()), spawn)
    }

    /// Allow full admission observations only outside the publisher guard,
    /// after selected-portal revalidation and before its short final lock.
    pub fn start_checked<T>(
        self,
        required_signer: Option<&[u8; 32]>,
        before_publisher: impl FnOnce() -> Result<()>,
        spawn: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.validate_portal_local()?;
        if let Some(selection) = &self.selected {
            // Resource staging can take time. Confirm every original source,
            // selected grant and virtual file again, not just the first receipt.
            // Never hold the publisher lock across a portal/FUSE exchange.
            selection.revalidate()?;
        }
        if required_signer.is_some_and(|required| Some(required) != self.publisher.as_ref()) {
            return Err("verified package does not match required publisher".into());
        }
        before_publisher()?;
        self.check_required()?;
        self.check_optional()?;
        self.decisions.full(self.policy, self.once.as_ref())?;
        self.validate_portal_local()?;
        self.with_trust(
            self.selected.as_ref().and_then(|s| s.receipt.authority().3),
            || {
                self.policy.validate_system_metadata()?;
                self.check_required()?;
                self.check_optional()?;
                self.validate_portal_local()?;
                if let Some(optional) = self.once.as_ref().and_then(|t| t.optional.as_ref()) {
                    optional.consume(
                        self.policy
                            .profile
                            .as_deref()
                            .ok_or("missing held launch profile")?,
                    )?;
                }
                // This synchronous closure ends at outer bwrap Command::spawn,
                // before readiness, supervision, or application execution.
                spawn()
            },
        )
    }
}

impl StagedSelection<'_> {
    fn revalidate(&self) -> Result<()> {
        if let Receipt::Copy(copy) = &self.receipt {
            // The source has already been closed. Revalidate only the exact
            // sealed snapshot and the staged clone; never poll a portal or
            // attempt to recover the original file from a virtual name.
            return copy.check_staged(&self.view);
        }
        if let Receipt::Copies(copies) = &self.receipt {
            // All source pins have been closed; the complete response-order
            // vector and no other descriptor participate in this check.
            return copies.check_staged(&self.view, &self.virtual_files);
        }
        if let Receipt::Writable(writable) = &self.receipt {
            // The staged ID directory and virtual file are direct clones of
            // the Export's exact original pins. The backend revalidates both
            // with the original source, mount and portal epoch. Do not append
            // a potentially blocking FUSE check after that final observation.
            writable.check_receipt()?;
            return writable.export.revalidate(&|| {
                writable.check_receipt()?;
                writable.policy.validate_document_root()
            });
        }
        if let Receipt::Existing(existing) = &self.receipt {
            // The staged view/file are direct clones of the receipt's pinned
            // originals. Existing::launch_view compares both dev/ino and
            // mount identities and finishes with a new grant observation.
            // Do not insert another potentially blocking FUSE check after it.
            existing
                .observed
                .launch_view(&|| existing.policy.validate_document_root())?;
            return Ok(());
        }
        let (view, files) = self.receipt.verified_view()?;
        // Compare the original mount passed to bubblewrap, not just names in
        // a freshly resolved by-app view after a portal restart or remount.
        let (policy, _, _, _) = self.receipt.authority();
        let strict = policy.document_binding.is_profile_v2();
        let lease = policy.document_source_lease()?;
        let original_view = crate::protected_paths::duplicate_guarded(&self.view, lease)?;
        let originals = self
            .virtual_files
            .iter()
            .map(|file| crate::protected_paths::duplicate_guarded(file, lease))
            .collect::<Result<Vec<_>>>()?;
        crate::bus::run(
            std::time::Duration::from_secs(12),
            crate::documents::filesystem(move || {
                let same = |a: &File, b: &File| -> Result<bool> {
                    if strict
                        && crate::system_profile::Identity::read(a)?
                            != crate::system_profile::Identity::read(b)?
                    {
                        return Ok(false);
                    }
                    let a = a.metadata()?;
                    let b = b.metadata()?;
                    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
                };
                if files.len() != originals.len() || !same(&original_view, &view)? {
                    return Err("staged document view changed".into());
                }
                for (original, current) in originals.iter().zip(&files) {
                    if !same(original, current)? {
                        return Err("staged document changed".into());
                    }
                }
                Ok(())
            }),
        )
        .map_err(|_| {
            "staged read-only portal selection no longer confirmed; reopen the package".into()
        })
    }
}

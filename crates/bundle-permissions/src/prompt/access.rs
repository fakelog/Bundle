use super::{
    OnceConsent, Policy, PublisherStamp, ReadDocumentBatch, ReadDocumentPath, SelectedDocument,
    SelectedCopies, SelectedCopy, SelectedFolder, SelectedWritable, writable_selected,
};
use crate::{
    DeviceGrantMode, Directory, device_grants, documents::read,
};
use bundle_core::{Manifest, Permission, Result};
use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Effective rights during resource staging and one spawn only. Management
/// APIs deliberately accept Policy/PermissionView, never this type.
pub struct LaunchAccess<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    once: Option<OnceConsent<'p>>,
    _choices: Option<File>,
    // Observed under the choices guard. Staging and spawn must agree,
    // even when either scope is optional or a one-shot grant.
    x11_network: Option<X11Choices>,
    cups_choice: Option<CupsChoice>,
    pcsc_choice: Option<PcscChoice>,
    serial_choice: Option<SerialChoice>,
    proxy_choices: Option<ProxyChoices>,
    selected: Option<StagedSelection<'p>>,
}

struct X11Choices {
    x11: bool,
    network: bool,
    // X11 credential transport requires a signed build with an exact
    // local publisher recheck, even when all choices are saved.
    publisher: Option<[u8; 32]>,
}

struct CupsChoice {
    granted: bool,
    // Exact signed publisher of the verified build. The scheduler socket
    // and synthetic account cannot be exposed after a trust change.
    publisher: Option<[u8; 32]>,
}

struct PcscChoice {
    granted: bool,
    // The exact verified signing key must still be locally trusted at spawn.
    publisher: Option<[u8; 32]>,
}

struct SerialChoice {
    key: String,
    // None is invalid/unknown storage; Some(None-mode) is a confirmed absence.
    mode: Option<DeviceGrantMode>,
    network: bool,
    x11: bool,
    publisher: Option<[u8; 32]>,
}

struct ProxyChoices {
    notifications: bool,
    settings: bool,
}

struct StagedSelection<'p> {
    receipt: Receipt<'p>,
    view: File,
    virtual_files: Vec<File>,
    _documents: File,
}

// The file and folder recipients are disjoint. ExistingRead carries only
// observed read authority, not the picker export/rollback capability.
enum Receipt<'p> {
    Documents(ReadDocumentBatch<'p>),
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
    stamp: PublisherStamp,
    observed: read::Existing,
    info: ReadDocumentPath,
}

impl<'p> Receipt<'p> {
    fn scope(&self) -> Permission {
        match self {
            Self::Documents(_) | Self::Existing(_) | Self::Copy(_) | Self::Copies(_) => Permission::Documents,
            Self::Folder(_) => Permission::DocumentFolders,
            Self::Writable(_) => Permission::DocumentsWrite,
        }
    }

    fn authority(&self) -> (&'p Policy, &'p Manifest, Option<&[u8; 32]>, &PublisherStamp) {
        match self {
            Self::Documents(s) => (s.policy, s.manifest, s.publisher.as_ref(), &s.stamp),
            Self::Existing(s) => (s.policy, s.manifest, Some(&s.publisher), &s.stamp),
            Self::Folder(s) => (s.policy, s.manifest, s.publisher.as_ref(), &s.stamp),
            Self::Writable(s) => (s.policy, s.manifest, Some(&s.publisher), &s.stamp),
            Self::Copy(s) => (s.policy, s.manifest, Some(&s.publisher), &s.stamp),
            Self::Copies(s) => (s.policy, s.manifest, Some(&s.publisher), &s.stamp),
        }
    }

    fn documents(&self) -> Option<&[ReadDocumentPath]> {
        match self {
            Self::Documents(s) => Some(s.documents()),
            Self::Existing(s) => Some(std::slice::from_ref(&s.info)),
            Self::Folder(_) | Self::Writable(_) | Self::Copy(_) | Self::Copies(_) => None,
        }
    }

    fn verified_view(&self) -> Result<(File, Vec<File>)> {
        match self {
            Self::Documents(documents) => {
                documents.check_receipts()?;
                let (view, files) = read::launch_views(&documents.exports)?;
                if files.len() != documents.documents().len() {
                    return Err("incomplete staged document set".into());
                }
                Ok((view, files))
            }
            Self::Existing(existing) => {
                let (view, file) = existing.observed.launch_view()?;
                Ok((view, vec![file]))
            }
            Self::Folder(folder) => {
                folder.check_receipt()?;
                let (view, selected) = folder.export.launch_view()?;
                Ok((view, vec![selected]))
            }
            Self::Writable(writable) => {
                writable.check_receipt()?;
                let (id_dir, file) = writable.export.launch_view()?;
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
            return Err("existing document open accepts only saved grants or canonical system approval".into());
        }
        self.revalidate_system_profile()?;
        let choices = self.choices_lock()?;
        self.check_launch_required(manifest, consent.as_ref())?;
        let documents = self.document_lock(scope)?;
        if !crate::withdraw_local::marker_present(&self.base, scope.name())?
            || !self.checked_local_marker(scope.name())?
        {
            return Err("existing document access is disabled for this build".into());
        }
        // Reverse lock order only with a nonblocking publisher check. Never
        // retain the global policy lock across the portal or FUSE calls.
        let stamp = self.with_launch_publisher(Some(publisher), true, || {
            PublisherStamp::read(self, Some(publisher))
        })?;
        let observed = read::open_existing(&self.portal_id, id)?;
        let info = ReadDocumentPath::new(
            &self.app_id,
            digest,
            observed.id(),
            observed.relative_path(),
            true,
        )?;
        let (view, file) = observed.pins()?;
        self.with_launch_publisher(Some(publisher), true, || {
            stamp.validate(self, Some(publisher))?;
            self.check_launch_required(manifest, consent.as_ref())?;
            if !crate::withdraw_local::marker_present(&self.base, scope.name())?
                || !self.checked_local_marker(scope.name())?
            {
                return Err("existing document access was disabled".into());
            }
            Ok(())
        })?;
        let receipt = Receipt::Existing(ExistingRead {
            policy: self,
            manifest,
            publisher: *publisher,
            stamp,
            observed,
            info,
        });
        LaunchAccess {
            policy: self,
            manifest,
            once: consent,
            _choices: Some(choices),
            x11_network: None,
            cups_choice: None,
            pcsc_choice: None,
            serial_choice: None,
            proxy_choices: None,
            selected: Some(StagedSelection {
                receipt,
                view,
                virtual_files: vec![file],
                _documents: documents,
            }),
        }
        .capture_desktop_choices(Some(publisher))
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

    fn check_launch_required(&self, manifest: &Manifest, once: Option<&OnceConsent<'_>>) -> Result<()> {
        if let Some(t) = once {
            self.validate_lock("permission-prompt.lock", &t._prompt)?;
            if self.next_request_with_system(manifest, &t.scopes, t.system.as_ref())?.is_some() {
                return Err("required permission still awaiting consent".into());
            }
            Ok(())
        } else if self.system.is_some() {
            Err("missing canonical system approval".into())
        } else {
            self.check_required()
        }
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
        self.revalidate_system_profile()?;
        if let Some(s) = &selected {
            let (policy, declared, key, _) = s.authority();
            if !std::ptr::eq(self, policy) || !std::ptr::eq(manifest, declared) || key != publisher
            {
                return Err("selected portal entry does not match the verified launch".into());
            }
        }
        if once.is_none() && selected.is_none() {
            return LaunchAccess {
                policy: self,
                manifest,
                once: None,
                _choices: self.lock_required_for_launch()?,
                x11_network: None,
                cups_choice: None,
                pcsc_choice: None,
                serial_choice: None,
                proxy_choices: None,
                selected: None,
            }
            .capture_desktop_choices(publisher);
        }
        let exact_write = matches!(selected.as_ref(), Some(Receipt::Writable(_)));
        let exact_copy = matches!(selected.as_ref(), Some(Receipt::Copy(_) | Receipt::Copies(_)));
        let choices = if exact_write || exact_copy {
            writable_selected::lock_choices(self)?
        } else {
            self.choices_lock()?
        };
        let mut access = LaunchAccess {
            policy: self,
            manifest,
            once,
            _choices: Some(choices),
            x11_network: None,
            cups_choice: None,
            pcsc_choice: None,
            serial_choice: None,
            proxy_choices: None,
            selected: None,
        };
        access.check_required()?;
        access.check_optional()?;
        if let Some(token) = &access.once
            && (token.optional.is_some() || token.system.is_some())
        {
            // Reject trust changes before staging even the first explicit
            // resource. Lock order is choices -> try publisher only.
            self.with_launch_publisher(publisher, true, || {
                token.stamp.validate(self, publisher)
            })?;
        }
        if let Some(receipt) = selected {
            // choices -> exact recipient lock (try). Never resurrect a revoked
            // optional marker and never wait behind an active host picker.
            let scope = receipt.scope();
            let lock = if exact_write {
                writable_selected::lock_documents(self)?
            } else if exact_copy {
                writable_selected::lock_copy_documents(self)?
            } else {
                self.document_lock(scope)?
            };
            if let Receipt::Writable(writable) = &receipt {
                // A revoke/regrant, replaced profile or publisher pin cannot
                // recreate yesterday's explicit selection authority. No
                // portal/FUSE exchange occurs inside this short guard.
                self.with_launch_publisher(publisher, true, || {
                    writable.stamp.validate(self, publisher)?;
                    let choices = access._choices.as_ref().ok_or("missing selected writable choices guard")?;
                    writable.check_local(choices, &lock)?;
                    writable.check_receipt()?;
                    access.check_required()?;
                    access.check_optional()
                })?;
            } else if let Receipt::Copy(copy) = &receipt {
                // Missing saved Documents is an allowed witness, not an
                // implicit grant. Check the exact state observed during
                // consent instead of enforcing a persistent marker.
                self.with_launch_publisher(publisher, true, || {
                    copy.stamp.validate(self, publisher)?;
                    let choices = access._choices.as_ref().ok_or("missing selected copy choices guard")?;
                    copy.check_local(choices, &lock)?;
                    copy.check_receipt()?;
                    access.check_required()?;
                    access.check_optional()
                })?;
            } else if let Receipt::Copies(copies) = &receipt {
                // Same witness and lock order as the single copy. Verify
                // all snapshots/virtual paths before staging any descriptor.
                self.with_launch_publisher(publisher, true, || {
                    copies.stamp.validate(self, publisher)?;
                    let choices = access._choices.as_ref().ok_or("missing selected copies choices guard")?;
                    copies.check_local(choices, &lock)?;
                    copies.check_receipts()?;
                    access.check_required()?;
                    access.check_optional()
                })?;
            } else {
                access.check_selection_marker(scope)?;
            }
            let (view, files) = receipt.verified_view()?;
            if let Receipt::Writable(writable) = &receipt {
                self.with_launch_publisher(publisher, true, || {
                    writable.stamp.validate(self, publisher)?;
                    let choices = access._choices.as_ref().ok_or("missing selected writable choices guard")?;
                    writable.check_local(choices, &lock)?;
                    access.check_required()?;
                    access.check_optional()
                })?;
            } else if let Receipt::Copy(copy) = &receipt {
                self.with_launch_publisher(publisher, true, || {
                    copy.stamp.validate(self, publisher)?;
                    let choices = access._choices.as_ref().ok_or("missing selected copy choices guard")?;
                    copy.check_local(choices, &lock)?;
                    copy.check_staged(&view)?;
                    access.check_required()?;
                    access.check_optional()
                })?;
            } else if let Receipt::Copies(copies) = &receipt {
                self.with_launch_publisher(publisher, true, || {
                    copies.stamp.validate(self, publisher)?;
                    let choices = access._choices.as_ref().ok_or("missing selected copies choices guard")?;
                    copies.check_local(choices, &lock)?;
                    copies.check_staged(&view, &files)?;
                    access.check_required()?;
                    access.check_optional()
                })?;
            }
            access.selected = Some(StagedSelection {
                receipt,
                view,
                virtual_files: files,
                _documents: lock,
            });
        }
        access.capture_desktop_choices(publisher)
    }
}

impl<'p> LaunchAccess<'p> {
    fn capture_desktop_choices(mut self, publisher: Option<&[u8; 32]>) -> Result<Self> {
        if self.manifest.builtins().any(|p| p == Permission::X11) {
            let choices = self._choices.as_ref().ok_or("missing X11 choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            self.x11_network = Some(X11Choices {
                x11: self.effective_allows(Permission::X11)?,
                network: self.effective_allows(Permission::Network)?,
                publisher: publisher.copied(),
            });
        }
        if self.manifest.builtins().any(|p| p == Permission::Cups) {
            let choices = self._choices.as_ref().ok_or("missing CUPS choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            self.cups_choice = Some(CupsChoice {
                granted: self.effective_allows(Permission::Cups)?,
                publisher: publisher.copied(),
            });
        }
        if self.manifest.builtins().any(|p| p == Permission::Pcsc) {
            let choices = self._choices.as_ref().ok_or("missing PC/SC choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            self.pcsc_choice = Some(PcscChoice {
                granted: self.effective_allows(Permission::Pcsc)?,
                publisher: publisher.copied(),
            });
        }
        if let Some((name, _, _)) = self.manifest.devices().find(|(_, selector, _)| selector.is_serial()) {
            let choices = self._choices.as_ref().ok_or("missing serial choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            let key = format!("device={name}");
            if !self.policy.serial_devices.contains(&key) {
                return Err("typed serial declaration does not match the verified profile".into());
            }
            self.serial_choice = Some(SerialChoice {
                mode: self.policy.device_mode(&key).ok(),
                key,
                network: self.effective_allows(Permission::Network)?,
                x11: self.effective_allows(Permission::X11)?,
                publisher: publisher.copied(),
            });
        }
        if self.manifest.builtins().any(|p| matches!(p,
            Permission::Notifications | Permission::DesktopSettings))
        {
            let choices = self._choices.as_ref().ok_or("missing session proxy choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            self.proxy_choices = Some(ProxyChoices {
                notifications: self.effective_allows(Permission::Notifications)?,
                settings: self.effective_allows(Permission::DesktopSettings)?,
            });
        }
        Ok(self)
    }

    fn check_desktop_choices(&self) -> Result<()> {
        if let Some(observed) = &self.x11_network {
            let choices = self._choices.as_ref().ok_or("missing X11 choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            if observed.x11 != self.effective_allows(Permission::X11)?
                || observed.network != self.effective_allows(Permission::Network)?
            {
                return Err("X11 or network decision changed during launch".into());
            }
        }
        if let Some(observed) = &self.cups_choice {
            let choices = self._choices.as_ref().ok_or("missing CUPS choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            if observed.granted != self.effective_allows(Permission::Cups)? {
                return Err("CUPS decision changed during launch".into());
            }
        }
        if let Some(observed) = &self.pcsc_choice {
            let choices = self._choices.as_ref().ok_or("missing PC/SC choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            if observed.granted != self.effective_allows(Permission::Pcsc)? {
                return Err("PC/SC decision changed during launch".into());
            }
        }
        if let Some(observed) = &self.serial_choice {
            let choices = self._choices.as_ref().ok_or("missing serial choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            if observed.mode != self.policy.device_mode(&observed.key).ok()
                || observed.network != self.effective_allows(Permission::Network)?
                || observed.x11 != self.effective_allows(Permission::X11)?
            {
                return Err("serial, network or X11 decision changed during launch".into());
            }
        }
        if let Some(observed) = &self.proxy_choices {
            let choices = self._choices.as_ref().ok_or("missing session proxy choices guard")?;
            self.policy.validate_lock("permission-choices.lock", choices)?;
            if observed.notifications != self.effective_allows(Permission::Notifications)?
                || observed.settings != self.effective_allows(Permission::DesktopSettings)?
            {
                return Err("filtered session proxy decisions changed during launch".into());
            }
        }
        Ok(())
    }

    fn check_required(&self) -> Result<()> {
        self.policy.check_launch_required(self.manifest, self.once.as_ref())
    }

    fn check_optional(&self) -> Result<()> {
        if let Some(optional) = self.once.as_ref().and_then(|t| t.optional.as_ref()) {
            optional.validate(&self.policy.base)?;
            // Strict mode observes the selected marker through the held
            // profile FD, including a cancellation rendezvous if it exists.
            if self.policy.system.is_some() {
                if !self.policy.checked_local_marker(&format!("optional-request-{}", optional.scope().name()))?
                    || self.policy.checked_local_marker(optional.scope().name())? == optional.is_once()
                {
                    return Err("optional permission state changed".into());
                }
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
        if !self.policy.checked_local_marker(scope.name())? {
            return Err("selected read access is disabled; reopen the package".into());
        }
        Ok(())
    }

    fn check_receipt_marker(&self, selection: &StagedSelection<'_>) -> Result<()> {
        let receipt = &selection.receipt;
        if let Receipt::Writable(writable) = receipt {
            writable.check_receipt()?;
            let choices = self._choices.as_ref().ok_or("missing selected writable choices guard")?;
            writable.check_local(choices, &selection._documents)
        } else if let Receipt::Copy(copy) = receipt {
            let choices = self._choices.as_ref().ok_or("missing selected copy choices guard")?;
            copy.check_local(choices, &selection._documents)?;
            if !selection.virtual_files.is_empty() {
                return Err("document copy cannot carry a portal view".into());
            }
            // Only local metadata and the sealed inode, including the final
            // check under the publisher guard. No source/portal revalidation.
            copy.check_staged(&selection.view)
        } else if let Receipt::Copies(copies) = receipt {
            let choices = self._choices.as_ref().ok_or("missing selected copies choices guard")?;
            copies.check_local(choices, &selection._documents)?;
            // Under the final short publisher guard as well as before it,
            // require the entire ordered set of exact sealed clones.
            copies.check_staged(&selection.view, &selection.virtual_files)
        } else if matches!(receipt, Receipt::Existing(_)) {
            if !crate::withdraw_local::marker_present(
                &self.policy.base,
                Permission::Documents.name(),
            )? || !self.policy.checked_local_marker(Permission::Documents.name())? {
                return Err("existing document access is disabled".into());
            }
            Ok(())
        } else {
            self.check_selection_marker(receipt.scope())
        }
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
            Receipt::Folder(folder) => Some((&s.view, Path::new(&folder.info().sandbox_path))),
            Receipt::Documents(_) | Receipt::Existing(_) | Receipt::Writable(_)
                | Receipt::Copy(_) | Receipt::Copies(_) => None,
        }
    }

    /// Exact selected virtual ID directory, opaque document ID, and sandbox
    /// filename. A selected edit must not expose the recipient's broad
    /// writable directory or any source/host descriptor.
    pub fn selected_writable(&self) -> Option<(&File, &str, &Path)> {
        let selection = self.selected.as_ref()?;
        match &selection.receipt {
            Receipt::Writable(writable) => Some((
                &selection.view, writable.export.id(), writable.sandbox_path(),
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
                Some(std::iter::once(&selection.view)
                    .chain(&selection.virtual_files)
                    .zip(paths)
                    .map(|(file, path)| (file, path.as_path()))
                    .collect())
            }
            _ => None,
        }
    }

    fn once_covers(&self, key: &str) -> bool {
        self.once
            .as_ref()
            .is_some_and(|t| t.scopes.contains_key(key))
    }

    pub fn manifest(&self) -> &Manifest {
        self.manifest
    }

    /// A verified signing key was supplied for this X11-declaring build.
    /// The final spawn still rechecks existing local publisher trust.
    pub fn x11_has_signed_publisher(&self) -> bool {
        self.x11_network.as_ref().is_some_and(|rights| rights.publisher.is_some())
    }

    /// The verified signing key for a CUPS-declaring build is present.
    /// The final spawn still checks the exact current local publisher pin.
    pub fn cups_has_signed_publisher(&self) -> bool {
        self.cups_choice.as_ref().is_some_and(|rights| rights.publisher.is_some())
    }

    /// The verified signing key for this PC/SC-declaring build is present.
    /// Existing local publisher trust is rechecked at actual spawn.
    pub fn pcsc_has_signed_publisher(&self) -> bool {
        self.pcsc_choice.as_ref().is_some_and(|rights| rights.publisher.is_some())
    }

    /// A signed verified build was supplied for this typed serial selector.
    /// The spawn transaction still checks current local publisher trust.
    pub fn serial_has_signed_publisher(&self) -> bool {
        self.serial_choice.as_ref().is_some_and(|choice| choice.publisher.is_some())
    }

    pub fn allows(&self, p: Permission) -> Result<bool> {
        if p == Permission::Pcsc
            && let Some(observed) = &self.pcsc_choice
        {
            return Ok(observed.granted);
        }
        if p == Permission::Cups
            && let Some(observed) = &self.cups_choice
        {
            return Ok(observed.granted);
        }
        if let Some(observed) = &self.x11_network {
            match p {
                Permission::X11 => return Ok(observed.x11),
                Permission::Network => return Ok(observed.network),
                _ => {}
            }
        }
        if let Some(observed) = &self.serial_choice {
            match p {
                Permission::Network => return Ok(observed.network),
                Permission::X11 => return Ok(observed.x11),
                _ => {}
            }
        }
        if let Some(observed) = &self.proxy_choices {
            match p {
                Permission::Notifications => return Ok(observed.notifications),
                Permission::DesktopSettings => return Ok(observed.settings),
                _ => {}
            }
        }
        self.effective_allows(p)
    }

    fn effective_allows(&self, p: Permission) -> Result<bool> {
        if self.once_covers(p.name())
            || self.once.as_ref().and_then(|t| t.system.as_ref())
                .is_some_and(|approval| approval.scopes.contains_key(p.name()))
            || self
                .once
                .as_ref()
                .and_then(|t| t.optional.as_ref())
                .is_some_and(|c| c.scope() == p && c.is_once())
        {
            Ok(true)
        } else {
            self.policy.allows(p)
        }
    }

    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        if self.policy.serial_devices.contains(key) {
            // No one-time broad mode or generic all-matching fallback,
            // including when the typed marker is invalid or missing.
            return self.serial_choice.as_ref()
                .filter(|choice| choice.key == key)
                .and_then(|choice| choice.mode.clone())
                .ok_or_else(|| "typed serial selection invalid or unobserved".into());
        }
        if device_grants::named(key) && self.once_covers(key) {
            Ok(DeviceGrantMode::AllMatching)
        } else {
            self.policy.device_mode(key)
        }
    }

    /// Provision the exact manifest opt-in layout only for an actual consent-checked
    /// launch. The legacy unset layout uses its unchanged directory path.
    pub fn private_home(&self) -> Result<Option<crate::PrivateHome<'p>>> {
        match self.manifest.home_layout.as_ref() {
            None => Ok(None),
            Some(bundle_core::HomeLayout::XdgV1) => {
                self.manifest.validate()?;
                crate::private_home::preflight(self.policy)?;
                self.check_required()?;
                crate::PrivateHome::prepare(self.policy).map(Some)
            }
        }
    }

    pub fn directory(&self, which: Directory) -> Result<PathBuf> {
        self.policy.directory(which)
    }
    pub fn documents(&self) -> Result<Option<PathBuf>> {
        // Even a previously enabled aggregate Documents marker must not
        // expose its saved h-recipient view during any explicit copy launch.
        if self.selected.as_ref().is_some_and(|s| matches!(&s.receipt, Receipt::Copy(_) | Receipt::Copies(_))) {
            return Ok(None);
        }
        self.policy.documents()
    }
    pub fn folder_view(&self) -> Result<Option<PathBuf>> {
        self.policy.folder_view()
    }
    pub fn writable_document_view(&self) -> Result<Option<File>> {
        // Never widen an exact selected edit to the other saved writable
        // exports, even though its durable aggregate marker is enabled.
        if self.selected_writable().is_some() {
            return Ok(None);
        }
        self.policy.writable_document_view()
    }

    /// Keep choices and prompt guards through spawn, never through supervision.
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
        if let Some(selection) = &self.selected {
            // Resource staging can take time. Confirm every original source,
            // selected grant and virtual file again, not just the first receipt.
            // Never hold the publisher lock across a portal/FUSE exchange.
            self.check_receipt_marker(selection)?;
            selection.revalidate()?;
        }
        let publisher = self
            .once
            .as_ref()
            .map(|t| t.publisher.as_ref())
            .or_else(|| self.selected.as_ref().map(|s| s.receipt.authority().2));
        if let Some(required) = required_signer
            && publisher.is_some_and(|key| key != Some(required))
        {
            return Err("launch authority does not match required publisher".into());
        }
        let publisher = publisher.or_else(|| required_signer.map(Some));
        let x11_publisher = self
            .x11_network
            .as_ref()
            .filter(|rights| rights.x11)
            .and_then(|rights| rights.publisher.as_ref())
            .map(Some);
        if let Some(key) = x11_publisher
            && publisher.is_some_and(|current| current != key)
        {
            return Err("X11 launch authority does not match required publisher".into());
        }
        // Do not leave a signed X11-effective saved-grant launch outside
        // the existing final trust guard. Unsigned X11 is not staged by
        // the launcher; other allowed unsigned launch behavior is unchanged.
        let publisher = publisher.or(x11_publisher);
        let cups_publisher = self
            .cups_choice
            .as_ref()
            .filter(|rights| rights.granted)
            .and_then(|rights| rights.publisher.as_ref())
            .map(Some);
        if let Some(key) = cups_publisher
            && publisher.is_some_and(|current| current != key)
        {
            return Err("CUPS launch authority does not match required publisher".into());
        }
        // Exactly the same short, nonblocking final local publisher guard
        // protects CUPS, including launches with only saved choices.
        let publisher = publisher.or(cups_publisher);
        let pcsc_publisher = self
            .pcsc_choice
            .as_ref()
            .filter(|rights| rights.granted)
            .and_then(|rights| rights.publisher.as_ref())
            .map(Some);
        if let Some(key) = pcsc_publisher
            && publisher.is_some_and(|current| current != key)
        {
            return Err("PC/SC launch authority does not match required publisher".into());
        }
        // No saved PC/SC launch bypasses the final exact publisher guard.
        let publisher = publisher.or(pcsc_publisher);
        let serial_publisher = self.serial_choice.as_ref()
            .filter(|choice| matches!(choice.mode.as_ref(), Some(DeviceGrantMode::SelectedPaths(_))))
            .and_then(|choice| choice.publisher.as_ref())
            .map(Some);
        if let Some(key) = serial_publisher
            && publisher.is_some_and(|current| current != key)
        {
            return Err("serial launch authority does not match required publisher".into());
        }
        // Typed serial, like X11/CUPS/PC/SC, requires the final exact signed local
        // trust guard even if only saved choices authorize this launch.
        let publisher = publisher.or(serial_publisher);
        before_publisher()?;
        if let Some(key) = publisher {
            // Reverse of management's normal order: one nonblocking lock for
            // both decisions, even when a one-shot grant and a file coexist.
            self.policy.with_launch_publisher(key, true, || {
                self.policy.validate_system_metadata()?;
                if self.policy.system.is_some() {
                    let choices = self._choices.as_ref().ok_or("missing system choices guard")?;
                    self.policy.validate_lock("permission-choices.lock", choices)?;
                    if let Some(s) = &self.selected {
                        let name = match s.receipt.scope() {
                            Permission::Documents => "documents.lock",
                            Permission::DocumentFolders => "document-folders.lock",
                            Permission::DocumentsWrite => "documents-write.lock",
                            _ => return Err("invalid system document scope".into()),
                        };
                        self.policy.validate_lock(name, &s._documents)?;
                    }
                }
                self.check_required()?;
                if let Some(t) = &self.once {
                    t.stamp.validate(self.policy, key)?;
                }
                self.check_optional()?;
                if let Some(s) = &self.selected {
                    s.receipt.authority().3.validate(self.policy, key)?;
                    self.check_receipt_marker(s)?;
                }
                self.check_desktop_choices()?;
                if let Some(optional) = self.once.as_ref().and_then(|t| t.optional.as_ref()) {
                    optional.consume(&self.policy.base)?;
                }
                spawn()
            })
        } else {
            self.check_desktop_choices()?;
            spawn()
        }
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
            return writable.export.revalidate();
        }
        if let Receipt::Existing(existing) = &self.receipt {
            // The staged view/file are direct clones of the receipt's pinned
            // originals. Existing::launch_view compares both dev/ino and
            // mount identities and finishes with a new grant observation.
            // Do not insert another potentially blocking FUSE check after it.
            existing.observed.launch_view()?;
            return Ok(());
        }
        let (view, files) = self.receipt.verified_view()?;
        // Compare the original mount passed to bubblewrap, not just names in
        // a freshly resolved by-app view after a portal restart or remount.
        let original_view = self.view.try_clone()?;
        let originals = self
            .virtual_files
            .iter()
            .map(File::try_clone)
            .collect::<std::io::Result<Vec<_>>>()?;
        crate::bus::run(
            std::time::Duration::from_secs(12),
            crate::documents::filesystem(move || {
                let same = |a: &File, b: &File| -> Result<bool> {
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

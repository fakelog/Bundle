//! Explicitly selected, persistent read access for one exact package.
//! The printable receipt is not a capability. Launch takes only the private,
//! non-cloneable selection carrying the verified source and publisher pins.
use super::PublisherStamp;
use crate::{DocumentScope, PermissionView, Policy, digest_key, documents::read};
use bundle_core::{Manifest, Permission, Result};
use std::{fmt, fs::File, path::Path};

#[derive(Clone, serde::Serialize)]
pub struct ReadDocumentPath {
    pub id: String,
    pub sha256: String,
    pub document_id: String,
    pub relative_path: String,
    pub sandbox_path: String,
    pub local_enabled: bool,
}

impl ReadDocumentPath {
    pub(super) fn new(
        app: &str,
        digest: &[u8; 32],
        id: &str,
        path: &Path,
        local_enabled: bool,
    ) -> Result<Self> {
        // Defense in depth at the serialization boundary. Never format an
        // arbitrary path (especially the portal's original host filename).
        let rel = path.to_str().ok_or("invalid document path")?;
        let (first, name) = rel.split_once('/').ok_or("invalid document path")?;
        if first != id
            || id.is_empty()
            || name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.chars().any(char::is_control)
        {
            return Err("invalid document path".into());
        }
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        Ok(Self {
            id: app.to_owned(),
            sha256: digest_key(digest),
            document_id: id.to_owned(),
            relative_path: rel.to_owned(),
            sandbox_path: format!("/run/user/{uid}/doc/{rel}"),
            local_enabled,
        })
    }
}

/// A printable failure contains no host paths or partial successful receipts.
/// A transport failure can leave a grant of unknown identity at the portal.
#[derive(Debug, serde::Serialize)]
pub struct BatchFailure {
    pub status: &'static str,
    pub requested_count: Option<usize>,
    pub rolled_back: Vec<String>,
    pub unconfirmed: Vec<String>,
    pub unknown_count: Option<usize>,
    pub local_enabled: Option<bool>,
    pub message: &'static str,
}

impl BatchFailure {
    pub fn new(
        status: &'static str,
        message: &'static str,
        requested_count: Option<usize>,
    ) -> Self {
        Self {
            status,
            message,
            requested_count,
            rolled_back: Vec::new(),
            unconfirmed: Vec::new(),
            unknown_count: Some(0),
            local_enabled: None,
        }
    }
}

impl fmt::Display for BatchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for BatchFailure {}

/// Ordered non-serializable proof for the entire host selection. A printed
/// receipt alone is never sufficient to construct this value or start a child.
pub struct ReadDocumentBatch<'p> {
    pub(super) policy: &'p Policy,
    pub(super) manifest: &'p Manifest,
    pub(super) publisher: Option<[u8; 32]>,
    pub(super) stamp: PublisherStamp,
    pub(super) exports: Vec<read::Export>,
    marker: Option<crate::document_markers::MarkerWitness>,
    info: Vec<ReadDocumentPath>,
}

impl ReadDocumentBatch<'_> {
    pub fn documents(&self) -> &[ReadDocumentPath] {
        &self.info
    }

    pub(super) fn check_receipts(&self) -> Result<()> {
        if self.policy.document_binding.is_profile_v2() {
            self.marker
                .as_ref()
                .ok_or("missing exact selected document marker")?
                .validate(self.policy)?;
        }
        if self.info.is_empty() || self.info.len() != self.exports.len() {
            return Err("incomplete document selection".into());
        }
        let sha = digest_key(&self.policy.digest);
        let recipient = self
            .policy
            .document_binding
            .for_scope(DocumentScope::Read)?;
        for (info, export) in self.info.iter().zip(&self.exports) {
            if info.id != self.policy.app_id
                || info.sha256 != sha
                || !info.local_enabled
                || export.recipient_id() != recipient.id()
                || info.document_id != export.id()
                || Path::new(&info.relative_path) != export.relative_path()
            {
                return Err("document receipt does not match the selected export".into());
            }
        }
        Ok(())
    }
}

pub struct SelectedDocument<'p>(ReadDocumentBatch<'p>);

impl SelectedDocument<'_> {
    pub fn info(&self) -> &ReadDocumentPath {
        // Constructible only by the confirmed one-file picker below.
        &self.0.info[0]
    }
}

impl<'p> From<SelectedDocument<'p>> for ReadDocumentBatch<'p> {
    fn from(single: SelectedDocument<'p>) -> Self {
        single.0
    }
}

pub(super) struct SelectionGuard {
    permission: Permission,
    _documents: File,
    marker: Option<crate::document_markers::MarkerWitness>,
    pub(super) first: bool,
    pub(super) stamp: PublisherStamp,
    pub(super) label: String,
}

impl SelectionGuard {
    pub(super) fn current(&self, policy: &Policy) -> Result<()> {
        policy.validate_document_root()?;
        if policy.document_binding.is_profile_v2() {
            let recipient = policy.document_binding.for_permission(self.permission)?;
            policy.validate_lock(recipient.lock(), &self._documents)?;
            let marker = self
                .marker
                .as_ref()
                .ok_or("missing document marker witness")?;
            if marker.enabled() == self.first {
                return Err("document marker witness changed".into());
            }
            marker.validate(policy)?;
        }
        Ok(())
    }

    pub(super) fn authorize(&self, policy: &Policy, publisher: Option<&[u8; 32]>) -> Result<File> {
        self.current(policy)?;
        let guard = policy.selection_publisher_guard(&self.stamp, publisher)?;
        self.current(policy)?;
        Ok(guard)
    }

    pub(super) fn authorize_reduction(
        &self,
        policy: &Policy,
        publisher: Option<&[u8; 32]>,
    ) -> Result<Option<File>> {
        if policy.document_binding.is_profile_v2() {
            return self.authorize(policy, publisher).map(Some);
        }
        Ok(None)
    }
}

impl Policy {
    pub(super) fn prepare_read_selection(
        &self,
        p: Permission,
        manifest: &Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<SelectionGuard> {
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        if self.documents_disabled_for(manifest) {
            return Err("document recipient unavailable".into());
        }
        if p == Permission::DocumentFoldersWrite
            && (!self.document_binding.is_profile_v2()
                || !self.document_runtime
                || publisher.is_none())
        {
            return Err("workspace requires a verified signed native runtime selection".into());
        }
        if !matches!(
            p,
            Permission::Documents | Permission::DocumentFolders | Permission::DocumentFoldersWrite
        ) || !self.requested.contains(&p)
            || !manifest.builtins().any(|s| s == p)
        {
            return Err(format!("{} was not requested", p.name()).into());
        }
        if p == Permission::DocumentFolders
            && (manifest.required(p) || self.required.iter().any(|key| key == p.name()))
        {
            return Err("document-folders must be an optional permission".into());
        }
        // Publisher -> nonblocking per-build scope lock. Drop publisher before
        // the dialog; retain the exact scope lock across selection and commit.
        if self.document_binding.is_profile_v2() {
            manifest.validate()?;
            if !manifest.document_recipient_profile_v2() || manifest.required(p) {
                return Err(
                    "profile-v2 requires the exact grouped optional document declaration".into(),
                );
            }
            self.revalidate_document_root()?;
        }
        let (documents, stamp) = if self.document_binding.is_profile_v2() {
            // First authenticate; release publisher custody before any lock
            // preparation/open, then recheck this same witness below.
            let stamp = self.with_captured_publisher(publisher, Ok)?;
            (self.document_lock(p)?, stamp)
        } else {
            self.with_captured_publisher(publisher, |stamp| Ok((self.document_lock(p)?, stamp)))?
        };
        let marker = if self.document_binding.is_profile_v2() {
            let recipient = self.document_binding.for_permission(p)?;
            self.validate_lock(recipient.lock(), &documents)?;
            Some(crate::document_markers::MarkerWitness::capture(
                self,
                recipient.marker(),
            )?)
        } else {
            None
        };
        let first = match &marker {
            Some(marker) => !marker.enabled(),
            None => !self.checked_local_marker(p.name())?,
        };
        let identity = match publisher {
            Some(_) => "Доверенный издатель",
            None => "Без подписи",
        };
        let guard = SelectionGuard {
            permission: p,
            _documents: documents,
            marker,
            first,
            stamp,
            label: format!(
                "{} · {identity} · SHA-256: {}",
                self.app_id,
                digest_key(digest)
            ),
        };
        if self.document_binding.is_profile_v2() {
            drop(guard.authorize(self, publisher)?);
        }
        Ok(guard)
    }

    pub(super) fn selection_publisher_guard(
        &self,
        stamp: &PublisherStamp,
        publisher: Option<&[u8; 32]>,
    ) -> Result<File> {
        stamp.guard(self, publisher, true)
    }

    pub(super) fn confirm_read_marker(
        &self,
        guard: &mut SelectionGuard,
        publisher: Option<&[u8; 32]>,
    ) -> Result<Option<crate::document_markers::MarkerWitness>> {
        let p = guard.permission;
        if self.document_binding.is_profile_v2() {
            let published = guard.stamp.with_current(self, publisher, true, || {
                guard.current(self)?;
                if guard.first {
                    return guard
                        .marker
                        .as_ref()
                        .ok_or("missing marker witness")?
                        .publish(self)
                        .map(Some);
                }
                Ok(None)
            })?;
            if let Some(marker) = published {
                // Exact write FD and stamp are retained across durability and
                // final confirmation. No pathname-based substitution.
                let confirmed = (|| -> Result<()> {
                    marker.sync_published(self)?;
                    guard.stamp.with_current(self, publisher, true, || {
                        self.validate_lock(
                            self.document_binding.for_permission(p)?.lock(),
                            &guard._documents,
                        )?;
                        marker.validate(self)
                    })
                })();
                confirmed.map_err(|_| crate::document_markers::MarkerPublicationUnconfirmed)?;
                return Ok(Some(marker));
            }
            return Ok(guard.marker.take());
        }
        guard.stamp.with_current(self, publisher, true, || {
            guard.stamp.validate(self, publisher)?;
            self.validate_lock(
                match p {
                    Permission::Documents | Permission::DocumentFolders => {
                        self.document_binding.for_permission(p)?.lock()
                    }
                    _ => return Err("invalid selected document scope".into()),
                },
                &guard._documents,
            )?;
            // Never recreate or remove a pre-existing marker to repair the selection.
            if self.checked_local_marker(p.name())? == guard.first {
                return Err("document permissions changed during selection".into());
            }
            // Under documents.lock, enabling this optional scope finishes with
            // a single create_new of its marker. Do not insert a fallible step
            // after publication, or delete a marker to repair a previous grant.
            if guard.first {
                self.set_marker(p, true)
            } else {
                Ok(())
            }
        })?;
        Ok(None)
    }

    pub(super) fn may_rollback_document(&self, error: &(dyn std::error::Error + 'static)) -> bool {
        !self.document_binding.is_profile_v2()
            || (!error.is::<crate::document_markers::MarkerPublicationUnconfirmed>()
                && self.revalidate_document_root().is_ok())
    }

    fn read_receipt(&self, export: &read::Export) -> Result<ReadDocumentPath> {
        ReadDocumentPath::new(
            &self.app_id,
            &self.digest,
            export.id(),
            export.relative_path(),
            true,
        )
    }

    pub fn choose_read_document<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<SelectedDocument<'p>> {
        let mut guard =
            self.prepare_read_selection(Permission::Documents, manifest, digest, publisher)?;
        let recipient = self.document_binding.for_scope(DocumentScope::Read)?;
        let ctx = self.bus_context()?;
        let source = read::select(
            &guard.label,
            ctx.lease_inode(),
            ctx,
            self.document_logical_root(),
            self.document_host_source(ctx)?,
        )?;
        drop(guard.authorize(self, publisher)?);
        let export = if self.document_binding.is_profile_v2() {
            // One-file chooser, but use the exact batch preimage/delta and
            // pinned view confirmation. Never fall back to the v1 single
            // export that lacks the complete recipient inventory comparison.
            let exports = read::commit_many(
                recipient.id(),
                guard.first,
                vec![source],
                || guard.authorize(self, publisher),
                || guard.current(self),
                || guard.authorize_reduction(self, publisher),
            )?;
            let [export]: [read::Export; 1] = exports
                .try_into()
                .map_err(|_| "one-file selection not confirmed; inspect saved grants")?;
            export
        } else {
            read::commit(
                recipient.id(),
                guard.first,
                source,
                || guard.authorize(self, publisher),
                || guard.current(self),
                || guard.authorize_reduction(self, publisher),
            )?
        };
        let mut commit = || -> Result<_> {
            let info = self.read_receipt(&export)?;
            let marker = self.confirm_read_marker(&mut guard, publisher)?;
            Ok((info, marker))
        };
        let (info, marker) = match commit() {
            Ok(info) => info,
            Err(e) => {
                if !self.may_rollback_document(e.as_ref())
                    || export
                        .rollback(
                            || guard.current(self),
                            || guard.authorize_reduction(self, publisher),
                        )
                        .is_err()
                {
                    return Err(format!(
                        "{e}; read grant cleanup not confirmed; inspect this build's document list before retrying"
                    ).into());
                }
                return Err(e);
            }
        };
        Ok(SelectedDocument(ReadDocumentBatch {
            policy: self,
            manifest,
            publisher: publisher.copied(),
            stamp: guard.stamp,
            exports: vec![export],
            marker,
            info: vec![info],
        }))
    }

    pub fn choose_read_documents<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> std::result::Result<ReadDocumentBatch<'p>, BatchFailure> {
        self.choose_read_batch(manifest, digest, publisher, None)
    }

    /// The argument itself confers no rights: one authenticated picker must
    /// confirm this exact, pinned file. Commit through the stricter verified
    /// batch path, with an expected count of exactly one.
    pub fn choose_read_document_path<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        path: &Path,
    ) -> std::result::Result<ReadDocumentBatch<'p>, BatchFailure> {
        self.choose_read_batch(manifest, digest, publisher, Some(path))
    }

    fn choose_read_batch<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        exact: Option<&Path>,
    ) -> std::result::Result<ReadDocumentBatch<'p>, BatchFailure> {
        if self.documents_disabled_for(manifest) {
            return Err(BatchFailure::new(
                "failed",
                "document recipient unavailable",
                None,
            ));
        }
        let marker = || self.checked_local_marker(Permission::Documents.name()).ok();
        let observe = |mut e: BatchFailure| {
            e.local_enabled = marker();
            e
        };
        let mut guard = self
            .prepare_read_selection(Permission::Documents, manifest, digest, publisher)
            .map_err(|_| {
                observe(BatchFailure::new(
                    "failed",
                    "package, publisher or documents permission not ready for selection",
                    None,
                ))
            })?;
        let recipient = self
            .document_binding
            .for_scope(DocumentScope::Read)
            .map_err(|_| {
                observe(BatchFailure::new(
                    "failed",
                    "package, publisher or documents permission not ready for selection",
                    None,
                ))
            })?;
        let leased = self.document_source_lease().map_err(|_| {
            observe(BatchFailure::new(
                "failed",
                "document profile authority unavailable; nothing exported",
                None,
            ))
        })?;
        let ctx = self.bus_context().map_err(|_| {
            observe(BatchFailure::new(
                "failed",
                "document session authority unavailable; nothing exported",
                None,
            ))
        })?;
        let host = self.document_host_source(ctx).map_err(|_| {
            observe(BatchFailure::new(
                "failed",
                "native host document authority unavailable; nothing exported",
                None,
            ))
        })?;
        let sources = match exact {
            Some(path) => read::select_exact(
                &guard.label,
                path,
                leased,
                ctx,
                self.document_logical_root(),
                host,
            )
            .map(|source| vec![source]),
            None => read::select_many(
                &guard.label,
                leased,
                ctx,
                self.document_logical_root(),
                host,
            ),
        }
        .map_err(observe)?;
        let n = Some(sources.len());
        drop(guard.authorize(self, publisher).map_err(|_| {
            observe(BatchFailure::new(
                "failed",
                "publisher policy changed or busy; nothing was exported",
                n,
            ))
        })?);
        let exports = read::commit_many(
            recipient.id(),
            guard.first,
            sources,
            || guard.authorize(self, publisher),
            || guard.current(self),
            || guard.authorize_reduction(self, publisher),
        )
        .map_err(observe)?;
        // There must be no failure point after a committed marker and before
        // returning all receipts. Assemble every printable path first.
        let mut commit = || -> Result<_> {
            if Some(exports.len()) != n || exports.is_empty() {
                return Err("incomplete document export".into());
            }
            let info = exports
                .iter()
                .map(|item| self.read_receipt(item))
                .collect::<Result<Vec<_>>>()?;
            let witness = self.confirm_read_marker(&mut guard, publisher)?;
            Ok((info, witness))
        };
        let (info, witness) = match commit() {
            Ok(info) => info,
            Err(error) => {
                let mut failure = if self.may_rollback_document(error.as_ref()) {
                    read::rollback_many(
                        &exports,
                        || guard.current(self),
                        || guard.authorize_reduction(self, publisher),
                    )
                } else {
                    let mut failure = BatchFailure::new(
                        "unconfirmed",
                        "document marker or recipient authority not confirmed; inspect saved rights without retrying",
                        Some(exports.len()),
                    );
                    failure.unconfirmed = exports.iter().map(|item| item.id().to_owned()).collect();
                    failure
                };
                failure.local_enabled = marker();
                if failure.local_enabled != Some(!guard.first) {
                    failure.status = "unconfirmed";
                    failure.message = "local document permission state not confirmed; inspect this build's grants before retrying";
                }
                return Err(failure);
            }
        };
        Ok(ReadDocumentBatch {
            policy: self,
            manifest,
            publisher: publisher.copied(),
            stamp: guard.stamp,
            exports,
            marker: witness,
            info,
        })
    }
}

impl PermissionView {
    /// Observe an existing exact-recipient read grant, even after untrust or
    /// when the local marker is off. Do not create a profile or enable access.
    pub fn read_document_path(&self, id: &str) -> Result<ReadDocumentPath> {
        let p = Permission::Documents;
        if !self.requested.contains(&p) {
            return Err("documents was not requested".into());
        }
        let recipient = self.document_binding.for_scope(DocumentScope::Read)?;
        if self.document_binding.is_profile_v2() {
            return self.document_scope_operation(p, |current| {
                let relative = read::path_guarded(recipient.id(), id, current)?;
                current()?;
                let enabled = self.held_document_marker(DocumentScope::Read)?;
                current()?;
                ReadDocumentPath::new(&self.app_id, &self.digest, id, &relative, enabled)
            });
        }
        let rel = read::path(recipient.id(), id)?;
        ReadDocumentPath::new(&self.app_id, &self.digest, id, &rel, self.allows(p)?)
    }
}

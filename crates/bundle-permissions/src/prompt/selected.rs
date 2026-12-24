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
    info: Vec<ReadDocumentPath>,
}

impl ReadDocumentBatch<'_> {
    pub fn documents(&self) -> &[ReadDocumentPath] {
        &self.info
    }

    pub(super) fn check_receipts(&self) -> Result<()> {
        if self.info.is_empty() || self.info.len() != self.exports.len() {
            return Err("incomplete document selection".into());
        }
        let sha = digest_key(&self.policy.digest);
        for (info, export) in self.info.iter().zip(&self.exports) {
            if info.id != self.policy.app_id
                || info.sha256 != sha
                || !info.local_enabled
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
    pub(super) first: bool,
    pub(super) stamp: PublisherStamp,
    pub(super) label: String,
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
        if !matches!(p, Permission::Documents | Permission::DocumentFolders)
            || !self.requested.contains(&p)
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
        let (documents, stamp) = self.with_launch_publisher(publisher, false, || {
            Ok((
                self.document_lock(p)?,
                PublisherStamp::read(self, publisher)?,
            ))
        })?;
        let first = !self.checked_local_marker(p.name())?;
        let identity = match publisher {
            Some(_) => "Доверенный издатель",
            None => "Без подписи",
        };
        Ok(SelectionGuard {
            permission: p,
            _documents: documents,
            first,
            stamp,
            label: format!(
                "{} · {identity} · SHA-256: {}",
                self.app_id,
                digest_key(digest)
            ),
        })
    }

    pub(super) fn selection_publisher_guard(
        &self,
        stamp: &PublisherStamp,
        publisher: Option<&[u8; 32]>,
    ) -> Result<File> {
        let guard = self.launch_publisher_guard(publisher, true)?;
        stamp.validate(self, publisher)?;
        Ok(guard)
    }

    pub(super) fn confirm_read_marker(
        &self,
        guard: &SelectionGuard,
        publisher: Option<&[u8; 32]>,
    ) -> Result<()> {
        let p = guard.permission;
        self.with_launch_publisher(publisher, true, || {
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
        })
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
        let guard =
            self.prepare_read_selection(Permission::Documents, manifest, digest, publisher)?;
        let source = read::select(&guard.label)?;
        drop(self.selection_publisher_guard(&guard.stamp, publisher)?);
        let recipient = self.document_binding.for_scope(DocumentScope::Read);
        let export = read::commit(recipient.id(), guard.first, source, || {
            self.selection_publisher_guard(&guard.stamp, publisher)
        })?;
        let commit = || -> Result<ReadDocumentPath> {
            let info = self.read_receipt(&export)?;
            self.confirm_read_marker(&guard, publisher)?;
            Ok(info)
        };
        let info = match commit() {
            Ok(info) => info,
            Err(e) => {
                if export.rollback().is_err() {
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
        let marker = || self.checked_local_marker(Permission::Documents.name()).ok();
        let observe = |mut e: BatchFailure| {
            e.local_enabled = marker();
            e
        };
        let guard = self
            .prepare_read_selection(Permission::Documents, manifest, digest, publisher)
            .map_err(|_| {
                observe(BatchFailure::new(
                    "failed",
                    "package, publisher or documents permission not ready for selection",
                    None,
                ))
            })?;
        let sources = match exact {
            Some(path) => read::select_exact(&guard.label, path).map(|source| vec![source]),
            None => read::select_many(&guard.label),
        }
        .map_err(observe)?;
        let n = Some(sources.len());
        drop(
            self.selection_publisher_guard(&guard.stamp, publisher)
                .map_err(|_| {
                    observe(BatchFailure::new(
                        "failed",
                        "publisher policy changed or busy; nothing was exported",
                        n,
                    ))
                })?,
        );
        let recipient = self.document_binding.for_scope(DocumentScope::Read);
        let exports = read::commit_many(recipient.id(), guard.first, sources, || {
            self.selection_publisher_guard(&guard.stamp, publisher)
        })
        .map_err(observe)?;
        // There must be no failure point after a committed marker and before
        // returning all receipts. Assemble every printable path first.
        let commit = || -> Result<Vec<ReadDocumentPath>> {
            if Some(exports.len()) != n || exports.is_empty() {
                return Err("incomplete document export".into());
            }
            let info = exports
                .iter()
                .map(|item| self.read_receipt(item))
                .collect::<Result<Vec<_>>>()?;
            self.confirm_read_marker(&guard, publisher)?;
            Ok(info)
        };
        let info = match commit() {
            Ok(info) => info,
            Err(_) => {
                let mut failure = read::rollback_many(&exports);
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
        let recipient = self.document_binding.for_scope(DocumentScope::Read);
        let rel = read::path(recipient.id(), id)?;
        ReadDocumentPath::new(&self.app_id, &self.digest, id, &rel, self.allows(p)?)
    }
}

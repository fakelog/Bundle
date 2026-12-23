//! Explicitly selected, persistent read access for one exact package.
//! The printable receipt is not a capability. Launch takes only the private,
//! non-cloneable selection carrying the verified source and publisher pins.
use super::PublisherStamp;
use crate::{
    PermissionView, Policy, checked_marker, digest_key, documents::read, try_with_publisher_policy,
    with_publisher_policy,
};
use bundle_core::{Manifest, Permission, Result};
use std::path::Path;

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
    fn new(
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

pub struct SelectedDocument<'p> {
    pub(super) policy: &'p Policy,
    pub(super) manifest: &'p Manifest,
    pub(super) publisher: Option<[u8; 32]>,
    pub(super) stamp: PublisherStamp,
    pub(super) export: read::Export,
    info: ReadDocumentPath,
}

impl SelectedDocument<'_> {
    pub fn info(&self) -> &ReadDocumentPath {
        &self.info
    }
}

impl Policy {
    pub fn choose_read_document<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<SelectedDocument<'p>> {
        let p = Permission::Documents;
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        if !self.requested.contains(&p) || !manifest.builtins().any(|s| s == p) {
            return Err("documents was not requested".into());
        }
        // Publisher -> nonblocking per-build documents lock. Drop publisher
        // before the dialog, retaining the actual pin fd and the documents
        // guard. Revocation on this build reports busy, never races AddFull.
        let (_documents, stamp) = with_publisher_policy(&self.app_id, publisher, || {
            Ok((
                self.document_lock(p)?,
                PublisherStamp::read(&self.app_id, publisher)?,
            ))
        })?;
        let first = !checked_marker(&self.base, p.name())?;
        let identity = match publisher {
            Some(_) => "Доверенный издатель",
            None => "Без подписи",
        };
        let label = format!(
            "{} · {identity} · SHA-256: {}",
            self.app_id,
            digest_key(digest)
        );
        let source = read::select(&label)?;
        // Check after the picker, again at the one bounded AddFull call,
        // and once on local commit. No global lock across FUSE or inventory.
        let validate = || stamp.validate(&self.app_id, publisher);
        try_with_publisher_policy(&self.app_id, publisher, validate)?;
        let export = read::commit(&self.portal_id, first, source, || {
            let guard = crate::try_publisher_guard(&self.app_id, publisher)?;
            validate()?;
            Ok(guard)
        })?;
        let commit = || -> Result<ReadDocumentPath> {
            let info = ReadDocumentPath::new(
                &self.app_id,
                digest,
                export.id(),
                export.relative_path(),
                true,
            )?;
            try_with_publisher_policy(&self.app_id, publisher, || {
                validate()?;
                // documents is optional and guarded by documents.lock.
                self.set_marker(p, true)
            })?;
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
        Ok(SelectedDocument {
            policy: self,
            manifest,
            publisher: publisher.copied(),
            stamp,
            export,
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
        let rel = read::path(&self.portal_id, id)?;
        ReadDocumentPath::new(&self.app_id, &self.digest, id, &rel, self.allows(p)?)
    }
}

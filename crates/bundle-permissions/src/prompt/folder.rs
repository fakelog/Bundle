//! Explicit read-only project-folder selection. An opaque proof stays in the
//! host process; the printable receipt carries a virtual path, never a host FD.
use super::PublisherStamp;
use crate::{PermissionView, Policy, digest_key, documents::read::folder};
use bundle_core::{Manifest, Permission, Result};
use std::path::Path;

#[derive(Clone, serde::Serialize)]
pub struct ReadFolderPath {
    pub schema: u8,
    pub id: String,
    pub sha256: String,
    pub folder_id: String,
    pub relative_path: String,
    pub sandbox_path: String,
    pub local_enabled: bool,
}

impl ReadFolderPath {
    fn new(app: &str, digest: &[u8; 32], id: &str, relative: &Path, enabled: bool) -> Result<Self> {
        let rel = relative.to_str().ok_or("invalid virtual folder path")?;
        let (first, name) = rel.split_once('/').ok_or("invalid virtual folder path")?;
        if first != id
            || id.is_empty()
            || id.len() > 255
            || id == "."
            || id == ".."
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || name.contains('/')
            || crate::documents::writable::safe_basename(Path::new(name))? != name
        {
            return Err("invalid virtual folder path".into());
        }
        // SAFETY: geteuid takes no arguments.
        let uid = unsafe { libc::geteuid() };
        Ok(Self {
            schema: 1,
            id: app.to_owned(),
            sha256: digest_key(digest),
            folder_id: id.to_owned(),
            relative_path: rel.to_owned(),
            sandbox_path: format!("/run/user/{uid}/bundle-folders/{rel}"),
            local_enabled: enabled,
        })
    }
}

pub struct SelectedFolder<'p> {
    pub(super) policy: &'p Policy,
    pub(super) manifest: &'p Manifest,
    pub(super) publisher: Option<[u8; 32]>,
    pub(super) stamp: PublisherStamp,
    pub(super) export: folder::Export,
    info: ReadFolderPath,
}

impl SelectedFolder<'_> {
    pub fn info(&self) -> &ReadFolderPath {
        &self.info
    }

    pub(super) fn check_receipt(&self) -> Result<()> {
        let info = &self.info;
        if info.id != self.policy.app_id
            || info.sha256 != digest_key(&self.policy.digest)
            || !info.local_enabled
            || info.folder_id != self.export.id()
            || Path::new(&info.relative_path) != self.export.relative_path()
        {
            return Err("folder receipt does not match the selected export".into());
        }
        Ok(())
    }
}

impl Policy {
    pub fn choose_read_folder<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<SelectedFolder<'p>> {
        let p = Permission::DocumentFolders;
        let recipient = self.document_binding.for_permission(p)?;
        let guard = self.prepare_read_selection(p, manifest, digest, publisher)?;
        let selected = folder::select(&guard.label)?;
        drop(self.selection_publisher_guard(&guard.stamp, publisher)?);
        let export = folder::commit(recipient.id(), guard.first, selected, || {
            self.selection_publisher_guard(&guard.stamp, publisher)
        })?;
        let info = (|| -> Result<_> {
            let info = ReadFolderPath::new(
                &self.app_id,
                digest,
                export.id(),
                export.relative_path(),
                true,
            )?;
            // Last fallible step. Only publish the marker after confirmation.
            self.confirm_read_marker(&guard, publisher)?;
            Ok(info)
        })();
        let info = match info {
            Ok(info) => info,
            Err(e) => {
                export.rollback()?;
                return Err(e);
            }
        };
        Ok(SelectedFolder {
            policy: self,
            manifest,
            publisher: publisher.copied(),
            stamp: guard.stamp,
            export,
            info,
        })
    }
}

impl PermissionView {
    /// Read-only observation of a current, safely addressable recipient entry.
    /// Existing portal grants remain inspectable after untrust or local disable.
    pub fn read_folder_path(&self, id: &str) -> Result<ReadFolderPath> {
        let p = Permission::DocumentFolders;
        if !self.requested.contains(&p) {
            return Err("document-folders was not requested".into());
        }
        let recipient = self.document_binding.for_permission(p)?;
        let relative = folder::path(recipient.id(), id)?;
        ReadFolderPath::new(&self.app_id, &self.digest, id, &relative, self.allows(p)?)
    }
}

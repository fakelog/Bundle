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
    marker: Option<crate::document_markers::MarkerWitness>,
    info: ReadFolderPath,
}

impl SelectedFolder<'_> {
    pub fn info(&self) -> &ReadFolderPath {
        &self.info
    }

    pub(super) fn is_workspace(&self) -> bool {
        self.export.mode() == folder::FolderMode::Workspace
    }

    pub(super) fn check_receipt(&self) -> Result<()> {
        if self.policy.document_binding.is_profile_v2() {
            self.marker
                .as_ref()
                .ok_or("missing exact selected folder marker")?
                .validate(self.policy)?;
        }
        let info = &self.info;
        if info.id != self.policy.app_id
            || info.sha256 != digest_key(&self.policy.digest)
            || !info.local_enabled
            || self.export.recipient_id()
                != self
                    .policy
                    .document_binding
                    .for_scope(self.export.mode().scope())?
                    .id()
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
        self.choose_folder(manifest, digest, publisher, folder::FolderMode::Read)
    }

    /// Only the installed, signed profile-v2 action may grant/remount a project.
    pub fn choose_writable_folder<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
    ) -> Result<SelectedFolder<'p>> {
        if !manifest.managed_permission_workspace_v1()
            || !self.document_runtime
            || self.system.is_some()
            || self.host_administration
            || !self.document_binding.is_profile_v2()
        {
            return Err("workspace requires the ordinary installed profile-v2 runtime and explicit manifest opt-in".into());
        }
        self.choose_folder(
            manifest,
            digest,
            Some(publisher),
            folder::FolderMode::Workspace,
        )
    }

    fn choose_folder<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        mode: folder::FolderMode,
    ) -> Result<SelectedFolder<'p>> {
        let p = mode.scope().permission();
        let recipient = self.document_binding.for_permission(p)?;
        let mut guard = self.prepare_read_selection(p, manifest, digest, publisher)?;
        let ctx = self.bus_context()?;
        let selected = folder::select(
            mode,
            &guard.label,
            ctx.lease_inode(),
            self.document_logical_root(),
            ctx,
            self.document_host_source(ctx)?,
        )?;
        drop(guard.authorize(self, publisher)?);
        let export = folder::commit(
            recipient.id(),
            guard.first,
            selected,
            || guard.authorize(self, publisher),
            || guard.current(self),
            || guard.authorize_reduction(self, publisher),
        )?;
        let info = (|| -> Result<_> {
            let mut info = ReadFolderPath::new(
                &self.app_id,
                digest,
                export.id(),
                export.relative_path(),
                true,
            )?;
            if mode == folder::FolderMode::Workspace {
                // Only the exact portal directory itself, never the whole by-app view.
                info.sandbox_path =
                    format!("/run/user/{}/bundle-workspace", unsafe { libc::geteuid() });
            }
            // Last fallible step. Only publish the marker after confirmation.
            let marker = self.confirm_read_marker(&mut guard, publisher)?;
            Ok((info, marker))
        })();
        let (info, marker) = match info {
            Ok(info) => info,
            Err(e) => {
                if !self.may_rollback_document(e.as_ref()) {
                    return Err(format!("{e}; folder grant cleanup not confirmed; inspect saved rights before retrying").into());
                }
                export.rollback(
                    || guard.current(self),
                    || guard.authorize_reduction(self, publisher),
                )?;
                return Err(e);
            }
        };
        Ok(SelectedFolder {
            policy: self,
            manifest,
            publisher: publisher.copied(),
            stamp: guard.stamp,
            export,
            marker,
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
        if self.document_binding.is_profile_v2() {
            return self.document_scope_operation(p, |current| {
                let relative = folder::path_guarded(recipient.id(), id, current)?;
                current()?;
                let enabled = self.held_document_marker(crate::DocumentScope::Folder)?;
                current()?;
                ReadFolderPath::new(&self.app_id, &self.digest, id, &relative, enabled)
            });
        }
        let relative = folder::path(recipient.id(), id)?;
        ReadFolderPath::new(&self.app_id, &self.digest, id, &relative, self.allows(p)?)
    }
}

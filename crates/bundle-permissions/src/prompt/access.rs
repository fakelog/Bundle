use super::{OnceConsent, Policy, ReadDocumentBatch, SelectedDocument};
use crate::{
    DeviceGrantMode, Directory, checked_marker, device_grants, documents::read,
    try_with_publisher_policy,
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
    selected: Option<StagedSelection<'p>>,
}

struct StagedSelection<'p> {
    documents: ReadDocumentBatch<'p>,
    view: File,
    virtual_files: Vec<File>,
    _documents: File,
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
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        if let Some(t) = &once
            && (!std::ptr::eq(self, t.policy)
                || !std::ptr::eq(manifest, t.manifest)
                || &t.digest != digest
                || t.publisher.as_ref() != publisher)
        {
            return Err("one-time consent does not match the verified launch".into());
        }
        if let Some(s) = &selected
            && (!std::ptr::eq(self, s.policy)
                || !std::ptr::eq(manifest, s.manifest)
                || s.publisher.as_ref() != publisher)
        {
            return Err("selected document does not match the verified launch".into());
        }
        if once.is_none() && selected.is_none() {
            return Ok(LaunchAccess {
                policy: self,
                manifest,
                once: None,
                _choices: self.lock_required_for_launch()?,
                selected: None,
            });
        }
        let choices = self.choices_lock()?;
        let mut access = LaunchAccess {
            policy: self,
            manifest,
            once,
            _choices: Some(choices),
            selected: None,
        };
        access.check_required()?;
        if let Some(documents) = selected {
            // choices -> documents (try). Never wait behind an active picker.
            // A read receipt cannot resurrect a revoked grant on its own.
            let lock = self.document_lock(Permission::Documents)?;
            access.check_documents_marker()?;
            documents.check_receipts()?;
            let (view, files) = read::launch_views(&documents.exports)?;
            if files.len() != documents.documents().len() {
                return Err("incomplete staged document set".into());
            }
            access.selected = Some(StagedSelection {
                documents,
                view,
                virtual_files: files,
                _documents: lock,
            });
        }
        Ok(access)
    }
}

impl LaunchAccess<'_> {
    fn check_required(&self) -> Result<()> {
        if let Some(t) = &self.once {
            if self
                .policy
                .next_request(self.manifest, &t.scopes)?
                .is_some()
            {
                return Err("required permission still awaiting consent".into());
            }
            Ok(())
        } else {
            self.policy.check_required()
        }
    }

    fn check_documents_marker(&self) -> Result<()> {
        if !checked_marker(&self.policy.base, Permission::Documents.name())? {
            return Err("selected read access is disabled; reopen the package".into());
        }
        Ok(())
    }

    /// Only the validated recipient view and its sandbox path leave the
    /// permissions crate; neither the host name nor source descriptor does.
    pub fn selected_document(&self) -> Option<(&File, &Path)> {
        let selected = self.selected.as_ref()?;
        let [info] = selected.documents.documents() else {
            return None;
        };
        Some((&selected.view, Path::new(&info.sandbox_path)))
    }

    pub fn selected_document_view(&self) -> Option<&File> {
        self.selected.as_ref().map(|s| &s.view)
    }

    pub fn selected_document_paths(&self) -> impl Iterator<Item = &str> {
        self.selected.iter().flat_map(|s| {
            s.documents
                .documents()
                .iter()
                .map(|info| info.sandbox_path.as_str())
        })
    }

    fn once_covers(&self, key: &str) -> bool {
        self.once
            .as_ref()
            .is_some_and(|t| t.scopes.contains_key(key))
    }

    pub fn manifest(&self) -> &Manifest {
        self.manifest
    }

    pub fn allows(&self, p: Permission) -> Result<bool> {
        if self.once_covers(p.name()) {
            Ok(true)
        } else {
            self.policy.allows(p)
        }
    }

    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        if device_grants::named(key) && self.once_covers(key) {
            Ok(DeviceGrantMode::AllMatching)
        } else {
            self.policy.device_mode(key)
        }
    }

    pub fn directory(&self, which: Directory) -> Result<PathBuf> {
        self.policy.directory(which)
    }
    pub fn documents(&self) -> Result<Option<PathBuf>> {
        self.policy.documents()
    }
    pub fn folder_view(&self) -> Result<Option<PathBuf>> {
        self.policy.folder_view()
    }
    pub fn writable_document_view(&self) -> Result<Option<File>> {
        self.policy.writable_document_view()
    }

    /// Keep choices and prompt guards through spawn, never through supervision.
    pub fn start<T>(self, spawn: impl FnOnce() -> Result<T>) -> Result<T> {
        if let Some(selection) = &self.selected {
            // Resource staging can take time. Confirm every original source,
            // read grant and virtual file again, not just the first receipt.
            // Never hold the publisher lock across a portal/FUSE exchange.
            self.check_documents_marker()?;
            selection.revalidate()?;
        }
        let publisher = self
            .once
            .as_ref()
            .map(|t| t.publisher.as_ref())
            .or_else(|| {
                self.selected
                    .as_ref()
                    .map(|s| s.documents.publisher.as_ref())
            });
        if let Some(key) = publisher {
            // Reverse of management's normal order: one nonblocking lock for
            // both decisions, even when a one-shot grant and a file coexist.
            try_with_publisher_policy(&self.manifest.id, key, || {
                self.check_required()?;
                if let Some(t) = &self.once {
                    t.stamp.validate(&self.manifest.id, key)?;
                }
                if let Some(s) = &self.selected {
                    s.documents.stamp.validate(&self.manifest.id, key)?;
                    self.check_documents_marker()?;
                }
                spawn()
            })
        } else {
            spawn()
        }
    }
}

impl StagedSelection<'_> {
    fn revalidate(&self) -> Result<()> {
        self.documents.check_receipts()?;
        let (view, files) = read::launch_views(&self.documents.exports)?;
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
        .map_err(|_| "staged read-only documents no longer confirmed; reopen the package".into())
    }
}

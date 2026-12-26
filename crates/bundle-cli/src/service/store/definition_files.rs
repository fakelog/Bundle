//! Exact original staged and published definition files. No arbitrary path,
//! replacement, cleanup or retry. Only the complete positive definition
//! transaction calls these helpers while holding the original exclusive root.
use super::{
    LocalDefinitionTargets,
    definition_targets::{FileRole, inert_stage_name},
    native::{self, CHANGED, Identity, Stamp},
};
use crate::service::activation_plan::{MAX_ACTIVATION_RECORD_BYTES, MAX_DEFINITION_UNIT_BYTES};
use bundle_core::Result;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Write,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FileProgress {
    Untouched,
    StageAttempted,
    PublicationAttempted,
    Durable,
}
impl FileProgress {
    pub(super) fn durability(self) -> &'static str {
        match self {
            Self::Untouched | Self::StageAttempted => "not_attempted",
            Self::PublicationAttempted => "unknown",
            Self::Durable => "confirmed",
        }
    }
}

fn bound(role: FileRole) -> usize {
    match role {
        FileRole::ActivationRecord => MAX_ACTIVATION_RECORD_BYTES,
        FileRole::UnitDefinition => MAX_DEFINITION_UNIT_BYTES,
    }
}
struct PinnedFile {
    role: FileRole,
    parent_identity: Identity,
    leaf: CString,
    file: File,
    stamp: Stamp,
    bytes: Vec<u8>,
    #[cfg(test)]
    test_owner: Option<(u32, u32)>,
}
impl PinnedFile {
    fn current(&self, parent: &File, expected_leaf: &CStr) -> Result<()> {
        if self.leaf.as_c_str() != expected_leaf || Stamp::fd(parent)?.id != self.parent_identity {
            return Err(CHANGED.into());
        }
        #[cfg(not(test))]
        let (owner, group) = (0, 0);
        #[cfg(test)]
        let (owner, group) = self.test_owner.unwrap_or((0, 0));
        self.stamp.regular(
            owner,
            Some(group),
            Some(self.role.final_mode()),
            self.parent_identity.mount,
            bound(self.role) as u64,
        )?;
        if self.stamp.bytes != self.bytes.len() as u64 || self.bytes.is_empty() {
            return Err(CHANGED.into());
        }
        native::native(&self.file)?;
        self.stamp.check_named(parent, expected_leaf, &self.file)?;
        native::no_acl(&self.file, false)?;
        if native::read_exact_bytes(&self.file, self.stamp)? != self.bytes {
            return Err(CHANGED.into());
        }
        self.stamp.check_named(parent, expected_leaf, &self.file)
    }
}

/// Exclusive random inert file, fully checked and synced before publication.
/// No Drop unlink, including errors after O_CREAT or rename attempt.
pub(super) struct DefinitionStage {
    pin: PinnedFile,
    final_leaf: CString,
}
impl DefinitionStage {
    pub(super) fn create(
        targets: &LocalDefinitionTargets<'_>,
        role: FileRole,
        bytes: &[u8],
        progress: &mut FileProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        if *progress != FileProgress::Untouched || bytes.is_empty() || bytes.len() > bound(role) {
            return Err(CHANGED.into());
        }
        targets.root().require_exclusive(targets.admin())?;
        targets.current_parents()?;
        let (parent, final_leaf) = targets.destination(role);
        native::ensure_absent(parent, final_leaf)?;
        let leaf = native::random_stage()?;
        if !inert_stage_name(leaf.to_str()?) {
            return Err(CHANGED.into());
        }
        let parent_identity = Stamp::fd(parent)?.id;
        // Exclusive creation can fail after creating a name. Record the
        // attempt before the real syscall, never infer absence afterward.
        check_live()?;
        *progress = FileProgress::StageAttempted;
        let (mut file, initial) = native::create_file(parent, &leaf)?;
        if initial.mode & !role.initial_mode() != 0 {
            return Err(CHANGED.into());
        }
        file.write_all(bytes)?;
        let written = Stamp::fd(&file)?;
        written.regular(0, Some(0), None, parent_identity.mount, bound(role) as u64)?;
        if written.id != initial.id
            || written.mode != initial.mode
            || written.bytes != bytes.len() as u64
            || native::read_exact_bytes(&file, written)? != bytes
        {
            return Err(CHANGED.into());
        }
        written.check_named(parent, &leaf, &file)?;
        let stamp = native::set_mode(&file, written, role.final_mode())?;
        stamp.check_named(parent, &leaf, &file)?;
        file.sync_all()?;
        let pin = PinnedFile {
            role,
            parent_identity,
            leaf,
            file,
            stamp,
            bytes: bytes.to_vec(),
            #[cfg(test)]
            test_owner: None,
        };
        pin.current(parent, &pin.leaf)?;
        targets.current_parents()?;
        native::ensure_absent(parent, final_leaf)?;
        Ok(Self {
            pin,
            final_leaf: final_leaf.to_owned(),
        })
    }
    pub(super) fn role(&self) -> FileRole {
        self.pin.role
    }
    pub(super) fn leaf(&self) -> &CStr {
        &self.pin.leaf
    }
    pub(super) fn current_record_stage_at(&self, parent: &File, final_leaf: &CStr) -> Result<()> {
        if self.pin.role != FileRole::ActivationRecord || self.final_leaf.as_c_str() != final_leaf {
            return Err(CHANGED.into());
        }
        self.pin.current(parent, &self.pin.leaf)?;
        native::ensure_absent(parent, final_leaf)
    }
    pub(super) fn current(&self, targets: &LocalDefinitionTargets<'_>) -> Result<()> {
        let (parent, final_leaf) = targets.destination(self.pin.role);
        if self.final_leaf.as_c_str() != final_leaf {
            return Err(CHANGED.into());
        }
        self.pin.current(parent, &self.pin.leaf)?;
        native::ensure_absent(parent, final_leaf)
    }
    /// The enclosing transaction rechecks the complete positive/negative
    /// proof and exact own pending/staged successors immediately before
    /// calling this one non-replace publication. No retry or cleanup.
    pub(super) fn publish(
        mut self,
        targets: &LocalDefinitionTargets<'_>,
        progress: &mut FileProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<PublishedFile> {
        if *progress != FileProgress::StageAttempted {
            return Err(CHANGED.into());
        }
        targets.root().require_exclusive(targets.admin())?;
        targets.current_parents()?;
        self.current(targets)?;
        let (parent, final_leaf) = targets.destination(self.pin.role);
        let stage_leaf = self.pin.leaf.clone();
        check_live()?;
        *progress = FileProgress::PublicationAttempted;
        native::rename_noreplace(parent, &stage_leaf, final_leaf)?;
        let after = Stamp::fd(&self.pin.file)?;
        if (Stamp {
            changed: after.changed,
            ..self.pin.stamp
        }) != after
        {
            return Err(CHANGED.into());
        }
        self.pin.stamp = after;
        self.pin.leaf = final_leaf.to_owned();
        self.pin.current(parent, final_leaf)?;
        native::ensure_absent(parent, &stage_leaf)?;
        targets.sync_destination(self.pin.role)?;
        self.pin.current(parent, final_leaf)?;
        native::ensure_absent(parent, &stage_leaf)?;
        *progress = FileProgress::Durable;
        Ok(PublishedFile(self.pin))
    }
}

/// Exact original successfully published inode and canonical bytes. Only
/// this type (not a caller boolean or basename) admits the owned successor
/// during the post-publication local manager search scan.
pub(super) struct PublishedFile(PinnedFile);
impl PublishedFile {
    /// Synthetic test-only exact held fixture; no production owner override.
    #[cfg(test)]
    pub(super) fn test_unit(
        parent: &File,
        leaf: CString,
        file: File,
        bytes: &[u8],
    ) -> Result<Self> {
        let stamp = Stamp::fd(&file)?;
        let proof = Self(PinnedFile {
            role: FileRole::UnitDefinition,
            parent_identity: Stamp::fd(parent)?.id,
            leaf,
            file,
            stamp,
            bytes: bytes.to_vec(),
            test_owner: Some((stamp.uid, stamp.gid)),
        });
        proof.current_unit_at(parent, &proof.0.leaf)?;
        Ok(proof)
    }
    pub(super) fn role(&self) -> FileRole {
        self.0.role
    }
    pub(super) fn leaf(&self) -> &CStr {
        &self.0.leaf
    }
    pub(super) fn current(&self, targets: &LocalDefinitionTargets<'_>) -> Result<()> {
        let (parent, leaf) = targets.destination(self.0.role);
        self.0.current(parent, leaf)
    }
    pub(super) fn current_record_at(&self, parent: &File, leaf: &CStr) -> Result<()> {
        if self.0.role != FileRole::ActivationRecord {
            return Err(CHANGED.into());
        }
        self.0.current(parent, leaf)
    }
    pub(super) fn current_unit_at(&self, parent: &File, leaf: &CStr) -> Result<()> {
        if self.0.role != FileRole::UnitDefinition {
            return Err(CHANGED.into());
        }
        self.0.current(parent, leaf)
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    pub(super) fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.0.bytes).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durability_never_claims_absence_after_stage_or_rename_attempt() {
        assert_eq!(FileProgress::Untouched.durability(), "not_attempted");
        assert_eq!(FileProgress::StageAttempted.durability(), "not_attempted");
        assert_eq!(FileProgress::PublicationAttempted.durability(), "unknown");
        assert_eq!(FileProgress::Durable.durability(), "confirmed");
        assert_eq!(
            bound(FileRole::ActivationRecord),
            MAX_ACTIVATION_RECORD_BYTES
        );
        assert_eq!(bound(FileRole::UnitDefinition), MAX_DEFINITION_UNIT_BYTES);
    }
}

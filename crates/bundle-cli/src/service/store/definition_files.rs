//! Exact original staged and published definition files. No arbitrary path,
//! replacement, cleanup or retry. Only the complete positive definition
//! transaction calls these helpers while holding the original exclusive root.
use super::{
    LocalDefinitionTargets, Witness,
    boot::BootRecordPermit,
    deactivation::DeactivateRecordPermit,
    definition_targets::{FileRole, inert_stage_name},
    native::{self, Admin, CHANGED, Identity, Stamp},
    pending_fence::BootRecordSlot,
    policy::hex,
};
use crate::service::{
    activation_plan::{ActivationRecord, MAX_ACTIVATION_RECORD_BYTES, MAX_DEFINITION_UNIT_BYTES},
    manager_transport::{
        BootCutKind, BootCutObserved, DeactivationCutKind, DeactivationCutObserved, Manager,
    },
};
use bundle_core::Result;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Write,
    os::fd::AsRawFd,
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

/// Existing historical native file, not a newly published successor and
/// never a positive admission. Only the exact canonical ActivationRecord
/// and its own byte-identical unit are opened by OwnedDefinition.
#[allow(dead_code)]
pub(super) struct HistoricalFile(PinnedFile);
#[allow(dead_code)]
impl HistoricalFile {
    pub(super) fn read(admin: &Admin, parent: &File, role: FileRole, leaf: &CStr) -> Result<Self> {
        let (file, stamp) = native::held_regular(
            admin,
            parent,
            leaf,
            0,
            Some(0),
            Some(role.final_mode()),
            bound(role) as u64,
        )?;
        let bytes = native::read_exact_bytes(&file, stamp)?;
        let proof = Self(PinnedFile {
            role,
            parent_identity: Stamp::fd(parent)?.id,
            leaf: leaf.to_owned(),
            file,
            stamp,
            bytes,
            #[cfg(test)]
            test_owner: None,
        });
        proof.0.current(parent, leaf)?;
        Ok(proof)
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
    /// Only passive original held-file observation. The actual unit
    /// unlink belongs to the concrete native unit permit and one manager
    /// cut; this does not expose a file descriptor or namespace writer.
    pub(super) fn unlinked_unit_stamp(&self, parent: &File, leaf: &CStr) -> Result<Stamp> {
        self.unlinked_stamp_at(parent, leaf, FileRole::UnitDefinition)
    }
    pub(super) fn current_unlinked_unit_at(
        &self,
        parent: &File,
        leaf: &CStr,
        after: Stamp,
    ) -> Result<()> {
        self.current_unlinked_at(parent, leaf, FileRole::UnitDefinition, after)
    }
    fn unlinked_stamp_at(&self, parent: &File, leaf: &CStr, role: FileRole) -> Result<Stamp> {
        let after = Stamp::fd(&self.0.file)?;
        self.current_unlinked_at(parent, leaf, role, after)?;
        Ok(after)
    }
    fn current_unlinked_at(
        &self,
        parent: &File,
        leaf: &CStr,
        role: FileRole,
        after: Stamp,
    ) -> Result<()> {
        let pin = &self.0;
        if pin.role != role
            || pin.leaf.as_c_str() != leaf
            || Stamp::fd(parent)?.id != pin.parent_identity
        {
            return Err(CHANGED.into());
        }
        #[cfg(not(test))]
        let (owner, group) = (0, 0);
        #[cfg(test)]
        let (owner, group) = pin.test_owner.unwrap_or((0, 0));
        // Qualify the original single-linked native regular file's
        // ownership/mode/bounds; the after stamp must differ only in its
        // link count (zero) and ctime. No pathname reopen or substitute.
        pin.stamp.regular(
            owner,
            Some(group),
            Some(role.final_mode()),
            pin.parent_identity.mount,
            bound(role) as u64,
        )?;
        if pin.bytes.is_empty()
            || pin.stamp.bytes != pin.bytes.len() as u64
            || !historical_unlinked(pin.stamp, after)
            || Stamp::fd(&pin.file)? != after
        {
            return Err(CHANGED.into());
        }
        native::ensure_absent(parent, leaf)?;
        native::native(&pin.file)?;
        native::no_acl(&pin.file, false)?;
        if native::read_exact_bytes(&pin.file, after)? != pin.bytes
            || Stamp::fd(parent)?.id != pin.parent_identity
            || Stamp::fd(&pin.file)? != after
        {
            return Err(CHANGED.into());
        }
        native::ensure_absent(parent, leaf)
    }
    pub(super) fn leaf(&self) -> &CStr {
        &self.0.leaf
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    pub(super) fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.0.bytes).into()
    }
    pub(super) fn authority_sha256(&self) -> [u8; 32] {
        let mut h = Witness::with_domain(b"Bundle.ServiceHistoricalDefinitionFile.v1\0");
        h.field(match self.0.role {
            FileRole::ActivationRecord => b"historical-record",
            FileRole::UnitDefinition => b"historical-unit",
        });
        h.field(self.0.leaf.as_bytes());
        let p = self.0.parent_identity;
        h.u64(p.mount);
        h.u64(u64::from(p.dev.0));
        h.u64(u64::from(p.dev.1));
        h.u64(p.ino);
        h.u64(u64::from(p.kind));
        h.file(self.0.stamp);
        h.field(&self.sha256());
        h.finish_bytes()
    }
    #[cfg(test)]
    pub(super) fn test_file(
        parent: &File,
        role: FileRole,
        leaf: CString,
        file: File,
        bytes: &[u8],
    ) -> Result<Self> {
        let stamp = Stamp::fd(&file)?;
        let proof = Self(PinnedFile {
            role,
            parent_identity: Stamp::fd(parent)?.id,
            leaf,
            file,
            stamp,
            bytes: bytes.to_vec(),
            test_owner: Some((stamp.uid, stamp.gid)),
        });
        proof.0.current(parent, &proof.0.leaf)?;
        Ok(proof)
    }
}

const BOOT_RECORD_UNCERTAIN: &str =
    "service boot record exchange or retirement uncertain; inspect before any new operation";

/// Canonical publication and displaced-old retirement are independent
/// durable facts. Each namespace attempt is marked before its syscall.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(super) enum BootRecordProgress {
    Untouched,
    StageAttempted,
    ExchangeAttempted,
    ExchangeDurable,
    RetirementAttempted,
    Durable,
}
#[allow(dead_code)]
impl BootRecordProgress {
    pub(super) fn record_durability(self) -> &'static str {
        match self {
            Self::Untouched | Self::StageAttempted => "not_attempted",
            Self::ExchangeAttempted => "unknown",
            Self::ExchangeDurable | Self::RetirementAttempted | Self::Durable => "confirmed",
        }
    }
    pub(super) fn retirement_durability(self) -> &'static str {
        match self {
            Self::RetirementAttempted => "unknown",
            Self::Durable => "confirmed",
            _ => "not_attempted",
        }
    }
}

fn boot_renamed(before: Stamp, after: Stamp) -> bool {
    (Stamp {
        changed: after.changed,
        ..before
    }) == after
}
fn boot_unlinked(before: Stamp, after: Stamp) -> bool {
    (Stamp {
        links: 0,
        changed: after.changed,
        ..before
    }) == after
}

/// Verify the exact typed codec successor independently from its original
/// canonical historical bytes. The enclosing concrete permit has already
/// bound actual approval, manager cut, native link phase and marker; this
/// pure comparison never supplies a write permit or current trust.
fn boot_successor_bytes(original: &[u8], successor: &ActivationRecord) -> Result<Vec<u8>> {
    let prior = ActivationRecord::decode_boot_aware(original, successor.token())?;
    let predecessor_sha256 = hex(&Sha256::digest(original));
    let generation = prior.boot_generation();
    let expected = if let Some(grant) = successor.boot_grant() {
        prior.with_boot_grant(
            &predecessor_sha256,
            generation,
            grant,
            grant.boot_plan_sha256(),
        )?
    } else {
        let grant = prior.boot_grant().ok_or(CHANGED)?;
        prior.without_boot_grant(&predecessor_sha256, generation, grant.boot_plan_sha256())?
    };
    let bytes = successor.encode()?;
    if expected.encode()? != bytes {
        return Err(CHANGED.into());
    }
    Ok(bytes)
}

/// Exact exclusive inert successor record of the currently held original
/// boot operation. It retains the same original HistoricalFile, never a
/// pathname reopen or a substitute record. No generic writer/Drop cleanup.
#[allow(dead_code)]
pub(super) struct BootRecordStage<'a> {
    original: &'a HistoricalFile,
    pin: PinnedFile,
    canonical_leaf: CString,
    pending_sha256: [u8; 32],
}
#[allow(dead_code)]
impl<'a> BootRecordStage<'a> {
    pub(super) fn create(
        permit: &BootRecordPermit<'_, 'a>,
        manager: &mut Manager,
        cut: &BootCutObserved,
        progress: &mut BootRecordProgress,
    ) -> Result<Self> {
        if *progress != BootRecordProgress::Untouched {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        let (parent, original, successor) = permit.parts();
        let role = FileRole::ActivationRecord;
        let canonical_leaf = role.leaf(successor.token())?;
        let bytes = boot_successor_bytes(original.bytes(), successor)?;
        if original.0.role != role
            || original.leaf() != canonical_leaf.as_c_str()
            || bytes.is_empty()
            || bytes.len() > bound(role)
        {
            return Err(CHANGED.into());
        }
        let leaf = native::random_stage()?;
        if !inert_stage_name(leaf.to_str()?) || leaf == canonical_leaf {
            return Err(CHANGED.into());
        }
        let parent_identity = Stamp::fd(parent)?.id;
        permit.current_original()?;
        original.current_record_at(parent, &canonical_leaf)?;
        native::ensure_absent(parent, &leaf)?;
        // Actual same-session, one-shot, exact operation-specific cut
        // after all local checks immediately before O_EXCL. No raw
        // callback/permit or new connection; failure means no stage attempt.
        let pending_sha256 = permit.require_adjacent_cut(
            manager,
            cut,
            BootCutKind::RecordStageCreate,
            BootRecordSlot::Original(original),
        )?;
        *progress = BootRecordProgress::StageAttempted;
        let (mut file, initial) = native::create_file(parent, &leaf)?;
        if initial.mode & !role.initial_mode() != 0 || initial.id == original.0.stamp.id {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        file.write_all(&bytes)?;
        let written = Stamp::fd(&file)?;
        written.regular(0, Some(0), None, parent_identity.mount, bound(role) as u64)?;
        if written.id != initial.id
            || written.mode != initial.mode
            || written.bytes != bytes.len() as u64
            || native::read_exact_bytes(&file, written)? != bytes
        {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        written.check_named(parent, &leaf, &file)?;
        let stamp = native::set_mode(&file, written, role.final_mode())?;
        stamp.check_named(parent, &leaf, &file)?;
        file.sync_all()?;
        let stage = Self {
            original,
            pin: PinnedFile {
                role,
                parent_identity,
                leaf,
                file,
                stamp,
                bytes,
                #[cfg(test)]
                test_owner: None,
            },
            canonical_leaf,
            pending_sha256,
        };
        stage.current_record_stage_at(parent, &stage.canonical_leaf)?;
        // Post-attempt local custody only. Even if the manager budget has
        // elapsed, finish verification of this attempt; never exchange
        // until another separately authorized live cut.
        permit.current_stage(&stage)?;
        Ok(stage)
    }
    pub(super) fn leaf(&self) -> &CStr {
        &self.pin.leaf
    }
    pub(super) fn original(&self) -> &HistoricalFile {
        self.original
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending_sha256
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.pin.bytes
    }
    pub(super) fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.bytes()).into()
    }
    pub(super) fn current_record_stage_at(
        &self,
        parent: &File,
        canonical_leaf: &CStr,
    ) -> Result<()> {
        if self.canonical_leaf.as_c_str() != canonical_leaf
            || self.original.leaf() != canonical_leaf
            || self.pin.role != FileRole::ActivationRecord
            || self.pin.stamp.id == self.original.0.stamp.id
            || !inert_stage_name(self.pin.leaf.to_str()?)
            || self.pin.leaf.as_c_str() == canonical_leaf
        {
            return Err(CHANGED.into());
        }
        self.original.current_record_at(parent, canonical_leaf)?;
        self.pin.current(parent, &self.pin.leaf)?;
        self.original.current_record_at(parent, canonical_leaf)
    }

    /// The sole same-parent exchange, never overwrite, NOREPLACE fallback,
    /// rollback, retry or a second exchange. Both actual original inodes
    /// survive, with one exact expected ctime-only change each.
    pub(super) fn exchange(
        mut self,
        permit: &BootRecordPermit<'_, 'a>,
        manager: &mut Manager,
        cut: &BootCutObserved,
        progress: &mut BootRecordProgress,
    ) -> Result<BootRecordExchanged<'a>> {
        if *progress != BootRecordProgress::StageAttempted {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        let (parent, original, successor) = permit.parts();
        if !std::ptr::eq(self.original, original) || successor.encode()? != self.pin.bytes {
            return Err(CHANGED.into());
        }
        let displaced_leaf = self.pin.leaf.clone();
        permit.current_stage(&self)?;
        self.current_record_stage_at(parent, &self.canonical_leaf)?;
        let marker = permit.require_adjacent_cut(
            manager,
            cut,
            BootCutKind::RecordExchange,
            BootRecordSlot::Staged(&self),
        )?;
        if marker != self.pending_sha256 {
            return Err(CHANGED.into());
        }
        *progress = BootRecordProgress::ExchangeAttempted;
        // Only this exact typed stage/old record and literal same-parent
        // exchange. No generic replacement helper or fallback rename.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                parent.as_raw_fd(),
                displaced_leaf.as_ptr(),
                parent.as_raw_fd(),
                self.canonical_leaf.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        } != 0
        {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        let new_stamp = Stamp::fd(&self.pin.file)?;
        let displaced_stamp = Stamp::fd(&original.0.file)?;
        if !boot_renamed(self.pin.stamp, new_stamp)
            || !boot_renamed(original.0.stamp, displaced_stamp)
            || new_stamp.id == displaced_stamp.id
        {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        self.pin.stamp = new_stamp;
        self.pin.leaf = self.canonical_leaf;
        let exchanged = BootRecordExchanged {
            original,
            published: PublishedFile(self.pin),
            displaced_leaf,
            displaced_stamp,
            pending_sha256: self.pending_sha256,
        };
        exchanged.current_record_at(parent, exchanged.leaf())?;
        permit.current_exchange(&exchanged)?;
        parent.sync_all().map_err(|_| BOOT_RECORD_UNCERTAIN)?;
        permit.sync_ancestors().map_err(|_| BOOT_RECORD_UNCERTAIN)?;
        exchanged.current_record_at(parent, exchanged.leaf())?;
        permit.current_exchange(&exchanged)?;
        *progress = BootRecordProgress::ExchangeDurable;
        // The old original is still named at the exact inert stage.
        // Retirement now needs its own concrete live manager cut.
        Ok(exchanged)
    }
}

/// Exact old/new original inode pair after the one durable exchange. The
/// old original historical record is displaced to the exact inert stage,
/// not a newly opened path or any arbitrary other stage.
#[allow(dead_code)]
pub(super) struct BootRecordExchanged<'a> {
    original: &'a HistoricalFile,
    published: PublishedFile,
    displaced_leaf: CString,
    displaced_stamp: Stamp,
    pending_sha256: [u8; 32],
}
#[allow(dead_code)]
impl<'a> BootRecordExchanged<'a> {
    pub(super) fn leaf(&self) -> &CStr {
        self.published.leaf()
    }
    pub(super) fn displaced_leaf(&self) -> &CStr {
        &self.displaced_leaf
    }
    pub(super) fn original(&self) -> &HistoricalFile {
        self.original
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending_sha256
    }
    pub(super) fn bytes(&self) -> &[u8] {
        self.published.bytes()
    }
    pub(super) fn sha256(&self) -> [u8; 32] {
        self.published.sha256()
    }
    fn current_new_at(&self, parent: &File, canonical_leaf: &CStr) -> Result<()> {
        if self.published.role() != FileRole::ActivationRecord
            || self.original.0.role != FileRole::ActivationRecord
            || self.original.leaf() != canonical_leaf
            || self.published.leaf() != canonical_leaf
            || self.published.0.stamp.id == self.original.0.stamp.id
            || Stamp::fd(parent)?.id != self.original.0.parent_identity
            || !inert_stage_name(self.displaced_leaf.to_str()?)
            || self.displaced_leaf.as_c_str() == canonical_leaf
        {
            return Err(CHANGED.into());
        }
        self.published.current_record_at(parent, canonical_leaf)
    }
    pub(super) fn current_displaced_at(&self, parent: &File, canonical_leaf: &CStr) -> Result<()> {
        self.current_new_at(parent, canonical_leaf)?;
        let original = &self.original.0;
        let stamp = self.displaced_stamp;
        if !boot_renamed(original.stamp, stamp)
            || stamp.bytes != original.bytes.len() as u64
            || original.bytes.is_empty()
        {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        stamp.regular(
            0,
            Some(0),
            Some(FileRole::ActivationRecord.final_mode()),
            original.parent_identity.mount,
            bound(FileRole::ActivationRecord) as u64,
        )?;
        native::native(&original.file)?;
        stamp.check_named(parent, &self.displaced_leaf, &original.file)?;
        native::no_acl(&original.file, false)?;
        if native::read_exact_bytes(&original.file, stamp)? != original.bytes {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        stamp.check_named(parent, &self.displaced_leaf, &original.file)?;
        self.current_new_at(parent, canonical_leaf)
    }
    pub(super) fn current_record_at(&self, parent: &File, canonical_leaf: &CStr) -> Result<()> {
        // Both exact original inodes must still occupy their expected
        // names. The private typed pending-index branch permits only this
        // one displaced old file and this one canonical new record.
        self.current_displaced_at(parent, canonical_leaf)
    }

    /// Retire exactly the original displaced record only after confirmed
    /// durable exchange and its own separately consumed live cut.
    pub(super) fn retire(
        self,
        permit: &BootRecordPermit<'_, 'a>,
        manager: &mut Manager,
        cut: &BootCutObserved,
        progress: &mut BootRecordProgress,
    ) -> Result<CommittedBootRecord<'a>> {
        if *progress != BootRecordProgress::ExchangeDurable {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        let (parent, original, successor) = permit.parts();
        if !std::ptr::eq(self.original, original) || successor.encode()? != self.published.bytes() {
            return Err(CHANGED.into());
        }
        permit.current_exchange(&self)?;
        self.current_displaced_at(parent, self.leaf())?;
        let marker = permit.require_adjacent_cut(
            manager,
            cut,
            BootCutKind::RecordRetire,
            BootRecordSlot::Exchanged(&self),
        )?;
        if marker != self.pending_sha256 {
            return Err(CHANGED.into());
        }
        *progress = BootRecordProgress::RetirementAttempted;
        // Root administrator is the TCB. unlinkat is not kernel CAS; the
        // immediately adjacent exact held/named checks and same original
        // exclusive flock protect cooperating writers. No fallback/retry.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), self.displaced_leaf.as_ptr(), 0) } != 0 {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        let retired_stamp = Stamp::fd(&original.0.file)?;
        if !boot_unlinked(self.displaced_stamp, retired_stamp) {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        let committed = CommittedBootRecord {
            exchanged: self,
            retired_stamp,
        };
        committed.current_record_at(parent, committed.leaf())?;
        permit.current_retired(&committed)?;
        parent.sync_all().map_err(|_| BOOT_RECORD_UNCERTAIN)?;
        permit.sync_ancestors().map_err(|_| BOOT_RECORD_UNCERTAIN)?;
        committed.current_record_at(parent, committed.leaf())?;
        permit.current_retired(&committed)?;
        *progress = BootRecordProgress::Durable;
        Ok(committed)
    }
}

/// Canonical new record and exact verified retirement of the original
/// displaced record, retaining both original FDs. Not a boot-link permit:
/// only the concrete coordinator may bind it to the same durable marker,
/// actual native/manager phase and a distinct next cut.
#[allow(dead_code)]
pub(super) struct CommittedBootRecord<'a> {
    exchanged: BootRecordExchanged<'a>,
    retired_stamp: Stamp,
}
#[allow(dead_code)]
impl CommittedBootRecord<'_> {
    pub(super) fn leaf(&self) -> &CStr {
        self.exchanged.leaf()
    }
    pub(super) fn original(&self) -> &HistoricalFile {
        self.exchanged.original()
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        self.exchanged.pending_sha256()
    }
    pub(super) fn bytes(&self) -> &[u8] {
        self.exchanged.bytes()
    }
    pub(super) fn sha256(&self) -> [u8; 32] {
        self.exchanged.sha256()
    }
    pub(super) fn current_record_at(&self, parent: &File, canonical_leaf: &CStr) -> Result<()> {
        let exchanged = &self.exchanged;
        exchanged.current_new_at(parent, canonical_leaf)?;
        let original = &exchanged.original.0;
        let stamp = self.retired_stamp;
        if !boot_renamed(original.stamp, exchanged.displaced_stamp)
            || !boot_unlinked(exchanged.displaced_stamp, stamp)
            || stamp.bytes != original.bytes.len() as u64
            || original.bytes.is_empty()
            || Stamp::fd(&original.file)? != stamp
        {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        // The only change since qualified, immutable old inode custody is
        // removal of its single link and ctime. Keep that very FD; verify
        // exact bytes with nlink0 and no ACL/capability change, not an
        // arbitrary absent stage leaf or a reopened replacement.
        native::native(&original.file)?;
        native::no_acl(&original.file, false)?;
        if native::read_exact_bytes(&original.file, stamp)? != original.bytes {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        native::ensure_absent(parent, &exchanged.displaced_leaf)?;
        exchanged.current_new_at(parent, canonical_leaf)?;
        if Stamp::fd(&original.file)? != stamp {
            return Err(BOOT_RECORD_UNCERTAIN.into());
        }
        native::ensure_absent(parent, &exchanged.displaced_leaf)
    }
}

const RECORD_REMOVAL_UNCERTAIN: &str =
    "service activation record removal uncertain; inspect before any new operation";

/// One final record namespace operation; only the completed, rechecked
/// parent/ancestor sync confirms durability. Nothing is retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(super) enum RecordRemovalProgress {
    Untouched,
    RemovalAttempted,
    Durable,
}
#[allow(dead_code)]
impl RecordRemovalProgress {
    pub(super) fn durability(self) -> &'static str {
        match self {
            Self::Untouched => "not_attempted",
            Self::RemovalAttempted => "unknown",
            Self::Durable => "confirmed",
        }
    }
}
fn historical_unlinked(before: Stamp, after: Stamp) -> bool {
    before.links == 1
        && (Stamp {
            links: 0,
            changed: after.changed,
            ..before
        }) == after
}

/// The exact original activation record's retained unlinked inode and
/// literal canonical-name absence. Constructed exclusively by the
/// concrete historical deactivation permit, after its own confirmed
/// durable unit removal. Both operations use the same original fence
/// and held exclusive Store, but distinct adjacent manager cuts.
#[allow(dead_code)]
pub(super) struct RemovedActivationRecord<'a> {
    original: &'a HistoricalFile,
    after: Stamp,
    pending_sha256: [u8; 32],
}
#[allow(dead_code)]
impl<'a> RemovedActivationRecord<'a> {
    pub(super) fn original(&self) -> &'a HistoricalFile {
        self.original
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending_sha256
    }
    pub(super) fn current_record_absent_at(&self, parent: &File, leaf: &CStr) -> Result<()> {
        self.original
            .current_unlinked_at(parent, leaf, FileRole::ActivationRecord, self.after)
    }
    pub(super) fn remove(
        permit: &DeactivateRecordPermit<'_, 'a>,
        manager: &mut Manager,
        cut: &DeactivationCutObserved,
        progress: &mut RecordRemovalProgress,
    ) -> Result<Self> {
        if *progress != RecordRemovalProgress::Untouched {
            return Err(CHANGED.into());
        }
        let (parent, original) = permit.parts();
        let leaf = original.leaf();
        // This concrete permit binds the old historical pair, durable
        // removed unit, exact pending body/epoch/cgroup, original lock and
        // actual current manager absence. The latest cut rechecks that
        // very slot with a single adjacent drain/deadline check.
        original.current_record_at(parent, leaf)?;
        permit.current_original()?;
        let pending_sha256 =
            permit.require_adjacent_cut(manager, cut, DeactivationCutKind::RecordUnlink)?;
        *progress = RecordRemovalProgress::RemovalAttempted;
        // Root administrator is the TCB; unlinkat itself is not a CAS.
        // The exact prior held/named check under the original flock and
        // adjacent typed cut protect cooperating writers. No fallback.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
            return Err(RECORD_REMOVAL_UNCERTAIN.into());
        }
        let after = original
            .unlinked_stamp_at(parent, leaf, FileRole::ActivationRecord)
            .map_err(|_| RECORD_REMOVAL_UNCERTAIN)?;
        let removed = Self {
            original,
            after,
            pending_sha256,
        };
        // Local custody only after the actual attempt. Do not veto its
        // durability because the manager deadline elapsed. This temporary
        // value is not returned, nor can a next permit be minted here.
        permit
            .current_removed(&removed)
            .map_err(|_| RECORD_REMOVAL_UNCERTAIN)?;
        parent.sync_all().map_err(|_| RECORD_REMOVAL_UNCERTAIN)?;
        permit
            .sync_ancestors()
            .map_err(|_| RECORD_REMOVAL_UNCERTAIN)?;
        removed
            .current_record_absent_at(parent, leaf)
            .map_err(|_| RECORD_REMOVAL_UNCERTAIN)?;
        permit
            .current_removed(&removed)
            .map_err(|_| RECORD_REMOVAL_UNCERTAIN)?;
        *progress = RecordRemovalProgress::Durable;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn record_removal_progress_only_confirms_after_durable_absence() {
        use RecordRemovalProgress::*;
        assert_eq!(Untouched.durability(), "not_attempted");
        assert_eq!(RemovalAttempted.durability(), "unknown");
        assert_eq!(Durable.durability(), "confirmed");
    }

    #[test]
    fn historical_unlinked_requires_original_one_link_and_only_expected_delta() {
        let before = Stamp {
            id: Identity {
                mount: 7,
                dev: (8, 1),
                ino: 10,
                kind: libc::S_IFREG,
            },
            mode: 0o600,
            uid: 0,
            gid: 0,
            links: 1,
            bytes: 250,
            modified: (1, 2),
            changed: (2, 3),
        };
        let after = Stamp {
            links: 0,
            changed: (3, 4),
            ..before
        };
        assert!(historical_unlinked(before, after));
        assert!(historical_unlinked(
            before,
            Stamp {
                changed: before.changed,
                ..after
            }
        ));
        assert!(!historical_unlinked(before, before));
        assert!(!historical_unlinked(after, after));
        assert!(!historical_unlinked(Stamp { links: 2, ..before }, after));
        for changed in [
            Stamp {
                mode: 0o644,
                ..after
            },
            Stamp { uid: 1, ..after },
            Stamp { gid: 1, ..after },
            Stamp {
                bytes: 251,
                ..after
            },
            Stamp {
                modified: (5, 6),
                ..after
            },
            Stamp {
                id: Identity {
                    ino: 11,
                    ..after.id
                },
                ..after
            },
            Stamp {
                id: Identity {
                    mount: 8,
                    ..after.id
                },
                ..after
            },
        ] {
            assert!(!historical_unlinked(before, changed));
        }
    }

    #[test]
    fn original_unlinked_historical_file_proof_never_adopts_a_new_name() -> Result<()> {
        use std::{fs, os::unix::fs::PermissionsExt};
        // Private synthetic files only: exercise the shared *passive*
        // post-unlink proof, never construct a production removal permit.
        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        let record_leaf = native::name("record.json")?;
        let record_path = tmp.path().join("record.json");
        let bytes = b"synthetic original activation bytes";
        fs::write(&record_path, bytes)?;
        fs::set_permissions(&record_path, fs::Permissions::from_mode(0o600))?;
        let record = HistoricalFile::test_file(
            &parent,
            FileRole::ActivationRecord,
            record_leaf.clone(),
            File::open(&record_path)?,
            bytes,
        )?;
        assert!(
            record
                .unlinked_stamp_at(&parent, &record_leaf, FileRole::ActivationRecord)
                .is_err()
        );
        fs::remove_file(&record_path)?;
        let after = record.unlinked_stamp_at(&parent, &record_leaf, FileRole::ActivationRecord)?;
        record.current_unlinked_at(&parent, &record_leaf, FileRole::ActivationRecord, after)?;
        assert!(
            record
                .current_unlinked_unit_at(&parent, &record_leaf, after)
                .is_err()
        );
        assert!(
            record
                .current_unlinked_at(
                    &parent,
                    &native::name("other.json")?,
                    FileRole::ActivationRecord,
                    after
                )
                .is_err()
        );
        let other = tempfile::tempdir()?;
        assert!(
            record
                .current_unlinked_at(
                    &File::open(other.path())?,
                    &record_leaf,
                    FileRole::ActivationRecord,
                    after
                )
                .is_err()
        );
        fs::write(&record_path, bytes)?;
        fs::set_permissions(&record_path, fs::Permissions::from_mode(0o600))?;
        assert!(
            record
                .current_unlinked_at(&parent, &record_leaf, FileRole::ActivationRecord, after)
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn boot_record_progress_distinguishes_exchange_and_retirement() {
        use BootRecordProgress::*;
        for (phase, canonical, retired) in [
            (Untouched, "not_attempted", "not_attempted"),
            (StageAttempted, "not_attempted", "not_attempted"),
            (ExchangeAttempted, "unknown", "not_attempted"),
            (ExchangeDurable, "confirmed", "not_attempted"),
            (RetirementAttempted, "confirmed", "unknown"),
            (Durable, "confirmed", "confirmed"),
        ] {
            assert_eq!(phase.record_durability(), canonical);
            assert_eq!(phase.retirement_durability(), retired);
        }
    }

    #[test]
    fn boot_record_exchange_and_retirement_only_expected_stamp_changes() {
        let original = Stamp {
            id: Identity {
                mount: 10,
                dev: (8, 1),
                ino: 100,
                kind: libc::S_IFREG,
            },
            mode: 0o600,
            uid: 0,
            gid: 0,
            links: 1,
            bytes: 500,
            modified: (10, 5),
            changed: (10, 6),
        };
        let displaced = Stamp {
            changed: (11, 7),
            ..original
        };
        let retired = Stamp {
            links: 0,
            changed: (12, 8),
            ..displaced
        };
        assert!(boot_renamed(original, displaced));
        assert!(boot_renamed(original, original)); // coarse timestamp is possible
        assert!(boot_unlinked(displaced, retired));
        assert!(!boot_renamed(original, retired));
        assert!(!boot_unlinked(displaced, displaced));
        for altered in [
            Stamp {
                mode: 0o644,
                ..displaced
            },
            Stamp {
                uid: 1,
                ..displaced
            },
            Stamp {
                gid: 1,
                ..displaced
            },
            Stamp {
                id: Identity {
                    ino: 101,
                    ..displaced.id
                },
                ..displaced
            },
            Stamp {
                id: Identity {
                    mount: 11,
                    ..displaced.id
                },
                ..displaced
            },
            Stamp {
                links: 2,
                ..displaced
            },
            Stamp {
                bytes: 501,
                ..displaced
            },
            Stamp {
                modified: (11, 0),
                ..displaced
            },
        ] {
            assert!(!boot_renamed(original, altered));
        }
        for altered in [
            Stamp {
                mode: 0o644,
                ..retired
            },
            Stamp { uid: 1, ..retired },
            Stamp { gid: 1, ..retired },
            Stamp {
                id: Identity {
                    ino: 101,
                    ..retired.id
                },
                ..retired
            },
            Stamp {
                id: Identity {
                    dev: (8, 2),
                    ..retired.id
                },
                ..retired
            },
            Stamp {
                links: 1,
                ..retired
            },
            Stamp {
                bytes: 501,
                ..retired
            },
            Stamp {
                modified: (12, 0),
                ..retired
            },
        ] {
            assert!(!boot_unlinked(displaced, altered));
        }
    }

    #[test]
    fn boot_record_stage_bytes_only_exact_codec_successor() {
        use crate::service::activation_plan::{test_activation_plan_v2, test_boot_aware_record};
        // Pure metadata fixture: no permit, file, admin, host or manager.
        let legacy = ActivationRecord::from_generated(&test_activation_plan_v2()).unwrap();
        let first = test_boot_aware_record(true);
        let disabled = test_boot_aware_record(false);
        let old = legacy.encode().unwrap();
        let enabled = first.encode().unwrap();
        let null = disabled.encode().unwrap();
        assert_eq!(boot_successor_bytes(&old, &first).unwrap(), enabled);
        assert_eq!(boot_successor_bytes(&enabled, &disabled).unwrap(), null);
        assert!(boot_successor_bytes(&old, &disabled).is_err());
        assert!(boot_successor_bytes(&enabled, &first).is_err());
        assert!(boot_successor_bytes(&null, &first).is_err());
        assert!(boot_successor_bytes(&null, &legacy).is_err());
        let prior = hex(&Sha256::digest(&null));
        let grant = disabled
            .prepare_boot_grant(&prior, 2, &"1".repeat(64), 4096, &"2".repeat(64))
            .unwrap();
        let third = disabled
            .with_boot_grant(&prior, 2, &grant, grant.boot_plan_sha256())
            .unwrap();
        assert_eq!(
            boot_successor_bytes(&null, &third).unwrap(),
            third.encode().unwrap()
        );
        assert!(boot_successor_bytes(&old, &third).is_err());
        let mut noncanonical = old;
        noncanonical.push(b'\n');
        assert!(boot_successor_bytes(&noncanonical, &first).is_err());
    }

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

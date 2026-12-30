//! Dormant, passive fixed local definition targets. The exact protected
//! activation directory and native unit parent are only one component of a
//! later composite proof: absence here does not mean absence in systemd's
//! actual UnitPath, manager, aliases, drop-ins, masks or dependency links.
//! No manager call or definition publication. The exclusively held pending
//! fence primitive provides narrow exact stage/marker successors only.
use super::{
    Leaf, Root, Witness,
    definition_files::{DefinitionStage, PublishedFile},
    native::{self, Admin, CHANGED, Identity, Stamp, UnitDirectory},
    pending_fence::{self, DefinitionRecordSlot, PendingFence, PendingStage},
    policy::valid_sha,
};
use bundle_core::Result;
use std::{
    ffi::{CStr, CString},
    fs::File,
};

const DOMAIN: &[u8] = b"Bundle.ServiceLocalDefinitionTargets.v1\0";

/// Pure stage contract for a future typed publication transition. Both
/// stages must start root:root0600 with an inert exclusively created name;
/// the final unit is readable 0644, the root record remains 0600. This
/// enum has no file access, staging or rename operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FileRole {
    ActivationRecord,
    UnitDefinition,
}
impl FileRole {
    pub(super) fn initial_mode(self) -> u32 {
        0o600
    }
    pub(super) fn final_mode(self) -> u32 {
        match self {
            Self::ActivationRecord => 0o600,
            Self::UnitDefinition => 0o644,
        }
    }
    pub(super) fn leaf(self, token: &str) -> Result<CString> {
        if !valid_sha(token) {
            return Err("invalid service definition identity token".into());
        }
        let name = match self {
            Self::ActivationRecord => format!("{token}.json"),
            Self::UnitDefinition => format!("bundle-service-{token}.service"),
        };
        native::name(&name)
    }
}
/// Strict grammar shared with native::random_stage's inert hidden names.
/// No valid systemd unit suffix or actual destination leaf can result.
pub(super) fn inert_stage_name(name: &str) -> bool {
    name.strip_prefix(".stage-").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
struct Names {
    token: String,
    record: CString,
    unit: CString,
    pending: CString,
}
impl Names {
    fn new(token: &str) -> Result<Self> {
        Ok(Self {
            token: token.to_owned(),
            record: FileRole::ActivationRecord.leaf(token)?,
            unit: FileRole::UnitDefinition.leaf(token)?,
            pending: native::name(&format!("{token}.pending"))?,
        })
    }
}

/// Exact allowed local typed transition after the first durable marker.
/// A stage or published successor must be its original held proof; the
/// caller can never pass an arbitrary allowed name or skip a target.
#[derive(Clone, Copy)]
pub(super) enum DefinitionPhase<'a> {
    Fenced,
    RecordStaging(&'a DefinitionStage),
    RecordPublished(&'a PublishedFile),
    UnitStaging(&'a PublishedFile, &'a DefinitionStage),
    PairPublished(&'a PublishedFile, &'a PublishedFile),
}

/// Retains original fixed native directory proofs under the same borrowed
/// Store lock. The token originates from InstalledAuthority, not a caller
/// supplied path. A later transaction must authenticate actual guard and
/// manager-negative facts and acquire the positive proof exclusively; this
/// local hash is not a composite activation-plan approval.
pub(in crate::service) struct LocalDefinitionTargets<'a> {
    admin: &'a Admin,
    root: &'a Root,
    activations: Leaf,
    units: UnitDirectory,
    names: Names,
    local_sha256: [u8; 32],
}
impl<'a> LocalDefinitionTargets<'a> {
    pub(super) fn capture(admin: &'a Admin, root: &'a Root, token: &str) -> Result<Self> {
        let names = Names::new(token)?;
        root.current(admin)?;
        // This optional S3 directory must have been deliberately provisioned;
        // S2 file install/plan never requires or creates it.
        let activations = Leaf::directory(root.store.var.end(), "activations", 0, 0, 0o700)?;
        let units = UnitDirectory::open(admin)?;
        let local_sha256 = witness(root, &activations, &units, &names);
        let targets = Self {
            admin,
            root,
            activations,
            units,
            names,
            local_sha256,
        };
        targets.current_absent()?;
        Ok(targets)
    }
    pub(super) fn root(&self) -> &Root {
        self.root
    }
    pub(super) fn admin(&self) -> &Admin {
        self.admin
    }
    pub(super) fn destination(&self, role: FileRole) -> (&File, &CStr) {
        match role {
            FileRole::ActivationRecord => (&self.activations.file, &self.names.record),
            FileRole::UnitDefinition => (self.units.end(), &self.names.unit),
        }
    }
    pub(super) fn current_parents(&self) -> Result<()> {
        self.root.current(self.admin)?;
        self.activations.current(self.root.store.var.end())?;
        self.units.current(self.admin)
    }
    pub(super) fn current_unit_parent_identity(&self) -> Result<Identity> {
        self.current_parents()?;
        Ok(Stamp::fd(self.units.end())?.id)
    }
    pub(super) fn sync_destination(&self, role: FileRole) -> Result<()> {
        self.root.require_exclusive(self.admin)?;
        self.current_parents()?;
        match role {
            FileRole::ActivationRecord => {
                self.activations.file.sync_all()?;
                self.root.store.var.sync_ancestors()?;
            }
            FileRole::UnitDefinition => {
                self.units.sync_ancestors(self.admin)?;
            }
        }
        self.current_parents()
    }
    pub(in crate::service) fn token(&self) -> &str {
        &self.names.token
    }
    pub(in crate::service) fn unit_name(&self) -> Result<&str> {
        Ok(self.names.unit.to_str()?)
    }
    /// The future qualified UnitPath walk must identify its actual protected
    /// `/etc/systemd/system` directory with this same held physical inode.
    /// No path spelling or synthetic identity can substitute for this check.
    pub(super) fn unit_parent_identity(&self) -> Result<Identity> {
        self.current_absent()?;
        Ok(Stamp::fd(self.units.end())?.id)
    }
    /// Component only: the manager-negative UnitPath/aliases/drop-ins/links
    /// and actual trusted guard proof are still mandatory before publication.
    pub(in crate::service) fn local_target_authority_sha256(&self) -> &[u8; 32] {
        &self.local_sha256
    }
    /// Actual original Admin, locked Root and activation parent; store-only
    /// for exclusively authorized pending fence construction. No lock FD
    /// or independently reacquired path is exposed.
    pub(super) fn pending_parts(&self) -> (&'a Admin, &'a Root, &Leaf) {
        (self.admin, self.root, &self.activations)
    }
    pub(in crate::service) fn current_absent(&self) -> Result<()> {
        self.current_absence_impl(|| {
            pending_fence::check_new_target(
                self.admin,
                self.root,
                &self.activations.file,
                &self.names.token,
            )
        })
    }
    pub(super) fn current_absent_with_stage(&self, stage: &PendingStage) -> Result<()> {
        self.current_absence_impl(|| {
            stage.check_index(
                self.admin,
                self.root,
                &self.activations.file,
                &self.names.token,
            )
        })
    }
    pub(super) fn unit_parent_identity_with_stage(&self, stage: &PendingStage) -> Result<Identity> {
        self.current_absent_with_stage(stage)?;
        Ok(Stamp::fd(self.units.end())?.id)
    }
    pub(in crate::service) fn current_absent_with_fence(
        &self,
        fence: &PendingFence<'_>,
    ) -> Result<()> {
        self.current_absence_impl(|| {
            fence.check_index(
                self.admin,
                self.root,
                &self.activations.file,
                &self.names.token,
            )
        })
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn unit_parent_identity_with_fence(
        &self,
        fence: &PendingFence<'_>,
    ) -> Result<Identity> {
        self.current_absent_with_fence(fence)?;
        Ok(Stamp::fd(self.units.end())?.id)
    }
    pub(super) fn current_successors(
        &self,
        fence: &PendingFence<'_>,
        phase: DefinitionPhase<'_>,
    ) -> Result<()> {
        let (record_slot, unit_stage, unit) = match phase {
            DefinitionPhase::Fenced => (DefinitionRecordSlot::Absent, None, None),
            DefinitionPhase::RecordStaging(stage) => {
                (DefinitionRecordSlot::Staged(stage), None, None)
            }
            DefinitionPhase::RecordPublished(record) => {
                (DefinitionRecordSlot::Published(record), None, None)
            }
            DefinitionPhase::UnitStaging(record, stage) => {
                (DefinitionRecordSlot::Published(record), Some(stage), None)
            }
            DefinitionPhase::PairPublished(record, unit) => {
                (DefinitionRecordSlot::Published(record), None, Some(unit))
            }
        };
        let slots = || -> Result<()> {
            fence.check_definition_index(
                self.admin,
                self.root,
                &self.activations.file,
                &self.names.token,
                record_slot,
            )?;
            if let Some(stage) = unit_stage {
                if stage.role() != FileRole::UnitDefinition {
                    return Err(CHANGED.into());
                }
                stage.current(self)?;
            } else if let Some(unit) = unit {
                if unit.role() != FileRole::UnitDefinition {
                    return Err(CHANGED.into());
                }
                unit.current(self)?;
            } else {
                native::ensure_absent(self.units.end(), &self.names.unit)?;
            }
            Ok(())
        };
        self.current_parents()?;
        slots()?;
        self.current_parents()?;
        slots()?;
        if witness(self.root, &self.activations, &self.units, &self.names) != self.local_sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    /// Exact original pair after a definitively cleared original fence. This
    /// is never a way to adopt a pair from a prior/unknown transaction.
    pub(super) fn current_cleared_pair(
        &self,
        fence: &PendingFence<'_>,
        record: &PublishedFile,
        unit: &PublishedFile,
    ) -> Result<()> {
        let slots = || -> Result<()> {
            fence.check_cleared_index(
                self.admin,
                self.root,
                &self.activations.file,
                &self.names.token,
                record,
            )?;
            if unit.role() != FileRole::UnitDefinition {
                return Err(CHANGED.into());
            }
            unit.current(self)
        };
        self.current_parents()?;
        slots()?;
        self.current_parents()?;
        slots()?;
        if witness(self.root, &self.activations, &self.units, &self.names) != self.local_sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    // This private helper is called only by the above exact index routes.
    // Unrelated canonical fences are bounded metadata; a target fence or
    // unknown inert stage is never silently ignored/adopted.
    fn current_absence_impl(&self, index: impl Fn() -> Result<()>) -> Result<()> {
        let parents = || -> Result<()> {
            self.root.current(self.admin)?;
            self.activations.current(self.root.store.var.end())?;
            self.units.current(self.admin)
        };
        let absent = || -> Result<()> {
            index()?;
            native::ensure_absent(&self.activations.file, &self.names.record)?;
            native::ensure_absent(self.units.end(), &self.names.unit)
        };
        parents()?;
        absent()?;
        parents()?;
        absent()?;
        if witness(self.root, &self.activations, &self.units, &self.names) != self.local_sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn witness(root: &Root, activations: &Leaf, units: &UnitDirectory, names: &Names) -> [u8; 32] {
    let mut h = Witness::with_domain(DOMAIN);
    for stamp in root.store.var.stamps() {
        h.dir(stamp);
    }
    h.dir(activations.stamp);
    h.u64(units.flags());
    for stamp in units.stamps() {
        h.dir(stamp);
    }
    h.field(names.token.as_bytes());
    h.field(b"local-record-absent");
    h.field(names.record.as_bytes());
    h.field(b"local-unit-absent");
    h.field(names.unit.as_bytes());
    h.field(b"local-pending-absent");
    h.field(names.pending.as_bytes());
    h.finish_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_and_inert_stage_grammar_are_disjoint() {
        let t = "a".repeat(64);
        let n = Names::new(&t).unwrap();
        assert_eq!(n.record.to_str().unwrap(), format!("{t}.json"));
        assert_eq!(
            n.unit.to_str().unwrap(),
            format!("bundle-service-{t}.service")
        );
        for bad in ["../unit", "", &"A".repeat(64), &"a".repeat(63)] {
            assert!(Names::new(bad).is_err());
        }
        let stage = format!(".stage-{}", "1".repeat(32));
        assert!(inert_stage_name(&stage));
        assert!(!inert_stage_name(n.record.to_str().unwrap()));
        assert!(!inert_stage_name(n.unit.to_str().unwrap()));
        assert!(!inert_stage_name(n.pending.to_str().unwrap()));
        assert!(!inert_stage_name(&(stage + ".service")));
        assert_eq!(FileRole::ActivationRecord.initial_mode(), 0o600);
        assert_eq!(FileRole::UnitDefinition.initial_mode(), 0o600);
        assert_eq!(FileRole::ActivationRecord.final_mode(), 0o600);
        assert_eq!(FileRole::UnitDefinition.final_mode(), 0o644);
    }
}

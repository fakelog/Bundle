//! Passive native component for a prospective service revision operation.
//! Retain the actual original shared registration Store and its protected
//! activation index, exact local target absence and own quiet cgroup, not
//! a previous activate/deactivate receipt. The coordinator must separately
//! authenticate the manager's actual negative observation, check all
//! unrelated activation tokens against actual installed registrations and
//! bind these facts into the operation plan. No authority to write, load,
//! start, remove a definition or mutate any account/data/config/record.
use super::{
    Leaf, LockState, StoreLock, Witness,
    definition_targets::FileRole,
    native::{self, Admin, CHANGED, CgroupPin, HistoricalUnitDirectory, Stamp},
    pending_fence::{self, RevisionQuietIndex},
    unit_evidence::NegativeUnitEvidence,
};
use crate::service::{manager::UnitKey, manager_transport::UnitPaths};
use bundle_core::Result;
use std::ffi::CString;

const DOMAIN: &[u8] = b"Bundle.ServiceRevisionDefinitionAbsence.v1\0";

struct RevisionNames {
    record: CString,
    pending: CString,
    unit: CString,
}
impl RevisionNames {
    fn new(key: &UnitKey) -> Result<Self> {
        let names = Self {
            record: FileRole::ActivationRecord.leaf(key.token())?,
            pending: native::name(&format!("{}.pending", key.token()))?,
            unit: FileRole::UnitDefinition.leaf(key.token())?,
        };
        if names.unit.to_str()? != key.name() {
            return Err(CHANGED.into());
        }
        Ok(names)
    }
}

fn shared_current(admin: &Admin, store: &StoreLock) -> Result<()> {
    if store.lock.get() != LockState::Shared {
        return Err(
            "service revision planning requires the original held shared Store lock".into(),
        );
    }
    store.current(admin)
}

/// Actual passive native proof, borrowing the exact original shared Store
/// from RevisionRegistration. No lock FD clone, positive Root, guard,
/// historical ActivationRecord, unit load, or writable unit directory.
pub(super) struct RevisionDefinitionAbsence<'a> {
    admin: &'a Admin,
    store: &'a StoreLock,
    key: UnitKey,
    activations: Leaf,
    units: HistoricalUnitDirectory,
    names: RevisionNames,
    index: RevisionQuietIndex,
    paths: Vec<String>,
    search: NegativeUnitEvidence<'a>,
    cgroup: CgroupPin<'a>,
    sha256: [u8; 32],
}
impl<'a> RevisionDefinitionAbsence<'a> {
    /// Called inside the coordinator's actual authenticated grouped
    /// negative-manager observation, using its opaque ordered UnitPaths.
    /// The coordinator and all target proofs borrow the same Store.
    pub(super) fn capture(
        admin: &'a Admin,
        store: &'a StoreLock,
        key: &UnitKey,
        paths: &UnitPaths,
    ) -> Result<Self> {
        shared_current(admin, store)?;
        let names = RevisionNames::new(key)?;
        // The activations directory must have been deliberately
        // provisioned. Nothing here creates missing roots or names.
        let activations = Leaf::directory(store.var.end(), "activations", 0, 0, 0o700)?;
        // A plan may read protected native persistent RO backing; it
        // cannot claim writable definition publication authority.
        let units = HistoricalUnitDirectory::open(admin)?;
        native::ensure_absent(units.end(), &names.unit)?;
        let index =
            pending_fence::check_revision_unfenced(admin, store, &activations, key.token())?;
        let cgroup = CgroupPin::capture(admin, key.token())?;
        units.current(admin)?;
        let unit_parent = Stamp::fd(units.end())?.id;
        // Captures and checks the actual original complete bounded lookup
        // twice, including every alias, mask, drop-in and reverse edge,
        // with no owned-unit or boot-edge exception.
        let search = NegativeUnitEvidence::capture(admin, paths.paths(), key.token(), unit_parent)?;
        let mut proof = Self {
            admin,
            store,
            key: key.clone(),
            activations,
            units,
            names,
            index,
            paths: paths.paths().to_vec(),
            search,
            cgroup,
            sha256: [0; 32],
        };
        proof.sha256 = proof.witness()?;
        // Full lookup was already checked by capture; no duplicate full
        // scan just to conclude the actual quiet local observation.
        proof.current_custody(paths)?;
        Ok(proof)
    }

    pub(super) fn key(&self) -> &UnitKey {
        &self.key
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Actual bounded sorted other activation tokens ONLY, observed from
    /// the original native index. The coordinator must prove each belongs
    /// to an installed registration (not a removed tombstone) in the
    /// actual original retained global registration inventory.
    pub(super) fn activation_tokens(&self) -> impl Iterator<Item = &str> {
        self.index.tokens()
    }

    fn current_parents(&self) -> Result<()> {
        shared_current(self.admin, self.store)?;
        self.activations.current(self.store.var.end())?;
        self.units.current(self.admin)?;
        shared_current(self.admin, self.store)
    }

    fn current_target_leaves(&self) -> Result<()> {
        native::ensure_absent(&self.activations.file, &self.names.record)?;
        native::ensure_absent(&self.activations.file, &self.names.pending)?;
        native::ensure_absent(self.units.end(), &self.names.unit)
    }

    /// Short exact same-original custody after a full original negative
    /// proof, including after the manager's final observed negative
    /// state/drain. Recheck all unresolved global activation names and the
    /// exact same protected metadata, not a second full UnitPath scan.
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        if paths.paths() != self.paths.as_slice() {
            return Err(CHANGED.into());
        }
        self.current_parents()?;
        self.current_target_leaves()?;
        self.cgroup.current(self.admin)?;
        let index = pending_fence::check_revision_unfenced(
            self.admin,
            self.store,
            &self.activations,
            self.key.token(),
        )?;
        if index != self.index {
            return Err(CHANGED.into());
        }
        // Preserve the actual original native UnitPath routes (including
        // vendor alias and absent routes) without another full inventory.
        self.search.current_routes(
            paths.paths(),
            self.key.token(),
            Stamp::fd(self.units.end())?.id,
        )?;
        self.current_parents()?;
        self.current_target_leaves()?;
        if self.witness()? != self.sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// Full current proof with original native target/index/quiet custody
    /// bracketing the original strict, negative UnitPath lookup. No new
    /// capture, slot/alias exception, or independent root/lock adoption.
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn current(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        self.search.current(
            paths.paths(),
            self.key.token(),
            Stamp::fd(self.units.end())?.id,
        )?;
        self.current_custody(paths)
    }

    fn witness(&self) -> Result<[u8; 32]> {
        let mut h = Witness::with_domain(DOMAIN);
        h.field(self.key.token().as_bytes());
        h.field(self.key.name().as_bytes());
        h.u64(self.store.var.mount_flags()?);
        for stamp in self.store.var.stamps() {
            h.dir(stamp);
        }
        h.dir(self.activations.stamp);
        h.u64(self.units.flags());
        for stamp in self.units.stamps() {
            h.dir(stamp);
        }
        h.field(b"local-activation-record-absent");
        h.field(self.names.record.as_bytes());
        h.field(b"local-pending-absent");
        h.field(self.names.pending.as_bytes());
        h.field(b"local-unit-absent");
        h.field(self.names.unit.as_bytes());
        h.field(b"global-activation-index-only-other-canonical-records-no-pending-or-stage");
        // Stable across separate plan/apply processes, independent of
        // unrelated contents/volatile directory times. The actual same
        // metadata is still checked inside this retained proof.
        h.u64(self.index.tokens().count() as u64);
        for token in self.index.tokens() {
            h.field(token.as_bytes());
        }
        h.field(self.search.sha256());
        h.field(self.cgroup.authority_sha256());
        Ok(h.finish_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revision_absence_names_are_only_the_derived_exact_own_leaves() -> Result<()> {
        let key = UnitKey::from_id("org.example.revision.service")?;
        let names = RevisionNames::new(&key)?;
        assert_eq!(names.record.to_str()?, format!("{}.json", key.token()));
        assert_eq!(names.pending.to_str()?, format!("{}.pending", key.token()));
        assert_eq!(names.unit.to_str()?, key.name());
        assert!(UnitKey::from_id("../other.service").is_err());
        Ok(())
    }
}

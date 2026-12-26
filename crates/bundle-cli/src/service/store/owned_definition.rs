//! Dormant historical ownership for service reduction/status. Exact native
//! activation record and byte-identical generated unit are provenance, not
//! current admission. No current package, policy, guard, service account
//! NSS, code-root, data or config contents are needed to read this proof.
//! The future caller must separately authenticate manager/cgroup state and
//! exact operation approval. No load, start, stop, enable, recovery or
//! public route is implemented here.
#![allow(dead_code)]
use super::{
    Administrator, Leaf, StoreLock, Witness,
    definition_files::HistoricalFile,
    definition_targets::FileRole,
    native::{self, Admin, CHANGED, HistoricalUnitDirectory, Identity, Stamp},
    pending_fence::{self, PendingObservation},
    unit_evidence::{BootAbsentPin, BootPresentPin, DeactivationUnitPin, HistoricalUnitEvidence},
};
use crate::service::{
    activation_plan::ActivationRecord, manager::UnitKey, manager_transport::UnitPaths,
};
use bundle_core::Result;
use std::ffi::{CStr, CString};

const DOMAIN: &[u8] = b"Bundle.ServiceHistoricalDefinitionAuthority.v1\0";

/// Passive read of the exact target's root-owned pending metadata, also
/// when an incomplete earlier definition has no canonical record/unit pair.
/// Does not load the manager or inspect unrelated record/unit contents.
pub(super) fn pending_status(
    admin: &Administrator,
    store: &StoreLock,
    id: &str,
) -> Result<PendingObservation> {
    let key = UnitKey::from_id(id)?;
    store.current(&admin.0)?;
    let activations = Leaf::directory(store.var.end(), "activations", 0, 0, 0o700)?;
    let observed = pending_fence::observe_pending(&admin.0, &activations.file, key.token())?;
    activations.current(store.var.end())?;
    store.current(&admin.0)?;
    Ok(observed)
}

// Pure exact pair comparison used by capture and every held-pin recheck.
// A historical ActivationRecord is never reconstructed from arbitrary unit
// text or re-rendered against a current policy.
fn verify_pair(
    key: &UnitKey,
    record: &ActivationRecord,
    record_pin: &HistoricalFile,
    unit_pin: &HistoricalFile,
) -> Result<([u8; 32], [u8; 32])> {
    let record_sha256 = record_pin.sha256();
    let unit_sha256 = unit_pin.sha256();
    if UnitKey::from_id(record.id())? != *key
        || record.token() != key.token()
        || record.unit_name() != key.name()
        || record.encode()? != record_pin.bytes()
        || record.unit_bytes() != unit_pin.bytes()
        || super::policy::hex(&unit_sha256) != record.unit_sha256()
    {
        return Err(CHANGED.into());
    }
    Ok((record_sha256, unit_sha256))
}

/// Holds the exact original native historical record/unit and qualified
/// UnitPath ownership under the original borrowed minimal Store lock. A
/// full positive Root may lend that same StoreLock for start; reduction
/// can acquire it directly. No second flock or cloned lock descriptor.
pub(in crate::service) struct OwnedDefinition<'a> {
    admin: &'a Administrator,
    store: &'a StoreLock,
    activations: Leaf,
    units: HistoricalUnitDirectory,
    key: UnitKey,
    record_leaf: CString,
    unit_leaf: CString,
    record: ActivationRecord,
    record_pin: HistoricalFile,
    unit_pin: HistoricalFile,
    search: HistoricalUnitEvidence<'a>,
    record_sha256: [u8; 32],
    unit_sha256: [u8; 32],
    authority_sha256: [u8; 32],
}
impl<'a> OwnedDefinition<'a> {
    /// Caller first acquires the exact minimal StoreLock and actual
    /// authenticated Manager UnitPaths. An existing target marker is not
    /// adopted; inspect it passively via pending_status instead.
    pub(super) fn capture(
        admin: &'a Administrator,
        store: &'a StoreLock,
        id: &str,
        paths: &UnitPaths,
    ) -> Result<Self> {
        let key = UnitKey::from_id(id)?;
        store.current(&admin.0)?;
        let activations = Leaf::directory(store.var.end(), "activations", 0, 0, 0o700)?;
        native::ensure_absent(
            &activations.file,
            &native::name(&format!("{}.pending", key.token()))?,
        )?;
        let units = HistoricalUnitDirectory::open(&admin.0)?;
        let record_leaf = FileRole::ActivationRecord.leaf(key.token())?;
        let unit_leaf = FileRole::UnitDefinition.leaf(key.token())?;
        if unit_leaf.to_str()? != key.name() {
            return Err(CHANGED.into());
        }
        let record_pin = HistoricalFile::read(
            &admin.0,
            &activations.file,
            FileRole::ActivationRecord,
            &record_leaf,
        )?;
        let record = ActivationRecord::decode_boot_aware(record_pin.bytes(), key.token())?;
        if record.id() != id || record.token() != key.token() || record.unit_name() != key.name() {
            return Err(CHANGED.into());
        }
        let unit_pin =
            HistoricalFile::read(&admin.0, units.end(), FileRole::UnitDefinition, &unit_leaf)?;
        let (record_sha256, unit_sha256) = verify_pair(&key, &record, &record_pin, &unit_pin)?;
        let parent = Stamp::fd(units.end())?.id;
        // The validated canonical grant selects the exact historical
        // single-link lane. Never infer or adopt a grant from disk links.
        let search = if record.boot_grant().is_some() {
            HistoricalUnitEvidence::capture_enabled(
                &admin.0,
                paths.paths(),
                key.token(),
                &units,
                &unit_pin,
            )?
        } else {
            HistoricalUnitEvidence::capture(
                &admin.0,
                paths.paths(),
                key.token(),
                parent,
                &unit_pin,
            )?
        };
        let mut owned = Self {
            admin,
            store,
            activations,
            units,
            key,
            record_leaf,
            unit_leaf,
            record,
            record_pin,
            unit_pin,
            search,
            record_sha256,
            unit_sha256,
            authority_sha256: [0; 32],
        };
        owned.authority_sha256 = owned.witness()?;
        owned.current_unfenced(paths)?;
        Ok(owned)
    }
    fn parents(&self) -> Result<()> {
        self.store.current(&self.admin.0)?;
        self.activations.current(self.store.var.end())?;
        self.units.current(&self.admin.0)
    }
    fn pair(&self) -> Result<()> {
        self.parents()?;
        self.record_pin
            .current_record_at(&self.activations.file, &self.record_leaf)?;
        self.unit_pin
            .current_unit_at(self.units.end(), &self.unit_leaf)?;
        if verify_pair(&self.key, &self.record, &self.record_pin, &self.unit_pin)?
            != (self.record_sha256, self.unit_sha256)
        {
            return Err(CHANGED.into());
        }
        self.parents()
    }
    fn witness(&self) -> Result<[u8; 32]> {
        let mut h = Witness::with_domain(DOMAIN);
        h.field(self.record.id().as_bytes());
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
        h.field(&self.record_sha256);
        h.field(&self.unit_sha256);
        h.field(&self.record_pin.authority_sha256());
        h.field(&self.unit_pin.authority_sha256());
        h.field(self.search.sha256());
        Ok(h.finish_bytes())
    }
    /// Read-only exact historical original pair + UnitPath, including during
    /// the owned marker's Released phase. Does NOT claim no pending fence;
    /// new operations use current_unfenced and lifecycle callers compose
    /// their exact original pending marker separately.
    pub(in crate::service) fn current(&self, paths: &UnitPaths) -> Result<()> {
        self.pair()?;
        self.search.current(
            paths.paths(),
            self.key.token(),
            self.unit_parent_identity()?,
            &self.unit_pin,
        )?;
        self.pair()?;
        if self.witness()? != self.authority_sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    /// The future boot destination is an exact actual absent slot only
    /// for this original canonical disabled record and held unit. Retain
    /// the existing lock/pair/index; no new directory or link is created.
    pub(super) fn boot_absence<'held>(
        &'held self,
        paths: &UnitPaths,
    ) -> Result<BootAbsentPin<'a, 'held>> {
        if self.record.boot_grant().is_some() {
            return Err(CHANGED.into());
        }
        self.check_unfenced_index()?;
        let pin = BootAbsentPin::capture(&self.search, &self.units, &self.unit_pin, paths)?;
        self.check_unfenced_index()?;
        Ok(pin)
    }
    /// Retain original owned disabled unit/lookup and actual writable
    /// historical route for explicit definition removal only. A standing
    /// grant is not selected by this lane, regardless of current trust.
    pub(super) fn deactivation_unit<'held>(
        &'held self,
        paths: &UnitPaths,
    ) -> Result<DeactivationUnitPin<'a, 'held>> {
        if self.record.boot_grant().is_some() {
            return Err(
                "service deactivation requires boot to be explicitly disabled first".into(),
            );
        }
        self.check_unfenced_index()?;
        let unit = DeactivationUnitPin::capture(&self.search, &self.units, &self.unit_pin, paths)?;
        self.check_unfenced_index()?;
        Ok(unit)
    }
    /// The exact original standing grant and protected held boot link,
    /// used only for historical reduction. No current policy or code.
    pub(super) fn boot_presence<'held>(
        &'held self,
        paths: &UnitPaths,
    ) -> Result<BootPresentPin<'a, 'held>> {
        if self.record.boot_grant().is_none() {
            return Err(CHANGED.into());
        }
        self.check_unfenced_index()?;
        let pin = BootPresentPin::capture(&self.search, &self.units, &self.unit_pin, paths)?;
        self.check_unfenced_index()?;
        Ok(pin)
    }
    /// The boot transaction retains this actual immutable original unit
    /// and its original protected parents after its own exact record
    /// exchange. Old record canonical-name current() cannot be used
    /// there; the separate typed record slot must be proved instead.
    pub(super) fn current_boot_unit(&self, paths: &UnitPaths) -> Result<()> {
        if !self.search.matches_paths(paths.paths()) {
            return Err(CHANGED.into());
        }
        self.parents()?;
        self.unit_pin
            .current_unit_at(self.units.end(), &self.unit_leaf)?;
        self.parents()
    }
    pub(super) fn current_unfenced(&self, paths: &UnitPaths) -> Result<()> {
        // The exact protected index and native pair bracket a single full
        // current UnitPath scan; no adjacent identical scan is needed.
        self.check_unfenced_index()?;
        self.current(paths)?;
        self.check_unfenced_index()
    }
    pub(super) fn check_unfenced_index(&self) -> Result<()> {
        self.parents()?;
        pending_fence::check_historical_unfenced(
            &self.admin.0,
            self.store,
            &self.activations.file,
            self.key.token(),
            &self.record_pin,
        )?;
        self.pair()
    }
    pub(super) fn require_exclusive(&self) -> Result<()> {
        self.store.require_exclusive(&self.admin.0)?;
        self.pair()
    }
    pub(in crate::service) fn record(&self) -> &ActivationRecord {
        &self.record
    }
    pub(in crate::service) fn key(&self) -> &UnitKey {
        &self.key
    }
    pub(in crate::service) fn record_sha256(&self) -> &[u8; 32] {
        &self.record_sha256
    }
    pub(in crate::service) fn unit_sha256(&self) -> &[u8; 32] {
        &self.unit_sha256
    }
    pub(in crate::service) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
    pub(in crate::service) fn actual_mount_dependencies(&self) -> Result<Vec<String>> {
        self.pair()?;
        self.store.actual_mount_dependencies(&self.admin.0)
    }
    fn unit_parent_identity(&self) -> Result<Identity> {
        self.units.current(&self.admin.0)?;
        Ok(Stamp::fd(self.units.end())?.id)
    }
    pub(super) fn pending_parts(&self) -> (&'a Admin, &'a StoreLock, &Leaf, &HistoricalFile) {
        (
            &self.admin.0,
            self.store,
            &self.activations,
            &self.record_pin,
        )
    }
    pub(super) fn current_pair_for_fence(&self, paths: &UnitPaths) -> Result<()> {
        if !self.search.matches_paths(paths.paths()) {
            return Err(CHANGED.into());
        }
        self.search
            .current_link_custody(&self.units, &self.unit_pin)?;
        self.pair()?;
        self.search
            .current_link_custody(&self.units, &self.unit_pin)
    }
    pub(super) fn record_leaf(&self) -> &CStr {
        &self.record_leaf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::activation_plan::test_activation_plan;
    use std::{fs, fs::File, os::unix::fs::PermissionsExt};
    #[test]
    fn exact_historical_pair_no_current_policy_or_code_fixture() -> Result<()> {
        // Private synthetic bytes and held files only. No Admin, current
        // policy, S2 record, code root, guard, NSS, manager or cgroup access.
        let record = ActivationRecord::from_generated(&test_activation_plan())?;
        let key = UnitKey::from_id(record.id())?;
        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        let record_leaf = FileRole::ActivationRecord.leaf(key.token())?;
        let unit_leaf = FileRole::UnitDefinition.leaf(key.token())?;
        let rp = tmp.path().join(record_leaf.to_str()?);
        let up = tmp.path().join(unit_leaf.to_str()?);
        let canonical = record.encode()?;
        fs::write(&rp, &canonical)?;
        fs::set_permissions(&rp, fs::Permissions::from_mode(0o600))?;
        fs::write(&up, record.unit_bytes())?;
        fs::set_permissions(&up, fs::Permissions::from_mode(0o644))?;
        let r = HistoricalFile::test_file(
            &parent,
            FileRole::ActivationRecord,
            record_leaf.clone(),
            File::open(&rp)?,
            &canonical,
        )?;
        let u = HistoricalFile::test_file(
            &parent,
            FileRole::UnitDefinition,
            unit_leaf.clone(),
            File::open(&up)?,
            record.unit_bytes(),
        )?;
        let decoded = ActivationRecord::decode(r.bytes(), key.token())?;
        let (d, s) = verify_pair(&key, &decoded, &r, &u)?;
        assert_eq!(d, r.sha256());
        assert_eq!(s, u.sha256());
        assert!(verify_pair(&UnitKey::from_id("org.example.other")?, &decoded, &r, &u).is_err());
        assert!(r.current_unit_at(&parent, &record_leaf).is_err());
        assert!(u.current_record_at(&parent, &unit_leaf).is_err());
        // Even byte-identical replacement is not the original held unit.
        fs::rename(&up, tmp.path().join("original"))?;
        fs::write(&up, record.unit_bytes())?;
        fs::set_permissions(&up, fs::Permissions::from_mode(0o644))?;
        assert!(u.current_unit_at(&parent, &unit_leaf).is_err());
        fs::write(&up, b"foreign unit")?;
        let wrong = HistoricalFile::test_file(
            &parent,
            FileRole::UnitDefinition,
            unit_leaf,
            File::open(&up)?,
            b"foreign unit",
        )?;
        assert!(verify_pair(&key, &decoded, &r, &wrong).is_err());
        Ok(())
    }
}

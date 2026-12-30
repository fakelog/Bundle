//! Positive, passive authority for one already installed service revision.
//! This adapter retains actual native custody and the exact sealed artifact.
//! It is *not* an activation approval, manager observation or reduction path.
//! When activation is added it must reacquire the actual store exclusively,
//! recompute this proof and the entire guard/unit/activation-target composite,
//! and compare the exact user-approved H; never upgrade this shared lock.

use super::{
    Administrator, Inventory, Leaf, RecordPin, Root, Witness,
    account::{Account, AccountPin},
    legacy_current,
    materialize::StoredObject,
    native::CHANGED,
    policy::{PolicyPin, hex, token},
    revisions::{Revision, RevisionRecord},
};
use bundle_core::{
    Result,
    service::{Manifest, Resources},
};
use bundle_format::service::VerifiedServiceSnapshot;
use bundle_fs::tree;
use sha2::{Digest, Sha256};

const READ_FD_RESERVE: usize = 128;
const DOMAIN: &[u8] = b"Bundle.ServiceInstalledAuthority.v1\0";

/// Read-only borrowed projections matching the pure activation generator.
/// These projections are obtained only from the held InstalledAuthority;
/// they do not themselves establish a lease or authorize a manager action.
#[derive(Clone, Copy)]
pub(in crate::service) struct AccountEvidence<'a> {
    pub name: &'a str,
    pub uid: u32,
    pub gid: u32,
}
impl<'a> From<&'a Account> for AccountEvidence<'a> {
    fn from(account: &'a Account) -> Self {
        Self {
            name: &account.name,
            uid: account.uid,
            gid: account.gid,
        }
    }
}
#[derive(Clone, Copy)]
pub(in crate::service) struct InstalledEvidence<'a> {
    pub id: &'a str,
    pub token: &'a str,
    pub sha256: &'a str,
    pub publisher: &'a str,
    pub manifest_sha256: &'a str,
    pub artifact_sha256: &'a str,
    pub record_sha256: &'a str,
    pub installed_policy_sha256: &'a str,
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub install_plan_sha256: &'a str,
    pub account: AccountEvidence<'a>,
    pub resources: &'a Resources,
    pub limit_nofile: u32,
}
#[derive(Clone, Copy)]
pub(in crate::service) struct CurrentPolicyEvidence<'a> {
    pub id: &'a str,
    pub policy_sha256: &'a str,
    pub account: AccountEvidence<'a>,
    pub approved_sha256: &'a str,
    pub approved_publisher: &'a str,
    pub cpu_quota_percent: u32,
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
    pub limit_nofile: u32,
}

/// All positive activation store evidence from a single shared lock. The
/// owning descriptors, raw record and policy bytes and actual account proof
/// cannot be exchanged independently; no path reopen is accepted as evidence.
pub(in crate::service) struct InstalledAuthority<'a> {
    admin: &'a Administrator,
    root: Root,
    inventory: Inventory,
    policy: PolicyPin,
    account: AccountPin,
    token: String,
    stored: StoredObject,
    record_sha256: String,
    authority_sha256: [u8; 32],
}
/// Passive exact backing directories for the live payload's actual root,
/// state and config mounts. Borrow the SAME positive installed authority,
/// never reopen a caller path or read service state/configuration contents.
pub(super) struct PayloadStoragePin<'a> {
    installed: &'a InstalledAuthority<'a>,
}
impl PayloadStoragePin<'_> {
    pub(super) fn admin(&self) -> &super::Admin {
        self.installed.admin()
    }
    /// Positive-only composition: the entry and backing directories must
    /// come from the exact SAME retained installed proof and historical
    /// signed revision/account. Equal entry bytes in another installed
    /// image are not a valid code-root/entry pair.
    pub(super) fn matches_entry(
        &self,
        entry: &super::materialize::MaterializedEntryPin<'_>,
        expected: &crate::service::activation_plan::ManagerExpectation<'_>,
    ) -> Result<()> {
        let p = self.installed;
        let installed = p.installed_evidence()?;
        if !entry.belongs_to(&p.stored)
            || !std::ptr::eq(entry.admin(), p.admin())
            || installed.id != expected.id()
            || installed.token != expected.token()
            || installed.sha256 != expected.digest()
            || installed.publisher != expected.publisher()
            || installed.record_sha256 != expected.installed_record_sha256()
            || installed.artifact_sha256 != expected.artifact_sha256()
            || installed.manifest_sha256 != expected.manifest_sha256()
            || installed.resources != expected.signed_resources()
            || installed.account.name != expected.account_name()
            || installed.account.uid != expected.uid()
            || installed.account.gid != expected.gid()
        {
            return Err(CHANGED.into());
        }
        self.current_stamps()?;
        Ok(())
    }
    pub(super) fn current_stamps(&self) -> Result<[super::native::Stamp; 3]> {
        let p = self.installed;
        p.root.current(p.admin())?;
        let object = p.object()?;
        p.stored
            .check_custody(&p.root.objects.file, &object.leaf, &object.file)?;
        let data = p.inventory.top.data.get(&p.token).ok_or(CHANGED)?;
        let config = p.inventory.top.config.get(&p.token).ok_or(CHANGED)?;
        let account = p.record_pin()?.record.account();
        if data.data_metadata_only || config.data_metadata_only {
            return Err(CHANGED.into());
        }
        data.stamp.dir(
            account.uid,
            Some(account.gid),
            Some(0o700),
            Some(super::native::Stamp::fd(&p.root.data.file)?.id.mount),
        )?;
        config.stamp.dir(
            0,
            Some(account.gid),
            Some(0o750),
            Some(super::native::Stamp::fd(&p.root.config.file)?.id.mount),
        )?;
        data.current(&p.root.data.file)?;
        config.current(&p.root.config.file)?;
        let code = p.stored.stamps()[2];
        p.stored
            .check_custody(&p.root.objects.file, &object.leaf, &object.file)?;
        p.root.current(p.admin())?;
        Ok([code, data.stamp, config.stamp])
    }
}

impl<'a> InstalledAuthority<'a> {
    /// A passive plan may only acquire the shared lock. Invalid IDs are
    /// rejected before looking up any store paths. Nothing is provisioned.
    pub(in crate::service) fn open(admin: &'a Administrator, id: &str) -> Result<Self> {
        Self::capture(admin, id, false)
    }
    /// Only the internal exact definition transaction may acquire a fresh
    /// exclusive proof. Never upgrade or reuse a shared plan instance.
    pub(super) fn open_exclusive(admin: &'a Administrator, id: &str) -> Result<Self> {
        Self::capture(admin, id, true)
    }
    fn capture(admin: &'a Administrator, id: &str, exclusive: bool) -> Result<Self> {
        let token = token(id)?;
        let root = Root::open(&admin.0, exclusive)?;
        let inventory = Inventory::open(&admin.0, &root, &token, READ_FD_RESERVE)?;
        admin.0.fd_headroom(READ_FD_RESERVE)?;
        let record_pin = inventory
            .registrations
            .record(&token)
            .ok_or("no canonical service installation record; positive activation unavailable")?;
        let record = &record_pin.record;
        if record.id() != id {
            return Err(CHANGED.into());
        }
        // The complete inventory already rejected schema-2 metadata before
        // acquiring any per-token object/state/config leaves. Select only
        // the exact canonical legacy current; never rebuild a v1 Record.
        let current = legacy_current(record)?;
        let object = inventory.objects.get(current.sha256()).ok_or(CHANGED)?;
        let stored =
            StoredObject::capture(&admin.0, &root.objects.file, &object.leaf, &object.file)?;
        verify_record(record, &token, stored.snapshot(), stored.raw_sha())?;
        let policy = PolicyPin::open(&admin.0, &root.policy.file, &token)?;
        policy.policy.authorize_with_approval(stored.snapshot())?;
        let account = AccountPin::open(&admin.0, &policy.policy)?;
        if &account.account != record.account() {
            return Err(
                "current service policy account differs from installed dedicated account".into(),
            );
        }
        inventory.account_available(&token, &account.account)?;
        // Establish full actual tree/byte identity before computing the
        // store witness, then revalidate the retained proof after framing.
        stored.current(&admin.0, &root.objects.file, &object.leaf, &object.file)?;
        let record_sha256 = record.raw_record_sha256().to_owned();
        let authority_sha256 = witness(
            &root,
            &inventory,
            &policy,
            &account,
            &stored,
            &token,
            &record_sha256,
        )?;
        let proof = Self {
            admin,
            root,
            inventory,
            policy,
            account,
            token,
            stored,
            record_sha256,
            authority_sha256,
        };
        proof.revalidate()?;
        Ok(proof)
    }

    pub(super) fn root(&self) -> &Root {
        &self.root
    }
    pub(super) fn admin(&self) -> &super::Admin {
        &self.admin.0
    }
    pub(super) fn administrator(&self) -> &Administrator {
        self.admin
    }
    /// Only these actual mounted prefixes can appear as mount-unit
    /// dependencies for the fixed qualified RootDirectory route. The
    /// signed object/tree has no foreign nested mounts. The names are
    /// systemd's fixed path escaping, not caller-supplied unit names.
    pub(super) fn actual_mount_dependencies(&self) -> Result<Vec<String>> {
        self.root.current(&self.admin.0)?;
        let mounted = self.root.store_lock().mounted_prefixes()?;
        self.root.current(&self.admin.0)?;
        Ok(mounted)
    }
    fn record_pin(&self) -> Result<&RecordPin> {
        self.inventory
            .registrations
            .record(&self.token)
            .ok_or_else(|| CHANGED.into())
    }
    fn object(&self) -> Result<&Leaf> {
        self.inventory
            .objects
            .get(legacy_current(&self.record_pin()?.record)?.sha256())
            .ok_or_else(|| CHANGED.into())
    }
    /// Capture fixed local definition targets under this exact retained Store
    /// lock. This does not attest manager UnitPath, guard or permission to
    /// publish; future activation must reacquire a fresh exclusive proof.
    pub(in crate::service) fn local_definition_targets(
        &self,
    ) -> Result<super::LocalDefinitionTargets<'_>> {
        super::LocalDefinitionTargets::capture(&self.admin.0, &self.root, &self.token)
    }
    pub(in crate::service) fn snapshot(&self) -> &VerifiedServiceSnapshot {
        self.stored.snapshot()
    }
    pub(in crate::service) fn artifact_sha256(&self) -> &[u8; 32] {
        self.stored.raw_sha()
    }
    /// A component of the future composite. NOT a usable activation-plan H.
    pub(in crate::service) fn store_authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(in crate::service) fn entry(&self) -> Result<&tree::FileRange> {
        let package = self.snapshot().package();
        package
            .plan()
            .require_entry(&package.manifest().entrypoint)?
            .file()
            .ok_or_else(|| CHANGED.into())
    }
    /// Passive actual signed materialized entry FD, borrowed from this same
    /// retained positive installed authority. No caller path.
    pub(super) fn materialized_entry(
        &self,
    ) -> Result<super::materialize::MaterializedEntryPin<'_>> {
        self.revalidate()?;
        let object = self.object()?;
        super::materialize::MaterializedEntryPin::capture(
            &self.admin.0,
            &self.stored,
            &self.root.objects.file,
            &object.leaf,
            &object.file,
        )
    }
    pub(super) fn payload_storage(&self) -> Result<PayloadStoragePin<'_>> {
        let pin = PayloadStoragePin { installed: self };
        pin.current_stamps()?;
        Ok(pin)
    }
    pub(in crate::service) fn installed_evidence(&self) -> Result<InstalledEvidence<'_>> {
        let r = &self.record_pin()?.record;
        let current = legacy_current(r)?;
        Ok(InstalledEvidence {
            id: r.id(),
            token: r.token(),
            sha256: current.sha256(),
            publisher: current.publisher(),
            manifest_sha256: current.manifest_sha256(),
            artifact_sha256: current.artifact_sha256(),
            record_sha256: &self.record_sha256,
            installed_policy_sha256: current.materialization_policy_sha256(),
            install_plan_sha256: current.materialization_plan_sha256(),
            account: r.account().into(),
            resources: current.resources(),
            limit_nofile: current.materialization_limit_nofile(),
        })
    }
    pub(in crate::service) fn current_policy_evidence(&self) -> Result<CurrentPolicyEvidence<'_>> {
        let p = &self.policy.policy;
        let approved = p.authorize_with_approval(self.snapshot())?;
        Ok(CurrentPolicyEvidence {
            id: &p.id,
            policy_sha256: &self.policy.sha256,
            account: (&self.account.account).into(),
            approved_sha256: approved.sha256,
            approved_publisher: approved.publisher,
            cpu_quota_percent: p.limits.cpu_quota_percent,
            memory_max_bytes: p.limits.memory_max_bytes,
            tasks_max: p.limits.tasks_max,
            limit_nofile: approved.effective.limit_nofile,
        })
    }

    /// Recheck the same descriptors, exact account/record/approval and
    /// original+materialized code after the passive plan's external work.
    /// Never use this method as a substitute for the future exclusive proof.
    pub(in crate::service) fn revalidate(&self) -> Result<()> {
        let admin = &self.admin.0;
        self.current_stable()?;
        let o = self.object()?;
        self.stored
            .current(admin, &self.root.objects.file, &o.leaf, &o.file)?;
        self.current_authorization()?;
        self.current_stable()?;
        self.current_custody_witness()
    }

    /// Immediately after the final authenticated manager drain, recheck
    /// the same original native objects, record, raw current policy and
    /// account; a normal concurrent administrative revocation must block
    /// publication. This is NOT a substitute for the complete immutable
    /// package/tree byte proof in revalidate() at each actual cutover.
    pub(super) fn revalidate_custody(&self) -> Result<()> {
        self.current_stable()?;
        self.current_authorization()?;
        self.current_custody_witness()
    }

    fn current_stable(&self) -> Result<()> {
        let admin = &self.admin.0;
        self.root.current(admin)?;
        self.policy.current(&self.root.policy.file)?;
        self.inventory.current(&self.root, None, None, None)?;
        self.account.current()?;
        self.inventory
            .account_available(&self.token, &self.account.account)?;
        self.policy.current(&self.root.policy.file)?;
        self.root.current(admin)
    }
    fn current_authorization(&self) -> Result<()> {
        let r = self.record_pin()?;
        verify_record(
            &r.record,
            &self.token,
            self.snapshot(),
            self.artifact_sha256(),
        )?;
        if &self.account.account != r.record.account()
            || self.record_sha256 != r.record.raw_record_sha256()
        {
            return Err(CHANGED.into());
        }
        self.policy
            .policy
            .authorize_with_approval(self.snapshot())?;
        Ok(())
    }
    fn current_custody_witness(&self) -> Result<()> {
        let o = self.object()?;
        self.stored
            .check_custody(&self.root.objects.file, &o.leaf, &o.file)?;
        if witness(
            &self.root,
            &self.inventory,
            &self.policy,
            &self.account,
            &self.stored,
            &self.token,
            &self.record_sha256,
        )? != self.authority_sha256
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

/// Compare historical installed code identity, not the old current-policy
/// nofile limit. Current policy authorization is checked independently.
fn verify_record(
    record: &RevisionRecord,
    target: &str,
    snapshot: &VerifiedServiceSnapshot,
    artifact_sha256: &[u8; 32],
) -> Result<()> {
    let signed = snapshot.require_signed()?;
    let p = snapshot.package();
    verify_record_claims(
        record,
        target,
        p.manifest(),
        &hex(p.digest()),
        &hex(signed),
        &hex(&Sha256::digest(p.manifest_bytes())),
        &hex(artifact_sha256),
    )
}

// The sealed-snapshot wrapper above is the only production caller. This
// pure identity comparison carries no positive authority on its own.
fn verify_record_claims(
    record: &RevisionRecord,
    target: &str,
    manifest: &Manifest,
    digest: &str,
    signer: &str,
    manifest_sha: &str,
    artifact_sha: &str,
) -> Result<()> {
    verify_revision_claims(
        record,
        legacy_current(record)?,
        target,
        manifest,
        digest,
        signer,
        manifest_sha,
        artifact_sha,
    )
}

/// Pure comparison shared by the existing legacy current and the explicit
/// historical previous-revision proof. The caller must pass an actual row
/// borrowed from this original canonical record and its sealed artifact.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep each identity, witness and operation input explicit"
)]
pub(super) fn verify_revision_claims(
    record: &RevisionRecord,
    revision: &Revision,
    target: &str,
    manifest: &Manifest,
    digest: &str,
    signer: &str,
    manifest_sha: &str,
    artifact_sha: &str,
) -> Result<()> {
    if !record
        .owned_revisions()
        .any(|actual| std::ptr::eq(actual, revision))
        || record.id() != manifest.id
        || record.token() != target
        || token(&manifest.id)? != target
        || revision.sha256() != digest
        || revision.publisher() != signer
        || revision.manifest_sha256() != manifest_sha
        || revision.artifact_sha256() != artifact_sha
        || revision.resources() != &manifest.resources
    {
        return Err(
            "installed service record does not match the verified materialized artifact".into(),
        );
    }
    Ok(())
}

/// Stable, opaque *store-only* hash. Bind physical native root and target
/// identity, exact raw evidence and the reconciled account claims. A different
/// unrelated live data mode/content/timestamp must not change this hash.
fn witness(
    root: &Root,
    inventory: &Inventory,
    policy: &PolicyPin,
    account: &AccountPin,
    stored: &StoredObject,
    target: &str,
    record_sha: &str,
) -> Result<[u8; 32]> {
    let mut h = Witness::with_domain(DOMAIN);
    h.u64(root.store.var.mount_flags()?);
    h.u64(root.etc.mount_flags()?);
    for s in root.store.var.stamps().chain(root.etc.stamps()) {
        h.dir(s);
    }
    for l in [
        &root.objects,
        &root.records,
        &root.data,
        &root.config,
        &root.policy,
    ] {
        h.dir(l.stamp);
    }
    h.field(target.as_bytes());
    h.field(record_sha.as_bytes());
    h.file(policy.stamp);
    h.field(policy.sha256.as_bytes());
    account.installed_witness(&mut h);
    h.u64(u64::try_from(inventory.registrations.records.len())?);
    inventory.frame_legacy_records(&mut h, true)?;
    let [object, artifact, root_dir] = stored.stamps();
    h.dir(object);
    h.file(artifact);
    h.dir(root_dir);
    h.field(stored.raw_sha());
    Ok(h.finish_bytes())
}

#[cfg(test)]
mod tests {
    use super::super::{
        Record,
        native::{Identity, Stamp},
        policy::{self, Effective},
    };
    use super::*;
    fn manifest() -> Manifest {
        serde_json::from_value(serde_json::json!({
            "version":1,"profile":"service","id":"org.example.worker","entrypoint":"bin/worker",
            "resources":{"network":"none","cpu_quota_percent":50,"memory_max_bytes":67108864,"tasks_max":16}
        })).unwrap()
    }
    fn record(m: &Manifest) -> Record {
        let t = token(&m.id).unwrap();
        Record {
            schema: 1,
            id: m.id.clone(),
            token: t.clone(),
            sha256: "a".repeat(64),
            publisher: "b".repeat(64),
            manifest_sha256: "c".repeat(64),
            artifact_sha256: "d".repeat(64),
            policy_sha256: "e".repeat(64),
            install_plan_sha256: "f".repeat(64),
            account: Account {
                name: policy::account_name(&t).unwrap(),
                uid: 995,
                gid: 995,
            },
            effective: Effective {
                resources: m.resources.clone(),
                limit_nofile: 256,
            },
        }
    }
    #[test]
    fn historical_install_limits_are_not_current_activation_identity() {
        let m = manifest();
        let mut r = record(&m);
        let (t, d, p, msha, asha) = (
            r.token.clone(),
            r.sha256.clone(),
            r.publisher.clone(),
            r.manifest_sha256.clone(),
            r.artifact_sha256.clone(),
        );
        let check = |r: &Record| -> Result<()> {
            let raw = serde_json::to_vec(r)?;
            let record = RevisionRecord::decode(&raw, &t)?;
            verify_record_claims(&record, &t, &m, &d, &p, &msha, &asha)
        };
        check(&r).unwrap();
        r.effective.limit_nofile = 512;
        r.policy_sha256 = "1".repeat(64);
        r.install_plan_sha256 = "2".repeat(64);
        check(&r).unwrap();
        r.effective.resources.tasks_max += 1;
        assert!(check(&r).is_err());
        r.effective.resources = m.resources.clone();
        r.artifact_sha256 = "0".repeat(64);
        assert!(check(&r).is_err());
        r.artifact_sha256 = asha.clone();
        r.publisher = "0".repeat(64);
        assert!(check(&r).is_err());
    }
    #[test]
    fn previous_revision_claims_require_the_actual_original_row() -> Result<()> {
        use super::super::revisions::{
            ExpectedCurrent, MaterializationMetadata, RevisionId, TransitionFacts,
        };
        let m = manifest();
        let old_facts = record(&m);
        let t = &old_facts.token;
        let old = RevisionRecord::decode(&serde_json::to_vec(&old_facts)?, t)?;
        let current = old.current().unwrap();
        let expected = ExpectedCurrent::new(
            old.generation(),
            RevisionId::new(current.sha256(), current.publisher())?,
            old.raw_record_sha256(),
        )?;
        let new_id = RevisionId::new(&"1".repeat(64), &"2".repeat(64))?;
        let fresh = TransitionFacts::new(&"5".repeat(64), 512, &"6".repeat(64))?;
        let materialization = MaterializationMetadata::from_target(
            &old,
            &new_id,
            &"3".repeat(64),
            &"4".repeat(64),
            &fresh,
            m.resources.clone(),
        )?;
        let next = old.updated(&expected, &new_id, &materialization, &fresh)?;
        let actual = RevisionRecord::decode(next.canonical_bytes(), t)?;
        let previous = actual.previous().unwrap();
        let verify = |row: &Revision| {
            verify_revision_claims(
                &actual,
                row,
                t,
                &m,
                &old_facts.sha256,
                &old_facts.publisher,
                &old_facts.manifest_sha256,
                &old_facts.artifact_sha256,
            )
        };
        verify(previous)?;
        let equal_but_detached = (*previous).clone();
        assert!(verify(&equal_but_detached).is_err());
        assert!(verify(actual.current().unwrap()).is_err());
        // The legacy positive lane is still forbidden on the same mixed
        // wire, even though the explicit previous claim comparison works.
        assert!(
            verify_record_claims(
                &actual,
                t,
                &m,
                &old_facts.sha256,
                &old_facts.publisher,
                &old_facts.manifest_sha256,
                &old_facts.artifact_sha256
            )
            .is_err()
        );
        assert_eq!(
            previous.materialization_limit_nofile(),
            old_facts.effective.limit_nofile
        );
        Ok(())
    }

    #[test]
    fn witness_domain_and_unrelated_data_identity_are_separate() {
        let s = Stamp {
            id: Identity {
                mount: 9,
                dev: (8, 1),
                ino: 12,
                kind: libc::S_IFDIR,
            },
            mode: 0o700,
            uid: 995,
            gid: 995,
            links: 2,
            bytes: 4096,
            modified: (1, 0),
            changed: (1, 0),
        };
        let mut mutated = s;
        mutated.mode = 0o755;
        mutated.modified = (2, 0);
        mutated.changed = (2, 0);
        mutated.bytes = 8192;
        let digest = |mark: Stamp, strict: bool| {
            let mut h = Witness::with_domain(DOMAIN);
            if strict {
                h.dir(mark)
            } else {
                h.identity(mark)
            };
            h.finish_bytes()
        };
        assert_eq!(digest(s, false), digest(mutated, false));
        assert_ne!(digest(s, true), digest(mutated, true));
        let mut replaced = mutated;
        replaced.id.ino += 1;
        assert_ne!(digest(s, false), digest(replaced, false));
        let mut install = Witness::new();
        install.identity(s);
        assert_ne!(install.finish_bytes(), digest(s, false));
    }
}

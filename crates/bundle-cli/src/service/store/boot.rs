//! Passive explicit boot-enable proposal only. A plan is not a standing
//! grant, a unit-file mutation or authorization to run a service. Reuse
//! the original positive Store/owned-definition custody and one passive
//! authenticated manager session; no boot writer or start/reload/job.
use super::{
    Administrator, InstalledAuthority, Witness,
    lifecycle::{StartPositive, start_authority},
    native::{CHANGED, LifecycleCgroupRoot},
    owned_definition::OwnedDefinition,
    policy::hex,
};
use crate::service::{
    activation_plan::{ActivationRecord, Template},
    manager_transport::Manager,
};
use bundle_core::{Result, service::Resources};
use serde::Serialize;

const AUTHORITY_DOMAIN: &[u8] = b"Bundle.ServiceEnableBootAuthority.v1\0";
const TARGET: &str = "multi-user.target";

/// The exact immutable v2 template is the only positive boot-enable
/// profile in this first slice. Historical v1 manual lifecycle and
/// independent historical boot-state decoding/reduction stay unchanged.
fn check_predecessor(record: &ActivationRecord) -> Result<()> {
    if record.manager_expectation().template() != Template::OfflineV2 {
        return Err(
            "boot enable planning requires the exact offline-v2 activation; no automatic migration"
                .into(),
        );
    }
    if record.boot_grant().is_some() {
        return Err("service already has a standing boot grant".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub(in crate::service) struct EnableBootPlan {
    schema: u32,
    operation: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: String,
    predecessor_record_sha256: String,
    predecessor_boot_generation: u64,
    boot_generation: u64,
    installed_record_sha256: String,
    current_policy_sha256: String,
    unit_name: String,
    unit_sha256: String,
    guard_sha256: String,
    entry_sha256: String,
    entry_len: u64,
    account: String,
    uid: u32,
    gid: u32,
    resources: Resources,
    effective_memory_max_bytes: u64,
    limit_nofile: u32,
    current_limit_nofile_ceiling: u32,
    persistent: bool,
    target: &'static str,
    boot_link: String,
    configured_on_disk: bool,
    authority_sha256: String,
    boot_plan_sha256: String,
    start_requested: bool,
    boot_authorized: bool,
}

/// Pure rendering; the reviewed codec is the sole computation of B.
/// Additional review fields are derived from the exact original immutable
/// record and its actual independently admitted predecessor/policy facts,
/// not an alternative hash of arbitrarily serialized report JSON.
fn plan_for(
    record: &ActivationRecord,
    predecessor_sha256: &str,
    current_policy_sha256: &str,
    current_limit_nofile_ceiling: u32,
    authority_sha256: &str,
) -> Result<EnableBootPlan> {
    check_predecessor(record)?;
    let predecessor_generation = record.boot_generation();
    let grant = record.prepare_boot_grant(
        predecessor_sha256,
        predecessor_generation,
        current_policy_sha256,
        current_limit_nofile_ceiling,
        authority_sha256,
    )?;
    let expected = record.manager_expectation();
    Ok(EnableBootPlan {
        schema: 1,
        operation: "service_enable_boot_plan",
        id: record.id().into(),
        token: record.token().into(),
        sha256: record.digest().into(),
        publisher: record.publisher().into(),
        activation_plan_sha256: record.plan_sha256().into(),
        predecessor_record_sha256: grant.predecessor_record_sha256().into(),
        predecessor_boot_generation: predecessor_generation,
        boot_generation: predecessor_generation.checked_add(1).ok_or(CHANGED)?,
        installed_record_sha256: expected.installed_record_sha256().into(),
        current_policy_sha256: grant.current_policy_sha256().into(),
        unit_name: record.unit_name().into(),
        unit_sha256: record.unit_sha256().into(),
        guard_sha256: expected.guard_sha256().into(),
        entry_sha256: expected.entry_sha256().into(),
        entry_len: expected.entry_len(),
        account: expected.account_name().into(),
        uid: expected.uid(),
        gid: expected.gid(),
        resources: expected.signed_resources().clone(),
        effective_memory_max_bytes: expected.memory_max_bytes(),
        limit_nofile: expected.limit_nofile(),
        current_limit_nofile_ceiling: grant.current_limit_nofile_ceiling(),
        persistent: true,
        target: TARGET,
        boot_link: format!("/etc/systemd/system/{TARGET}.wants/{}", record.unit_name()),
        configured_on_disk: false,
        authority_sha256: grant.authority_sha256().into(),
        boot_plan_sha256: grant.boot_plan_sha256().into(),
        start_requested: false,
        boot_authorized: false,
    })
}

pub(in crate::service) fn enable_boot_plan(id: &str) -> Result<EnableBootPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open(&admin, id)?;
    let mut manager = Manager::open()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, installed.root().store_lock(), id, &paths)?;
    check_predecessor(owned.record())?;
    let positive = StartPositive::capture(&installed, &owned)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let absence = owned.boot_absence(&paths)?;

    // Same original lock, actual protected native pair/empty slot and
    // own cgroup, exact current positive admission, one complete search
    // inside the grouped fresh authenticated manager observation. The
    // callback brackets that complete disabled search with exact
    // pair/index checks rather than immediately duplicating it.
    let observed = manager.check_boot_observation(&admin, owned.key(), &epoch, |fresh_paths| {
        owned.check_unfenced_index()?;
        positive.current_full()?;
        quiet.current()?;
        absence.current(fresh_paths)?;
        quiet.current()?;
        owned.check_unfenced_index()
    })?;
    if observed.key() != owned.key()
        || observed.epoch() != &epoch
        || observed.paths().paths() != paths.paths()
    {
        return Err(CHANGED.into());
    }
    // The final actual manager target/disk/path/epoch observation already
    // succeeded. Recheck shorter original native custody, not a second
    // full tree/search or a new manager connection.
    owned.check_unfenced_index()?;
    positive.current_short()?;
    absence.current_custody(observed.paths())?;
    quiet.current()?;
    owned.check_unfenced_index()?;

    let mut witness = Witness::with_domain(AUTHORITY_DOMAIN);
    witness.field(&start_authority(&positive, &quiet, &epoch));
    witness.field(absence.sha256());
    witness.field(observed.authority_sha256());
    let authority = hex(&witness.finish_bytes());
    let current = installed.current_policy_evidence()?;
    let plan = plan_for(
        owned.record(),
        &hex(owned.record_sha256()),
        current.policy_sha256,
        current.limit_nofile,
        &authority,
    )?;
    manager.require_passive_live()?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::activation_plan::{
        test_activation_plan, test_activation_plan_v2, test_boot_aware_record,
    };
    use sha2::{Digest, Sha256};

    #[test]
    fn enable_boot_plan_projection_uses_exact_codec_hash_and_generation() {
        let current_policy = "a".repeat(64);
        let authority = "b".repeat(64);
        let legacy = ActivationRecord::from_generated(&test_activation_plan_v2()).unwrap();
        let disabled = test_boot_aware_record(false);
        let mut hashes = Vec::new();
        for (record, predecessor_generation, next_generation) in
            [(&legacy, 0, 1), (&disabled, 2, 3)]
        {
            let prior = hex(&Sha256::digest(record.encode().unwrap()));
            let ceiling = record.manager_expectation().limit_nofile();
            let expected = record
                .prepare_boot_grant(
                    &prior,
                    predecessor_generation,
                    &current_policy,
                    ceiling,
                    &authority,
                )
                .unwrap();
            let plan = plan_for(record, &prior, &current_policy, ceiling, &authority).unwrap();
            let json = serde_json::to_value(plan).unwrap();
            assert_eq!(json["operation"], "service_enable_boot_plan");
            assert_eq!(json["activation_plan_sha256"], record.plan_sha256());
            assert_eq!(json["predecessor_record_sha256"], prior);
            assert_eq!(json["predecessor_boot_generation"], predecessor_generation);
            assert_eq!(json["boot_generation"], next_generation);
            assert_eq!(json["boot_plan_sha256"], expected.boot_plan_sha256());
            assert_eq!(json["current_policy_sha256"], current_policy);
            assert_eq!(json["authority_sha256"], authority);
            assert_eq!(json["current_limit_nofile_ceiling"], ceiling);
            assert_eq!(json["limit_nofile"], ceiling);
            assert_eq!(json["unit_sha256"], record.unit_sha256());
            assert_eq!(json["persistent"], true);
            assert_eq!(json["target"], TARGET);
            assert_eq!(
                json["boot_link"],
                format!("/etc/systemd/system/{TARGET}.wants/{}", record.unit_name())
            );
            assert_eq!(json["configured_on_disk"], false);
            assert_eq!(json["start_requested"], false);
            assert_eq!(json["boot_authorized"], false);
            assert!(
                plan_for(
                    record,
                    &"c".repeat(64),
                    &current_policy,
                    ceiling,
                    &authority
                )
                .is_err()
            );
            if ceiling > 0 {
                assert!(
                    plan_for(record, &prior, &current_policy, ceiling - 1, &authority).is_err()
                );
            }
            hashes.push(expected.boot_plan_sha256().to_owned());
        }
        assert_ne!(hashes[0], hashes[1]);
    }

    #[test]
    fn enable_boot_plan_requires_exact_offline_v2_disabled_predecessor() {
        let historical_v1 = ActivationRecord::from_generated(&test_activation_plan()).unwrap();
        assert!(check_predecessor(&historical_v1).is_err());
        assert!(check_predecessor(&test_boot_aware_record(true)).is_err());
        assert!(check_predecessor(&test_boot_aware_record(false)).is_ok());
    }
}

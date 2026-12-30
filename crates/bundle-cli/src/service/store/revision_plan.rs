//! Passive, exact revision transition proposals. The actual selected source
//! or retained previous revision and the original canonical registration
//! inventory are held under one shared Store lock. No object or record is
//! staged/published, no manager reference/job/reload is requested, and no
//! lifecycle/boot authority is inferred. The successor is pure metadata
//! computed only after H; a later explicit transaction must reacquire all
//! actual evidence exclusively and review the original approved H again.
use super::{
    Administrator, StoreLock, Witness,
    account::Account,
    native::CHANGED,
    policy::hex,
    revision_absence::RevisionDefinitionAbsence,
    revision_targets::{RemoveTarget, RollbackTarget, UpdateTarget},
    revisions::{
        ExpectedCurrent, MaterializationMetadata, Revision, RevisionId, RevisionRecord, State,
        TransitionFacts,
    },
};
use crate::service::{
    manager::UnitKey,
    manager_transport::{DefinitionExpected, Manager, ManagerEpoch, UnitPaths},
};
use bundle_core::{Result, service::Resources};
use bundle_format::service::VerifiedServiceSnapshot;
use serde::Serialize;
use sha2::{Digest, Sha256};

const AUTHORITY_DOMAIN: &[u8] = b"Bundle.ServiceRevisionPlanAuthority.v1\0";
const UPDATE_DOMAIN: &[u8] = b"Bundle.ServiceUpdatePlan.v1\0";
const ROLLBACK_DOMAIN: &[u8] = b"Bundle.ServiceRollbackPlan.v1\0";
const REMOVE_DOMAIN: &[u8] = b"Bundle.ServiceRemovePlan.v1\0";
const BLOCKED: &str =
    "service revision proposal requires an exact installed registration and target";

#[derive(Clone, Copy, Eq, PartialEq)]
enum Operation {
    Update,
    Rollback,
    Remove,
}
impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Update => "service_update_plan",
            Self::Rollback => "service_rollback_plan",
            Self::Remove => "service_remove_plan",
        }
    }
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Update => UPDATE_DOMAIN,
            Self::Rollback => ROLLBACK_DOMAIN,
            Self::Remove => REMOVE_DOMAIN,
        }
    }
    fn intent(self) -> &'static str {
        match self {
            Self::Update => "materialize_and_select_new_revision",
            Self::Rollback => "select_retained_previous_revision",
            Self::Remove => "record_logical_removal_retain_all_revisions",
        }
    }
    fn successor_state(self) -> State {
        match self {
            Self::Update | Self::Rollback => State::Installed,
            Self::Remove => State::Removed,
        }
    }
}

/// A borrowed projection of the actual positive target's verified facts.
/// In the pure projection below these are metadata, not file/lock/policy
/// authority. A rollback retains the original immutable materialization
/// row; the fresh admission is a separate fact. Removal has none of these.
struct PositiveFacts<'a> {
    identity: &'a RevisionId,
    manifest_sha256: &'a str,
    artifact_sha256: &'a str,
    resources: &'a Resources,
    policy_sha256: &'a str,
    limit_nofile: u32,
    previous: Option<&'a Revision>,
}

#[derive(Serialize)]
struct HistoricalMaterialization {
    policy_sha256: String,
    plan_sha256: String,
    limit_nofile: u32,
}
#[derive(Serialize)]
struct TargetReport {
    kind: &'static str,
    sha256: String,
    publisher: String,
    manifest_sha256: String,
    artifact_sha256: String,
    resources: Resources,
    // Explicit null for a proposed new materialization. A rollback's old
    // admission is immutable and must not be replaced by the current one.
    historical_materialization: Option<HistoricalMaterialization>,
}
#[derive(Serialize)]
struct PlanBody {
    schema: u32,
    operation: &'static str,
    id: String,
    token: String,
    predecessor_schema: u32,
    predecessor_generation: u64,
    predecessor_record_sha256: String,
    predecessor_state: State,
    current: Revision,
    previous: Option<Revision>,
    retired: Vec<Revision>,
    account: Account,
    target: Option<TargetReport>,
    current_policy_sha256: Option<String>,
    current_limit_nofile_ceiling: Option<u32>,
    next_generation: u64,
    successor_state: State,
    authority_sha256: String,
    manager_observation: &'static str,
    intent: &'static str,
    read_only: bool,
    start_requested: bool,
    stop_requested: bool,
    reload_requested: bool,
    boot_authorized: bool,
    manager_job_requested: bool,
    installed_revision_changed: bool,
    data_or_config_changed: bool,
}
#[derive(Serialize)]
pub(in crate::service) struct RevisionPlan {
    #[serde(flatten)]
    body: PlanBody,
    plan_sha256: String,
    // Deliberately NOT an input to H: the pure successor itself contains
    // the transition's H (and for Update the fresh materialization H).
    proposed_record_sha256: String,
}

fn expected_registration(record: &RevisionRecord) -> Result<ExpectedCurrent> {
    let current = record.current().ok_or(BLOCKED)?;
    if record.state() != State::Installed {
        return Err(BLOCKED.into());
    }
    ExpectedCurrent::new(
        record.generation(),
        RevisionId::new(current.sha256(), current.publisher())?,
        record.raw_record_sha256(),
    )
}

fn target_report(
    operation: Operation,
    record: &RevisionRecord,
    positive: Option<&PositiveFacts<'_>>,
) -> Result<Option<TargetReport>> {
    let historical = match (operation, positive) {
        (Operation::Remove, None) => return Ok(None),
        (Operation::Update, Some(facts)) if facts.previous.is_none() => None,
        (Operation::Rollback, Some(facts)) => {
            let previous = facts.previous.ok_or(BLOCKED)?;
            // The actual rollback target comes from the SAME original
            // selected registration's previous slot, not equal-looking
            // detached metadata, old current or any retired revision.
            if !record
                .previous()
                .is_some_and(|row| std::ptr::eq(row, previous))
                || previous.sha256() != facts.identity.sha256()
                || previous.publisher() != facts.identity.publisher()
                || previous.manifest_sha256() != facts.manifest_sha256
                || previous.artifact_sha256() != facts.artifact_sha256
                || previous.resources() != facts.resources
            {
                return Err(BLOCKED.into());
            }
            Some(HistoricalMaterialization {
                policy_sha256: previous.materialization_policy_sha256().into(),
                plan_sha256: previous.materialization_plan_sha256().into(),
                limit_nofile: previous.materialization_limit_nofile(),
            })
        }
        _ => return Err(BLOCKED.into()),
    };
    let facts = positive.ok_or(BLOCKED)?;
    Ok(Some(TargetReport {
        kind: match operation {
            Operation::Update => "new_signed_artifact",
            Operation::Rollback => "retained_previous",
            Operation::Remove => return Err(BLOCKED.into()),
        },
        sha256: facts.identity.sha256().into(),
        publisher: facts.identity.publisher().into(),
        manifest_sha256: facts.manifest_sha256.into(),
        artifact_sha256: facts.artifact_sha256.into(),
        resources: facts.resources.clone(),
        historical_materialization: historical,
    }))
}

fn hash_plan(operation: Operation, body: &PlanBody) -> Result<String> {
    let bytes = serde_json::to_vec(body)?;
    let mut h = Sha256::new();
    h.update(operation.domain());
    h.update(u64::try_from(bytes.len())?.to_be_bytes());
    h.update(bytes);
    Ok(hex(&h.finalize()))
}

/// Pure canonical plan projection and deterministic successor validation.
/// This does not create a transition permit. The actual coordinator below
/// supplies the original held source/admission/absence evidence; tests may
/// exercise only this pure metadata computation. H binds the body before
/// the exact audited successor is computed, eliminating a hash cycle.
fn plan_for(
    operation: Operation,
    record: &RevisionRecord,
    positive: Option<PositiveFacts<'_>>,
    authority: &[u8; 32],
) -> Result<(RevisionPlan, RevisionRecord)> {
    let expected = expected_registration(record)?;
    let current = record.current().ok_or(BLOCKED)?;
    let next_generation = record
        .generation()
        .checked_add(1)
        .ok_or("service revision generation exhausted")?;
    let report_target = target_report(operation, record, positive.as_ref())?;
    let body = PlanBody {
        schema: 1,
        operation: operation.name(),
        id: record.id().into(),
        token: record.token().into(),
        predecessor_schema: record.schema(),
        predecessor_generation: record.generation(),
        predecessor_record_sha256: record.raw_record_sha256().into(),
        predecessor_state: record.state(),
        current: current.clone(),
        previous: record.previous().cloned(),
        retired: record.retired().to_vec(),
        account: record.account().clone(),
        target: report_target,
        current_policy_sha256: positive.as_ref().map(|facts| facts.policy_sha256.into()),
        current_limit_nofile_ceiling: positive.as_ref().map(|facts| facts.limit_nofile),
        next_generation,
        successor_state: operation.successor_state(),
        authority_sha256: hex(authority),
        manager_observation: "definition_absent_unloaded",
        intent: operation.intent(),
        read_only: true,
        start_requested: false,
        stop_requested: false,
        reload_requested: false,
        boot_authorized: false,
        manager_job_requested: false,
        installed_revision_changed: false,
        data_or_config_changed: false,
    };
    let h = hash_plan(operation, &body)?;
    let successor = match (operation, positive) {
        (Operation::Update, Some(facts)) => {
            let fresh = TransitionFacts::new(facts.policy_sha256, facts.limit_nofile, &h)?;
            let materialization = MaterializationMetadata::from_target(
                record,
                facts.identity,
                facts.manifest_sha256,
                facts.artifact_sha256,
                &fresh,
                facts.resources.clone(),
            )?;
            record.updated(&expected, facts.identity, &materialization, &fresh)?
        }
        (Operation::Rollback, Some(facts)) => {
            let fresh = TransitionFacts::new(facts.policy_sha256, facts.limit_nofile, &h)?;
            record.rolled_back(&expected, facts.identity, &fresh)?
        }
        (Operation::Remove, None) => record.removed(&expected, &h)?,
        _ => return Err(BLOCKED.into()),
    };
    if successor.schema() != 2
        || successor.id() != record.id()
        || successor.token() != record.token()
        || successor.account() != record.account()
        || successor.generation() != next_generation
        || successor.state() != operation.successor_state()
    {
        return Err(CHANGED.into());
    }
    let proposed_record_sha256 = successor.raw_record_sha256().to_owned();
    Ok((
        RevisionPlan {
            body,
            plan_sha256: h,
            proposed_record_sha256,
        },
        successor,
    ))
}

/// The sole concrete set of actual readonly target carriers. Their own
/// original shared Store lock and Administrator are the ones borrowed for
/// the manager and native definition-absence component. No reacquisition,
/// detached metadata permit or generic caller-supplied positive witness.
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
enum PreparedTarget<'a> {
    Update(UpdateTarget<'a>),
    Rollback(RollbackTarget<'a>),
    Remove(RemoveTarget<'a>),
}
impl PreparedTarget<'_> {
    fn operation(&self) -> Operation {
        match self {
            Self::Update(_) => Operation::Update,
            Self::Rollback(_) => Operation::Rollback,
            Self::Remove(_) => Operation::Remove,
        }
    }
    fn original_context(&self) -> (&Administrator, &StoreLock, &RevisionRecord, &[u8; 32]) {
        match self {
            Self::Update(t) => (
                t.administrator(),
                t.store_lock(),
                t.selected(),
                t.authority_sha256(),
            ),
            Self::Rollback(t) => (
                t.administrator(),
                t.store_lock(),
                t.selected(),
                t.authority_sha256(),
            ),
            Self::Remove(t) => (
                t.administrator(),
                t.store_lock(),
                t.selected(),
                t.authority_sha256(),
            ),
        }
    }
    fn current_full(&self) -> Result<()> {
        match self {
            Self::Update(t) => t.current_full(),
            Self::Rollback(t) => t.current_full(),
            Self::Remove(t) => t.current_full(),
        }
    }
    fn current_custody(&self) -> Result<()> {
        match self {
            Self::Update(t) => t.current_custody(),
            Self::Rollback(t) => t.current_custody(),
            Self::Remove(t) => t.current_custody(),
        }
    }
    fn contains_installed_registration(&self, token: &str) -> bool {
        match self {
            Self::Update(t) => t.contains_installed_registration(token),
            Self::Rollback(t) => t.contains_installed_registration(token),
            Self::Remove(t) => t.contains_installed_registration(token),
        }
    }
    fn check_activation_membership(&self, absence: &RevisionDefinitionAbsence<'_>) -> Result<()> {
        if absence
            .activation_tokens()
            .any(|token| !self.contains_installed_registration(token))
        {
            return Err("an activation record has no exact installed registration; inspect before revision planning".into());
        }
        Ok(())
    }
    fn positive(&self) -> Option<PositiveFacts<'_>> {
        match self {
            Self::Update(t) => Some(PositiveFacts {
                identity: t.target_identity(),
                manifest_sha256: t.target_manifest_sha256(),
                artifact_sha256: t.target_artifact_sha256(),
                resources: t.target_resources(),
                policy_sha256: t.current_policy_sha256(),
                limit_nofile: t.current_limit_nofile_ceiling(),
                previous: None,
            }),
            Self::Rollback(t) => Some(PositiveFacts {
                identity: t.target_identity(),
                manifest_sha256: t.target_manifest_sha256(),
                artifact_sha256: t.target_artifact_sha256(),
                resources: t.target_resources(),
                policy_sha256: t.current_policy_sha256(),
                limit_nofile: t.current_limit_nofile_ceiling(),
                previous: Some(t.previous()),
            }),
            Self::Remove(_) => None,
        }
    }
}

fn composite(
    operation: Operation,
    target_authority: &[u8; 32],
    absence: &RevisionDefinitionAbsence<'_>,
    epoch: &ManagerEpoch,
    paths: &UnitPaths,
) -> [u8; 32] {
    let mut h = Witness::with_domain(AUTHORITY_DOMAIN);
    h.field(operation.name().as_bytes());
    h.field(target_authority);
    h.field(absence.authority_sha256());
    h.field(epoch.sha256());
    h.field(epoch.boot_sha256());
    h.u64(paths.paths().len() as u64);
    for path in paths.paths() {
        h.field(path.as_bytes());
    }
    h.finish_bytes()
}

fn observe(target: &PreparedTarget<'_>) -> Result<RevisionPlan> {
    let (admin, store, record, target_authority) = target.original_context();
    let key = UnitKey::from_id(record.id())?;
    if key.token() != record.token() || record.state() != State::Installed {
        return Err(CHANGED.into());
    }
    // One passive authenticated session. The actual full target proof and
    // native capture occur inside its grouped absence observation, before
    // the final fresh typed manager state and authenticated owner/drain.
    // No dummy ActivationRecord/A, RefUnit, LoadUnit, job or daemon reload.
    let mut manager = Manager::open()?;
    let mut absence = None;
    let (epoch, paths) = manager.check_definition_observation(
        admin,
        &key,
        DefinitionExpected::Absent,
        None,
        |_, paths| {
            target.current_full()?;
            let native = RevisionDefinitionAbsence::capture(&admin.0, store, &key, paths)?;
            target.check_activation_membership(&native)?;
            absence = Some(native);
            Ok(())
        },
    )?;
    let absence = absence.ok_or(CHANGED)?;
    if absence.key() != &key {
        return Err(CHANGED.into());
    }
    // After the final manager drain keep original record/target-policy/
    // account and the same local/cgroup/index custody current. No new
    // full package scan or extra manager operation after that observation.
    target.current_custody()?;
    absence.current_custody(&paths)?;
    target.check_activation_membership(&absence)?;
    let authority = composite(
        target.operation(),
        target_authority,
        &absence,
        &epoch,
        &paths,
    );
    let (report, _proposed) = plan_for(target.operation(), record, target.positive(), &authority)?;
    manager.require_passive_live()?;
    Ok(report)
}

pub(in crate::service) fn update_plan(
    admin: &Administrator,
    id: &str,
    snapshot: &VerifiedServiceSnapshot,
) -> Result<RevisionPlan> {
    bundle_core::service::validate_id(id)?;
    observe(&PreparedTarget::Update(UpdateTarget::capture(
        admin, id, snapshot,
    )?))
}

pub(in crate::service) fn rollback_plan(id: &str) -> Result<RevisionPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    observe(&PreparedTarget::Rollback(RollbackTarget::capture(
        &admin, id,
    )?))
}

pub(in crate::service) fn remove_plan(id: &str) -> Result<RevisionPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    observe(&PreparedTarget::Remove(RemoveTarget::capture(&admin, id)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::store::{
        Record,
        policy::{self, Effective},
    };
    use bundle_core::service::Network;

    fn h(char: char) -> String {
        char.to_string().repeat(64)
    }
    fn original() -> Record {
        let id = "org.example.revision-plan".to_owned();
        let token = policy::token(&id).unwrap();
        Record {
            schema: 1,
            id,
            token: token.clone(),
            sha256: h('a'),
            publisher: h('b'),
            manifest_sha256: h('c'),
            artifact_sha256: h('d'),
            policy_sha256: h('e'),
            install_plan_sha256: h('f'),
            account: Account {
                name: policy::account_name(&token).unwrap(),
                uid: 1001,
                gid: 1002,
            },
            effective: Effective {
                resources: Resources {
                    network: Network::None,
                    cpu_quota_percent: 50,
                    memory_max_bytes: 67_108_864,
                    tasks_max: 16,
                },
                limit_nofile: 256,
            },
        }
    }
    fn decode(record: &Record) -> RevisionRecord {
        RevisionRecord::decode(&serde_json::to_vec(record).unwrap(), &record.token).unwrap()
    }
    struct NewMetadata {
        identity: RevisionId,
        manifest: String,
        artifact: String,
        resources: Resources,
        policy: String,
        nofile: u32,
    }
    impl NewMetadata {
        fn fixture() -> Self {
            let mut resources = original().effective.resources;
            resources.cpu_quota_percent = 75;
            Self {
                identity: RevisionId::new(&h('1'), &h('2')).unwrap(),
                manifest: h('3'),
                artifact: h('4'),
                resources,
                policy: h('5'),
                nofile: 128,
            }
        }
        fn facts(&self) -> PositiveFacts<'_> {
            PositiveFacts {
                identity: &self.identity,
                manifest_sha256: &self.manifest,
                artifact_sha256: &self.artifact,
                resources: &self.resources,
                policy_sha256: &self.policy,
                limit_nofile: self.nofile,
                previous: None,
            }
        }
    }
    fn update_fixture(record: &RevisionRecord) -> (RevisionPlan, RevisionRecord) {
        plan_for(
            Operation::Update,
            record,
            Some(NewMetadata::fixture().facts()),
            &[0x71; 32],
        )
        .unwrap()
    }
    fn assert_no_actions(report: &RevisionPlan) {
        let value = serde_json::to_value(report).unwrap();
        assert_eq!(value["read_only"], true);
        for key in [
            "start_requested",
            "stop_requested",
            "reload_requested",
            "boot_authorized",
            "manager_job_requested",
            "installed_revision_changed",
            "data_or_config_changed",
        ] {
            assert_eq!(value[key], false);
        }
        assert_eq!(value["manager_observation"], "definition_absent_unloaded");
        assert!(value.get("activation_plan_sha256").is_none());
    }
    #[test]
    fn pure_update_plan_and_proposed_successor_have_independent_exact_golden() {
        let predecessor = decode(&original());
        let (report, proposed) = update_fixture(&predecessor);
        // Independently canonicalized old raw record, plan body/length/domain
        // and schema-2 successor including the resulting materialization H.
        assert_eq!(
            predecessor.raw_record_sha256(),
            "cee2f68ea6d59337a7cd2244596c48c8a944ef20f9dbdfd53b88ba2609c3ed1b"
        );
        assert_eq!(serde_json::to_vec(&report.body).unwrap().len(), 2137);
        assert_eq!(
            report.plan_sha256,
            "01c7078309955beba9bea76a036d950a6b25b7ad6cde96a443a380e1e7437cec"
        );
        assert_eq!(proposed.canonical_bytes().len(), 2090);
        assert_eq!(
            report.proposed_record_sha256,
            "6b9bbb19c0c2c2a2bbbd36fa49974cb109b2eb4d1f831a13417a282c48ad6d22"
        );
        assert_eq!(report.proposed_record_sha256, proposed.raw_record_sha256());
        assert_eq!(proposed.generation(), 2);
        assert_eq!(proposed.previous(), predecessor.current());
        assert_eq!(
            proposed.current().unwrap().materialization_plan_sha256(),
            report.plan_sha256
        );
        assert_eq!(
            proposed.current().unwrap().materialization_policy_sha256(),
            h('5')
        );
        assert_eq!(
            proposed.current().unwrap().materialization_limit_nofile(),
            128
        );
        assert_eq!(
            report.body.target.as_ref().unwrap().kind,
            "new_signed_artifact"
        );
        assert!(
            report
                .body
                .target
                .as_ref()
                .unwrap()
                .historical_materialization
                .is_none()
        );
        assert_eq!(report.body.predecessor_schema, 1);
        assert_eq!(report.body.predecessor_generation, 1);
        assert_no_actions(&report);
        let readback =
            RevisionRecord::decode(proposed.canonical_bytes(), proposed.token()).unwrap();
        assert_eq!(readback.raw_record_sha256(), report.proposed_record_sha256);
        assert_eq!(
            update_fixture(&predecessor).0.plan_sha256,
            report.plan_sha256
        );
    }

    #[test]
    fn pure_revision_h_binds_predecessor_and_actual_target_approval_projection() {
        let predecessor = decode(&original());
        let (initial, _) = update_fixture(&predecessor);
        let changed = |record: &RevisionRecord, target: &NewMetadata, authority: &[u8; 32]| {
            plan_for(Operation::Update, record, Some(target.facts()), authority)
                .unwrap()
                .0
                .plan_sha256
        };
        let mut changed_record = original();
        changed_record.install_plan_sha256 = h('0');
        // Same D/P but different exact predecessor bytes must require review.
        assert_ne!(
            changed(
                &decode(&changed_record),
                &NewMetadata::fixture(),
                &[0x71; 32]
            ),
            initial.plan_sha256
        );
        assert_ne!(
            changed(&predecessor, &NewMetadata::fixture(), &[0x72; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.identity = RevisionId::new(&h('6'), &h('2')).unwrap();
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.identity = RevisionId::new(&h('1'), &h('6')).unwrap();
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.manifest = h('6');
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.artifact = h('6');
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.resources.tasks_max += 1;
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.policy = h('6');
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
        let mut target = NewMetadata::fixture();
        target.nofile += 1;
        assert_ne!(
            changed(&predecessor, &target, &[0x71; 32]),
            initial.plan_sha256
        );
    }

    #[test]
    fn pure_rollback_reviews_only_exact_previous_and_preserves_old_materialization() {
        let a = decode(&original());
        let (update, b) = update_fixture(&a);
        let previous = b.previous().unwrap();
        let identity = RevisionId::new(previous.sha256(), previous.publisher()).unwrap();
        let fresh_policy = h('7');
        let facts = || PositiveFacts {
            identity: &identity,
            manifest_sha256: previous.manifest_sha256(),
            artifact_sha256: previous.artifact_sha256(),
            resources: previous.resources(),
            policy_sha256: &fresh_policy,
            limit_nofile: 64,
            previous: Some(previous),
        };
        let (report, proposed) =
            plan_for(Operation::Rollback, &b, Some(facts()), &[0x71; 32]).unwrap();
        assert_ne!(report.plan_sha256, update.plan_sha256);
        assert_eq!(report.body.predecessor_record_sha256, b.raw_record_sha256());
        assert_eq!(report.body.predecessor_generation, 2);
        assert_eq!(
            report.body.target.as_ref().unwrap().kind,
            "retained_previous"
        );
        let historical = report
            .body
            .target
            .as_ref()
            .unwrap()
            .historical_materialization
            .as_ref()
            .unwrap();
        assert_eq!(historical.policy_sha256, h('e'));
        assert_eq!(historical.plan_sha256, h('f'));
        assert_eq!(historical.limit_nofile, 256);
        assert_eq!(
            report.body.current_policy_sha256.as_deref(),
            Some(fresh_policy.as_str())
        );
        assert_eq!(report.body.current_limit_nofile_ceiling, Some(64));
        assert_eq!(proposed.generation(), 3);
        assert_eq!(proposed.current(), a.current());
        assert_eq!(proposed.previous(), b.current());
        assert_eq!(proposed.raw_record_sha256(), report.proposed_record_sha256);
        assert_no_actions(&report);
        let detached = previous.clone();
        let mut mismatched = facts();
        mismatched.previous = Some(&detached);
        assert!(plan_for(Operation::Rollback, &b, Some(mismatched), &[0x71; 32]).is_err());
        let mut mismatched = facts();
        mismatched.manifest_sha256 = "0";
        assert!(plan_for(Operation::Rollback, &b, Some(mismatched), &[0x71; 32]).is_err());
        assert!(plan_for(Operation::Rollback, &a, Some(facts()), &[0x71; 32]).is_err());
    }

    #[test]
    fn pure_remove_proposal_has_no_positive_claim_and_preserves_all_reservations() {
        let a = decode(&original());
        let (_, b) = update_fixture(&a);
        let (report, removed) = plan_for(Operation::Remove, &b, None, &[0x71; 32]).unwrap();
        let json = serde_json::to_value(&report).unwrap();
        assert!(json["target"].is_null());
        assert!(json["current_policy_sha256"].is_null());
        assert!(json["current_limit_nofile_ceiling"].is_null());
        assert_eq!(json["successor_state"], "removed");
        assert_eq!(removed.state(), State::Removed);
        assert_eq!(removed.generation(), 3);
        assert!(removed.current().is_none());
        assert!(removed.previous().is_none());
        assert_eq!(removed.retired().len(), 2);
        assert_eq!(removed.account(), b.account());
        for row in b.owned_revisions() {
            assert!(removed.owned_revisions().any(|r| r == row));
        }
        assert_eq!(report.proposed_record_sha256, removed.raw_record_sha256());
        assert_no_actions(&report);
        assert!(plan_for(Operation::Remove, &removed, None, &[0x71; 32]).is_err());
        assert!(
            plan_for(
                Operation::Remove,
                &b,
                Some(NewMetadata::fixture().facts()),
                &[0x71; 32]
            )
            .is_err()
        );
        assert!(plan_for(Operation::Update, &b, None, &[0x71; 32]).is_err());
        assert!(plan_for(Operation::Rollback, &b, None, &[0x71; 32]).is_err());
        // Codec must reject a reserved D even under another publisher.
        let mut repeated = NewMetadata::fixture();
        repeated.identity = RevisionId::new(&h('a'), &h('8')).unwrap();
        assert!(plan_for(Operation::Update, &b, Some(repeated.facts()), &[0x71; 32]).is_err());
    }
}

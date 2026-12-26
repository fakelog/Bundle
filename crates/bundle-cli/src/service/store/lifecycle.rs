//! Explicit service lifecycle: current positive Start versus historical
//! Stop. Both retain the one original Store lock and exact historical
//! definition. A durable per-token fence precedes the sole manager
//! reference/job; no start, stop, or marker clearance is inferred from
//! manager acknowledgements alone.
use super::{
    Administrator, InstalledAuthority, Root, StoreLock, Witness,
    installed::PayloadStoragePin,
    materialize::MaterializedEntryPin,
    native::{
        CHANGED, ExecutableObservation, GuardPin, LifecycleCgroupRoot, LiveCgroup, PayloadPin,
        QuiescentCgroup, ServiceMainPin, StoppedCgroup,
    },
    owned_definition::{OwnedDefinition, pending_status},
    pending_fence::{
        FenceProgress, LifecyclePreflight, PendingFence, PendingObservation, PendingStage,
    },
    policy::{hex, token, valid_sha},
};
use crate::service::{
    activation_plan::ActivationRecord,
    manager::{
        CheckError, FileState, LoadedObservation, PostJobDiagnostic, ServiceOutcome, UnitKey,
        UnitPhase,
    },
    manager_jobs::{self, After, Operation, Preflight, ReportedDone},
    manager_transport::{
        LifecycleFinalObserved, LifecycleJobObserved, LifecycleJobOutcome, LifecycleRefOutcome,
        Manager, ManagerEpoch, ReferenceBaseline, TransportError, UnitPaths, reference_baseline,
    },
};
use bundle_core::{Result, service::Resources};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const START_AUTH: &[u8] = b"Bundle.ServiceStartAuthority.v1\0";
const START_PLAN: &[u8] = b"Bundle.ServiceStartPlan.v1\0";
const RESTART_AUTH: &[u8] = b"Bundle.ServiceRestartAuthority.v1\0";
const RESTART_PLAN: &[u8] = b"Bundle.ServiceRestartPlan.v1\0";
const STOP_AUTH: &[u8] = b"Bundle.ServiceStopAuthority.v1\0";
const STOP_OPERATION: &[u8] = b"Bundle.ServiceStopOperation.v1\0";
const BLOCKED: &str = "service lifecycle proof unavailable or changed";
const GUARD_WAIT: Duration = Duration::from_secs(25);
const GUARD_POLL: Duration = Duration::from_millis(50);

fn same_epoch(a: &ManagerEpoch, b: &ManagerEpoch) -> bool {
    a.sha256() == b.sha256() && a.boot_sha256() == b.boot_sha256()
}
fn validate_approval(id: &str, d: &str, p: &str, h: &str, confirm: bool) -> Result<()> {
    bundle_core::service::validate_id(id)?;
    if !confirm || !valid_sha(d) || !valid_sha(p) || !valid_sha(h) {
        return Err("service lifecycle requires exact lowercase digest, publisher, plan SHA-256 and --confirm".into());
    }
    Ok(())
}
fn exact_context(
    owned: &OwnedDefinition<'_>,
    expected_epoch: &ManagerEpoch,
    key: &UnitKey,
    record: &ActivationRecord,
    epoch: &ManagerEpoch,
) -> Result<()> {
    if !std::ptr::eq(owned.record(), record)
        || owned.key() != key
        || !same_epoch(expected_epoch, epoch)
    {
        return Err(CHANGED.into());
    }
    Ok(())
}
fn match_revision(owned: &OwnedDefinition<'_>, digest: &str, publisher: &str) -> Result<()> {
    if owned.record().digest() != digest || owned.record().publisher() != publisher {
        return Err(BLOCKED.into());
    }
    Ok(())
}
fn phase_label(p: UnitPhase) -> &'static str {
    match p {
        UnitPhase::Inactive => "inactive",
        UnitPhase::Running => "running",
        UnitPhase::Failed => "failed",
        UnitPhase::Transitional => "transitional",
    }
}
fn outcome_label(o: ServiceOutcome) -> &'static str {
    match o {
        ServiceOutcome::Success => "success",
        ServiceOutcome::KnownFailure => "known_failure",
    }
}

/// Historical manager state is compared without positive resource ceilings.
/// A dynamic effective-limit drift cannot prevent reduction of the exact
/// original owned unit and invocation.
fn same_observation(a: &LoadedObservation, b: &LoadedObservation) -> bool {
    a.unit() == b.unit()
        && a.main_pid() == b.main_pid()
        && a.control_pid() == b.control_pid()
        && a.outcome() == b.outcome()
        && a.configuration_argv() == b.configuration_argv()
}
fn quiet_observation(observed: Option<&LoadedObservation>) -> bool {
    match observed {
        None => true, // authenticated exact NotLoaded; actual cgroup required separately
        Some(o) => matches!(
            manager_jobs::before(Operation::Stop, o),
            Preflight::NotRunningNeedsEmptyCgroup(_)
        ),
    }
}

/// Initial/readonly historical witness or the exact temporary pending
/// stage during the sole prepublication Stop recheck. No generic name
/// exemption and no positive-policy or code dependency.
pub(in crate::service) struct OwnedObservation<'a> {
    owned: &'a OwnedDefinition<'a>,
    epoch: &'a ManagerEpoch,
    staged: Option<(&'a PendingStage, &'a PreparedStop<'a>)>,
}
impl OwnedObservation<'_> {
    pub(in crate::service) fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<()> {
        exact_context(self.owned, self.epoch, key, record, epoch)?;
        match self.staged {
            None => self.owned.current_unfenced(paths),
            Some((stage, prepared)) => stage.current_stop(prepared, paths),
        }
    }
}

pub(super) struct StartPositive<'a> {
    installed: &'a InstalledAuthority<'a>,
    owned: &'a OwnedDefinition<'a>,
    guard: GuardPin,
    entry: MaterializedEntryPin<'a>,
    storage: PayloadStoragePin<'a>,
}
impl<'a> StartPositive<'a> {
    pub(super) fn capture(
        installed: &'a InstalledAuthority<'a>,
        owned: &'a OwnedDefinition<'a>,
    ) -> Result<Self> {
        // An enabled standing boot grant is not current manual positive
        // admission. Reject before acquiring guard/payload proofs, even
        // for the genuinely NotLoaded manager baseline.
        if FileState::historical(owned.record()) != FileState::Disabled {
            return Err(BLOCKED.into());
        }
        let guard = GuardPin::capture(installed.admin())?;
        let entry = installed.materialized_entry()?;
        let storage = installed.payload_storage()?;
        let positive = Self {
            installed,
            owned,
            guard,
            entry,
            storage,
        };
        positive.current_short()?;
        Ok(positive)
    }
    fn exact_current_admission(&self) -> Result<()> {
        let p = self.installed;
        let r = self.owned.record();
        let expected = r.manager_expectation();
        let current = p.current_policy_evidence()?;
        // Verify same retained code/tree/installed record and historical
        // account, not merely a matching publisher or entry digest.
        self.storage.matches_entry(&self.entry, &expected)?;
        if current.id != r.id() || current.approved_sha256 != r.digest()
            || current.approved_publisher != r.publisher()
            || current.account.name != expected.account_name()
            || current.account.uid != expected.uid() || current.account.gid != expected.gid()
            || current.cpu_quota_percent < expected.cpu_quota_percent()
            || current.memory_max_bytes < expected.signed_resources().memory_max_bytes
            || current.tasks_max < expected.tasks_max()
            // A raised current ceiling must not rewrite or widen the
            // historical activated unit; a lower ceiling blocks Start.
            || current.limit_nofile < expected.limit_nofile()
            || expected.entrypoint() != self.entry.entrypoint()
            || expected.entry_len() != self.entry.stamp().bytes
            || expected.entry_sha256() != hex(self.entry.sha256())
            || expected.guard_sha256() != hex(self.guard.sha256())
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn current_short(&self) -> Result<()> {
        self.installed.revalidate_custody()?;
        self.guard.current_custody(self.installed.admin())?;
        self.entry.current_custody()?;
        self.exact_current_admission()
    }
    pub(super) fn current_full(&self) -> Result<()> {
        self.installed.revalidate()?;
        self.guard.current(self.installed.admin())?;
        self.entry.current_custody()?;
        self.exact_current_admission()
    }
    fn actual_mounts(&self) -> Result<Vec<String>> {
        self.installed.actual_mount_dependencies()
    }
}

/// The direct dependency/PIDFD capability preflight is on the actual
/// Start session, with current positive and original quiescent custody.
pub(in crate::service) struct StartPlanningWitness<'a> {
    positive: &'a StartPositive<'a>,
    quiet: &'a QuiescentCgroup<'a>,
    epoch: &'a ManagerEpoch,
    staged: Option<(&'a PendingStage, &'a PreparedStart<'a>)>,
}
impl StartPlanningWitness<'_> {
    pub(in crate::service) fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<()> {
        let owned = self.positive.owned;
        exact_context(owned, self.epoch, key, record, epoch)?;
        match self.staged {
            None => owned.current_unfenced(paths),
            Some((stage, prepared)) => stage.current_start(prepared, paths),
        }
    }
    pub(in crate::service) fn actual_start_mount_dependencies(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<Vec<String>> {
        self.current_fragment(key, record, epoch, paths)?;
        self.positive.current_short()?;
        self.quiet.current()?;
        self.positive.actual_mounts()
    }
}

/// Positive restart preflight binds the original live signed payload,
/// actual old MainPID and same original manager/owned definition. It
/// cannot normalize an unloaded or idle target into a new start.
pub(in crate::service) struct RestartPlanningWitness<'a> {
    positive: &'a StartPositive<'a>,
    main: &'a ServiceMainPin<'a>,
    payload: &'a PayloadPin<'a>,
    epoch: &'a ManagerEpoch,
    staged: Option<(&'a PendingStage, &'a PreparedRestart<'a>)>,
}
impl<'a> RestartPlanningWitness<'a> {
    pub(in crate::service) fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<()> {
        exact_context(self.positive.owned, self.epoch, key, record, epoch)?;
        match self.staged {
            None => self.positive.owned.current_unfenced(paths),
            Some((stage, prepared)) => stage.current_restart(prepared, paths),
        }
    }
    pub(in crate::service) fn actual_start_mount_dependencies(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<Vec<String>> {
        self.current_fragment(key, record, epoch, paths)?;
        if !std::ptr::eq(self.main, self.payload.main()) || self.main.key() != key {
            return Err(CHANGED.into());
        }
        self.positive.current_short()?;
        self.payload.current_custody()?;
        self.positive.actual_mounts()
    }
    pub(in crate::service) fn restarting_process(&self) -> Option<&ServiceMainPin<'a>> {
        Some(self.main)
    }
}

#[derive(Serialize)]
struct BaselineReport {
    kind: &'static str,
    phase: Option<&'static str>,
    invocation: Option<String>,
    outcome: Option<&'static str>,
    main_pid: Option<u32>,
    control_pid: Option<u32>,
    requires: Vec<String>,
    wants: Vec<String>,
}
fn baseline_report(
    baseline: &ReferenceBaseline,
    observed: Option<&LoadedObservation>,
) -> Result<BaselineReport> {
    match baseline {
        ReferenceBaseline::FreshStart => Ok(BaselineReport {
            kind: "fresh_start",
            phase: None,
            invocation: None,
            outcome: None,
            main_pid: None,
            control_pid: None,
            requires: vec![],
            wants: vec![],
        }),
        ReferenceBaseline::Exact(_) => {
            let o = observed.ok_or(CHANGED)?;
            let u = o.unit();
            Ok(BaselineReport {
                kind: "exact",
                phase: Some(phase_label(u.phase())),
                invocation: Some(hex(u.invocation_id())),
                outcome: Some(outcome_label(o.outcome())),
                main_pid: Some(o.main_pid()),
                control_pid: Some(o.control_pid()),
                requires: u.dependencies().requires().to_vec(),
                wants: u.dependencies().wants().to_vec(),
            })
        }
    }
}
#[derive(Serialize)]
struct StartBody {
    schema: u32,
    operation: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: String,
    activation_record_sha256: String,
    unit_sha256: String,
    installed_record_sha256: String,
    current_policy_sha256: String,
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
    manager_baseline: BaselineReport,
    actual_mount_dependencies: Vec<String>,
    authority_sha256: String,
    boot_authorized: bool,
    readiness_claimed: bool,
}
#[derive(Serialize)]
pub(in crate::service) struct StartPlan {
    #[serde(flatten)]
    body: StartBody,
    plan_sha256: String,
    #[serde(skip)]
    hash: [u8; 32],
}
fn framed_hash(domain: &[u8], bytes: &[u8]) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(u64::try_from(bytes.len())?.to_be_bytes());
    h.update(bytes);
    Ok(h.finalize().into())
}
fn frame_epoch(h: &mut Witness, epoch: &ManagerEpoch) {
    h.field(epoch.sha256());
    h.field(epoch.boot_sha256());
}
pub(super) fn start_authority(
    positive: &StartPositive<'_>,
    quiet: &QuiescentCgroup<'_>,
    epoch: &ManagerEpoch,
) -> [u8; 32] {
    let mut h = Witness::with_domain(START_AUTH);
    h.field(positive.installed.store_authority_sha256());
    h.field(positive.owned.authority_sha256());
    h.field(positive.owned.record_sha256());
    h.field(positive.owned.unit_sha256());
    h.field(positive.guard.authority_sha256());
    h.file(positive.entry.stamp());
    h.field(positive.entry.sha256());
    h.field(quiet.authority_sha256());
    frame_epoch(&mut h, epoch);
    h.finish_bytes()
}
fn start_plan_for(
    positive: &StartPositive<'_>,
    quiet: &QuiescentCgroup<'_>,
    epoch: &ManagerEpoch,
    baseline: &ReferenceBaseline,
    observed: Option<&LoadedObservation>,
    mounts: Vec<String>,
) -> Result<(StartPlan, [u8; 32])> {
    let authority = start_authority(positive, quiet, epoch);
    let body = positive_plan_body(
        positive,
        "service_start_plan",
        &authority,
        baseline,
        observed,
        mounts,
    )?;
    let hash = framed_hash(START_PLAN, &serde_json::to_vec(&body)?)?;
    Ok((
        StartPlan {
            body,
            plan_sha256: hex(&hash),
            hash,
        },
        authority,
    ))
}

fn positive_plan_body(
    positive: &StartPositive<'_>,
    operation: &'static str,
    authority: &[u8; 32],
    baseline: &ReferenceBaseline,
    observed: Option<&LoadedObservation>,
    mounts: Vec<String>,
) -> Result<StartBody> {
    let r = positive.owned.record();
    let expected = r.manager_expectation();
    let policy = positive.installed.current_policy_evidence()?;
    Ok(StartBody {
        schema: 1,
        operation,
        id: r.id().into(),
        token: r.token().into(),
        sha256: r.digest().into(),
        publisher: r.publisher().into(),
        activation_plan_sha256: r.plan_sha256().into(),
        activation_record_sha256: hex(positive.owned.record_sha256()),
        unit_sha256: hex(positive.owned.unit_sha256()),
        installed_record_sha256: expected.installed_record_sha256().into(),
        current_policy_sha256: policy.policy_sha256.into(),
        guard_sha256: hex(positive.guard.sha256()),
        entry_sha256: hex(positive.entry.sha256()),
        entry_len: positive.entry.stamp().bytes,
        account: expected.account_name().into(),
        uid: expected.uid(),
        gid: expected.gid(),
        resources: expected.signed_resources().clone(),
        effective_memory_max_bytes: expected.memory_max_bytes(),
        limit_nofile: expected.limit_nofile(),
        current_limit_nofile_ceiling: policy.limit_nofile,
        manager_baseline: baseline_report(baseline, observed)?,
        actual_mount_dependencies: mounts,
        authority_sha256: hex(authority),
        boot_authorized: false,
        readiness_claimed: false,
    })
}

#[derive(Serialize)]
struct RestartBody {
    #[serde(flatten)]
    positive: StartBody,
    previous_cgroup_authority_sha256: String,
    previous_main_authority_sha256: String,
}
#[derive(Serialize)]
pub(in crate::service) struct RestartPlan {
    #[serde(flatten)]
    body: RestartBody,
    plan_sha256: String,
    #[serde(skip)]
    hash: [u8; 32],
}
fn restart_authority(
    positive: &StartPositive<'_>,
    live: &LiveCgroup<'_>,
    main: &ServiceMainPin<'_>,
    epoch: &ManagerEpoch,
) -> [u8; 32] {
    let mut h = Witness::with_domain(RESTART_AUTH);
    h.field(positive.installed.store_authority_sha256());
    h.field(positive.owned.authority_sha256());
    h.field(positive.owned.record_sha256());
    h.field(positive.owned.unit_sha256());
    h.field(positive.guard.authority_sha256());
    h.file(positive.entry.stamp());
    h.field(positive.entry.sha256());
    h.field(live.authority_sha256());
    h.field(main.authority_sha256());
    frame_epoch(&mut h, epoch);
    h.finish_bytes()
}
fn restart_plan_for(
    positive: &StartPositive<'_>,
    live: &LiveCgroup<'_>,
    main: &ServiceMainPin<'_>,
    epoch: &ManagerEpoch,
    baseline: &ReferenceBaseline,
    observed: &LoadedObservation,
    mounts: Vec<String>,
) -> Result<(RestartPlan, [u8; 32])> {
    let authority = restart_authority(positive, live, main, epoch);
    let body = RestartBody {
        positive: positive_plan_body(
            positive,
            "service_restart_plan",
            &authority,
            baseline,
            Some(observed),
            mounts,
        )?,
        previous_cgroup_authority_sha256: hex(live.authority_sha256()),
        previous_main_authority_sha256: hex(main.authority_sha256()),
    };
    let hash = framed_hash(RESTART_PLAN, &serde_json::to_vec(&body)?)?;
    Ok((
        RestartPlan {
            body,
            plan_sha256: hex(&hash),
            hash,
        },
        authority,
    ))
}

pub(in crate::service::store) struct PreparedStart<'a> {
    positive: &'a StartPositive<'a>,
    quiet: &'a QuiescentCgroup<'a>,
    epoch: &'a ManagerEpoch,
    paths: &'a UnitPaths,
    observed: Option<LoadedObservation>,
    baseline: ReferenceBaseline,
    plan: StartPlan,
    authority: [u8; 32],
}
impl<'a> PreparedStart<'a> {
    fn capture(
        positive: &'a StartPositive<'a>,
        quiet: &'a QuiescentCgroup<'a>,
        epoch: &'a ManagerEpoch,
        paths: &'a UnitPaths,
        manager: &mut Manager,
    ) -> Result<Self> {
        positive.current_full()?;
        quiet.current()?;
        let planning = StartPlanningWitness {
            positive,
            quiet,
            epoch,
            staged: None,
        };
        manager.preflight_start_pidfd(positive.installed.administrator())?;
        let observed = manager.observe_start_preflight(
            positive.installed.administrator(),
            positive.owned.record(),
            &planning,
        )?;
        let baseline =
            reference_baseline(positive.owned.record(), Operation::Start, observed.as_ref())?;
        positive.current_short()?;
        quiet.current()?;
        let mounts = positive.actual_mounts()?;
        let (plan, authority) =
            start_plan_for(positive, quiet, epoch, &baseline, observed.as_ref(), mounts)?;
        Ok(Self {
            positive,
            quiet,
            epoch,
            paths,
            observed,
            baseline,
            plan,
            authority,
        })
    }
    pub(super) fn owned(&self) -> &OwnedDefinition<'a> {
        self.positive.owned
    }
    pub(super) fn root(&self) -> &'a Root {
        self.positive.installed.root()
    }
    pub(super) fn paths(&self) -> &UnitPaths {
        self.paths
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        self.epoch
    }
    pub(super) fn operation_sha256(&self) -> &[u8; 32] {
        &self.plan.hash
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority
    }
    fn current_prestate(&self, observed: Option<&LoadedObservation>, full: bool) -> Result<()> {
        if full {
            self.positive.current_full()?;
        } else {
            self.positive.current_short()?;
        }
        self.quiet.current()?;
        if reference_baseline(self.owned().record(), Operation::Start, observed)? != self.baseline
            || self.positive.actual_mounts()? != self.plan.body.actual_mount_dependencies
            || start_authority(self.positive, self.quiet, self.epoch) != self.authority
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn stage_preflight(&self, manager: &mut Manager, stage: &PendingStage) -> Result<()> {
        self.current_prestate(self.observed.as_ref(), true)?;
        let planning = StartPlanningWitness {
            positive: self.positive,
            quiet: self.quiet,
            epoch: self.epoch,
            staged: Some((stage, self)),
        };
        let seen = manager.observe_start_preflight(
            self.positive.installed.administrator(),
            self.owned().record(),
            &planning,
        )?;
        self.current_prestate(seen.as_ref(), false)?;
        manager.require_lifecycle_headroom()?;
        Ok(())
    }
}

/// Fresh actual positive restart evidence is bound to the old exact
/// running signed payload and its original retained MainPID/PIDFD.
/// Neither the old activation hash nor a no-PID baseline permits it.
pub(in crate::service::store) struct PreparedRestart<'a> {
    positive: &'a StartPositive<'a>,
    live: &'a LiveCgroup<'a>,
    main: &'a ServiceMainPin<'a>,
    payload: &'a PayloadPin<'a>,
    epoch: &'a ManagerEpoch,
    paths: &'a UnitPaths,
    observed: LoadedObservation,
    baseline: ReferenceBaseline,
    plan: RestartPlan,
    authority: [u8; 32],
}
impl<'a> PreparedRestart<'a> {
    #[allow(clippy::too_many_arguments)]
    fn capture(
        positive: &'a StartPositive<'a>,
        live: &'a LiveCgroup<'a>,
        main: &'a ServiceMainPin<'a>,
        payload: &'a PayloadPin<'a>,
        original: LoadedObservation,
        epoch: &'a ManagerEpoch,
        paths: &'a UnitPaths,
        manager: &mut Manager,
    ) -> Result<Self> {
        if !std::ptr::eq(main, payload.main())
            || main.key() != positive.owned.key()
            || original.outcome() != ServiceOutcome::Success
            || original.main_pid() != main.pid()
            || original.unit().invocation_id() != main.invocation_id()
        {
            return Err(CHANGED.into());
        }
        let baseline = reference_baseline(
            positive.owned.record(),
            Operation::TryRestart,
            Some(&original),
        )?;
        if !matches!(baseline, ReferenceBaseline::Exact(_)) {
            return Err(CHANGED.into());
        }
        positive.current_full()?;
        live.current()?;
        payload.current()?;
        let planning = RestartPlanningWitness {
            positive,
            main,
            payload,
            epoch,
            staged: None,
        };
        let observed = manager.observe_restart_preflight(
            positive.installed.administrator(),
            positive.owned.record(),
            &planning,
        )?;
        if observed.outcome() != ServiceOutcome::Success
            || !same_observation(&original, &observed)
            || reference_baseline(
                positive.owned.record(),
                Operation::TryRestart,
                Some(&observed),
            )? != baseline
        {
            return Err(CHANGED.into());
        }
        positive.current_short()?;
        live.current()?;
        payload.current_custody()?;
        let mounts = positive.actual_mounts()?;
        let (plan, authority) =
            restart_plan_for(positive, live, main, epoch, &baseline, &observed, mounts)?;
        let prepared = Self {
            positive,
            live,
            main,
            payload,
            epoch,
            paths,
            observed,
            baseline,
            plan,
            authority,
        };
        prepared.current_prestate(Some(&prepared.observed), false)?;
        Ok(prepared)
    }
    pub(super) fn owned(&self) -> &OwnedDefinition<'a> {
        self.positive.owned
    }
    pub(super) fn root(&self) -> &'a Root {
        self.positive.installed.root()
    }
    pub(super) fn paths(&self) -> &UnitPaths {
        self.paths
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        self.epoch
    }
    pub(super) fn operation_sha256(&self) -> &[u8; 32] {
        &self.plan.hash
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority
    }
    fn current_prestate(&self, observed: Option<&LoadedObservation>, full: bool) -> Result<()> {
        let o = observed.ok_or(CHANGED)?;
        if !std::ptr::eq(self.main, self.payload.main())
            || o.outcome() != ServiceOutcome::Success
            || !same_observation(&self.observed, o)
            || o.main_pid() != self.main.pid()
            || o.unit().invocation_id() != self.main.invocation_id()
            || reference_baseline(self.owned().record(), Operation::TryRestart, Some(o))?
                != self.baseline
        {
            return Err(CHANGED.into());
        }
        if full {
            self.positive.current_full()?;
            self.payload.current()?;
        } else {
            self.positive.current_short()?;
            self.payload.current_custody()?;
        }
        self.live.current()?;
        if self.positive.actual_mounts()? != self.plan.body.positive.actual_mount_dependencies
            || restart_authority(self.positive, self.live, self.main, self.epoch) != self.authority
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn stage_preflight(&self, manager: &mut Manager, stage: &PendingStage) -> Result<()> {
        self.current_prestate(Some(&self.observed), true)?;
        let planning = RestartPlanningWitness {
            positive: self.positive,
            main: self.main,
            payload: self.payload,
            epoch: self.epoch,
            staged: Some((stage, self)),
        };
        let seen = manager.observe_restart_preflight(
            self.positive.installed.administrator(),
            self.owned().record(),
            &planning,
        )?;
        self.current_prestate(Some(&seen), false)?;
        manager.require_lifecycle_headroom()?;
        Ok(())
    }
}

pub(in crate::service::store) struct PreparedStop<'a> {
    owned: &'a OwnedDefinition<'a>,
    live: &'a LiveCgroup<'a>,
    main: &'a ServiceMainPin<'a>,
    observed: LoadedObservation,
    baseline: ReferenceBaseline,
    epoch: &'a ManagerEpoch,
    paths: &'a UnitPaths,
    operation_hash: [u8; 32],
    operation_hex: String,
}
impl<'a> PreparedStop<'a> {
    fn capture(
        owned: &'a OwnedDefinition<'a>,
        live: &'a LiveCgroup<'a>,
        main: &'a ServiceMainPin<'a>,
        observed: LoadedObservation,
        epoch: &'a ManagerEpoch,
        paths: &'a UnitPaths,
    ) -> Result<Self> {
        let baseline = reference_baseline(owned.record(), Operation::Stop, Some(&observed))?;
        let mut h = Witness::with_domain(STOP_AUTH);
        h.field(owned.authority_sha256());
        h.field(owned.record_sha256());
        h.field(owned.unit_sha256());
        h.field(live.authority_sha256());
        h.field(main.authority_sha256());
        frame_epoch(&mut h, epoch);
        let authority = h.finish_bytes();
        let mut h = Witness::with_domain(STOP_OPERATION);
        h.field(&authority);
        h.field(owned.record().plan_sha256().as_bytes());
        h.field(owned.record().digest().as_bytes());
        h.field(owned.record().publisher().as_bytes());
        h.field(&serde_json::to_vec(&baseline_report(
            &baseline,
            Some(&observed),
        )?)?);
        let operation_hash = h.finish_bytes();
        let stop = Self {
            owned,
            live,
            main,
            observed,
            baseline,
            epoch,
            paths,
            operation_hash,
            operation_hex: hex(&operation_hash),
        };
        stop.current_prestate(Some(&stop.observed))?;
        Ok(stop)
    }
    pub(super) fn owned(&self) -> &OwnedDefinition<'a> {
        self.owned
    }
    pub(super) fn paths(&self) -> &UnitPaths {
        self.paths
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        self.epoch
    }
    pub(super) fn operation_sha256(&self) -> &[u8; 32] {
        &self.operation_hash
    }
    // Schema-2 Stop marker authority is the historical native pair.
    // The internal operation hash binds the additional live/MainPID/epoch
    // composite and exact pre-operation state without changing the schema.
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        self.owned.authority_sha256()
    }
    fn current_prestate(&self, observed: Option<&LoadedObservation>) -> Result<()> {
        let o = observed.ok_or(CHANGED)?;
        if reference_baseline(self.owned.record(), Operation::Stop, Some(o))? != self.baseline
            || !same_observation(&self.observed, o)
            || o.main_pid() != self.main.pid()
            || o.unit().invocation_id() != self.main.invocation_id()
        {
            return Err(CHANGED.into());
        }
        self.main.current()?;
        self.live.current()
    }
    fn stage_preflight(
        &self,
        admin: &Administrator,
        manager: &mut Manager,
        stage: &PendingStage,
    ) -> Result<()> {
        self.current_prestate(Some(&self.observed))?;
        let witness = OwnedObservation {
            owned: self.owned,
            epoch: self.epoch,
            staged: Some((stage, self)),
        };
        let seen = manager.observe_historical(admin, self.owned.record(), &witness)?;
        self.current_prestate(seen.as_ref())?;
        manager.verify_main_pidfd(
            admin,
            self.owned.key(),
            seen.as_ref().ok_or(CHANGED)?,
            self.main,
        )?;
        self.current_prestate(seen.as_ref())?;
        manager.require_lifecycle_headroom()?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Prepared<'a> {
    Start(&'a PreparedStart<'a>),
    Stop(&'a PreparedStop<'a>),
    Restart(&'a PreparedRestart<'a>),
}
impl<'a> Prepared<'a> {
    fn owned(self) -> &'a OwnedDefinition<'a> {
        match self {
            Self::Start(p) => p.positive.owned,
            Self::Stop(p) => p.owned,
            Self::Restart(p) => p.positive.owned,
        }
    }
    fn epoch(self) -> &'a ManagerEpoch {
        match self {
            Self::Start(p) => p.epoch,
            Self::Stop(p) => p.epoch,
            Self::Restart(p) => p.epoch,
        }
    }
    fn paths(self) -> &'a UnitPaths {
        match self {
            Self::Start(p) => p.paths,
            Self::Stop(p) => p.paths,
            Self::Restart(p) => p.paths,
        }
    }
    fn operation(self) -> Operation {
        match self {
            Self::Start(_) => Operation::Start,
            Self::Stop(_) => Operation::Stop,
            Self::Restart(_) => Operation::TryRestart,
        }
    }
    fn operation_hex(self) -> &'a str {
        match self {
            Self::Start(p) => &p.plan.plan_sha256,
            Self::Stop(p) => &p.operation_hex,
            Self::Restart(p) => &p.plan.plan_sha256,
        }
    }
    fn observed(self) -> Option<&'a LoadedObservation> {
        match self {
            Self::Start(p) => p.observed.as_ref(),
            Self::Stop(p) => Some(&p.observed),
            Self::Restart(p) => Some(&p.observed),
        }
    }
}

/// Exact same retained prepared operation and original durable marker.
/// Intermediate post-job native custody deliberately does not demand the
/// old cgroup population. Only preflight/pre-attempt require pre-state.
pub(in crate::service) struct FencedLifecycle<'a> {
    prepared: Prepared<'a>,
    fence: &'a PendingFence<'a>,
}
impl<'a> FencedLifecycle<'a> {
    pub(in crate::service) fn operation(&self) -> Operation {
        self.prepared.operation()
    }
    pub(in crate::service) fn operation_sha256(&self) -> &str {
        self.prepared.operation_hex()
    }
    fn owned(&self) -> &OwnedDefinition<'a> {
        self.prepared.owned()
    }
    fn check_context(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
    ) -> Result<()> {
        exact_context(self.owned(), self.prepared.epoch(), key, record, epoch)
    }
    fn marker(&self, paths: &UnitPaths, full: bool) -> Result<[u8; 32]> {
        match (self.prepared, full) {
            (Prepared::Start(p), true) => self.fence.current_start(p, paths),
            (Prepared::Start(p), false) => self.fence.current_start_custody(p, paths),
            (Prepared::Stop(p), true) => self.fence.current_stop(p, paths),
            (Prepared::Stop(p), false) => self.fence.current_stop_custody(p, paths),
            (Prepared::Restart(p), true) => self.fence.current_restart(p, paths),
            (Prepared::Restart(p), false) => self.fence.current_restart_custody(p, paths),
        }
    }
    pub(in crate::service) fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.current_pending(key, record, epoch, paths)?;
        Ok(())
    }
    pub(in crate::service) fn current_pending(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.check_context(key, record, epoch)?;
        self.marker(paths, true)
    }
    pub(in crate::service) fn current_preflight(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: Option<&LoadedObservation>,
    ) -> Result<()> {
        self.current_pending(key, record, epoch, paths)?;
        match self.prepared {
            Prepared::Start(p) => p.current_prestate(observed, true)?,
            Prepared::Stop(p) => p.current_prestate(observed)?,
            Prepared::Restart(p) => p.current_prestate(observed, true)?,
        }
        self.marker(paths, false)?;
        Ok(())
    }
    pub(in crate::service) fn current_pre_attempt(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: Option<&LoadedObservation>,
    ) -> Result<[u8; 32]> {
        self.check_context(key, record, epoch)?;
        self.marker(paths, false)?;
        match self.prepared {
            Prepared::Start(p) => p.current_prestate(observed, false)?,
            Prepared::Stop(p) => p.current_prestate(observed)?,
            Prepared::Restart(p) => p.current_prestate(observed, false)?,
        }
        self.marker(paths, false)
    }
    pub(in crate::service) fn actual_mount_dependencies(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<Vec<String>> {
        self.current_pending(key, record, epoch, paths)?;
        match self.prepared {
            Prepared::Start(p) => {
                let mounts = p.positive.actual_mounts()?;
                if mounts != p.plan.body.actual_mount_dependencies {
                    return Err(CHANGED.into());
                }
                Ok(mounts)
            }
            Prepared::Restart(p) => {
                let mounts = p.positive.actual_mounts()?;
                if mounts != p.plan.body.positive.actual_mount_dependencies {
                    return Err(CHANGED.into());
                }
                Ok(mounts)
            }
            Prepared::Stop(_) => Err(CHANGED.into()),
        }
    }
    pub(in crate::service) fn stopping_process(&self) -> Option<&ServiceMainPin<'a>> {
        match self.prepared {
            Prepared::Start(_) => None,
            Prepared::Stop(p) => Some(p.main),
            Prepared::Restart(p) => Some(p.main),
        }
    }
    fn check_job(&self, job: &LifecycleJobObserved, pending: &[u8; 32]) -> Result<()> {
        if job.key() != self.owned().key()
            || job.operation() != self.operation()
            || job.operation_sha256() != self.operation_sha256()
            || job.record_sha256() != self.owned().record_sha256()
            || !same_epoch(job.epoch(), self.prepared.epoch())
            || job.pending_sha256() != pending
            || job.reported().job_id() == 0
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn check_cleared(&self) -> Result<()> {
        match self.prepared {
            Prepared::Start(p) => self.fence.check_cleared_start(p, p.paths()),
            Prepared::Stop(p) => self.fence.check_cleared_stop(p, p.paths()),
            Prepared::Restart(p) => self.fence.check_cleared_restart(p, p.paths()),
        }
    }
}

enum PostState<'a> {
    Started {
        main: &'a ServiceMainPin<'a>,
        payload: &'a PayloadPin<'a>,
    },
    Stopped {
        original: &'a ServiceMainPin<'a>,
        stopped: &'a StoppedCgroup<'a>,
    },
    Restarted {
        original: &'a ServiceMainPin<'a>,
        main: &'a ServiceMainPin<'a>,
        payload: &'a PayloadPin<'a>,
    },
}
/// The final proof borrows the actual original fenced operation, exact
/// correlated job and kernel evidence. Only this concrete type can
/// authorize marker clearance after a same-reference final observation.
pub(in crate::service) struct FinalLifecycleProof<'a> {
    fenced: &'a FencedLifecycle<'a>,
    job: &'a LifecycleJobObserved,
    post: PostState<'a>,
}
impl<'a> FinalLifecycleProof<'a> {
    pub(in crate::service) fn started_process(&self) -> Option<&ServiceMainPin<'a>> {
        match self.post {
            PostState::Started { main, .. } | PostState::Restarted { main, .. } => Some(main),
            PostState::Stopped { .. } => None,
        }
    }
    fn native_post(&self, observed: &LoadedObservation, full: bool) -> Result<()> {
        match (
            self.fenced.prepared,
            &self.post,
            self.job.reported().after(Some(observed)),
        ) {
            (
                Prepared::Start(p),
                PostState::Started { main, payload },
                After::RunningNeedsPayloadProof {
                    operation: Operation::Start,
                    main_pid,
                    invocation,
                    ..
                },
            ) => {
                if main.pid() != main_pid
                    || main.invocation_id() != &invocation
                    || main.key() != p.owned().key()
                    || !std::ptr::eq(*main, payload.main())
                {
                    return Err(CHANGED.into());
                }
                if full {
                    p.positive.current_full()?;
                    payload.current()
                } else {
                    p.positive.current_short()?;
                    payload.current_custody()
                }
            }
            (
                Prepared::Restart(p),
                PostState::Restarted {
                    original,
                    main,
                    payload,
                },
                After::RunningNeedsPayloadProof {
                    operation: Operation::TryRestart,
                    main_pid,
                    invocation,
                    previous_main_pid,
                    previous_invocation,
                },
            ) => {
                if !std::ptr::eq(*original, p.main)
                    || !std::ptr::eq(*original, p.payload.main())
                    || original.pid() != previous_main_pid
                    || original.invocation_id() != &previous_invocation
                    || original.key() != p.owned().key()
                    || !original.exited()?
                    || std::ptr::eq(*original, *main)
                    || main.pid() != main_pid
                    || main.invocation_id() != &invocation
                    || main.invocation_id() == original.invocation_id()
                    || main.key() != p.owned().key()
                    || !std::ptr::eq(*main, payload.main())
                    || !main.same_cgroup_root(original)
                {
                    return Err(CHANGED.into());
                }
                // Only the newly observed actual live PIDFD and signed
                // payload qualify as the positive restart successor.
                // The old original PIDFD remains held and exited; a
                // reused numeric PID cannot stand in for either proof.
                if full {
                    p.positive.current_full()?;
                    payload.current()?;
                } else {
                    p.positive.current_short()?;
                    payload.current_custody()?;
                }
                if !original.exited()? {
                    return Err(CHANGED.into());
                }
                Ok(())
            }
            (
                Prepared::Stop(p),
                PostState::Stopped { original, stopped },
                After::NotRunningNeedsExitAndEmptyCgroup {
                    previous_main_pid,
                    previous_invocation,
                    ..
                },
            ) => {
                if !std::ptr::eq(*original, p.main)
                    || original.pid() != previous_main_pid
                    || original.invocation_id() != &previous_invocation
                    || !original.exited()?
                {
                    return Err(CHANGED.into());
                }
                stopped.current()?;
                if !original.exited()? {
                    return Err(CHANGED.into());
                }
                Ok(())
            }
            _ => Err(CHANGED.into()),
        }
    }
    pub(in crate::service) fn current_final(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: &LoadedObservation,
        job: &ReportedDone,
    ) -> Result<[u8; 32]> {
        if !std::ptr::eq(job, self.job.reported()) {
            return Err(CHANGED.into());
        }
        let pending = self.fenced.current_pending(key, record, epoch, paths)?;
        self.fenced.check_job(self.job, &pending)?;
        self.native_post(observed, true)?;
        let after = self.fenced.marker(paths, false)?;
        if after != pending {
            return Err(CHANGED.into());
        }
        Ok(after)
    }
    pub(in crate::service) fn current_cutover(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: &LoadedObservation,
        job: &ReportedDone,
    ) -> Result<[u8; 32]> {
        if !std::ptr::eq(job, self.job.reported()) {
            return Err(CHANGED.into());
        }
        self.fenced.check_context(key, record, epoch)?;
        let pending = self.fenced.marker(paths, false)?;
        self.fenced.check_job(self.job, &pending)?;
        self.native_post(observed, false)?;
        let after = self.fenced.marker(paths, false)?;
        if after != pending {
            return Err(CHANGED.into());
        }
        Ok(after)
    }
    /// The final fence must compare its observed manager file state to
    /// this original concrete owned canonical record, never to a state
    /// selected from the observed manager reply itself.
    pub(super) fn expected_file_state(&self) -> FileState {
        FileState::historical(self.fenced.owned().record())
    }
    pub(super) fn confirm_clear(
        &self,
        fence: &PendingFence<'_>,
        observed: &LifecycleFinalObserved,
    ) -> Result<()> {
        if !std::ptr::eq(self.fenced.fence, fence)
            || !observed.is_rechecked()
            || observed.job_id() != self.job.reported().job_id()
            || observed.key() != self.fenced.owned().key()
            || observed.operation() != self.fenced.operation()
            || observed.operation_sha256() != self.fenced.operation_sha256()
            || observed.record_sha256() != self.fenced.owned().record_sha256()
            || !same_epoch(observed.epoch(), self.fenced.prepared.epoch())
        {
            return Err(CHANGED.into());
        }
        self.fenced.owned().require_exclusive()?;
        let pending = self.current_cutover(
            observed.key(),
            self.fenced.owned().record(),
            observed.epoch(),
            self.fenced.prepared.paths(),
            observed.loaded(),
            self.job.reported(),
        )?;
        if &pending != observed.pending_sha256() {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn current_after_clear(&self, observed: &LifecycleFinalObserved) -> Result<()> {
        self.fenced.check_cleared()?;
        self.native_post(observed.loaded(), false)
    }
}

#[derive(Serialize)]
pub(super) struct LifecycleDiagnostic {
    error: &'static str,
    property: Option<&'static str>,
    job_uncertainty: Option<&'static str>,
    job_id: Option<u32>,
    job_result: Option<&'static str>,
}
impl LifecycleDiagnostic {
    pub(super) fn from_error(e: &TransportError) -> Self {
        use manager_jobs::{ExternalLoss, JobResult, Uncertainty};
        let mut out = Self {
            error: "job_correlation",
            property: None,
            job_uncertainty: None,
            job_id: None,
            job_result: None,
        };
        out.error = match e {
            TransportError::HostUnavailable => "host_unavailable",
            TransportError::HostChanged => "host_changed",
            TransportError::Unsupported => "unsupported",
            TransportError::Unavailable => "unavailable",
            TransportError::Deadline => "deadline",
            TransportError::Stale => "stale",
            TransportError::InvalidReply => "invalid_reply",
            TransportError::UnexpectedState => "unexpected_state",
            TransportError::Properties(p) => match p {
                CheckError::InvalidIdentity => "invalid_identity",
                CheckError::InvalidReply => "invalid_properties_reply",
                CheckError::Missing(n) => {
                    out.property = Some(n);
                    "missing_property"
                }
                CheckError::WrongType(n) => {
                    out.property = Some(n);
                    "wrong_property_type"
                }
                CheckError::Mismatch(n) => {
                    out.property = Some(n);
                    "property_mismatch"
                }
            },
            TransportError::JobCorrelation(reason) => {
                out.job_uncertainty = Some(match reason {
                    Uncertainty::InvalidRequest => "invalid_request",
                    Uncertainty::PreAttemptActivity => "pre_attempt_activity",
                    Uncertainty::DuplicateAttempt => "duplicate_attempt",
                    Uncertainty::InvalidReply => "invalid_job_reply",
                    Uncertainty::InvalidEvent => "invalid_event",
                    Uncertainty::DuplicateReply => "duplicate_reply",
                    Uncertainty::DuplicateEvent => "duplicate_event",
                    Uncertainty::MismatchedJob => "mismatched_job",
                    Uncertainty::UnknownResult => "unknown_result",
                    Uncertainty::MethodError => "method_error",
                    Uncertainty::External(loss) => match loss {
                        ExternalLoss::Deadline => "deadline",
                        ExternalLoss::OwnerChanged => "owner_changed",
                        ExternalLoss::StreamClosed => "stream_closed",
                        ExternalLoss::QueueLoss => "queue_loss",
                    },
                    Uncertainty::Incomplete => "incomplete",
                    Uncertainty::ObservedNonDone { job_id, result } => {
                        out.job_id = Some(*job_id);
                        out.job_result = Some(match result {
                            JobResult::Done => "done",
                            JobResult::Canceled => "canceled",
                            JobResult::Timeout => "timeout",
                            JobResult::Failed => "failed",
                            JobResult::Dependency => "dependency",
                            JobResult::Skipped => "skipped",
                            JobResult::Invalid => "invalid",
                            JobResult::Assert => "assert",
                            JobResult::Unsupported => "unsupported",
                            JobResult::Collected => "collected",
                            JobResult::Once => "once",
                            JobResult::Frozen => "frozen",
                        });
                        "observed_non_done"
                    }
                });
                "job_correlation"
            }
        };
        out
    }
}

/// Projection of already independently verified historical native and
/// manager disk configuration. It does not authorize a new boot grant or
/// imply current runtime or publisher approval. Legacy schema1 has no
/// configured boot field in status/receipt JSON.
#[derive(Serialize)]
struct ConfiguredBoot {
    generation: u64,
    configured_on_disk: bool,
    boot_plan_sha256: Option<String>,
}
impl ConfiguredBoot {
    fn from_verified_record(record: &ActivationRecord) -> Option<Self> {
        let generation = record.boot_generation();
        if generation == 0 {
            return None;
        }
        let grant = record.boot_grant();
        Some(Self {
            generation,
            configured_on_disk: grant.is_some(),
            boot_plan_sha256: grant.map(|g| g.boot_plan_sha256().to_owned()),
        })
    }
}

#[derive(Serialize)]
pub(in crate::service) struct LifecycleReceipt {
    schema: u32,
    operation: &'static str,
    status: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: Option<String>,
    operation_sha256: Option<String>,
    phase: &'static str,
    pending_durability: &'static str,
    pending_clear: &'static str,
    manager_reference_attempted: bool,
    job_attempted: bool,
    job_done_reported: bool,
    job_id: Option<u32>,
    manager_observation: &'static str,
    credential_drift: Option<bool>,
    readiness_claimed: bool,
    boot_authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_boot: Option<ConfiguredBoot>,
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager_diagnostic: Option<LifecycleDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_verified_post_job_diagnostic: Option<PostJobDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_executable: Option<&'static str>,
}
impl LifecycleReceipt {
    pub(in crate::service) fn exit_code(&self) -> i32 {
        match self.status {
            "started" | "restarted" | "stopped" | "already_stopped" => 0,
            "blocked" => 1,
            _ => 2,
        }
    }
}
struct Progress {
    phase: &'static str,
    fence: FenceProgress,
    activation_hash: Option<String>,
    operation_hash: Option<String>,
    reference_attempted: bool,
    job_attempted: bool,
    job_id: Option<u32>,
    observation: &'static str,
    credential_drift: Option<bool>,
    configured_boot: Option<ConfiguredBoot>,
    no_call: bool,
    last_verified_post_job_diagnostic: Option<PostJobDiagnostic>,
    observed_executable: &'static str,
}
impl Progress {
    fn new() -> Self {
        Self {
            phase: "preflight",
            fence: FenceProgress::Untouched,
            activation_hash: None,
            operation_hash: None,
            reference_attempted: false,
            job_attempted: false,
            job_id: None,
            observation: "not_observed",
            credential_drift: None,
            configured_boot: None,
            no_call: false,
            last_verified_post_job_diagnostic: None,
            observed_executable: "not_observed",
        }
    }
    fn receipt(
        self,
        op: Operation,
        id: &str,
        token: String,
        d: &str,
        p: &str,
        result: Result<()>,
    ) -> LifecycleReceipt {
        let complete = result.is_ok();
        let pending_durability = match self.fence {
            FenceProgress::Untouched | FenceProgress::StageAttempted => "not_attempted",
            FenceProgress::PublicationAttempted => "unknown",
            _ => "confirmed",
        };
        let pending_clear = match self.fence {
            FenceProgress::Cleared => "confirmed",
            FenceProgress::ClearAttempted => "unknown",
            _ => "not_attempted",
        };
        let status = if complete
            && self.no_call
            && op == Operation::Stop
            && self.fence == FenceProgress::Untouched
            && !self.reference_attempted
            && !self.job_attempted
            && self.observation == "stopped_observed"
        {
            "already_stopped"
        } else if complete
            && self.fence == FenceProgress::Cleared
            && self.reference_attempted
            && self.job_attempted
            && self.job_id.is_some()
        {
            match (op, self.observation) {
                (Operation::Start, "payload_running_observed") => "started",
                (Operation::TryRestart, "payload_running_observed") => "restarted",
                (Operation::Stop, "stopped_observed") => "stopped",
                _ => "clear_confirmed_local_unverified",
            }
        } else {
            match self.fence {
                FenceProgress::Untouched => "blocked",
                FenceProgress::StageAttempted => "partial",
                FenceProgress::PublicationAttempted | FenceProgress::ClearAttempted => {
                    "publication_unknown"
                }
                FenceProgress::Cleared => "clear_confirmed_local_unverified",
                FenceProgress::Durable => "lifecycle_unverified",
            }
        };
        let success = matches!(
            status,
            "started" | "restarted" | "stopped" | "already_stopped"
        );
        let manager_diagnostic = result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<TransportError>())
            .map(LifecycleDiagnostic::from_error);
        let reason = if success {
            None
        } else if manager_diagnostic
            .as_ref()
            .is_some_and(|e| e.error == "deadline")
        {
            Some("lifecycle_time_budget_unavailable")
        } else {
            Some(match self.phase {
                "preflight" => "lifecycle_preflight_blocked",
                "fence" => "pending_fence_unverified",
                "manager_reference" => "manager_reference_unverified",
                "manager_job" => "manager_job_unverified",
                "post_manager" | "post_cgroup" | "post_main" | "post_payload" | "guard_wait"
                | "post_exit" => "native_postcondition_unverified",
                "store_release" => "store_release_unverified",
                "store_reacquire" => "store_reacquisition_unverified",
                "final_observation" => "manager_observation_unverified",
                "fence_clear" => "pending_clear_unverified",
                "final_local" => "lifecycle_local_state_unverified",
                _ => "lifecycle_unverified",
            })
        };
        LifecycleReceipt {
            schema: 1,
            operation: match op {
                Operation::Start => "service_start",
                Operation::Stop => "service_stop",
                Operation::TryRestart => "service_restart",
            },
            status,
            id: id.into(),
            token,
            sha256: d.into(),
            publisher: p.into(),
            activation_plan_sha256: self.activation_hash,
            operation_sha256: self.operation_hash,
            phase: self.phase,
            pending_durability,
            pending_clear,
            manager_reference_attempted: self.reference_attempted,
            job_attempted: self.job_attempted,
            job_done_reported: self.job_id.is_some(),
            job_id: self.job_id,
            manager_observation: if success {
                self.observation
            } else if self.reference_attempted || self.job_attempted {
                "unverified"
            } else {
                self.observation
            },
            credential_drift: self.credential_drift,
            readiness_claimed: false,
            boot_authorized: false,
            // A completed historical Stop preserves the exact observed
            // standing boot configuration. Never report it from an
            // incomplete/unknown operation or a positive lifecycle.
            configured_boot: if success && op == Operation::Stop {
                self.configured_boot
            } else {
                None
            },
            reason,
            manager_diagnostic,
            last_verified_post_job_diagnostic: if success {
                None
            } else {
                self.last_verified_post_job_diagnostic
            },
            observed_executable: if !success
                && matches!(op, Operation::Start | Operation::TryRestart)
                && self.job_id.is_some()
            {
                Some(self.observed_executable)
            } else {
                None
            },
        }
    }
}

#[derive(Serialize)]
struct PendingReport {
    operation: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: String,
    operation_sha256: Option<String>,
}
#[derive(Serialize)]
pub(in crate::service) struct StatusReport {
    schema: u32,
    operation: &'static str,
    status: &'static str,
    id: String,
    token: String,
    sha256: Option<String>,
    publisher: Option<String>,
    activation_plan_sha256: Option<String>,
    pending: &'static str,
    pending_metadata: Option<PendingReport>,
    manager_observation: &'static str,
    cgroup_observation: &'static str,
    main_process_identity_observed: bool,
    main_pid: Option<u32>,
    credential_drift: Option<bool>,
    resource_ceiling_drift: Option<bool>,
    payload_verified: bool,
    readiness_claimed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_boot: Option<ConfiguredBoot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager_diagnostic: Option<LifecycleDiagnostic>,
}
impl StatusReport {
    pub(in crate::service) fn exit_code(&self) -> i32 {
        match self.status {
            "running_observed" | "stopped_observed" => 0,
            "blocked" => 1,
            _ => 2,
        }
    }
}
fn status_observed(
    id: &str,
    report: &mut StatusReport,
    admin: &Administrator,
    store: &StoreLock,
) -> Result<()> {
    match pending_status(admin, store, id)? {
        PendingObservation::Absent => report.pending = "absent",
        PendingObservation::Unknown => {
            report.pending = "unknown";
            report.status = "pending_unverified";
            return Ok(());
        }
        PendingObservation::Present(p) => {
            report.pending = "present";
            report.pending_metadata = Some(PendingReport {
                operation: p.operation,
                sha256: p.sha256,
                publisher: p.publisher,
                activation_plan_sha256: p.activation_plan_sha256,
                operation_sha256: p.operation_sha256,
            });
            report.status = "pending_unverified";
            return Ok(());
        }
    }
    let mut manager = Manager::open()?;
    let epoch = manager.activation_epoch(admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(admin, store, id, &paths)?;
    report.sha256 = Some(owned.record().digest().into());
    report.publisher = Some(owned.record().publisher().into());
    report.activation_plan_sha256 = Some(owned.record().plan_sha256().into());
    let witness = OwnedObservation {
        owned: &owned,
        epoch: &epoch,
        staged: None,
    };
    let first = manager.observe_historical(admin, owned.record(), &witness)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    if quiet_observation(first.as_ref()) {
        let quiet = group.quiescent()?;
        let last = manager.observe_historical(admin, owned.record(), &witness)?;
        if !quiet_observation(last.as_ref()) {
            return Err(CHANGED.into());
        }
        quiet.current()?;
        report.manager_observation = last
            .as_ref()
            .map_or("not_loaded", |o| phase_label(o.unit().phase()));
        report.cgroup_observation = if quiet.absent() { "absent" } else { "empty" };
        report.status = "stopped_observed";
        // Both exact native pair/link scans and the final authenticated
        // manager disk/loaded-or-not observation have succeeded.
        report.configured_boot = ConfiguredBoot::from_verified_record(owned.record());
        return Ok(());
    }
    let first = first.as_ref().ok_or(CHANGED)?;
    if !matches!(
        manager_jobs::before(Operation::Stop, first),
        Preflight::Candidate(_)
    ) {
        return Err(BLOCKED.into());
    }
    let live = group.running()?;
    let main = ServiceMainPin::capture_historical(&live, first, &owned)?;
    let resource_drift = live
        .resources()
        .ok()
        .map(|r| !r.within(&owned.record().manager_expectation()));
    let last = manager
        .observe_historical(admin, owned.record(), &witness)?
        .ok_or(CHANGED)?;
    if !same_observation(first, &last) {
        return Err(CHANGED.into());
    }
    manager.verify_main_pidfd(admin, owned.key(), &last, &main)?;
    main.current()?;
    report.manager_observation = "running";
    report.cgroup_observation = "populated";
    report.main_process_identity_observed = true;
    report.main_pid = Some(main.pid());
    report.credential_drift = Some(main.credential_drift());
    report.resource_ceiling_drift = resource_drift;
    report.status = "running_observed";
    report.configured_boot = ConfiguredBoot::from_verified_record(owned.record());
    Ok(())
}
pub(in crate::service) fn status(id: &str) -> Result<StatusReport> {
    let token = token(id)?;
    let mut report = StatusReport {
        schema: 1,
        operation: "service_status",
        status: "blocked",
        id: id.into(),
        token,
        sha256: None,
        publisher: None,
        activation_plan_sha256: None,
        pending: "unverified",
        pending_metadata: None,
        manager_observation: "unverified",
        cgroup_observation: "unverified",
        main_process_identity_observed: false,
        main_pid: None,
        credential_drift: None,
        resource_ceiling_drift: None,
        payload_verified: false,
        readiness_claimed: false,
        configured_boot: None,
        manager_diagnostic: None,
    };
    let result = (|| {
        let admin = Administrator::acquire()?;
        let store = StoreLock::open(&admin.0, false)?;
        status_observed(id, &mut report, &admin, &store)
    })();
    if let Err(error) = result {
        if report.pending == "absent" {
            report.status = "status_unverified";
        }
        report.manager_diagnostic = error
            .downcast_ref::<TransportError>()
            .map(LifecycleDiagnostic::from_error);
    }
    Ok(report)
}

pub(in crate::service) fn start_plan(id: &str) -> Result<StartPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open(&admin, id)?;
    let mut manager = Manager::open()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, installed.root().store_lock(), id, &paths)?;
    let positive = StartPositive::capture(&installed, &owned)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let prepared = PreparedStart::capture(&positive, &quiet, &epoch, &paths, &mut manager)?;
    Ok(prepared.plan)
}

fn restart_origin_observed(
    admin: &Administrator,
    manager: &mut Manager,
    owned: &OwnedDefinition<'_>,
    epoch: &ManagerEpoch,
) -> Result<LoadedObservation> {
    let witness = OwnedObservation {
        owned,
        epoch,
        staged: None,
    };
    let observed = manager
        .observe_historical(admin, owned.record(), &witness)?
        .ok_or(BLOCKED)?;
    if observed.outcome() != ServiceOutcome::Success
        || !matches!(
            reference_baseline(owned.record(), Operation::TryRestart, Some(&observed))?,
            ReferenceBaseline::Exact(_)
        )
    {
        return Err(BLOCKED.into());
    }
    Ok(observed)
}

fn restart_origin_payload<'a>(
    positive: &'a StartPositive<'a>,
    main: &'a ServiceMainPin<'a>,
) -> Result<PayloadPin<'a>> {
    let expected = positive.owned.record().manager_expectation();
    match PayloadPin::observe(
        main,
        &positive.entry,
        &positive.storage,
        &positive.guard,
        &expected,
    )? {
        ExecutableObservation::Payload(payload) => Ok(payload),
        // The old Type=exec guard is not a running signed payload and
        // cannot be approved for a positive restart. No preflight wait.
        ExecutableObservation::Guard => Err(BLOCKED.into()),
    }
}

pub(in crate::service) fn restart_plan(id: &str) -> Result<RestartPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open(&admin, id)?;
    let mut manager = Manager::open()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, installed.root().store_lock(), id, &paths)?;
    let positive = StartPositive::capture(&installed, &owned)?;
    let observed = restart_origin_observed(&admin, &mut manager, &owned, &epoch)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let live = group.running()?;
    let main = ServiceMainPin::capture(&live, &observed, &owned.record().manager_expectation())?;
    let payload = restart_origin_payload(&positive, &main)?;
    let prepared = PreparedRestart::capture(
        &positive,
        &live,
        &main,
        &payload,
        observed,
        &epoch,
        &paths,
        &mut manager,
    )?;
    Ok(prepared.plan)
}

fn run_one_job(
    admin: &Administrator,
    manager: &mut Manager,
    fenced: &FencedLifecycle<'_>,
    progress: &mut Progress,
) -> Result<LifecycleJobObserved> {
    let record = fenced.owned().record();
    progress.phase = "store_release";
    fenced.marker(fenced.prepared.paths(), false)?;
    fenced
        .fence
        .release_for_wait(|| Ok(manager.require_lifecycle_live()?))?;
    progress.phase = "manager_reference";
    let referenced =
        match manager.reference_lifecycle(admin, record, fenced, fenced.prepared.observed()) {
            LifecycleRefOutcome::NotAttempted(error) => return Err(error.into()),
            LifecycleRefOutcome::AttemptUnknown(error) => {
                progress.reference_attempted = true;
                return Err(error.into());
            }
            LifecycleRefOutcome::ReferencedObserved(r) => {
                progress.reference_attempted = true;
                r
            }
        };
    progress.phase = "manager_job";
    let job = match manager.run_lifecycle_job(admin, record, fenced, &referenced) {
        LifecycleJobOutcome::JobNotAttempted(error) => return Err(error.into()),
        LifecycleJobOutcome::AttemptUnknown(error) => {
            progress.job_attempted = true;
            return Err(error.into());
        }
        LifecycleJobOutcome::JobDoneReported(j) => {
            progress.job_attempted = true;
            j
        }
    };
    progress.job_id = Some(job.reported().job_id());
    let current = fenced.marker(fenced.prepared.paths(), false)?;
    fenced.check_job(&job, &current)?;
    Ok(job)
}

fn finish_job(
    admin: &Administrator,
    manager: &mut Manager,
    proof: &FinalLifecycleProof<'_>,
    progress: &mut Progress,
) -> Result<()> {
    let fenced = proof.fenced;
    progress.phase = "store_reacquire";
    fenced
        .fence
        .reacquire_once(|| Ok(manager.require_lifecycle_live()?))?;
    progress.phase = "final_observation";
    let observed =
        manager.recheck_lifecycle_job(admin, fenced.owned().record(), fenced, proof.job, proof)?;
    progress.phase = "fence_clear";
    fenced
        .fence
        .clear_completed_lifecycle(proof, &observed, &mut progress.fence, || {
            Ok(manager.require_lifecycle_clear(&observed)?)
        })?;
    progress.phase = "final_local";
    proof.current_after_clear(&observed)?;
    progress.observation = match fenced.operation() {
        Operation::Start | Operation::TryRestart => "payload_running_observed",
        Operation::Stop => "stopped_observed",
    };
    progress.phase = "complete";
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn new_payload_after_job<'a>(
    admin: &Administrator,
    manager: &mut Manager,
    positive: &'a StartPositive<'a>,
    main: &'a ServiceMainPin<'a>,
    first: &LoadedObservation,
    fenced: &FencedLifecycle<'_>,
    job: &LifecycleJobObserved,
    guard_deadline: Instant,
    progress: &mut Progress,
) -> Result<PayloadPin<'a>> {
    let expected = positive.owned.record().manager_expectation();
    // Type=exec may acknowledge the trusted guard, not the signed entry.
    // Only an exact known original guard allows a short passive wait.
    // No new PIDFD, replacement main, second job, or error-based retry.
    let mut waited_for_guard = false;
    progress.phase = "post_payload";
    loop {
        if waited_for_guard && Instant::now() >= guard_deadline {
            return Err(BLOCKED.into());
        }
        manager.require_lifecycle_live()?;
        progress.phase = "post_payload";
        match PayloadPin::observe(
            main,
            &positive.entry,
            &positive.storage,
            &positive.guard,
            &expected,
        )? {
            ExecutableObservation::Payload(payload) => {
                progress.observed_executable = "signed_payload";
                if waited_for_guard && Instant::now() >= guard_deadline {
                    return Err(BLOCKED.into());
                }
                return Ok(payload);
            }
            ExecutableObservation::Guard => {
                progress.observed_executable = "guard";
                progress.phase = "guard_wait";
                waited_for_guard = true;
                let now = Instant::now();
                if now >= guard_deadline {
                    return Err(BLOCKED.into());
                }
                std::thread::sleep(GUARD_POLL.min(guard_deadline.saturating_duration_since(now)));
                if Instant::now() >= guard_deadline {
                    return Err(BLOCKED.into());
                }
                let current = manager
                    .observe_lifecycle_job(
                        admin,
                        positive.owned.record(),
                        fenced,
                        job,
                        &mut progress.last_verified_post_job_diagnostic,
                    )?
                    .ok_or(CHANGED)?;
                if !same_observation(first, &current)
                    || main.pid() != current.main_pid()
                    || main.invocation_id() != current.unit().invocation_id()
                {
                    return Err(CHANGED.into());
                }
                main.current()?;
            }
        }
    }
}

fn apply_start(id: &str, d: &str, p: &str, h: &str, progress: &mut Progress) -> Result<()> {
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open_exclusive(&admin, id)?;
    let mut manager = Manager::open_lifecycle()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, installed.root().store_lock(), id, &paths)?;
    match_revision(&owned, d, p)?;
    progress.activation_hash = Some(owned.record().plan_sha256().into());
    progress.operation_hash = Some(h.into());
    let positive = StartPositive::capture(&installed, &owned)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let prepared = PreparedStart::capture(&positive, &quiet, &epoch, &paths, &mut manager)?;
    if prepared.plan.plan_sha256 != h {
        return Err(BLOCKED.into());
    }
    manager.require_lifecycle_headroom()?;
    progress.phase = "fence";
    let fence = PendingFence::begin_start(&prepared, &mut progress.fence, |phase| match phase {
        LifecyclePreflight::Unfenced => {
            prepared.current_prestate(prepared.observed.as_ref(), false)?;
            Ok(manager.require_lifecycle_headroom()?)
        }
        LifecyclePreflight::Staged(stage) => prepared.stage_preflight(&mut manager, stage),
        LifecyclePreflight::CreateNow | LifecyclePreflight::PublishNow => {
            Ok(manager.require_lifecycle_headroom()?)
        }
    })?;
    let fenced = FencedLifecycle {
        prepared: Prepared::Start(&prepared),
        fence: &fence,
    };
    let job = run_one_job(&admin, &mut manager, &fenced, progress)?;
    progress.phase = "post_manager";
    let guard_deadline = Instant::now() + GUARD_WAIT;
    let first = manager
        .observe_lifecycle_job(
            &admin,
            owned.record(),
            &fenced,
            &job,
            &mut progress.last_verified_post_job_diagnostic,
        )?
        .ok_or(CHANGED)?;
    if !matches!(
        job.reported().after(Some(&first)),
        After::RunningNeedsPayloadProof {
            operation: Operation::Start,
            ..
        }
    ) {
        return Err(CHANGED.into());
    }
    progress.phase = "post_cgroup";
    let live = group.running()?;
    let expected = owned.record().manager_expectation();
    progress.phase = "post_main";
    let main = ServiceMainPin::capture(&live, &first, &expected)?;
    manager.verify_main_pidfd(&admin, owned.key(), &first, &main)?;
    let payload = new_payload_after_job(
        &admin,
        &mut manager,
        &positive,
        &main,
        &first,
        &fenced,
        &job,
        guard_deadline,
        progress,
    )?;
    let proof = FinalLifecycleProof {
        fenced: &fenced,
        job: &job,
        post: PostState::Started {
            main: &main,
            payload: &payload,
        },
    };
    finish_job(&admin, &mut manager, &proof, progress)
}
pub(in crate::service) fn start(
    id: &str,
    d: &str,
    p: &str,
    h: &str,
    confirm: bool,
) -> Result<LifecycleReceipt> {
    validate_approval(id, d, p, h, confirm)?;
    let t = token(id)?;
    let mut progress = Progress::new();
    progress.operation_hash = Some(h.into());
    let result = apply_start(id, d, p, h, &mut progress);
    Ok(progress.receipt(Operation::Start, id, t, d, p, result))
}

fn apply_restart(id: &str, d: &str, p: &str, h: &str, progress: &mut Progress) -> Result<()> {
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open_exclusive(&admin, id)?;
    let mut manager = Manager::open_lifecycle()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, installed.root().store_lock(), id, &paths)?;
    match_revision(&owned, d, p)?;
    progress.activation_hash = Some(owned.record().plan_sha256().into());
    progress.operation_hash = Some(h.into());
    let positive = StartPositive::capture(&installed, &owned)?;
    let observed = restart_origin_observed(&admin, &mut manager, &owned, &epoch)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let old_live = group.running()?;
    let expected = owned.record().manager_expectation();
    let old_main = ServiceMainPin::capture(&old_live, &observed, &expected)?;
    let old_payload = restart_origin_payload(&positive, &old_main)?;
    let prepared = PreparedRestart::capture(
        &positive,
        &old_live,
        &old_main,
        &old_payload,
        observed,
        &epoch,
        &paths,
        &mut manager,
    )?;
    if prepared.plan.plan_sha256 != h {
        return Err(BLOCKED.into());
    }
    manager.require_lifecycle_headroom()?;
    progress.phase = "fence";
    let fence = PendingFence::begin_restart(&prepared, &mut progress.fence, |phase| match phase {
        LifecyclePreflight::Unfenced => {
            prepared.current_prestate(Some(&prepared.observed), false)?;
            Ok(manager.require_lifecycle_headroom()?)
        }
        LifecyclePreflight::Staged(stage) => prepared.stage_preflight(&mut manager, stage),
        LifecyclePreflight::CreateNow | LifecyclePreflight::PublishNow => {
            Ok(manager.require_lifecycle_headroom()?)
        }
    })?;
    let fenced = FencedLifecycle {
        prepared: Prepared::Restart(&prepared),
        fence: &fence,
    };
    let job = run_one_job(&admin, &mut manager, &fenced, progress)?;
    progress.phase = "post_manager";
    let guard_deadline = Instant::now() + GUARD_WAIT;
    let first = manager
        .observe_lifecycle_job(
            &admin,
            owned.record(),
            &fenced,
            &job,
            &mut progress.last_verified_post_job_diagnostic,
        )?
        .ok_or(CHANGED)?;
    match job.reported().after(Some(&first)) {
        After::RunningNeedsPayloadProof {
            operation: Operation::TryRestart,
            previous_main_pid,
            previous_invocation,
            ..
        } if previous_main_pid == old_main.pid()
            && &previous_invocation == old_main.invocation_id() => {}
        _ => return Err(CHANGED.into()),
    }
    progress.phase = "post_exit";
    if !old_main.exited()? {
        return Err(CHANGED.into());
    }
    // The same original qualified Root/slice may now contain a recreated
    // populated own leaf. Capture only the correlated new invocation,
    // never the old numeric PID as a substitute or a second job.
    progress.phase = "post_cgroup";
    let live = group.running()?;
    progress.phase = "post_main";
    let main = ServiceMainPin::capture(&live, &first, &expected)?;
    if !main.same_cgroup_root(&old_main)
        || main.invocation_id() == old_main.invocation_id()
        || !old_main.exited()?
    {
        return Err(CHANGED.into());
    }
    manager.verify_main_pidfd(&admin, owned.key(), &first, &main)?;
    let payload = new_payload_after_job(
        &admin,
        &mut manager,
        &positive,
        &main,
        &first,
        &fenced,
        &job,
        guard_deadline,
        progress,
    )?;
    let proof = FinalLifecycleProof {
        fenced: &fenced,
        job: &job,
        post: PostState::Restarted {
            original: &old_main,
            main: &main,
            payload: &payload,
        },
    };
    finish_job(&admin, &mut manager, &proof, progress)
}
pub(in crate::service) fn restart(
    id: &str,
    d: &str,
    p: &str,
    h: &str,
    confirm: bool,
) -> Result<LifecycleReceipt> {
    validate_approval(id, d, p, h, confirm)?;
    let t = token(id)?;
    let mut progress = Progress::new();
    progress.operation_hash = Some(h.into());
    let result = apply_restart(id, d, p, h, &mut progress);
    Ok(progress.receipt(Operation::TryRestart, id, t, d, p, result))
}

fn apply_stop(id: &str, d: &str, p: &str, a: &str, progress: &mut Progress) -> Result<()> {
    let admin = Administrator::acquire()?;
    // Deliberately historical: no current InstalledAuthority, policy,
    // package, guard, account NSS, or data/config content access.
    let store = StoreLock::open(&admin.0, true)?;
    let mut manager = Manager::open_lifecycle()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, &store, id, &paths)?;
    match_revision(&owned, d, p)?;
    if owned.record().plan_sha256() != a {
        return Err(BLOCKED.into());
    }
    let witness = OwnedObservation {
        owned: &owned,
        epoch: &epoch,
        staged: None,
    };
    let observed = manager.observe_historical(&admin, owned.record(), &witness)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    if quiet_observation(observed.as_ref()) {
        let quiet = group.quiescent()?;
        let last = manager.observe_historical(&admin, owned.record(), &witness)?;
        if !quiet_observation(last.as_ref()) {
            return Err(CHANGED.into());
        }
        quiet.current()?;
        owned.check_unfenced_index()?;
        progress.no_call = true;
        progress.observation = "stopped_observed";
        progress.configured_boot = ConfiguredBoot::from_verified_record(owned.record());
        progress.phase = "complete";
        return Ok(());
    }
    let observed = observed.ok_or(CHANGED)?;
    if !matches!(
        manager_jobs::before(Operation::Stop, &observed),
        Preflight::Candidate(_)
    ) {
        return Err(BLOCKED.into());
    }
    let live = group.running()?;
    let main = ServiceMainPin::capture_historical(&live, &observed, &owned)?;
    manager.verify_main_pidfd(&admin, owned.key(), &observed, &main)?;
    let prepared = PreparedStop::capture(&owned, &live, &main, observed, &epoch, &paths)?;
    progress.credential_drift = Some(main.credential_drift());
    progress.operation_hash = Some(prepared.operation_hex.clone());
    manager.require_lifecycle_headroom()?;
    progress.phase = "fence";
    let fence = PendingFence::begin_stop(&prepared, &mut progress.fence, |phase| match phase {
        LifecyclePreflight::Unfenced => {
            prepared.current_prestate(Some(&prepared.observed))?;
            Ok(manager.require_lifecycle_headroom()?)
        }
        LifecyclePreflight::Staged(stage) => prepared.stage_preflight(&admin, &mut manager, stage),
        LifecyclePreflight::CreateNow | LifecyclePreflight::PublishNow => {
            Ok(manager.require_lifecycle_headroom()?)
        }
    })?;
    let fenced = FencedLifecycle {
        prepared: Prepared::Stop(&prepared),
        fence: &fence,
    };
    let job = run_one_job(&admin, &mut manager, &fenced, progress)?;
    progress.phase = "post_manager";
    let observed = manager
        .observe_lifecycle_job(
            &admin,
            owned.record(),
            &fenced,
            &job,
            &mut progress.last_verified_post_job_diagnostic,
        )?
        .ok_or(CHANGED)?;
    if !matches!(
        job.reported().after(Some(&observed)),
        After::NotRunningNeedsExitAndEmptyCgroup { .. }
    ) {
        return Err(CHANGED.into());
    }
    progress.phase = "post_exit";
    if !main.exited()? {
        return Err(CHANGED.into());
    }
    progress.phase = "post_cgroup";
    let stopped = live.quiescent_after()?;
    let proof = FinalLifecycleProof {
        fenced: &fenced,
        job: &job,
        post: PostState::Stopped {
            original: &main,
            stopped: &stopped,
        },
    };
    finish_job(&admin, &mut manager, &proof, progress)?;
    // The final same-session manager and exact post-clear native custody
    // prove that Stop preserved this standing schema2 configuration.
    progress.configured_boot = ConfiguredBoot::from_verified_record(owned.record());
    Ok(())
}
pub(in crate::service) fn stop(
    id: &str,
    d: &str,
    p: &str,
    a: &str,
    confirm: bool,
) -> Result<LifecycleReceipt> {
    validate_approval(id, d, p, a, confirm)?;
    let t = token(id)?;
    let mut progress = Progress::new();
    progress.activation_hash = Some(a.into());
    let result = apply_stop(id, d, p, a, &mut progress);
    Ok(progress.receipt(Operation::Stop, id, t, d, p, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_boot_is_schema2_exact_and_only_reported_for_verified_stop() {
        use crate::service::activation_plan::{test_activation_plan, test_boot_aware_record};
        let legacy = ActivationRecord::from_generated(&test_activation_plan()).unwrap();
        assert!(ConfiguredBoot::from_verified_record(&legacy).is_none());
        let enabled = test_boot_aware_record(true);
        let disabled = test_boot_aware_record(false);
        let expected = serde_json::json!({
            "generation": 1,
            "configured_on_disk": true,
            "boot_plan_sha256": enabled.boot_grant().unwrap().boot_plan_sha256()
        });
        assert_eq!(
            serde_json::to_value(ConfiguredBoot::from_verified_record(&enabled)).unwrap(),
            expected
        );
        assert_eq!(
            serde_json::to_value(ConfiguredBoot::from_verified_record(&disabled)).unwrap(),
            serde_json::json!({
                "generation": 2,
                "configured_on_disk": false,
                "boot_plan_sha256": null
            })
        );
        let h = "d".repeat(64);
        let mut p = Progress::new();
        p.no_call = true;
        p.observation = "stopped_observed";
        let legacy_receipt = p.receipt(Operation::Stop, enabled.id(), h.clone(), &h, &h, Ok(()));
        let json = serde_json::to_value(legacy_receipt).unwrap();
        assert!(json.get("configured_boot").is_none());
        assert_eq!(json["boot_authorized"], false);
        let mut p = Progress::new();
        p.no_call = true;
        p.observation = "stopped_observed";
        p.configured_boot = ConfiguredBoot::from_verified_record(&enabled);
        let json = serde_json::to_value(p.receipt(
            Operation::Stop,
            enabled.id(),
            h.clone(),
            &h,
            &h,
            Ok(()),
        ))
        .unwrap();
        assert_eq!(json["status"], "already_stopped");
        assert_eq!(json["configured_boot"], expected);
        assert_eq!(json["boot_authorized"], false);
        let mut p = Progress::new();
        p.fence = FenceProgress::Durable;
        p.configured_boot = ConfiguredBoot::from_verified_record(&enabled);
        let json = serde_json::to_value(p.receipt(
            Operation::Stop,
            enabled.id(),
            h,
            enabled.digest(),
            enabled.publisher(),
            Err(CHANGED.into()),
        ))
        .unwrap();
        assert_eq!(json["status"], "lifecycle_unverified");
        assert!(json.get("configured_boot").is_none());
    }

    #[test]
    fn fresh_start_baseline_has_one_canonical_shape_and_domain() {
        let b = baseline_report(&ReferenceBaseline::FreshStart, None).unwrap();
        let bytes = serde_json::to_vec(&b).unwrap();
        let value = serde_json::to_value(&b).unwrap();
        assert_eq!(value["kind"], "fresh_start");
        assert!(value["invocation"].is_null());
        assert_eq!(value["requires"], serde_json::json!([]));
        assert_eq!(value["wants"], serde_json::json!([]));
        assert_eq!(
            framed_hash(START_PLAN, &bytes).unwrap(),
            framed_hash(START_PLAN, &bytes).unwrap()
        );
        assert_ne!(
            framed_hash(START_PLAN, &bytes).unwrap(),
            framed_hash(STOP_OPERATION, &bytes).unwrap()
        );
    }

    #[test]
    fn lifecycle_receipt_never_equates_ack_or_job_done_with_native_completion() {
        let h = "a".repeat(64);
        let report = |p: Progress, result: Result<()>| {
            p.receipt(
                Operation::Start,
                "org.example.worker",
                h.clone(),
                &h,
                &h,
                result,
            )
        };
        let mut p = Progress::new();
        p.phase = "manager_job";
        p.fence = FenceProgress::Durable;
        p.reference_attempted = true;
        p.job_attempted = true;
        p.job_id = Some(1);
        let r = report(p, Err(CHANGED.into()));
        assert_eq!(r.status, "lifecycle_unverified");
        assert_eq!(r.exit_code(), 2);
        assert_eq!(r.pending_clear, "not_attempted");
        assert!(r.job_done_reported);
        assert!(!r.readiness_claimed && !r.boot_authorized);
        let mut p = Progress::new();
        p.phase = "final_local";
        p.fence = FenceProgress::Cleared;
        p.reference_attempted = true;
        p.job_attempted = true;
        p.job_id = Some(1);
        let r = report(p, Err(CHANGED.into()));
        assert_eq!(r.status, "clear_confirmed_local_unverified");
        assert_eq!(r.pending_clear, "confirmed");
        assert_eq!(r.manager_observation, "unverified");
    }

    #[test]
    fn precise_lifecycle_failure_phases_preserve_durable_fence_uncertainty() {
        let h = "c".repeat(64);
        for (phase, reason) in [
            ("store_release", "store_release_unverified"),
            ("post_manager", "native_postcondition_unverified"),
            ("post_cgroup", "native_postcondition_unverified"),
            ("post_main", "native_postcondition_unverified"),
            ("post_payload", "native_postcondition_unverified"),
            ("guard_wait", "native_postcondition_unverified"),
            ("post_exit", "native_postcondition_unverified"),
        ] {
            let mut p = Progress::new();
            p.phase = phase;
            p.fence = FenceProgress::Durable;
            let r = p.receipt(
                Operation::Start,
                "org.example.worker",
                h.clone(),
                &h,
                &h,
                Err(CHANGED.into()),
            );
            assert_eq!(r.phase, phase);
            assert_eq!(r.reason, Some(reason));
            assert_eq!(r.exit_code(), 2);
            assert_eq!(r.status, "lifecycle_unverified");
            assert_eq!(r.pending_durability, "confirmed");
            assert_eq!(r.pending_clear, "not_attempted");
        }
    }

    #[test]
    fn restart_receipt_never_reports_a_no_call_or_uncleared_job_as_success() {
        let h = "b".repeat(64);
        let mut blocked = Progress::new();
        blocked.no_call = true;
        blocked.observation = "stopped_observed";
        let report = blocked.receipt(
            Operation::TryRestart,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Ok(()),
        );
        assert_eq!(report.operation, "service_restart");
        assert_eq!(report.status, "blocked");
        assert_eq!(report.exit_code(), 1);
        let mut unknown = Progress::new();
        unknown.fence = FenceProgress::Durable;
        unknown.reference_attempted = true;
        unknown.job_attempted = true;
        unknown.job_id = Some(77);
        unknown.observation = "payload_running_observed";
        let report = unknown.receipt(
            Operation::TryRestart,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Err(CHANGED.into()),
        );
        assert_eq!(report.status, "lifecycle_unverified");
        assert_eq!(report.pending_clear, "not_attempted");
        assert_eq!(report.exit_code(), 2);
        let mut success = Progress::new();
        success.fence = FenceProgress::Cleared;
        success.reference_attempted = true;
        success.job_attempted = true;
        success.job_id = Some(77);
        success.observation = "payload_running_observed";
        let report = success.receipt(
            Operation::TryRestart,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Ok(()),
        );
        assert_eq!(report.status, "restarted");
        assert_eq!(report.exit_code(), 0);
        assert!(!report.readiness_claimed && !report.boot_authorized);
        assert_ne!(
            framed_hash(START_PLAN, b"same").unwrap(),
            framed_hash(RESTART_PLAN, b"same").unwrap()
        );
    }

    #[test]
    fn last_verified_post_job_diagnostic_is_failure_only_and_never_identity_proof() {
        let h = "b".repeat(64);
        let mut p = Progress::new();
        p.fence = FenceProgress::Durable;
        p.reference_attempted = true;
        p.job_attempted = true;
        p.job_id = Some(312);
        p.phase = "post_manager";
        p.last_verified_post_job_diagnostic = Some(PostJobDiagnostic::not_loaded());
        let r = p.receipt(
            Operation::Start,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Err(CHANGED.into()),
        );
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(r.exit_code(), 2);
        assert_eq!(r.status, "lifecycle_unverified");
        assert_eq!(r.pending_clear, "not_attempted");
        assert_eq!(
            json["last_verified_post_job_diagnostic"]["unit_phase"],
            "not_loaded"
        );
        assert_eq!(json["observed_executable"], "not_observed");

        let mut p = Progress::new();
        p.fence = FenceProgress::Cleared;
        p.reference_attempted = true;
        p.job_attempted = true;
        p.job_id = Some(312);
        p.phase = "complete";
        p.observation = "payload_running_observed";
        p.last_verified_post_job_diagnostic = Some(PostJobDiagnostic::not_loaded());
        p.observed_executable = "signed_payload";
        let r = p.receipt(
            Operation::Start,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Ok(()),
        );
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(r.exit_code(), 0);
        assert!(json.get("last_verified_post_job_diagnostic").is_none());
        assert!(json.get("observed_executable").is_none());
    }

    #[test]
    fn lifecycle_manager_diagnostic_is_fixed_and_stop_no_call_is_separate() {
        let h = "b".repeat(64);
        let mut p = Progress::new();
        p.fence = FenceProgress::Durable;
        p.phase = "manager_reference";
        let r = p.receipt(
            Operation::Stop,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Err(TransportError::Properties(CheckError::Mismatch("WatchdogUSec")).into()),
        );
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(r.exit_code(), 2);
        assert_eq!(json["manager_diagnostic"]["error"], "property_mismatch");
        assert_eq!(json["manager_diagnostic"]["property"], "WatchdogUSec");
        assert_eq!(json["manager_reference_attempted"], false);
        assert!(json.get("last_verified_post_job_diagnostic").is_none());
        assert!(json.get("observed_executable").is_none());
        let mut p = Progress::new();
        p.phase = "complete";
        p.no_call = true;
        p.observation = "stopped_observed";
        let r = p.receipt(
            Operation::Stop,
            "org.example.worker",
            h.clone(),
            &h,
            &h,
            Ok(()),
        );
        assert_eq!(r.status, "already_stopped");
        assert_eq!(r.exit_code(), 0);
        assert!(!r.manager_reference_attempted && !r.job_attempted);
        let json = serde_json::to_value(r).unwrap();
        assert!(json.get("manager_diagnostic").is_none());
        assert!(json.get("last_verified_post_job_diagnostic").is_none());
        assert!(json.get("observed_executable").is_none());
    }
}

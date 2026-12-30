//! One explicit definition-only administrative transaction. A fresh
//! exclusive installed proof, trusted host guard, actual same-epoch manager
//! absence and complete native lookup proof are required before *any* stage.
//! A durable uncertainty fence is first; exact record and unit are then
//! published without replacement. The original Store lock is released for
//! one authenticated peer-bound RefUnit, which loads configuration only.
//! No Start/Enable/Reload, retry, adoption, rollback, or payload readiness.
use super::{
    Administrator, InstalledAuthority, LocalDefinitionTargets, Witness,
    definition_files::{DefinitionStage, FileProgress, PublishedFile},
    definition_targets::{DefinitionPhase, FileRole},
    native::{CHANGED, CgroupPin, GuardPin, Identity},
    pending_fence::{FencePreflight, FenceProgress, PendingFence},
    policy::{hex, token, valid_sha},
    unit_evidence::NegativeUnitEvidence,
};
use crate::service::{
    activation_plan::{self, ActivationPlan, ActivationRecord},
    manager::{FileState, Freezer, Job, ServiceOutcome, UnitKey, UnitPhase},
    manager_transport::{
        DefinitionExpected, DefinitionObserved, DefinitionRefOutcome,
        DefinitionReferenceDiagnostic, DefinitionTrace, Manager, ManagerEpoch, TransportError,
        UnitPaths,
    },
};
use bundle_core::Result;
use serde::Serialize;

const DOMAIN: &[u8] = b"Bundle.ServiceDefinitionAuthority.v1\0";
const BLOCKED: &str = "service definition proof is unavailable or changed";

fn same_epoch(a: &ManagerEpoch, b: &ManagerEpoch) -> bool {
    a.sha256() == b.sha256() && a.boot_sha256() == b.boot_sha256()
}
fn validate_expected(id: &str, d: &str, p: &str, h: &str, confirm: bool) -> Result<()> {
    bundle_core::service::validate_id(id)?;
    if !confirm || !valid_sha(d) || !valid_sha(p) || !valid_sha(h) {
        return Err("service activation requires exact lowercase digest, publisher, plan SHA-256 and --confirm".into());
    }
    Ok(())
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep each identity, witness and operation input explicit"
)]
fn composite(
    positive: &InstalledAuthority<'_>,
    guard: &GuardPin,
    targets: &LocalDefinitionTargets<'_>,
    search: &NegativeUnitEvidence<'_>,
    cgroup: &CgroupPin<'_>,
    epoch: &ManagerEpoch,
    paths: &UnitPaths,
    key: &UnitKey,
) -> [u8; 32] {
    let mut h = Witness::with_domain(DOMAIN);
    h.field(key.token().as_bytes());
    h.field(positive.store_authority_sha256());
    h.field(guard.sha256());
    h.field(guard.authority_sha256());
    h.field(targets.local_target_authority_sha256());
    h.field(search.sha256());
    h.field(cgroup.authority_sha256());
    h.field(epoch.sha256());
    h.field(epoch.boot_sha256());
    h.u64(paths.paths().len() as u64);
    for path in paths.paths() {
        h.field(path.as_bytes());
    }
    h.finish_bytes()
}
fn account(a: super::AccountEvidence<'_>) -> activation_plan::AccountEvidence<'_> {
    activation_plan::AccountEvidence {
        name: a.name,
        uid: a.uid,
        gid: a.gid,
    }
}
fn generate(
    positive: &InstalledAuthority<'_>,
    guard: &GuardPin,
    authority: &[u8; 32],
) -> Result<ActivationPlan> {
    let r = positive.installed_evidence()?;
    let p = positive.current_policy_evidence()?;
    activation_plan::generate(
        positive.snapshot(),
        positive.artifact_sha256(),
        activation_plan::InstalledEvidence {
            id: r.id,
            token: r.token,
            sha256: r.sha256,
            publisher: r.publisher,
            manifest_sha256: r.manifest_sha256,
            artifact_sha256: r.artifact_sha256,
            record_sha256: r.record_sha256,
            installed_policy_sha256: r.installed_policy_sha256,
            account: account(r.account),
            resources: r.resources,
            limit_nofile: r.limit_nofile,
        },
        activation_plan::CurrentPolicyEvidence {
            id: p.id,
            policy_sha256: p.policy_sha256,
            account: account(p.account),
            approved_sha256: p.approved_sha256,
            approved_publisher: p.approved_publisher,
            cpu_quota_percent: p.cpu_quota_percent,
            memory_max_bytes: p.memory_max_bytes,
            tasks_max: p.tasks_max,
            limit_nofile: p.limit_nofile,
        },
        &hex(guard.sha256()),
        authority,
    )
}

/// Borrows the original installed authority and its one Store lock. The
/// manager epoch is stable across separate plan/apply processes, but actual
/// local descriptors and authenticated current manager are never reconstructed
/// from the operator's H. No self-referential proof or lock-FD duplicate.
struct PreparedDefinition<'a> {
    positive: &'a InstalledAuthority<'a>,
    targets: LocalDefinitionTargets<'a>,
    guard: GuardPin,
    search: NegativeUnitEvidence<'a>,
    cgroup: CgroupPin<'a>,
    epoch: ManagerEpoch,
    paths: UnitPaths,
    key: UnitKey,
    authority: [u8; 32],
    plan: ActivationPlan,
    record: ActivationRecord,
}
impl<'a> PreparedDefinition<'a> {
    fn capture(positive: &'a InstalledAuthority<'a>, manager: &mut Manager) -> Result<Self> {
        let installed = positive.installed_evidence()?;
        let key = UnitKey::from_id(installed.id)?;
        let targets = positive.local_definition_targets()?;
        if key.token() != targets.token() || key.name() != targets.unit_name()? {
            return Err(CHANGED.into());
        }
        let guard = GuardPin::capture(positive.admin())?;
        let cgroup = CgroupPin::capture(positive.admin(), key.token())?;
        let (epoch, paths) = manager.check_definition_observation(
            positive.administrator(),
            &key,
            DefinitionExpected::Absent,
            None,
            |_, _| Ok(()),
        )?;
        let search = NegativeUnitEvidence::capture(
            positive.admin(),
            paths.paths(),
            key.token(),
            targets.unit_parent_identity()?,
        )?;
        let authority = composite(
            positive, &guard, &targets, &search, &cgroup, &epoch, &paths, &key,
        );
        let plan = generate(positive, &guard, &authority)?;
        let record = ActivationRecord::from_generated(&plan)?;
        let prepared = Self {
            positive,
            targets,
            guard,
            search,
            cgroup,
            epoch,
            paths,
            key,
            authority,
            plan,
            record,
        };
        prepared.current_absent(manager)?;
        Ok(prepared)
    }
    fn exact_plan(&self, key: &UnitKey, plan: &ActivationPlan, epoch: &ManagerEpoch) -> Result<()> {
        if key != &self.key
            || plan.sha256() != self.plan.sha256()
            || plan.unit_name() != self.plan.unit_name()
            || plan.unit_contents() != self.plan.unit_contents()
            || !same_epoch(epoch, &self.epoch)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn current_positive_content(&self) -> Result<()> {
        self.positive.revalidate()?;
        self.guard.current(self.positive.admin())?;
        self.targets.current_parents()?;
        self.current_plan_identity()
    }
    fn current_short_content(&self) -> Result<()> {
        self.positive.revalidate_custody()?;
        self.guard.current_custody(self.positive.admin())?;
        self.targets.current_parents()?;
        self.current_plan_identity()
    }
    fn current_positive_custody(&self) -> Result<()> {
        self.current_short_content()?;
        self.cgroup.current(self.positive.admin())
    }
    fn current_plan_identity(&self) -> Result<()> {
        let authority = composite(
            self.positive,
            &self.guard,
            &self.targets,
            &self.search,
            &self.cgroup,
            &self.epoch,
            &self.paths,
            &self.key,
        );
        if authority != self.authority {
            return Err(CHANGED.into());
        }
        let current = generate(self.positive, &self.guard, &authority)?;
        if current.sha256() != self.plan.sha256()
            || current.unit_contents() != self.plan.unit_contents()
            || ActivationRecord::from_generated(&current)?.encode()? != self.record.encode()?
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    /// One same-session grouped negative observation and one full positive
    /// content/trust/guard proof, followed by current actual UnitPath and
    /// cgroup proof inside the authenticated transaction. Its final owner/
    /// Admin/current drain occurs AFTER these potentially expensive reads.
    /// No rehash after that drain; retain exact short source/policy/account/
    /// guard/cgroup custody and typed target successors immediately before
    /// the actual namespace commit.
    fn current_negative(&self, manager: &mut Manager) -> Result<()> {
        self.current_negative_at(manager, self.targets.current_unit_parent_identity()?)
    }
    fn current_negative_at(&self, manager: &mut Manager, unit_parent: Identity) -> Result<()> {
        manager.check_definition_observation(
            self.positive.administrator(),
            &self.key,
            DefinitionExpected::Absent,
            Some(&self.epoch),
            |epoch, paths| {
                if !same_epoch(epoch, &self.epoch) {
                    return Err(CHANGED.into());
                }
                self.current_positive_content()?;
                self.search
                    .current(paths.paths(), self.key.token(), unit_parent)?;
                self.cgroup.current(self.positive.admin())
            },
        )?;
        self.current_positive_custody()
    }
    fn current_absent(&self, manager: &mut Manager) -> Result<()> {
        self.targets.current_absent()?;
        self.current_negative(manager)?;
        self.targets.current_absent()
    }
    fn current_fenced_slots(
        &self,
        fence: &PendingFence<'_>,
        phase: DefinitionPhase<'_>,
    ) -> Result<()> {
        self.positive
            .root()
            .require_exclusive(self.positive.admin())?;
        fence.current_for_record(&self.record, self.epoch.sha256(), self.epoch.boot_sha256())?;
        self.targets.current_successors(fence, phase)
    }
    fn current_fenced_short(
        &self,
        fence: &PendingFence<'_>,
        phase: DefinitionPhase<'_>,
    ) -> Result<()> {
        self.current_fenced_slots(fence, phase)?;
        self.current_positive_custody()?;
        self.current_fenced_slots(fence, phase)
    }
    fn current_fenced(
        &self,
        manager: &mut Manager,
        fence: &PendingFence<'_>,
        phase: DefinitionPhase<'_>,
    ) -> Result<()> {
        self.current_fenced_slots(fence, phase)?;
        self.current_negative(manager)?;
        self.current_fenced_slots(fence, phase)
    }
}

/// Concrete original record/unit inode pins and durable original fence, not
/// generic caller supplied file names, plan bytes or a parsed old record.
/// The same Root remains owned, with explicitly tracked unlocked phase
/// during one manager reference. No methods here publish/clear anything.
pub(in crate::service) struct PublishedDefinition<'p, 'a> {
    prepared: &'p PreparedDefinition<'a>,
    fence: &'p PendingFence<'a>,
    record: PublishedFile,
    unit: PublishedFile,
}
impl PublishedDefinition<'_, '_> {
    fn local_pair(&self, paths: &[String], pending: bool) -> Result<()> {
        self.prepared.current_positive_content()?;
        self.current_owned_pair(paths, pending)
    }
    fn current_pair_pins(&self, pending: bool) -> Result<()> {
        let p = self.prepared;
        p.targets.current_parents()?;
        if self.record.bytes() != p.record.encode()?
            || self.unit.bytes() != p.record.unit_bytes()
            || hex(&self.record.sha256()) != self.fence.record_sha256()
            || hex(&self.unit.sha256()) != self.fence.unit_sha256()
        {
            return Err(CHANGED.into());
        }
        if pending {
            self.fence
                .current_for_record(&p.record, p.epoch.sha256(), p.epoch.boot_sha256())?;
            p.targets.current_successors(
                self.fence,
                DefinitionPhase::PairPublished(&self.record, &self.unit),
            )
        } else {
            p.targets
                .current_cleared_pair(self.fence, &self.record, &self.unit)
        }
    }
    // Passive actual fragment observations need exact current owned native
    // pair, fence, search and own cgroup, not a duplicate full payload hash.
    fn current_owned_pair(&self, paths: &[String], pending: bool) -> Result<()> {
        let p = self.prepared;
        self.current_pair_pins(pending)?;
        p.search.current_owned(
            paths,
            p.key.token(),
            p.targets.current_unit_parent_identity()?,
            &self.unit,
        )?;
        self.current_pair_pins(pending)?;
        p.cgroup.current(p.positive.admin())
    }
    fn current_short_pair(&self, pending: bool) -> Result<()> {
        self.prepared.current_short_content()?;
        self.current_pair_pins(pending)?;
        self.prepared.cgroup.current(self.prepared.positive.admin())
    }
    fn current_unloaded(&self, manager: &mut Manager) -> Result<()> {
        let p = self.prepared;
        manager.check_definition_observation(
            p.positive.administrator(),
            &p.key,
            DefinitionExpected::OwnedUnloaded,
            Some(&p.epoch),
            |epoch, paths| {
                p.exact_plan(&p.key, &p.plan, epoch)?;
                self.local_pair(paths.paths(), true)
            },
        )?;
        self.current_short_pair(true)
    }
    pub(in crate::service) fn current_pending_definition(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.prepared.exact_plan(key, plan, epoch)?;
        self.current_owned_pair(paths.paths(), true)?;
        self.fence.canonical_sha256()
    }
    /// Full actual positive payload/trust proof only at the sole RefUnit
    /// cutover and the final same-reference reconciliation, not every
    /// intermediate passive manager property observation.
    pub(in crate::service) fn current_positive_definition(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.prepared.exact_plan(key, plan, epoch)?;
        self.local_pair(paths.paths(), true)?;
        self.fence.canonical_sha256()
    }
    /// Only the immediate pre-send cutover, after the complete positive
    /// and final typed negative/path observation. Current raw policy,
    /// account, original artifact/record/guard and the exact owned pair,
    /// marker and cgroup without a second whole-tree hash.
    pub(in crate::service) fn current_cutover_definition(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.prepared.exact_plan(key, plan, epoch)?;
        if paths.paths() != self.prepared.paths.paths() {
            return Err(CHANGED.into());
        }
        self.current_short_pair(true)?;
        self.fence.canonical_sha256()
    }
    pub(in crate::service) fn current_fragment(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.prepared.exact_plan(key, plan, epoch)?;
        self.current_owned_pair(paths.paths(), true)
    }
    pub(in crate::service) fn actual_mount_dependencies(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Result<Vec<String>> {
        self.prepared.exact_plan(key, plan, epoch)?;
        if paths.paths() != self.prepared.paths.paths() {
            return Err(CHANGED.into());
        }
        self.prepared.positive.actual_mount_dependencies()
    }
    /// Only a concrete fresh authenticated result from the sole same-session
    /// RefUnit observation (rechecked after reacquisition) permits clear.
    /// The marker module also checks this fence's exact actual identity.
    pub(super) fn confirm_clear(
        &self,
        fence: &PendingFence<'_>,
        observed: &DefinitionObserved,
    ) -> Result<()> {
        let loaded = observed.loaded();
        if !std::ptr::eq(self.fence, fence)
            || !observed.is_rechecked()
            || observed.pending_sha256() != &fence.canonical_sha256()?
            || observed.plan_sha256() != self.prepared.plan.sha256()
            || observed.key() != &self.prepared.key
            || !same_epoch(observed.epoch(), &self.prepared.epoch)
            || loaded.unit().key() != &self.prepared.key
            || loaded.unit().file_state() != FileState::Disabled
            || loaded.unit().phase() != UnitPhase::Inactive
            || loaded.unit().freezer() != Freezer::Running
            || loaded.unit().job() != Job::Idle
            || loaded.unit().invocation_id() != &[0; 16]
            || loaded.outcome() != ServiceOutcome::Success
            || loaded.main_pid() != 0
            || loaded.control_pid() != 0
        {
            return Err(CHANGED.into());
        }
        self.prepared
            .positive
            .root()
            .require_exclusive(self.prepared.positive.admin())?;
        // Same final authenticated manager recheck performed complete
        // positive/search proof and drained current owner. Short current
        // raw policy/account/record/store/guard, actual pair/cgroup and
        // original marker before the final unlink; no full rehash here.
        self.current_short_pair(true)?;
        self.fence.current()
    }
}

pub(in crate::service) fn plan(id: &str) -> Result<ActivationPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open(&admin, id)?;
    let mut manager = Manager::open()?;
    let prepared = PreparedDefinition::capture(&installed, &mut manager)?;
    Ok(prepared.plan)
}

#[derive(Serialize)]
pub(in crate::service) struct DefinitionReceipt {
    schema: u32,
    operation: &'static str,
    status: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: String,
    phase: &'static str,
    pending_durability: &'static str,
    pending_clear: &'static str,
    record_durability: &'static str,
    unit_durability: &'static str,
    manager_reference_attempted: bool,
    manager_observation: &'static str,
    start_requested: bool,
    enable_requested: bool,
    reload_requested: bool,
    boot_authorized: bool,
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager_reference_diagnostic: Option<DefinitionReferenceDiagnostic>,
}
impl DefinitionReceipt {
    pub(in crate::service) fn exit_code(&self) -> i32 {
        match self.status {
            "definition_ready" => 0,
            "blocked" => 1,
            _ => 2,
        }
    }
}
struct Progress {
    phase: &'static str,
    fence: FenceProgress,
    record: FileProgress,
    unit: FileProgress,
    manager_reference_attempted: bool,
    manager_observation: &'static str,
    time_budget_unavailable: bool,
    manager_reference_diagnostic: Option<DefinitionReferenceDiagnostic>,
}
impl Progress {
    fn new() -> Self {
        Self {
            phase: "preflight",
            fence: FenceProgress::Untouched,
            record: FileProgress::Untouched,
            unit: FileProgress::Untouched,
            manager_reference_attempted: false,
            manager_observation: "not_observed",
            time_budget_unavailable: false,
            manager_reference_diagnostic: None,
        }
    }
    fn receipt(
        &self,
        id: &str,
        token: &str,
        d: &str,
        p: &str,
        h: &str,
        complete: bool,
    ) -> DefinitionReceipt {
        let pending_durability = match self.fence {
            FenceProgress::Untouched | FenceProgress::StageAttempted => "not_attempted",
            FenceProgress::PublicationAttempted => "unknown",
            FenceProgress::Durable | FenceProgress::ClearAttempted | FenceProgress::Cleared => {
                "confirmed"
            }
        };
        let pending_clear = match self.fence {
            FenceProgress::Cleared => "confirmed",
            FenceProgress::ClearAttempted => "unknown",
            _ => "not_attempted",
        };
        let status = if complete
            && self.fence == FenceProgress::Cleared
            && self.record == FileProgress::Durable
            && self.unit == FileProgress::Durable
            && self.manager_reference_attempted
            && self.manager_observation == "disabled_inactive"
        {
            "definition_ready"
        } else if self.fence == FenceProgress::Untouched
            && self.record == FileProgress::Untouched
            && self.unit == FileProgress::Untouched
        {
            "blocked"
        } else if matches!(
            self.fence,
            FenceProgress::PublicationAttempted | FenceProgress::ClearAttempted
        ) || self.record == FileProgress::PublicationAttempted
            || self.unit == FileProgress::PublicationAttempted
        {
            "publication_unknown"
        } else if self.fence == FenceProgress::Cleared {
            // A later local observation failed after durable exact clear.
            // The old marker is NOT preserved, and the prior observation
            // cannot establish the current definition state.
            "definition_clear_confirmed_local_unverified"
        } else if self.record == FileProgress::Durable && self.unit == FileProgress::Durable {
            "definition_written_manager_unverified"
        } else {
            "partial"
        };
        DefinitionReceipt {
            schema: 1,
            operation: "service_activate",
            status,
            id: id.to_owned(),
            token: token.to_owned(),
            sha256: d.to_owned(),
            publisher: p.to_owned(),
            activation_plan_sha256: h.to_owned(),
            phase: self.phase,
            pending_durability,
            pending_clear,
            record_durability: self.record.durability(),
            unit_durability: self.unit.durability(),
            manager_reference_attempted: self.manager_reference_attempted,
            manager_observation: self.manager_observation,
            start_requested: false,
            enable_requested: false,
            reload_requested: false,
            boot_authorized: false,
            reason: (status != "definition_ready").then_some(if self.time_budget_unavailable {
                "definition_time_budget_unavailable"
            } else {
                match self.phase {
                    "preflight" => "definition_preflight_blocked",
                    "fence" => "pending_fence_unverified",
                    "record_stage" => "record_stage_unverified",
                    "record_publish" => "record_publication_unverified",
                    "unit_stage" => "unit_stage_unverified",
                    "unit_publish" => "unit_publication_unverified",
                    "durable_pair" => "durable_pair_unverified",
                    "manager_reference" => "manager_reference_unverified",
                    "store_reacquire" => "store_reacquisition_unverified",
                    "final_observation" => "manager_observation_unverified",
                    "fence_clear" => "pending_clear_unverified",
                    "final_local" => "definition_local_state_unverified",
                    _ => "definition_unverified",
                }
            }),
            manager_reference_diagnostic: if status == "definition_ready" {
                None
            } else {
                self.manager_reference_diagnostic
            },
        }
    }
}

pub(in crate::service) fn activate(
    id: &str,
    d: &str,
    p: &str,
    h: &str,
    confirm: bool,
) -> Result<DefinitionReceipt> {
    validate_expected(id, d, p, h, confirm)?;
    let t = token(id)?;
    let mut progress = Progress::new();
    let result = apply(id, d, p, h, &mut progress);
    if let Err(error) = &result {
        progress.time_budget_unavailable =
            error.downcast_ref::<TransportError>() == Some(&TransportError::Deadline);
    }
    let complete = result.is_ok();
    Ok(progress.receipt(id, &t, d, p, h, complete))
}
fn apply(id: &str, d: &str, p: &str, h: &str, progress: &mut Progress) -> Result<()> {
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open_exclusive(&admin, id)?;
    let mut manager = Manager::open_definition()?;
    let prepared = PreparedDefinition::capture(&installed, &mut manager)?;
    if prepared.record.digest() != d
        || prepared.record.publisher() != p
        || prepared.plan.sha256() != h
    {
        return Err(BLOCKED.into());
    }
    // Capture already completed the full grouped current-absence proof.
    // The fence checks short exact custody before its inert stage, then
    // one complete grouped proof before its sole visible publication.
    manager.require_definition_headroom()?;
    progress.phase = "fence";
    let fence = PendingFence::begin(
        &prepared.targets,
        &prepared.record,
        prepared.epoch.sha256(),
        prepared.epoch.boot_sha256(),
        &mut progress.fence,
        |phase| match phase {
            FencePreflight::Absent => {
                // Initial prepare already supplied full grouped exact
                // current approval. Only short custody before inert stage.
                prepared.targets.unit_parent_identity()?;
                prepared.current_positive_custody()?;
                Ok(manager.require_definition_headroom()?)
            }
            FencePreflight::Staged(stage) => {
                let parent = prepared.targets.unit_parent_identity_with_stage(stage)?;
                prepared.current_negative_at(&mut manager, parent)?;
                Ok(manager.require_definition_headroom()?)
            }
            FencePreflight::CreateNow | FencePreflight::PublishNow => {
                Ok(manager.require_definition_headroom()?)
            }
        },
    )?;
    progress.phase = "record_stage";
    prepared.current_fenced_short(&fence, DefinitionPhase::Fenced)?;
    let record_bytes = prepared.record.encode()?;
    let record_stage = DefinitionStage::create(
        &prepared.targets,
        FileRole::ActivationRecord,
        &record_bytes,
        &mut progress.record,
        || Ok(manager.require_definition_live()?),
    )?;
    progress.phase = "record_publish";
    prepared.current_fenced(
        &mut manager,
        &fence,
        DefinitionPhase::RecordStaging(&record_stage),
    )?;
    let record = record_stage.publish(&prepared.targets, &mut progress.record, || {
        Ok(manager.require_definition_live()?)
    })?;
    progress.phase = "unit_stage";
    prepared.current_fenced_short(&fence, DefinitionPhase::RecordPublished(&record))?;
    let unit_stage = DefinitionStage::create(
        &prepared.targets,
        FileRole::UnitDefinition,
        prepared.record.unit_bytes(),
        &mut progress.unit,
        || Ok(manager.require_definition_live()?),
    )?;
    progress.phase = "unit_publish";
    prepared.current_fenced(
        &mut manager,
        &fence,
        DefinitionPhase::UnitStaging(&record, &unit_stage),
    )?;
    let unit = unit_stage.publish(&prepared.targets, &mut progress.unit, || {
        Ok(manager.require_definition_live()?)
    })?;
    let published = PublishedDefinition {
        prepared: &prepared,
        fence: &fence,
        record,
        unit,
    };
    progress.phase = "durable_pair";
    published.current_unloaded(&mut manager)?;
    fence.release_for_wait(|| Ok(manager.require_definition_live()?))?;
    progress.phase = "manager_reference";
    let mut trace = DefinitionTrace::new();
    let referenced =
        match manager.reference_definition(&admin, &prepared.plan, &published, &mut trace) {
            DefinitionRefOutcome::NotAttempted(error) => {
                progress.manager_observation = "unverified";
                progress.manager_reference_diagnostic = Some(trace.failure(error));
                return Err(error.into());
            }
            DefinitionRefOutcome::AttemptUnknown(error) => {
                progress.manager_reference_attempted = true;
                progress.manager_observation = "unverified";
                progress.manager_reference_diagnostic = Some(trace.failure(error));
                return Err(error.into());
            }
            DefinitionRefOutcome::ReferencedObserved(value) => {
                progress.manager_reference_attempted = true;
                value
            }
        };
    progress.phase = "store_reacquire";
    progress.manager_observation = "unverified";
    fence.reacquire_once(|| Ok(manager.require_definition_live()?))?;
    progress.phase = "final_observation";
    let observed = match manager.recheck_referenced_definition(
        &admin,
        &prepared.plan,
        &published,
        &referenced,
        &mut trace,
    ) {
        Ok(value) => value,
        Err(error) => {
            progress.manager_reference_diagnostic = Some(trace.failure(error));
            return Err(error.into());
        }
    };
    progress.manager_observation = "disabled_inactive";
    progress.phase = "fence_clear";
    if let Err(error) = fence.clear_completed(&published, &observed, &mut progress.fence, || {
        Ok(manager.require_definition_live()?)
    }) {
        progress.manager_observation = "unverified";
        return Err(error);
    }
    progress.phase = "final_local";
    if let Err(error) = prepared
        .current_short_content()
        .and_then(|()| published.current_owned_pair(prepared.paths.paths(), false))
    {
        progress.manager_observation = "unverified";
        return Err(error);
    }
    progress.phase = "complete";
    // The retained Manager connection drops at function end, releasing
    // the temporary RefUnit reference. The receipt describes observed
    // definition only, not persistent load or execution; GC is permitted.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn definition_receipt_keeps_partial_and_unknown_distinct_and_never_requests_execution() {
        let mut p = Progress::new();
        let h = "a".repeat(64);
        let r = |progress: &Progress, complete| {
            progress.receipt("org.example.worker", &h, &h, &h, &h, complete)
        };
        assert_eq!(r(&p, false).status, "blocked");
        assert!(
            serde_json::to_value(r(&p, false))
                .unwrap()
                .get("manager_reference_diagnostic")
                .is_none()
        );
        p.fence = FenceProgress::StageAttempted;
        assert_eq!(r(&p, false).status, "partial");
        p.fence = FenceProgress::PublicationAttempted;
        assert_eq!(r(&p, false).status, "publication_unknown");
        p.time_budget_unavailable = true;
        let timed = r(&p, false);
        assert_eq!(timed.status, "publication_unknown");
        assert_eq!(timed.pending_durability, "unknown");
        assert_eq!(timed.reason, Some("definition_time_budget_unavailable"));
        p.time_budget_unavailable = false;
        p.fence = FenceProgress::Durable;
        p.record = FileProgress::Durable;
        p.unit = FileProgress::Durable;
        assert_eq!(r(&p, false).status, "definition_written_manager_unverified");
        assert!(
            serde_json::to_value(r(&p, false))
                .unwrap()
                .get("manager_reference_diagnostic")
                .is_none()
        );
        p.fence = FenceProgress::ClearAttempted;
        assert_eq!(r(&p, false).status, "publication_unknown");
        p.fence = FenceProgress::Cleared;
        assert_eq!(
            r(&p, false).status,
            "definition_clear_confirmed_local_unverified"
        );
        assert_eq!(r(&p, false).pending_clear, "confirmed");
        p.manager_reference_attempted = true;
        p.manager_observation = "disabled_inactive";
        let done = r(&p, true);
        assert_eq!(done.exit_code(), 0);
        assert!(
            serde_json::to_value(&done)
                .unwrap()
                .get("manager_reference_diagnostic")
                .is_none()
        );
        assert!(
            !done.start_requested
                && !done.enable_requested
                && !done.reload_requested
                && !done.boot_authorized
        );
    }
    #[test]
    fn manager_diagnostic_is_additive_and_failure_only() {
        let h = "a".repeat(64);
        let mut p = Progress::new();
        p.phase = "manager_reference";
        p.fence = FenceProgress::Durable;
        p.record = FileProgress::Durable;
        p.unit = FileProgress::Durable;
        p.manager_observation = "unverified";
        p.manager_reference_diagnostic =
            Some(DefinitionTrace::new().failure(TransportError::HostChanged));
        let failed = p.receipt("org.example.worker", &h, &h, &h, &h, false);
        assert_eq!(failed.exit_code(), 2);
        assert_eq!(failed.status, "definition_written_manager_unverified");
        assert_eq!(failed.reason, Some("manager_reference_unverified"));
        assert_eq!(failed.pending_durability, "confirmed");
        assert_eq!(failed.pending_clear, "not_attempted");
        let json = serde_json::to_value(&failed).unwrap();
        assert!(json["manager_reference_diagnostic"].is_object());
        assert_eq!(json["manager_reference_attempted"], false);
        assert_eq!(
            json["manager_reference_diagnostic"]["wire_attempted"],
            false
        );
        assert_eq!(
            json["manager_reference_diagnostic"]["wire_send_completed"],
            false
        );
        assert_eq!(json["manager_reference_diagnostic"]["wire_ack"], false);
        // Defensive serialization keeps successful receipts unchanged.
        p.phase = "complete";
        p.fence = FenceProgress::Cleared;
        p.manager_reference_attempted = true;
        p.manager_observation = "disabled_inactive";
        let success = p.receipt("org.example.worker", &h, &h, &h, &h, true);
        assert_eq!(success.exit_code(), 0);
        assert!(
            serde_json::to_value(success)
                .unwrap()
                .get("manager_reference_diagnostic")
                .is_none()
        );
    }
}

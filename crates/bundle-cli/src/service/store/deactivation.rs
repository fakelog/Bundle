//! Explicit historical definition removal, independent of current positive
//! package/policy/guard/account admission. Same original exclusive Store,
//! same durable pending marker, exact old unit unlink before exact old
//! record unlink. Never unload/load/reference/start/stop/reload systemd,
//! modify boot state, registered revision, code, state, config or account.
use super::{
    Administrator, StoreLock, Witness,
    definition_files::{HistoricalFile, RecordRemovalProgress, RemovedActivationRecord},
    lifecycle::LifecycleDiagnostic,
    native::{CHANGED, LifecycleCgroupRoot, QuiescentCgroup},
    owned_definition::OwnedDefinition,
    pending_fence::{DeactivationRecordSlot, FenceProgress, PendingFence, PendingStage},
    policy::{hex, token, valid_sha},
    unit_evidence::{DeactivationUnitPin, RemovedHistoricalUnit, UnitRemovalProgress},
};
use crate::service::{
    activation_plan::ActivationRecord,
    manager::UnitKey,
    manager_transport::{
        DeactivationBaseline, DeactivationCutKind, DeactivationCutObserved, Manager, ManagerEpoch,
        TransportError, UnitPaths,
    },
};
use bundle_core::Result;
use serde::Serialize;
use std::fs::File;

const AUTHORITY_DOMAIN: &[u8] = b"Bundle.ServiceDeactivationAuthority.v1\0";
const PLAN_DOMAIN: &[u8] = b"Bundle.ServiceDeactivationPlan.v1\0";

fn require_disabled(record: &ActivationRecord) -> Result<()> {
    if record.boot_grant().is_some() {
        return Err("service deactivation requires boot to be explicitly disabled first".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub(in crate::service) struct DeactivationPlan {
    schema: u32,
    operation: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: String,
    activation_record_sha256: String,
    boot_generation: u64,
    unit_name: String,
    unit_sha256: String,
    authority_sha256: String,
    deactivation_plan_sha256: String,
    manager_observation: &'static str,
    intent: &'static str,
    start_requested: bool,
    stop_requested: bool,
    reload_requested: bool,
    installed_revision_changed: bool,
    data_or_config_changed: bool,
}
fn plan_hash(
    record: &ActivationRecord,
    record_sha: &[u8; 32],
    unit_sha: &[u8; 32],
    authority: &[u8; 32],
) -> [u8; 32] {
    let mut h = Witness::with_domain(PLAN_DOMAIN);
    h.field(record.id().as_bytes());
    h.field(record.token().as_bytes());
    h.field(record.digest().as_bytes());
    h.field(record.publisher().as_bytes());
    h.field(record.plan_sha256().as_bytes());
    h.field(record_sha);
    h.field(unit_sha);
    h.u64(record.boot_generation());
    h.field(authority);
    h.finish_bytes()
}
fn plan_for(
    owned: &OwnedDefinition<'_>,
    unit: &DeactivationUnitPin<'_, '_>,
    quiet: &QuiescentCgroup<'_>,
    baseline: &DeactivationBaseline,
) -> Result<DeactivationPlan> {
    let record = owned.record();
    require_disabled(record)?;
    if baseline.key() != owned.key() {
        return Err(CHANGED.into());
    }
    let mut authority = Witness::with_domain(AUTHORITY_DOMAIN);
    authority.field(owned.authority_sha256());
    authority.field(unit.sha256());
    authority.field(quiet.authority_sha256());
    authority.field(baseline.authority_sha256());
    let authority = authority.finish_bytes();
    let r = plan_hash(
        record,
        owned.record_sha256(),
        owned.unit_sha256(),
        &authority,
    );
    Ok(DeactivationPlan {
        schema: 1,
        operation: "service_deactivate_plan",
        id: record.id().into(),
        token: record.token().into(),
        sha256: record.digest().into(),
        publisher: record.publisher().into(),
        activation_plan_sha256: record.plan_sha256().into(),
        activation_record_sha256: hex(owned.record_sha256()),
        boot_generation: record.boot_generation(),
        unit_name: record.unit_name().into(),
        unit_sha256: hex(owned.unit_sha256()),
        authority_sha256: hex(&authority),
        deactivation_plan_sha256: hex(&r),
        manager_observation: "owned_disabled_unloaded",
        intent: "remove_owned_definition",
        start_requested: false,
        stop_requested: false,
        reload_requested: false,
        installed_revision_changed: false,
        data_or_config_changed: false,
    })
}

fn observe(
    admin: &Administrator,
    manager: &mut Manager,
    owned: &OwnedDefinition<'_>,
    unit: &DeactivationUnitPin<'_, '_>,
    quiet: &QuiescentCgroup<'_>,
    epoch: &ManagerEpoch,
    paths: &UnitPaths,
) -> Result<DeactivationBaseline> {
    let current = |fresh: &UnitPaths, full: bool| -> Result<()> {
        if fresh.paths() != paths.paths() {
            return Err(CHANGED.into());
        }
        owned.check_unfenced_index()?;
        quiet.current()?;
        if full {
            unit.current(fresh)?;
        } else {
            unit.current_custody(fresh)?;
        }
        owned.check_unfenced_index()
    };
    let baseline = manager.check_deactivation_baseline(
        admin,
        owned.key(),
        epoch,
        |fresh| current(fresh, true),
        |fresh| current(fresh, false),
    )?;
    current(baseline.paths(), false)?;
    Ok(baseline)
}

pub(in crate::service) fn deactivate_plan(id: &str) -> Result<DeactivationPlan> {
    bundle_core::service::validate_id(id)?;
    let admin = Administrator::acquire()?;
    let store = StoreLock::open(&admin.0, false)?;
    let mut manager = Manager::open()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, &store, id, &paths)?;
    require_disabled(owned.record())?;
    let unit = owned.deactivation_unit(&paths)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let baseline = observe(&admin, &mut manager, &owned, &unit, &quiet, &epoch, &paths)?;
    let plan = plan_for(&owned, &unit, &quiet, &baseline)?;
    manager.require_passive_live()?;
    Ok(plan)
}

/// The only concrete apply preparation. It borrows the exact original
/// held historical pair, actual unit-removal pin, recursively quiet cgroup
/// and same actual manager baseline. Not reconstructible from R or raw H.
pub(super) struct PreparedDeactivation<'a> {
    admin: &'a Administrator,
    owned: &'a OwnedDefinition<'a>,
    unit: &'a DeactivationUnitPin<'a, 'a>,
    quiet: &'a QuiescentCgroup<'a>,
    baseline: &'a DeactivationBaseline,
    plan: DeactivationPlan,
}
impl<'a> PreparedDeactivation<'a> {
    pub(super) fn admin(&self) -> &'a Administrator {
        self.admin
    }
    pub(super) fn owned(&self) -> &'a OwnedDefinition<'a> {
        self.owned
    }
    pub(super) fn paths(&self) -> &'a UnitPaths {
        self.baseline.paths()
    }
    pub(super) fn epoch(&self) -> &'a ManagerEpoch {
        self.baseline.epoch()
    }
    pub(super) fn operation_sha256(&self) -> &str {
        &self.plan.deactivation_plan_sha256
    }
    fn original_record(&self) -> &'a HistoricalFile {
        self.owned().pending_parts().3
    }
    pub(super) fn current_before_fence(&self) -> Result<()> {
        self.owned.require_exclusive()?;
        self.owned.check_unfenced_index()?;
        self.unit.current_custody(self.paths())?;
        self.quiet.current()?;
        self.owned.check_unfenced_index()
    }
    pub(super) fn current_original_custody(&self, paths: &UnitPaths) -> Result<()> {
        let (admin, store, parent, record) = self.owned.pending_parts();
        if !std::ptr::eq(admin, &self.admin.0) || paths.paths() != self.paths().paths() {
            return Err(CHANGED.into());
        }
        store.require_exclusive(admin)?;
        parent.current(store.var.end())?;
        record.current_record_at(&parent.file, self.owned.record_leaf())?;
        self.unit.current_custody(paths)?;
        parent.current(store.var.end())?;
        store.require_exclusive(admin)
    }
    pub(super) fn current_quiet(&self) -> Result<()> {
        self.quiet.current()
    }
    // Local-only exact original/removed slots. These checks also finish an
    // already attempted syscall, even when the manager deadline elapsed.
    fn local_pair(
        &self,
        unit: UnitSlot<'_, 'a>,
        record: DeactivationRecordSlot<'_>,
        pending: &[u8; 32],
        paths: &UnitPaths,
        full: bool,
    ) -> Result<()> {
        let (admin, store, parent, original) = self.owned.pending_parts();
        if !std::ptr::eq(admin, &self.admin.0) || paths.paths() != self.paths().paths() {
            return Err(CHANGED.into());
        }
        require_disabled(self.owned.record())?;
        store.require_exclusive(admin)?;
        parent.current(store.var.end())?;
        match record {
            DeactivationRecordSlot::Original(old) if std::ptr::eq(old, original) => {
                old.current_record_at(&parent.file, self.owned.record_leaf())?;
            }
            DeactivationRecordSlot::Removed(removed)
                if std::ptr::eq(removed.original(), original)
                    && removed.pending_sha256() == pending =>
            {
                removed.current_record_absent_at(&parent.file, self.owned.record_leaf())?;
            }
            _ => return Err(CHANGED.into()),
        }
        match unit {
            UnitSlot::Original => {
                if full {
                    self.unit.current(paths)?;
                } else {
                    self.unit.current_custody(paths)?;
                }
            }
            UnitSlot::Removed(removed)
                if std::ptr::eq(removed.original(), self.unit)
                    && removed.pending_sha256() == pending =>
            {
                if full {
                    removed.current_search(paths)?;
                } else {
                    removed.current_custody(paths)?;
                }
            }
            _ => return Err(CHANGED.into()),
        }
        parent.current(store.var.end())?;
        store.require_exclusive(admin)
    }
    fn local_slots(
        &self,
        fence: &PendingFence<'_>,
        unit: UnitSlot<'_, 'a>,
        record: DeactivationRecordSlot<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        fence.check_deactivation_identity(self)?;
        let pending = fence.canonical_sha256()?;
        fence.check_deactivation_record_slot(self.owned, record)?;
        self.local_pair(unit, record, &pending, paths, false)?;
        fence.check_deactivation_record_slot(self.owned, record)?;
        fence.check_deactivation_identity(self)
    }
    fn slot_fingerprint(
        &self,
        marker: MarkerSlot<'_, 'a>,
        unit: UnitSlot<'_, 'a>,
        record: DeactivationRecordSlot<'_>,
        pending: &[u8; 32],
    ) -> [u8; 32] {
        // Digest for same private latest-cut correlation only; every actual
        // typed held/named slot is checked independently before consumption.
        let mut h = Witness::with_domain(b"Bundle.ServiceDeactivationCutSlot.v1\0");
        h.field(self.owned.key().token().as_bytes());
        h.field(pending);
        h.field(self.owned.record_sha256());
        h.field(self.owned.unit_sha256());
        h.field(self.unit.sha256());
        match marker {
            MarkerSlot::Absent => h.field(b"marker_absent"),
            MarkerSlot::Staged(stage) => {
                h.field(b"marker_staged");
                h.field(stage.deactivation_stage_leaf().to_bytes());
            }
            MarkerSlot::Durable(_) => h.field(b"marker_durable"),
        }
        match unit {
            UnitSlot::Original => h.field(b"unit_original"),
            UnitSlot::Removed(removed) => {
                h.field(b"unit_removed");
                h.field(removed.pending_sha256());
            }
        }
        match record {
            DeactivationRecordSlot::Original(_) => h.field(b"record_original"),
            DeactivationRecordSlot::Removed(removed) => {
                h.field(b"record_removed");
                h.field(removed.pending_sha256());
            }
        }
        h.finish_bytes()
    }
}
#[derive(Clone, Copy)]
enum MarkerSlot<'p, 'a> {
    Absent,
    Staged(&'p PendingStage),
    Durable(&'p PendingFence<'a>),
}
#[derive(Clone, Copy)]
enum UnitSlot<'p, 'a> {
    Original,
    Removed(&'p RemovedHistoricalUnit<'a, 'a, 'a>),
}

/// Actual fixed original operation and typed phase request. No arbitrary
/// raw path/identity/mutation callback accepted by the manager adapter.
pub(in crate::service) struct DeactivationCutRequest<'p, 'a: 'p> {
    prepared: &'p PreparedDeactivation<'a>,
    marker: MarkerSlot<'p, 'a>,
    unit: UnitSlot<'p, 'a>,
    record: DeactivationRecordSlot<'p>,
    pending: [u8; 32],
    kind: DeactivationCutKind,
}
impl<'p, 'a: 'p> DeactivationCutRequest<'p, 'a> {
    pub(super) fn fence_absent(prepared: &'p PreparedDeactivation<'a>, pending: [u8; 32]) -> Self {
        Self {
            prepared,
            marker: MarkerSlot::Absent,
            unit: UnitSlot::Original,
            record: DeactivationRecordSlot::Original(prepared.original_record()),
            pending,
            kind: DeactivationCutKind::FenceStageCreate,
        }
    }
    pub(super) fn fence_staged(
        prepared: &'p PreparedDeactivation<'a>,
        stage: &'p PendingStage,
        pending: [u8; 32],
    ) -> Self {
        Self {
            prepared,
            marker: MarkerSlot::Staged(stage),
            unit: UnitSlot::Original,
            record: DeactivationRecordSlot::Original(prepared.original_record()),
            pending,
            kind: DeactivationCutKind::FencePublish,
        }
    }
    fn durable(
        prepared: &'p PreparedDeactivation<'a>,
        fence: &'p PendingFence<'a>,
        unit: UnitSlot<'p, 'a>,
        record: DeactivationRecordSlot<'p>,
        kind: DeactivationCutKind,
    ) -> Result<Self> {
        fence.check_deactivation_identity(prepared)?;
        Ok(Self {
            prepared,
            marker: MarkerSlot::Durable(fence),
            unit,
            record,
            pending: fence.canonical_sha256()?,
            kind,
        })
    }
    pub(in crate::service) fn baseline(&self) -> &DeactivationBaseline {
        self.prepared.baseline
    }
    pub(in crate::service) fn key(&self) -> &UnitKey {
        self.prepared.owned.key()
    }
    pub(in crate::service) fn epoch(&self) -> &ManagerEpoch {
        self.prepared.epoch()
    }
    pub(in crate::service) fn operation_sha256(&self) -> &str {
        self.prepared.operation_sha256()
    }
    pub(in crate::service) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending
    }
    pub(in crate::service) fn kind(&self) -> DeactivationCutKind {
        self.kind
    }
    pub(in crate::service) fn slot_sha256(&self) -> [u8; 32] {
        self.prepared
            .slot_fingerprint(self.marker, self.unit, self.record, &self.pending)
    }
    pub(super) fn is_original_fence(&self, fence: &PendingFence<'_>) -> bool {
        matches!(self.marker,MarkerSlot::Durable(actual) if std::ptr::eq(actual,fence))
    }
    fn check_phase(&self) -> Result<()> {
        use DeactivationCutKind as Cut;
        use DeactivationRecordSlot as Record;
        use MarkerSlot as Marker;
        use UnitSlot as Unit;
        if !matches!(
            (self.kind, self.marker, self.unit, self.record),
            (
                Cut::FenceStageCreate,
                Marker::Absent,
                Unit::Original,
                Record::Original(_)
            ) | (
                Cut::FencePublish,
                Marker::Staged(_),
                Unit::Original,
                Record::Original(_)
            ) | (
                Cut::UnitUnlink,
                Marker::Durable(_),
                Unit::Original,
                Record::Original(_)
            ) | (
                Cut::RecordUnlink,
                Marker::Durable(_),
                Unit::Removed(_),
                Record::Original(_)
            ) | (
                Cut::FenceClear,
                Marker::Durable(_),
                Unit::Removed(_),
                Record::Removed(_)
            )
        ) {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn current_local(&self, paths: &UnitPaths) -> Result<()> {
        self.check_phase()?;
        match self.marker {
            MarkerSlot::Absent => self.prepared.owned.check_unfenced_index()?,
            MarkerSlot::Staged(stage) => {
                stage.current_deactivation_stage(self.prepared, &self.pending)?
            }
            MarkerSlot::Durable(fence) => {
                if fence.canonical_sha256()? != self.pending {
                    return Err(CHANGED.into());
                }
                return self
                    .prepared
                    .local_slots(fence, self.unit, self.record, paths);
            }
        }
        self.prepared
            .local_pair(self.unit, self.record, &self.pending, paths, false)
    }
    pub(in crate::service) fn current_full(&self, paths: &UnitPaths) -> Result<()> {
        self.current_local(paths)?;
        self.prepared.quiet.current()?;
        self.prepared
            .local_pair(self.unit, self.record, &self.pending, paths, true)?;
        self.current_local(paths)
    }
    pub(in crate::service) fn current_short(&self, paths: &UnitPaths) -> Result<()> {
        self.current_local(paths)?;
        self.prepared.quiet.current()?;
        self.current_local(paths)
    }
    pub(super) fn require_cut(
        &self,
        manager: &mut Manager,
        cut: &DeactivationCutObserved,
    ) -> Result<()> {
        if cut.key() != self.key()
            || cut.epoch() != self.epoch()
            || cut.operation_sha256() != self.operation_sha256()
            || cut.pending_sha256() != &self.pending
            || cut.kind() != self.kind
            || cut.slot_sha256() != &self.slot_sha256()
        {
            return Err(CHANGED.into());
        }
        self.current_short(cut.paths())?;
        Ok(manager.require_deactivation_cut(
            cut,
            self.key(),
            self.operation_sha256(),
            &self.pending,
            self.kind,
            &self.slot_sha256(),
        )?)
    }
}

/// Sole concrete unit unlink permit: original canonical old unit/record,
/// exact durable marker, original Held Store and latest UnitUnlink cut.
pub(super) struct DeactivateUnitPermit<'p, 'a: 'p> {
    prepared: &'p PreparedDeactivation<'a>,
    fence: &'p PendingFence<'a>,
}
impl DeactivateUnitPermit<'_, '_> {
    pub(super) fn current_remove(
        &self,
        pin: &DeactivationUnitPin<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        if !std::ptr::eq(pin, self.prepared.unit) {
            return Err(CHANGED.into());
        }
        self.prepared.local_slots(
            self.fence,
            UnitSlot::Original,
            DeactivationRecordSlot::Original(self.prepared.original_record()),
            paths,
        )
    }
    pub(super) fn require_adjacent_remove(
        &self,
        manager: &mut Manager,
        cut: &DeactivationCutObserved,
        pin: &DeactivationUnitPin<'_, '_>,
    ) -> Result<[u8; 32]> {
        self.current_remove(pin, cut.paths())?;
        let request = DeactivationCutRequest::durable(
            self.prepared,
            self.fence,
            UnitSlot::Original,
            DeactivationRecordSlot::Original(self.prepared.original_record()),
            DeactivationCutKind::UnitUnlink,
        )?;
        request.require_cut(manager, cut)?;
        Ok(*request.pending_sha256())
    }
}

/// Sole concrete activation record unlink permit: only after the exact
/// original owned unit removal returned its actual durable typed proof.
pub(super) struct DeactivateRecordPermit<'p, 'a: 'p> {
    prepared: &'p PreparedDeactivation<'a>,
    fence: &'p PendingFence<'a>,
    removed_unit: &'p RemovedHistoricalUnit<'a, 'a, 'a>,
}
impl<'p, 'a: 'p> DeactivateRecordPermit<'p, 'a> {
    pub(super) fn parts(&self) -> (&'a File, &'a HistoricalFile) {
        let (_, _, parent, record) = self.prepared.owned().pending_parts();
        (&parent.file, record)
    }
    pub(super) fn current_original(&self) -> Result<()> {
        self.prepared.local_slots(
            self.fence,
            UnitSlot::Removed(self.removed_unit),
            DeactivationRecordSlot::Original(self.prepared.original_record()),
            self.prepared.paths(),
        )
    }
    pub(super) fn current_removed(&self, removed: &RemovedActivationRecord<'_>) -> Result<()> {
        self.prepared.local_slots(
            self.fence,
            UnitSlot::Removed(self.removed_unit),
            DeactivationRecordSlot::Removed(removed),
            self.prepared.paths(),
        )
    }
    pub(super) fn sync_ancestors(&self) -> Result<()> {
        let (admin, store, parent, _) = self.prepared.owned.pending_parts();
        parent.current(store.var.end())?;
        store.sync_ancestors(admin)?;
        parent.current(store.var.end())
    }
    pub(super) fn require_adjacent_cut(
        &self,
        manager: &mut Manager,
        cut: &DeactivationCutObserved,
        kind: DeactivationCutKind,
    ) -> Result<[u8; 32]> {
        if kind != DeactivationCutKind::RecordUnlink {
            return Err(CHANGED.into());
        }
        let request = DeactivationCutRequest::durable(
            self.prepared,
            self.fence,
            UnitSlot::Removed(self.removed_unit),
            DeactivationRecordSlot::Original(self.prepared.original_record()),
            kind,
        )?;
        request.require_cut(manager, cut)?;
        Ok(*request.pending_sha256())
    }
}

#[derive(Serialize)]
pub(in crate::service) struct DeactivationReceipt {
    schema: u32,
    operation: &'static str,
    status: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    approved_deactivation_plan_sha256: String,
    activation_plan_sha256: Option<String>,
    activation_record_sha256: Option<String>,
    unit_sha256: Option<String>,
    boot_generation: Option<u64>,
    phase: &'static str,
    pending_stage_attempted: bool,
    pending_durability: &'static str,
    pending_clear: &'static str,
    unit_removal_durability: &'static str,
    record_removal_durability: &'static str,
    manager_observation: &'static str,
    start_requested: bool,
    stop_requested: bool,
    job_attempted: bool,
    reload_requested: bool,
    installed_revision_changed: bool,
    data_or_config_changed: bool,
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager_diagnostic: Option<LifecycleDiagnostic>,
}
impl DeactivationReceipt {
    pub(in crate::service) fn exit_code(&self) -> i32 {
        match self.status {
            "deactivated" => 0,
            "blocked" => 1,
            _ => 2,
        }
    }
}
struct Progress {
    phase: &'static str,
    fence: FenceProgress,
    unit: UnitRemovalProgress,
    record: RecordRemovalProgress,
    activation_sha: Option<String>,
    record_sha: Option<String>,
    unit_sha: Option<String>,
    boot_generation: Option<u64>,
    final_verified: bool,
}
impl Progress {
    fn new() -> Self {
        Self {
            phase: "preflight",
            fence: FenceProgress::Untouched,
            unit: UnitRemovalProgress::Untouched,
            record: RecordRemovalProgress::Untouched,
            activation_sha: None,
            record_sha: None,
            unit_sha: None,
            boot_generation: None,
            final_verified: false,
        }
    }
    fn capture(&mut self, prepared: &PreparedDeactivation<'_>) {
        self.activation_sha = Some(prepared.plan.activation_plan_sha256.clone());
        self.record_sha = Some(prepared.plan.activation_record_sha256.clone());
        self.unit_sha = Some(prepared.plan.unit_sha256.clone());
        self.boot_generation = Some(prepared.plan.boot_generation);
    }
    fn receipt(
        self,
        id: &str,
        t: String,
        d: &str,
        p: &str,
        r: &str,
        result: Result<()>,
    ) -> DeactivationReceipt {
        let complete = result.is_ok()
            && self.final_verified
            && self.fence == FenceProgress::Cleared
            && self.unit == UnitRemovalProgress::Durable
            && self.record == RecordRemovalProgress::Durable;
        let status = if complete {
            "deactivated"
        } else if self.fence == FenceProgress::Cleared {
            "clear_confirmed_local_unverified"
        } else if matches!(
            self.fence,
            FenceProgress::PublicationAttempted | FenceProgress::ClearAttempted
        ) || self.unit == UnitRemovalProgress::Attempted
            || self.record == RecordRemovalProgress::RemovalAttempted
        {
            "publication_unknown"
        } else if self.fence == FenceProgress::Untouched {
            "blocked"
        } else if self.fence == FenceProgress::StageAttempted {
            "partial"
        } else {
            "definition_removal_unverified"
        };
        let reason = (!complete).then_some(match self.phase {
            "preflight" => "deactivation_preflight_blocked",
            "pending_fence" => "deactivation_pending_fence_unverified",
            "unit_unlink" => "deactivation_unit_removal_unverified",
            "record_unlink" => "deactivation_record_removal_unverified",
            "final_observation" => "deactivation_manager_absence_unverified",
            "fence_clear" => "deactivation_pending_clear_unverified",
            "final_local" => "deactivation_local_state_unverified",
            _ => "deactivation_unverified",
        });
        let manager_diagnostic = result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<TransportError>())
            .map(LifecycleDiagnostic::from_error);
        DeactivationReceipt {
            schema: 1,
            operation: "service_deactivate",
            status,
            id: id.into(),
            token: t,
            sha256: d.into(),
            publisher: p.into(),
            approved_deactivation_plan_sha256: r.into(),
            activation_plan_sha256: self.activation_sha,
            activation_record_sha256: self.record_sha,
            unit_sha256: self.unit_sha,
            boot_generation: self.boot_generation,
            phase: self.phase,
            pending_stage_attempted: self.fence != FenceProgress::Untouched,
            pending_durability: match self.fence {
                FenceProgress::Untouched | FenceProgress::StageAttempted => "not_attempted",
                FenceProgress::PublicationAttempted => "unknown",
                _ => "confirmed",
            },
            pending_clear: match self.fence {
                FenceProgress::Cleared => "confirmed",
                FenceProgress::ClearAttempted => "unknown",
                _ => "not_attempted",
            },
            unit_removal_durability: self.unit.durability(),
            record_removal_durability: self.record.durability(),
            manager_observation: if complete {
                "definition_absent_verified"
            } else {
                "unverified"
            },
            start_requested: false,
            stop_requested: false,
            job_attempted: false,
            reload_requested: false,
            installed_revision_changed: false,
            data_or_config_changed: false,
            reason,
            manager_diagnostic,
        }
    }
}

fn apply(id: &str, d: &str, p: &str, r: &str, progress: &mut Progress) -> Result<()> {
    let admin = Administrator::acquire()?;
    // Historical reduction: no new installed authority, no package,
    // guard, NSS, policy or code/state/config contents.
    let store = StoreLock::open(&admin.0, true)?;
    let mut manager = Manager::open_lifecycle()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, &store, id, &paths)?;
    require_disabled(owned.record())?;
    if owned.record().digest() != d || owned.record().publisher() != p {
        return Err(CHANGED.into());
    }
    let unit = owned.deactivation_unit(&paths)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let baseline = observe(&admin, &mut manager, &owned, &unit, &quiet, &epoch, &paths)?;
    let plan = plan_for(&owned, &unit, &quiet, &baseline)?;
    if plan.deactivation_plan_sha256 != r {
        return Err(CHANGED.into());
    }
    let prepared = PreparedDeactivation {
        admin: &admin,
        owned: &owned,
        unit: &unit,
        quiet: &quiet,
        baseline: &baseline,
        plan,
    };
    progress.capture(&prepared);
    manager.require_lifecycle_headroom()?;
    progress.phase = "pending_fence";
    let fence = PendingFence::begin_deactivation(&prepared, &mut manager, &mut progress.fence)?;

    progress.phase = "unit_unlink";
    let request = DeactivationCutRequest::durable(
        &prepared,
        &fence,
        UnitSlot::Original,
        DeactivationRecordSlot::Original(prepared.original_record()),
        DeactivationCutKind::UnitUnlink,
    )?;
    let cut = manager.check_deactivation_cut(&admin, &request)?;
    let permit = DeactivateUnitPermit {
        prepared: &prepared,
        fence: &fence,
    };
    let removed_unit = unit.remove_unit(&permit, &mut manager, &cut, &mut progress.unit)?;

    // Only the actual durable unit removal proof permits the next
    // distinct cut; no record unlink on an uncertain/partial unit result.
    progress.phase = "record_unlink";
    let request = DeactivationCutRequest::durable(
        &prepared,
        &fence,
        UnitSlot::Removed(&removed_unit),
        DeactivationRecordSlot::Original(prepared.original_record()),
        DeactivationCutKind::RecordUnlink,
    )?;
    let cut = manager.check_deactivation_cut(&admin, &request)?;
    let permit = DeactivateRecordPermit {
        prepared: &prepared,
        fence: &fence,
        removed_unit: &removed_unit,
    };
    let removed_record =
        RemovedActivationRecord::remove(&permit, &mut manager, &cut, &mut progress.record)?;

    progress.phase = "final_observation";
    let request = DeactivationCutRequest::durable(
        &prepared,
        &fence,
        UnitSlot::Removed(&removed_unit),
        DeactivationRecordSlot::Removed(&removed_record),
        DeactivationCutKind::FenceClear,
    )?;
    let cut = manager.check_deactivation_cut(&admin, &request)?;
    progress.phase = "fence_clear";
    fence.clear_completed_deactivation(&request, &mut manager, &cut, &mut progress.fence)?;
    // No further mutation or manager call. Retain both original actual
    // unlinked FDs, exact index/no pending marker, original UnitPath
    // absence and quiet cgroup, under the same original Store. If this
    // read-only recheck fails after confirmed clear, don't pretend it
    // remains fenced and never retry or adopt a replacement.
    progress.phase = "final_local";
    fence.check_deactivation_cleared_slot(&owned, &removed_record)?;
    prepared.local_pair(
        UnitSlot::Removed(&removed_unit),
        DeactivationRecordSlot::Removed(&removed_record),
        cut.pending_sha256(),
        cut.paths(),
        true,
    )?;
    quiet.current()?;
    fence.check_deactivation_cleared_slot(&owned, &removed_record)?;
    progress.final_verified = true;
    progress.phase = "complete";
    Ok(())
}

pub(in crate::service) fn deactivate(
    id: &str,
    d: &str,
    p: &str,
    r: &str,
    confirm: bool,
) -> Result<DeactivationReceipt> {
    bundle_core::service::validate_id(id)?;
    if !confirm || !valid_sha(d) || !valid_sha(p) || !valid_sha(r) {
        return Err("deactivation requires exact lowercase digest, publisher, deactivation plan SHA-256 and --confirm".into());
    }
    let t = token(id)?;
    let mut progress = Progress::new();
    let result = apply(id, d, p, r, &mut progress);
    Ok(progress.receipt(id, t, d, p, r, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::activation_plan::{test_activation_plan, test_boot_aware_record};
    #[test]
    fn deactivation_plan_binds_original_bytes_generation_and_authority() {
        let old = ActivationRecord::from_generated(&test_activation_plan()).unwrap();
        let even = test_boot_aware_record(false);
        let enabled = test_boot_aware_record(true);
        assert!(require_disabled(&old).is_ok());
        assert!(require_disabled(&even).is_ok());
        assert!(require_disabled(&enabled).is_err());
        let r = plan_hash(&old, &[1; 32], &[2; 32], &[3; 32]);
        assert_eq!(r, plan_hash(&old, &[1; 32], &[2; 32], &[3; 32]));
        assert_ne!(r, plan_hash(&old, &[4; 32], &[2; 32], &[3; 32]));
        assert_ne!(r, plan_hash(&old, &[1; 32], &[4; 32], &[3; 32]));
        assert_ne!(r, plan_hash(&old, &[1; 32], &[2; 32], &[4; 32]));
        assert_ne!(r, plan_hash(&even, &[1; 32], &[2; 32], &[3; 32]));
    }
    #[test]
    fn partial_removal_never_claims_deactivated_or_removed_store() {
        let id = "org.example.fixture";
        let hash = "a".repeat(64);
        let mut progress = Progress::new();
        progress.fence = FenceProgress::Durable;
        progress.unit = UnitRemovalProgress::Durable;
        progress.phase = "record_unlink";
        let receipt = progress.receipt(
            id,
            token(id).unwrap(),
            &hash,
            &hash,
            &hash,
            Err(CHANGED.into()),
        );
        assert_eq!(receipt.exit_code(), 2);
        assert_eq!(receipt.status, "definition_removal_unverified");
        assert_eq!(receipt.unit_removal_durability, "confirmed");
        assert_eq!(receipt.record_removal_durability, "not_attempted");
        assert_eq!(receipt.manager_observation, "unverified");
        assert!(
            !receipt.installed_revision_changed
                && !receipt.data_or_config_changed
                && !receipt.reload_requested
        );
        let mut progress = Progress::new();
        progress.fence = FenceProgress::Cleared;
        progress.unit = UnitRemovalProgress::Durable;
        progress.record = RecordRemovalProgress::Durable;
        progress.phase = "final_local";
        let receipt = progress.receipt(
            id,
            token(id).unwrap(),
            &hash,
            &hash,
            &hash,
            Err(CHANGED.into()),
        );
        assert_eq!(receipt.status, "clear_confirmed_local_unverified");
        assert_eq!(receipt.pending_clear, "confirmed");
        assert_eq!(receipt.exit_code(), 2);
    }
}

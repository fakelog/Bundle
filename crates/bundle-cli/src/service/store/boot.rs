//! Explicit persistent boot configuration, separate from manual
//! lifecycle. The read-only proposal is not a grant. Apply uses one
//! original exclusive Store lock, one durable boot marker, exact typed
//! record/link successor and same-session read-only manager cuts. No
//! manager mutation, job, load, reference, reload or retry.
use super::{
    Administrator, InstalledAuthority, Root, StoreLock, Witness,
    definition_files::{
        BootRecordExchanged, BootRecordProgress, BootRecordStage, CommittedBootRecord,
        HistoricalFile,
    },
    lifecycle::{LifecycleDiagnostic, StartPositive, start_authority},
    native::{CHANGED, LifecycleCgroupRoot, QuiescentCgroup},
    owned_definition::OwnedDefinition,
    pending_fence::{self, BootRecordSlot, FenceProgress, PendingFence, PendingStage},
    policy::{hex, token, valid_sha},
    unit_evidence::{
        BootAbsentPin, BootLinkProgress, BootPresentPin, CreatedBootLink, RemovedBootLink,
    },
};
use crate::service::{
    activation_plan::{ActivationRecord, Template},
    manager::UnitKey,
    manager_transport::{
        BootBaseline, BootCutKind, BootCutObserved, BootManagerObservation, BootOperation, Manager,
        ManagerEpoch, TransportError, UnitPaths,
    },
};
use bundle_core::{Result, service::Resources};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;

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

/// Shared actual read-only positive preparation from either the original
/// shared plan lock or the fresh exclusive apply lock. The exact B2
/// stable plan authority and wire computation are unchanged.
#[allow(clippy::too_many_arguments)]
fn observe_enable(
    admin: &Administrator,
    installed: &InstalledAuthority<'_>,
    manager: &mut Manager,
    owned: &OwnedDefinition<'_>,
    positive: &StartPositive<'_>,
    quiet: &QuiescentCgroup<'_>,
    absence: &BootAbsentPin<'_, '_>,
    epoch: &ManagerEpoch,
    paths: &UnitPaths,
) -> Result<(EnableBootPlan, BootManagerObservation, [u8; 32])> {
    let observed = manager.check_boot_observation(admin, owned.key(), epoch, |fresh_paths| {
        owned.check_unfenced_index()?;
        positive.current_full()?;
        quiet.current()?;
        absence.current(fresh_paths)?;
        quiet.current()?;
        owned.check_unfenced_index()
    })?;
    if observed.key() != owned.key()
        || observed.epoch() != epoch
        || observed.paths().paths() != paths.paths()
    {
        return Err(CHANGED.into());
    }
    owned.check_unfenced_index()?;
    positive.current_short()?;
    absence.current_custody(observed.paths())?;
    quiet.current()?;
    owned.check_unfenced_index()?;
    let mut witness = Witness::with_domain(AUTHORITY_DOMAIN);
    witness.field(&start_authority(positive, quiet, epoch));
    witness.field(absence.sha256());
    witness.field(observed.authority_sha256());
    let authority = witness.finish_bytes();
    let current = installed.current_policy_evidence()?;
    let plan = plan_for(
        owned.record(),
        &hex(owned.record_sha256()),
        current.policy_sha256,
        current.limit_nofile,
        &hex(&authority),
    )?;
    Ok((plan, observed, authority))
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
    let (plan, _, _) = observe_enable(
        &admin,
        &installed,
        &mut manager,
        &owned,
        &positive,
        &quiet,
        &absence,
        &epoch,
        &paths,
    )?;
    manager.require_passive_live()?;
    Ok(plan)
}

/// Exact historical initial view, including actual held enabled link and
/// original recursively quiet cgroup. No current policy/package/guard/NSS.
pub(in crate::service) struct BootDisablePlanningWitness<'a> {
    owned: &'a OwnedDefinition<'a>,
    presence: &'a BootPresentPin<'a, 'a>,
    quiet: &'a QuiescentCgroup<'a>,
    epoch: &'a ManagerEpoch,
    paths: &'a UnitPaths,
}
impl BootDisablePlanningWitness<'_> {
    pub(in crate::service) fn key(&self) -> &UnitKey {
        self.owned.key()
    }
    pub(in crate::service) fn record(&self) -> &ActivationRecord {
        self.owned.record()
    }
    pub(in crate::service) fn epoch(&self) -> &ManagerEpoch {
        self.epoch
    }
    pub(in crate::service) fn current_full(&self, paths: &UnitPaths) -> Result<()> {
        if paths.paths() != self.paths.paths() {
            return Err(CHANGED.into());
        }
        self.owned.require_exclusive()?;
        self.owned.check_unfenced_index()?;
        self.quiet.current()?;
        self.presence.current(paths)?;
        self.quiet.current()?;
        self.owned.check_unfenced_index()
    }
    pub(in crate::service) fn current_short(&self, paths: &UnitPaths) -> Result<()> {
        if paths.paths() != self.paths.paths() {
            return Err(CHANGED.into());
        }
        self.owned.require_exclusive()?;
        self.owned.check_unfenced_index()?;
        self.presence.current_custody(paths)?;
        self.quiet.current()?;
        self.owned.check_unfenced_index()
    }
}

enum PreparedKind<'a> {
    Enable {
        installed: &'a InstalledAuthority<'a>,
        positive: &'a StartPositive<'a>,
        absence: &'a BootAbsentPin<'a, 'a>,
    },
    Disable {
        presence: &'a BootPresentPin<'a, 'a>,
    },
}

/// One private approval preparation. The original canonical predecessor,
/// exact native unit/boot slot, current operation authority and derived
/// codec successor are retained across all actual native cuts.
pub(super) struct PreparedBoot<'a> {
    admin: &'a Administrator,
    owned: &'a OwnedDefinition<'a>,
    quiet: &'a QuiescentCgroup<'a>,
    paths: &'a UnitPaths,
    epoch: &'a ManagerEpoch,
    baseline: BootBaseline<'a>,
    kind: PreparedKind<'a>,
    successor: ActivationRecord,
    operation_sha256: String,
    authority_sha256: [u8; 32],
    grant_sha256: String,
}
impl<'a> PreparedBoot<'a> {
    pub(super) fn admin(&self) -> &'a Administrator {
        self.admin
    }
    pub(super) fn owned(&self) -> &'a OwnedDefinition<'a> {
        self.owned
    }
    pub(super) fn paths(&self) -> &'a UnitPaths {
        self.paths
    }
    pub(super) fn epoch(&self) -> &'a ManagerEpoch {
        self.epoch
    }
    pub(super) fn full_root(&self) -> Option<&'a Root> {
        match &self.kind {
            PreparedKind::Enable { installed, .. } => Some(installed.root()),
            PreparedKind::Disable { .. } => None,
        }
    }
    pub(super) fn operation(&self) -> BootOperation {
        match &self.kind {
            PreparedKind::Enable { .. } => BootOperation::Enable,
            PreparedKind::Disable { .. } => BootOperation::Disable,
        }
    }
    pub(super) fn operation_sha256(&self) -> &str {
        &self.operation_sha256
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
    pub(super) fn grant_sha256(&self) -> &str {
        &self.grant_sha256
    }
    pub(super) fn successor(&self) -> &ActivationRecord {
        &self.successor
    }
    fn original_record(&self) -> &'a HistoricalFile {
        self.owned.pending_parts().3
    }
    fn absent(&self) -> Result<&'a BootAbsentPin<'a, 'a>> {
        match &self.kind {
            PreparedKind::Enable { absence, .. } => Ok(*absence),
            _ => Err(CHANGED.into()),
        }
    }
    fn present(&self) -> Result<&'a BootPresentPin<'a, 'a>> {
        match &self.kind {
            PreparedKind::Disable { presence } => Ok(*presence),
            _ => Err(CHANGED.into()),
        }
    }
    fn current_original_unit(&self, paths: &UnitPaths) -> Result<()> {
        let (admin, store, _, _) = self.owned.pending_parts();
        if !std::ptr::eq(admin, &self.admin.0) || paths.paths() != self.paths.paths() {
            return Err(CHANGED.into());
        }
        if let Some(root) = self.full_root() {
            if !std::ptr::eq(root.store_lock(), store) {
                return Err(CHANGED.into());
            }
            root.require_exclusive(admin)?;
        } else {
            store.require_exclusive(admin)?;
        }
        self.owned.current_boot_unit(paths)
    }
    fn current_admission(&self, full: bool) -> Result<()> {
        if let PreparedKind::Enable { positive, .. } = &self.kind {
            if full {
                positive.current_full()?;
            } else {
                positive.current_short()?;
            }
        }
        self.quiet.current()
    }
}
#[derive(Clone, Copy)]
enum BootLinkSlot<'p, 'a> {
    Original,
    Created(&'p CreatedBootLink<'a, 'a, 'a>),
    Removed(&'p RemovedBootLink<'a, 'a, 'a>),
}
#[derive(Clone, Copy)]
enum BootMarkerSlot<'p, 'a> {
    Absent,
    Staged(&'p PendingStage),
    Durable(&'p PendingFence<'a>),
}

impl PreparedBoot<'_> {
    fn check_record_slot(&self, slot: BootRecordSlot<'_>) -> Result<()> {
        let (original, successor_bytes) = match slot {
            BootRecordSlot::Original(record) => (record, None),
            BootRecordSlot::Staged(stage) => (stage.original(), Some(stage.bytes())),
            BootRecordSlot::Exchanged(record) => (record.original(), Some(record.bytes())),
            BootRecordSlot::Retired(record) => (record.original(), Some(record.bytes())),
        };
        if !std::ptr::eq(original, self.original_record()) {
            return Err(CHANGED.into());
        }
        if let Some(bytes) = successor_bytes
            && self.successor.encode()? != bytes
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn current_link(
        &self,
        slot: BootLinkSlot<'_, '_>,
        pending: &[u8; 32],
        paths: &UnitPaths,
        full: bool,
    ) -> Result<()> {
        match (&self.kind, slot) {
            (PreparedKind::Enable { absence, .. }, BootLinkSlot::Original) => {
                if full {
                    absence.current(paths)
                } else {
                    absence.current_custody(paths)
                }
            }
            (PreparedKind::Disable { presence }, BootLinkSlot::Original) => {
                if full {
                    presence.current(paths)
                } else {
                    presence.current_custody(paths)
                }
            }
            (PreparedKind::Enable { absence, .. }, BootLinkSlot::Created(created))
                if std::ptr::eq(*absence, created.original())
                    && created.pending_sha256() == pending =>
            {
                if full {
                    created.current_search(paths)
                } else {
                    created.current_custody(paths)
                }
            }
            (PreparedKind::Disable { presence }, BootLinkSlot::Removed(removed))
                if std::ptr::eq(*presence, removed.original())
                    && removed.pending_sha256() == pending =>
            {
                if full {
                    removed.current_search(paths)
                } else {
                    removed.current_custody(paths)
                }
            }
            _ => Err(CHANGED.into()),
        }
    }

    /// Local-only exact custody, including the typed original or
    /// successor slot. These checks also finish an already attempted
    /// record syscall without performing manager/policy reauthorization.
    fn local_slots(
        &self,
        fence: &PendingFence<'_>,
        record: BootRecordSlot<'_>,
        link: BootLinkSlot<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.current_original_unit(paths)?;
        self.check_record_slot(record)?;
        fence.check_boot_identity(self)?;
        fence.check_boot_record_slot(self.owned, record)?;
        let pending = fence.canonical_sha256()?;
        self.current_link(link, &pending, paths, false)?;
        self.current_original_unit(paths)?;
        fence.check_boot_record_slot(self.owned, record)
    }

    fn slot_fingerprint(
        &self,
        marker: BootMarkerSlot<'_, '_>,
        pending: &[u8; 32],
        record: BootRecordSlot<'_>,
        link: BootLinkSlot<'_, '_>,
    ) -> [u8; 32] {
        // Private latest-cut correlation only. All typed actual named
        // and held slots are checked independently, never by digest alone.
        let mut h = Witness::with_domain(b"Bundle.ServiceBootCutSlot.v1\0");
        h.field(self.owned.key().token().as_bytes());
        h.field(pending);
        match marker {
            BootMarkerSlot::Absent => h.field(b"marker_absent"),
            BootMarkerSlot::Staged(stage) => {
                h.field(b"marker_staged");
                h.field(stage.boot_stage_leaf().to_bytes());
            }
            BootMarkerSlot::Durable(_) => h.field(b"marker_durable"),
        }
        h.field(self.owned.record_sha256());
        match record {
            BootRecordSlot::Original(_) => h.field(b"record_original"),
            BootRecordSlot::Staged(stage) => {
                h.field(b"record_staged");
                h.field(stage.leaf().to_bytes());
                h.field(&stage.sha256());
            }
            BootRecordSlot::Exchanged(record) => {
                h.field(b"record_exchanged");
                h.field(record.displaced_leaf().to_bytes());
                h.field(&record.sha256());
            }
            BootRecordSlot::Retired(record) => {
                h.field(b"record_retired");
                h.field(&record.sha256());
            }
        }
        match &self.kind {
            PreparedKind::Enable { absence, .. } => h.field(absence.sha256()),
            PreparedKind::Disable { presence } => h.field(presence.sha256()),
        }
        match link {
            BootLinkSlot::Original => h.field(b"link_original"),
            BootLinkSlot::Created(created) => {
                h.field(b"link_created");
                h.field(created.pending_sha256());
            }
            BootLinkSlot::Removed(removed) => {
                h.field(b"link_removed");
                h.field(removed.pending_sha256());
            }
        }
        h.finish_bytes()
    }
}

/// Sealed actual original operation and exact typed marker/record/link
/// slot at one fixed cut. Constructors are store private; the manager
/// gets only this concrete proof, not a raw authority or path bypass.
pub(in crate::service) struct BootCutRequest<'p, 'a: 'p> {
    prepared: &'p PreparedBoot<'a>,
    marker: BootMarkerSlot<'p, 'a>,
    pending: [u8; 32],
    record: BootRecordSlot<'p>,
    link: BootLinkSlot<'p, 'a>,
    kind: BootCutKind,
}
impl<'p, 'a: 'p> BootCutRequest<'p, 'a> {
    pub(super) fn fence_absent(prepared: &'p PreparedBoot<'a>, pending: [u8; 32]) -> Self {
        Self {
            prepared,
            marker: BootMarkerSlot::Absent,
            pending,
            record: BootRecordSlot::Original(prepared.original_record()),
            link: BootLinkSlot::Original,
            kind: BootCutKind::FenceStageCreate,
        }
    }
    pub(super) fn fence_staged(
        prepared: &'p PreparedBoot<'a>,
        stage: &'p PendingStage,
        pending: [u8; 32],
    ) -> Self {
        Self {
            prepared,
            marker: BootMarkerSlot::Staged(stage),
            pending,
            record: BootRecordSlot::Original(prepared.original_record()),
            link: BootLinkSlot::Original,
            kind: BootCutKind::FencePublish,
        }
    }
    fn durable(
        prepared: &'p PreparedBoot<'a>,
        fence: &'p PendingFence<'a>,
        record: BootRecordSlot<'p>,
        link: BootLinkSlot<'p, 'a>,
        kind: BootCutKind,
    ) -> Result<Self> {
        fence.check_boot_identity(prepared)?;
        Ok(Self {
            prepared,
            marker: BootMarkerSlot::Durable(fence),
            pending: fence.canonical_sha256()?,
            record,
            link,
            kind,
        })
    }
    pub(in crate::service) fn baseline(&self) -> BootBaseline<'a> {
        self.prepared.baseline
    }
    pub(in crate::service) fn key(&self) -> &UnitKey {
        self.prepared.owned.key()
    }
    pub(in crate::service) fn record(&self) -> &ActivationRecord {
        self.prepared.owned.record()
    }
    pub(in crate::service) fn epoch(&self) -> &ManagerEpoch {
        self.prepared.epoch
    }
    pub(in crate::service) fn operation(&self) -> BootOperation {
        self.prepared.operation()
    }
    pub(in crate::service) fn operation_sha256(&self) -> &str {
        self.prepared.operation_sha256()
    }
    pub(in crate::service) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending
    }
    pub(in crate::service) fn kind(&self) -> BootCutKind {
        self.kind
    }
    pub(in crate::service) fn slot_sha256(&self) -> [u8; 32] {
        self.prepared
            .slot_fingerprint(self.marker, &self.pending, self.record, self.link)
    }
    pub(super) fn is_original_fence(&self, fence: &PendingFence<'_>) -> bool {
        matches!(self.marker, BootMarkerSlot::Durable(actual) if std::ptr::eq(actual,fence))
    }
    fn check_phase(&self) -> Result<()> {
        use BootCutKind as Cut;
        use BootLinkSlot as Link;
        use BootMarkerSlot as Marker;
        use BootOperation as Op;
        use BootRecordSlot as Record;
        let exact = matches!(
            (
                self.operation(),
                self.kind,
                self.marker,
                self.record,
                self.link,
            ),
            (
                _,
                Cut::FenceStageCreate,
                Marker::Absent,
                Record::Original(_),
                Link::Original
            ) | (
                _,
                Cut::FencePublish,
                Marker::Staged(_),
                Record::Original(_),
                Link::Original
            ) | (
                Op::Enable,
                Cut::RecordStageCreate,
                Marker::Durable(_),
                Record::Original(_),
                Link::Original,
            ) | (
                Op::Enable,
                Cut::RecordExchange,
                Marker::Durable(_),
                Record::Staged(_),
                Link::Original,
            ) | (
                Op::Enable,
                Cut::RecordRetire,
                Marker::Durable(_),
                Record::Exchanged(_),
                Link::Original,
            ) | (
                Op::Enable,
                Cut::LinkCreate,
                Marker::Durable(_),
                Record::Retired(_),
                Link::Original,
            ) | (
                Op::Enable,
                Cut::FenceClear,
                Marker::Durable(_),
                Record::Retired(_),
                Link::Created(_),
            ) | (
                Op::Disable,
                Cut::LinkRemove,
                Marker::Durable(_),
                Record::Original(_),
                Link::Original,
            ) | (
                Op::Disable,
                Cut::RecordStageCreate,
                Marker::Durable(_),
                Record::Original(_),
                Link::Removed(_),
            ) | (
                Op::Disable,
                Cut::RecordExchange,
                Marker::Durable(_),
                Record::Staged(_),
                Link::Removed(_),
            ) | (
                Op::Disable,
                Cut::RecordRetire,
                Marker::Durable(_),
                Record::Exchanged(_),
                Link::Removed(_),
            ) | (
                Op::Disable,
                Cut::FenceClear,
                Marker::Durable(_),
                Record::Retired(_),
                Link::Removed(_),
            )
        );
        if !exact {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn current_local(&self, paths: &UnitPaths) -> Result<()> {
        self.check_phase()?;
        self.prepared.current_original_unit(paths)?;
        self.prepared.check_record_slot(self.record)?;
        match self.marker {
            BootMarkerSlot::Absent => pending_fence::check_boot_unfenced(self.prepared)?,
            BootMarkerSlot::Staged(stage) => {
                stage.current_boot_stage(self.prepared, &self.pending)?
            }
            BootMarkerSlot::Durable(fence) => {
                if fence.canonical_sha256()? != self.pending {
                    return Err(CHANGED.into());
                }
                self.prepared
                    .local_slots(fence, self.record, self.link, paths)?;
                return Ok(());
            }
        }
        self.prepared
            .current_link(self.link, &self.pending, paths, false)?;
        self.prepared.current_original_unit(paths)
    }
    pub(in crate::service) fn current_full(&self, paths: &UnitPaths) -> Result<()> {
        self.current_local(paths)?;
        self.prepared.current_admission(true)?;
        self.prepared
            .current_link(self.link, &self.pending, paths, true)?;
        self.prepared.quiet.current()?;
        self.current_local(paths)
    }
    pub(in crate::service) fn current_short(&self, paths: &UnitPaths) -> Result<()> {
        self.current_local(paths)?;
        self.prepared.current_admission(false)?;
        self.current_local(paths)
    }
    pub(super) fn require_cut(&self, manager: &mut Manager, cut: &BootCutObserved) -> Result<()> {
        if cut.key() != self.key()
            || cut.epoch() != self.epoch()
            || cut.operation() != self.operation()
            || cut.operation_sha256() != self.operation_sha256()
            || cut.pending_sha256() != &self.pending
            || cut.kind() != self.kind
            || cut.slot_sha256() != &self.slot_sha256()
        {
            return Err(CHANGED.into());
        }
        self.current_short(cut.paths())?;
        Ok(manager.require_boot_cut(
            cut,
            self.key(),
            self.operation(),
            self.operation_sha256(),
            &self.pending,
            self.kind,
            &self.slot_sha256(),
        )?)
    }
}

/// Narrow actual recorded predecessor/successor permit. Only the private
/// coordinator constructs it; native record carrier rechecks the exact
/// local stage before and after each single attempt. The actual typed
/// slot is also passed to the adjacent cut; no cached local permit.
pub(super) struct BootRecordPermit<'p, 'a: 'p> {
    prepared: &'p PreparedBoot<'a>,
    fence: &'p PendingFence<'a>,
    link: BootLinkSlot<'p, 'a>,
    pending: [u8; 32],
}
impl<'p, 'a: 'p> BootRecordPermit<'p, 'a> {
    fn new(
        prepared: &'p PreparedBoot<'a>,
        fence: &'p PendingFence<'a>,
        link: BootLinkSlot<'p, 'a>,
    ) -> Result<Self> {
        match (prepared.operation(), link) {
            (BootOperation::Enable, BootLinkSlot::Original)
            | (BootOperation::Disable, BootLinkSlot::Removed(_)) => {}
            _ => return Err(CHANGED.into()),
        }
        fence.check_boot_identity(prepared)?;
        Ok(Self {
            prepared,
            fence,
            link,
            pending: fence.canonical_sha256()?,
        })
    }
    pub(super) fn parts(&self) -> (&'a File, &'a HistoricalFile, &ActivationRecord) {
        let (_, _, parent, original) = self.prepared.owned().pending_parts();
        (&parent.file, original, self.prepared.successor())
    }
    fn check_slot(&self, record: BootRecordSlot<'_>) -> Result<()> {
        self.prepared
            .local_slots(self.fence, record, self.link, self.prepared.paths())?;
        if self.fence.canonical_sha256()? != self.pending {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(super) fn current_original(&self) -> Result<()> {
        self.check_slot(BootRecordSlot::Original(self.prepared.original_record()))
    }
    pub(super) fn current_stage(&self, stage: &BootRecordStage<'_>) -> Result<()> {
        self.check_slot(BootRecordSlot::Staged(stage))
    }
    pub(super) fn current_exchange(&self, record: &BootRecordExchanged<'_>) -> Result<()> {
        self.check_slot(BootRecordSlot::Exchanged(record))
    }
    pub(super) fn current_retired(&self, record: &CommittedBootRecord<'_>) -> Result<()> {
        self.check_slot(BootRecordSlot::Retired(record))
    }
    pub(super) fn sync_ancestors(&self) -> Result<()> {
        self.fence.sync_boot_ancestors(self.prepared)
    }
    pub(super) fn require_adjacent_cut(
        &self,
        manager: &mut Manager,
        cut: &BootCutObserved,
        kind: BootCutKind,
        record: BootRecordSlot<'_>,
    ) -> Result<[u8; 32]> {
        // Reconstruct the same concrete phase from the actual typed
        // current slot, not from an earlier checked/cached fingerprint.
        // require_cut brackets current positive/quiet custody with the
        // original exact marker, record, link and index rechecks before
        // the private latest manager cut drain and actual syscall.
        let request = BootCutRequest::durable(self.prepared, self.fence, record, self.link, kind)?;
        if request.pending_sha256() != &self.pending {
            return Err(CHANGED.into());
        }
        request.require_cut(manager, cut)?;
        Ok(self.pending)
    }
}

/// The enable link requires the exact durable and retired record before
/// the actual one-shot link create. No grant from a link alone.
pub(super) struct EnableBootLinkPermit<'p, 'a: 'p> {
    prepared: &'p PreparedBoot<'a>,
    fence: &'p PendingFence<'a>,
    committed: &'p CommittedBootRecord<'a>,
}
impl EnableBootLinkPermit<'_, '_> {
    pub(super) fn current_create(
        &self,
        pin: &BootAbsentPin<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        if !std::ptr::eq(self.prepared.absent()?, pin) {
            return Err(CHANGED.into());
        }
        self.prepared.local_slots(
            self.fence,
            BootRecordSlot::Retired(self.committed),
            BootLinkSlot::Original,
            paths,
        )
    }
    pub(super) fn require_adjacent_create(
        &self,
        manager: &mut Manager,
        cut: &BootCutObserved,
        pin: &BootAbsentPin<'_, '_>,
    ) -> Result<[u8; 32]> {
        self.current_create(pin, cut.paths())?;
        let request = BootCutRequest::durable(
            self.prepared,
            self.fence,
            BootRecordSlot::Retired(self.committed),
            BootLinkSlot::Original,
            BootCutKind::LinkCreate,
        )?;
        request.require_cut(manager, cut)?;
        Ok(*request.pending_sha256())
    }
}

/// The historical disable link removal requires the original enabled
/// canonical record, the actual old link and original durable marker.
pub(super) struct DisableBootLinkPermit<'p, 'a: 'p> {
    prepared: &'p PreparedBoot<'a>,
    fence: &'p PendingFence<'a>,
}
impl DisableBootLinkPermit<'_, '_> {
    pub(super) fn current_remove(
        &self,
        pin: &BootPresentPin<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        if !std::ptr::eq(self.prepared.present()?, pin) {
            return Err(CHANGED.into());
        }
        self.prepared.local_slots(
            self.fence,
            BootRecordSlot::Original(self.prepared.original_record()),
            BootLinkSlot::Original,
            paths,
        )
    }
    pub(super) fn require_adjacent_remove(
        &self,
        manager: &mut Manager,
        cut: &BootCutObserved,
        pin: &BootPresentPin<'_, '_>,
    ) -> Result<[u8; 32]> {
        self.current_remove(pin, cut.paths())?;
        let request = BootCutRequest::durable(
            self.prepared,
            self.fence,
            BootRecordSlot::Original(self.prepared.original_record()),
            BootLinkSlot::Original,
            BootCutKind::LinkRemove,
        )?;
        request.require_cut(manager, cut)?;
        Ok(*request.pending_sha256())
    }
}

#[derive(Serialize)]
struct VerifiedBootConfiguration {
    generation: u64,
    configured_on_disk: bool,
    boot_plan_sha256: Option<String>,
}
#[derive(Serialize)]
pub(in crate::service) struct BootReceipt {
    schema: u32,
    operation: &'static str,
    status: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: Option<String>,
    approved_boot_plan_sha256: String,
    operation_sha256: Option<String>,
    predecessor_record_sha256: Option<String>,
    successor_record_sha256: Option<String>,
    predecessor_boot_generation: Option<u64>,
    boot_generation: Option<u64>,
    phase: &'static str,
    pending_stage_attempted: bool,
    pending_durability: &'static str,
    pending_clear: &'static str,
    record_stage_attempted: bool,
    record_durability: &'static str,
    retirement_durability: &'static str,
    link_durability: &'static str,
    manager_observation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    loaded_cache: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_boot: Option<VerifiedBootConfiguration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_authorized: Option<bool>,
    start_requested: bool,
    job_attempted: bool,
    reload_requested: bool,
    readiness_claimed: bool,
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager_diagnostic: Option<LifecycleDiagnostic>,
}
impl BootReceipt {
    pub(in crate::service) fn exit_code(&self) -> i32 {
        match self.status {
            "boot_enabled" | "boot_disabled" => 0,
            "blocked" => 1,
            _ => 2,
        }
    }
}
struct BootProgress {
    phase: &'static str,
    fence: FenceProgress,
    record: BootRecordProgress,
    link: BootLinkProgress,
    activation_hash: Option<String>,
    operation_hash: Option<String>,
    predecessor_sha: Option<String>,
    successor_sha: Option<String>,
    predecessor_generation: Option<u64>,
    next_generation: Option<u64>,
    loaded_cache: Option<&'static str>,
    final_verified: bool,
}
impl BootProgress {
    fn new() -> Self {
        Self {
            phase: "preflight",
            fence: FenceProgress::Untouched,
            record: BootRecordProgress::Untouched,
            link: BootLinkProgress::Untouched,
            activation_hash: None,
            operation_hash: None,
            predecessor_sha: None,
            successor_sha: None,
            predecessor_generation: None,
            next_generation: None,
            loaded_cache: None,
            final_verified: false,
        }
    }
    fn capture(&mut self, prepared: &PreparedBoot<'_>) -> Result<()> {
        self.activation_hash = Some(prepared.owned.record().plan_sha256().into());
        self.operation_hash = Some(prepared.operation_sha256().into());
        self.predecessor_sha = Some(hex(prepared.owned.record_sha256()));
        self.successor_sha = Some(hex(&Sha256::digest(prepared.successor.encode()?)));
        self.predecessor_generation = Some(prepared.owned.record().boot_generation());
        self.next_generation = Some(prepared.successor.boot_generation());
        Ok(())
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep each identity, witness and operation input explicit"
    )]
    fn receipt(
        self,
        operation: BootOperation,
        id: &str,
        token: String,
        d: &str,
        p: &str,
        b: &str,
        result: Result<()>,
    ) -> BootReceipt {
        let complete = result.is_ok()
            && self.final_verified
            && self.fence == FenceProgress::Cleared
            && self.record == BootRecordProgress::Durable
            && self.link == BootLinkProgress::Durable
            && self.next_generation.is_some()
            && self.loaded_cache.is_some();
        let status = if complete {
            match operation {
                BootOperation::Enable => "boot_enabled",
                BootOperation::Disable => "boot_disabled",
            }
        } else if self.fence == FenceProgress::Cleared {
            "clear_confirmed_local_unverified"
        } else if matches!(
            self.fence,
            FenceProgress::PublicationAttempted | FenceProgress::ClearAttempted
        ) || matches!(
            self.record,
            BootRecordProgress::ExchangeAttempted | BootRecordProgress::RetirementAttempted
        ) || self.link == BootLinkProgress::Attempted
        {
            "publication_unknown"
        } else if self.fence == FenceProgress::Untouched {
            "blocked"
        } else if self.fence == FenceProgress::StageAttempted
            || self.record == BootRecordProgress::StageAttempted
        {
            "partial"
        } else {
            "boot_configuration_unverified"
        };
        let enabled = operation == BootOperation::Enable;
        let configured_boot = if complete {
            self.next_generation
                .map(|generation| VerifiedBootConfiguration {
                    generation,
                    configured_on_disk: enabled,
                    boot_plan_sha256: enabled.then(|| b.to_owned()),
                })
        } else {
            None
        };
        let reason = (!complete).then_some(match self.phase {
            "preflight" => "boot_preflight_blocked",
            "pending_fence" => "boot_pending_fence_unverified",
            "record_stage" | "record_exchange" | "record_retire" => {
                "boot_record_transition_unverified"
            }
            "link_create" | "link_remove" => "boot_link_transition_unverified",
            "final_observation" => "boot_manager_disk_observation_unverified",
            "fence_clear" => "boot_pending_clear_unverified",
            "final_local" => "boot_local_state_unverified",
            _ => "boot_configuration_unverified",
        });
        let manager_diagnostic = result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<TransportError>())
            .map(LifecycleDiagnostic::from_error);
        BootReceipt {
            schema: 1,
            operation: if enabled {
                "service_enable_boot"
            } else {
                "service_disable_boot"
            },
            status,
            id: id.into(),
            token,
            sha256: d.into(),
            publisher: p.into(),
            activation_plan_sha256: self.activation_hash,
            approved_boot_plan_sha256: b.into(),
            operation_sha256: self.operation_hash,
            predecessor_record_sha256: self.predecessor_sha,
            successor_record_sha256: self.successor_sha,
            predecessor_boot_generation: self.predecessor_generation,
            boot_generation: self.next_generation,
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
            record_stage_attempted: self.record != BootRecordProgress::Untouched,
            record_durability: self.record.record_durability(),
            retirement_durability: self.record.retirement_durability(),
            link_durability: self.link.durability(),
            manager_observation: if complete {
                "configured_disk_verified"
            } else {
                "unverified"
            },
            loaded_cache: if complete { self.loaded_cache } else { None },
            configured_boot,
            boot_authorized: complete.then_some(enabled),
            start_requested: false,
            job_attempted: false,
            reload_requested: false,
            readiness_claimed: false,
            reason,
            manager_diagnostic,
        }
    }
}

fn commit_record<'a>(
    prepared: &PreparedBoot<'a>,
    fence: &PendingFence<'a>,
    link: BootLinkSlot<'_, 'a>,
    manager: &mut Manager,
    progress: &mut BootProgress,
) -> Result<CommittedBootRecord<'a>> {
    let permit = BootRecordPermit::new(prepared, fence, link)?;
    progress.phase = "record_stage";
    let request = BootCutRequest::durable(
        prepared,
        fence,
        BootRecordSlot::Original(prepared.original_record()),
        link,
        BootCutKind::RecordStageCreate,
    )?;
    let cut = manager.check_boot_cut(prepared.admin, &request)?;
    let stage = BootRecordStage::create(&permit, manager, &cut, &mut progress.record)?;
    progress.phase = "record_exchange";
    let cut = {
        let request = BootCutRequest::durable(
            prepared,
            fence,
            BootRecordSlot::Staged(&stage),
            link,
            BootCutKind::RecordExchange,
        )?;
        manager.check_boot_cut(prepared.admin, &request)?
    };
    let exchanged = stage.exchange(&permit, manager, &cut, &mut progress.record)?;
    progress.phase = "record_retire";
    let cut = {
        let request = BootCutRequest::durable(
            prepared,
            fence,
            BootRecordSlot::Exchanged(&exchanged),
            link,
            BootCutKind::RecordRetire,
        )?;
        manager.check_boot_cut(prepared.admin, &request)?
    };
    exchanged.retire(&permit, manager, &cut, &mut progress.record)
}

fn finish_boot<'a>(
    prepared: &PreparedBoot<'a>,
    fence: &PendingFence<'a>,
    committed: &CommittedBootRecord<'a>,
    link: BootLinkSlot<'_, 'a>,
    manager: &mut Manager,
    progress: &mut BootProgress,
) -> Result<()> {
    progress.phase = "final_observation";
    let request = BootCutRequest::durable(
        prepared,
        fence,
        BootRecordSlot::Retired(committed),
        link,
        BootCutKind::FenceClear,
    )?;
    let cut = manager.check_boot_cut(prepared.admin, &request)?;
    progress.phase = "fence_clear";
    fence.clear_completed_boot(&request, manager, &cut, &mut progress.fence)?;
    progress.phase = "final_local";
    // Same original immutable unit and exact derived committed record,
    // old inode nlink0/synced stage absence, marker nlink0/absence,
    // completed exact original link transition and quiet cgroup. Failure
    // here is clear-confirmed local unverified, never retry or cleanup.
    prepared.current_original_unit(cut.paths())?;
    fence.check_boot_cleared_slot(prepared.owned, committed)?;
    prepared.current_link(link, cut.pending_sha256(), cut.paths(), true)?;
    prepared.quiet.current()?;
    fence.check_boot_cleared_slot(prepared.owned, committed)?;
    progress.loaded_cache = Some(cut.loaded_cache());
    progress.final_verified = true;
    progress.phase = "complete";
    Ok(())
}

fn validate_approval(id: &str, d: &str, p: &str, b: &str, confirm: bool) -> Result<()> {
    bundle_core::service::validate_id(id)?;
    if !confirm || !valid_sha(d) || !valid_sha(p) || !valid_sha(b) {
        return Err("boot configuration requires exact lowercase digest, publisher, boot plan SHA-256 and --confirm".into());
    }
    Ok(())
}
fn match_revision(owned: &OwnedDefinition<'_>, d: &str, p: &str) -> Result<()> {
    if owned.record().digest() != d || owned.record().publisher() != p {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn apply_enable(id: &str, d: &str, p: &str, b: &str, progress: &mut BootProgress) -> Result<()> {
    let admin = Administrator::acquire()?;
    let installed = InstalledAuthority::open_exclusive(&admin, id)?;
    let mut manager = Manager::open_lifecycle()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, installed.root().store_lock(), id, &paths)?;
    match_revision(&owned, d, p)?;
    check_predecessor(owned.record())?;
    let positive = StartPositive::capture(&installed, &owned)?;
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let absence = owned.boot_absence(&paths)?;
    let (plan, observed, authority) = observe_enable(
        &admin,
        &installed,
        &mut manager,
        &owned,
        &positive,
        &quiet,
        &absence,
        &epoch,
        &paths,
    )?;
    if plan.boot_plan_sha256 != b {
        return Err(CHANGED.into());
    }
    let grant = owned.record().prepare_boot_grant(
        &plan.predecessor_record_sha256,
        plan.predecessor_boot_generation,
        &plan.current_policy_sha256,
        plan.current_limit_nofile_ceiling,
        &plan.authority_sha256,
    )?;
    let successor = owned.record().with_boot_grant(
        &plan.predecessor_record_sha256,
        plan.predecessor_boot_generation,
        &grant,
        b,
    )?;
    let prepared = PreparedBoot {
        admin: &admin,
        owned: &owned,
        quiet: &quiet,
        paths: &paths,
        epoch: &epoch,
        baseline: BootBaseline::Enable(&observed),
        kind: PreparedKind::Enable {
            installed: &installed,
            positive: &positive,
            absence: &absence,
        },
        successor,
        operation_sha256: b.into(),
        authority_sha256: authority,
        grant_sha256: b.into(),
    };
    progress.capture(&prepared)?;
    manager.require_lifecycle_headroom()?;
    progress.phase = "pending_fence";
    let fence = PendingFence::begin_boot(&prepared, &mut manager, &mut progress.fence)?;
    // Durable grant record first; old stage fully retired before any
    // persistent boot link publication. No rollback or automatic recovery.
    let committed = commit_record(
        &prepared,
        &fence,
        BootLinkSlot::Original,
        &mut manager,
        progress,
    )?;
    progress.phase = "link_create";
    let request = BootCutRequest::durable(
        &prepared,
        &fence,
        BootRecordSlot::Retired(&committed),
        BootLinkSlot::Original,
        BootCutKind::LinkCreate,
    )?;
    let cut = manager.check_boot_cut(&admin, &request)?;
    let permit = EnableBootLinkPermit {
        prepared: &prepared,
        fence: &fence,
        committed: &committed,
    };
    let created = absence.create_link(&permit, &mut manager, &cut, &mut progress.link)?;
    finish_boot(
        &prepared,
        &fence,
        &committed,
        BootLinkSlot::Created(&created),
        &mut manager,
        progress,
    )
}
pub(in crate::service) fn enable_boot(
    id: &str,
    d: &str,
    p: &str,
    b: &str,
    confirm: bool,
) -> Result<BootReceipt> {
    validate_approval(id, d, p, b, confirm)?;
    let t = token(id)?;
    let mut progress = BootProgress::new();
    let result = apply_enable(id, d, p, b, &mut progress);
    Ok(progress.receipt(BootOperation::Enable, id, t, d, p, b, result))
}

fn apply_disable(
    id: &str,
    d: &str,
    p: &str,
    a: &str,
    b: &str,
    progress: &mut BootProgress,
) -> Result<()> {
    let admin = Administrator::acquire()?;
    // Historical exact reduction only: no InstalledAuthority, package,
    // target account NSS, current policy or live trusted guard required.
    let store = StoreLock::open(&admin.0, true)?;
    let mut manager = Manager::open_lifecycle()?;
    let epoch = manager.activation_epoch(&admin)?;
    let paths = manager.unit_paths()?;
    let owned = OwnedDefinition::capture(&admin, &store, id, &paths)?;
    match_revision(&owned, d, p)?;
    let grant = owned.record().boot_grant().ok_or(CHANGED)?;
    if owned.record().plan_sha256() != a || grant.boot_plan_sha256() != b {
        return Err(CHANGED.into());
    }
    let group = LifecycleCgroupRoot::capture(&admin.0, owned.key().token())?;
    let quiet = group.quiescent()?;
    let presence = owned.boot_presence(&paths)?;
    let baseline_witness = BootDisablePlanningWitness {
        owned: &owned,
        presence: &presence,
        quiet: &quiet,
        epoch: &epoch,
        paths: &paths,
    };
    let observed = manager.check_disable_boot_observation(&admin, &baseline_witness)?;
    baseline_witness.current_short(&paths)?;
    let successor = owned.record().without_boot_grant(
        &hex(owned.record_sha256()),
        owned.record().boot_generation(),
        b,
    )?;
    let mut h = Witness::with_domain(b"Bundle.ServiceDisableBootAuthority.v1\0");
    h.field(owned.authority_sha256());
    h.field(owned.record_sha256());
    h.field(owned.unit_sha256());
    h.field(presence.sha256());
    h.field(quiet.authority_sha256());
    h.field(epoch.sha256());
    h.field(epoch.boot_sha256());
    h.field(observed.authority_sha256());
    let authority = h.finish_bytes();
    let mut h = Witness::with_domain(b"Bundle.ServiceDisableBootOperation.v1\0");
    h.field(&authority);
    h.field(a.as_bytes());
    h.field(d.as_bytes());
    h.field(p.as_bytes());
    h.field(b.as_bytes());
    h.field(owned.record_sha256());
    h.field(&Sha256::digest(successor.encode()?));
    let operation_hex = hex(&h.finish_bytes());
    let prepared = PreparedBoot {
        admin: &admin,
        owned: &owned,
        quiet: &quiet,
        paths: &paths,
        epoch: &epoch,
        baseline: BootBaseline::Disable(&observed),
        kind: PreparedKind::Disable {
            presence: &presence,
        },
        successor,
        operation_sha256: operation_hex,
        authority_sha256: authority,
        grant_sha256: b.into(),
    };
    progress.capture(&prepared)?;
    manager.require_lifecycle_headroom()?;
    progress.phase = "pending_fence";
    let fence = PendingFence::begin_boot(&prepared, &mut manager, &mut progress.fence)?;
    // Remove the exact original standing link first. Only then replace
    // its exact historical grant with the canonical null successor.
    progress.phase = "link_remove";
    let request = BootCutRequest::durable(
        &prepared,
        &fence,
        BootRecordSlot::Original(prepared.original_record()),
        BootLinkSlot::Original,
        BootCutKind::LinkRemove,
    )?;
    let cut = manager.check_boot_cut(&admin, &request)?;
    let permit = DisableBootLinkPermit {
        prepared: &prepared,
        fence: &fence,
    };
    let removed = presence.remove_link(&permit, &mut manager, &cut, &mut progress.link)?;
    let committed = commit_record(
        &prepared,
        &fence,
        BootLinkSlot::Removed(&removed),
        &mut manager,
        progress,
    )?;
    finish_boot(
        &prepared,
        &fence,
        &committed,
        BootLinkSlot::Removed(&removed),
        &mut manager,
        progress,
    )
}
pub(in crate::service) fn disable_boot(
    id: &str,
    d: &str,
    p: &str,
    a: &str,
    b: &str,
    confirm: bool,
) -> Result<BootReceipt> {
    validate_approval(id, d, p, b, confirm)?;
    if !valid_sha(a) {
        return Err("boot disable requires the exact historical activation plan SHA-256".into());
    }
    let t = token(id)?;
    let mut progress = BootProgress::new();
    progress.activation_hash = Some(a.into());
    let result = apply_disable(id, d, p, a, b, &mut progress);
    Ok(progress.receipt(BootOperation::Disable, id, t, d, p, b, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::activation_plan::{
        test_activation_plan, test_activation_plan_v2, test_boot_aware_record,
    };
    use sha2::{Digest, Sha256};

    #[test]
    fn boot_receipt_never_infers_configuration_from_partial_durability() {
        let hex = "a".repeat(64);
        let report = |p: BootProgress, op, result| {
            serde_json::to_value(p.receipt(
                op,
                "org.example.worker",
                hex.clone(),
                &hex,
                &hex,
                &hex,
                result,
            ))
            .unwrap()
        };
        let blocked = report(
            BootProgress::new(),
            BootOperation::Enable,
            Err(CHANGED.into()),
        );
        assert_eq!(blocked["status"], "blocked");
        assert!(blocked.get("boot_authorized").is_none());
        assert!(blocked.get("configured_boot").is_none());
        let mut p = BootProgress::new();
        p.fence = FenceProgress::Durable;
        p.record = BootRecordProgress::ExchangeDurable;
        let partial = report(p, BootOperation::Enable, Err(CHANGED.into()));
        assert_eq!(partial["record_durability"], "confirmed");
        assert_eq!(partial["retirement_durability"], "not_attempted");
        assert_eq!(partial["link_durability"], "not_attempted");
        assert!(partial.get("boot_authorized").is_none());
        let mut p = BootProgress::new();
        p.fence = FenceProgress::Durable;
        p.record = BootRecordProgress::Durable;
        p.link = BootLinkProgress::Attempted;
        let unknown = report(p, BootOperation::Enable, Err(CHANGED.into()));
        assert_eq!(unknown["status"], "publication_unknown");
        assert_eq!(unknown["link_durability"], "unknown");
        assert!(unknown.get("configured_boot").is_none());
        for (op, generation, enabled, status) in [
            (BootOperation::Enable, 1, true, "boot_enabled"),
            (BootOperation::Disable, 2, false, "boot_disabled"),
        ] {
            let mut p = BootProgress::new();
            p.fence = FenceProgress::Cleared;
            p.record = BootRecordProgress::Durable;
            p.link = BootLinkProgress::Durable;
            p.next_generation = Some(generation);
            p.loaded_cache = Some(if enabled {
                "unloaded"
            } else {
                "retained_old_enabled"
            });
            p.final_verified = true;
            let completed = report(p, op, Ok(()));
            assert_eq!(completed["status"], status);
            assert_eq!(completed["boot_authorized"], enabled);
            assert_eq!(completed["configured_boot"]["configured_on_disk"], enabled);
            assert_eq!(completed["configured_boot"]["generation"], generation);
            assert_eq!(completed["manager_observation"], "configured_disk_verified");
            assert_eq!(completed["start_requested"], false);
            assert_eq!(completed["job_attempted"], false);
            assert_eq!(completed["reload_requested"], false);
        }
        let mut p = BootProgress::new();
        p.fence = FenceProgress::Cleared;
        p.record = BootRecordProgress::Durable;
        p.link = BootLinkProgress::Durable;
        let drift = report(p, BootOperation::Disable, Err(CHANGED.into()));
        assert_eq!(drift["status"], "clear_confirmed_local_unverified");
        assert_eq!(drift["pending_clear"], "confirmed");
        assert!(drift.get("boot_authorized").is_none());
        assert!(drift.get("configured_boot").is_none());
    }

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

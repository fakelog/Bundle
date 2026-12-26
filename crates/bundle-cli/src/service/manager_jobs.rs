//! Pure lifecycle shape and exact systemd v257 job correlation. Nothing here
//! sends a message, creates a pending fence, grants an operation, or clears
//! durable state. A future transaction must authenticate the manager, hold
//! the actual local activation/ownership and policy evidence, prove relevant
//! cgroup/PIDFD/guard/dependencies, durably publish its pending fence, and
//! install its exact JobRemoved watch + authenticated Subscribe before
//! attempting a single call. No retry, even after an authenticated error.
//!
//! Reported JobRemoved(done) only says the manager's job ended successfully.
//! Type=exec can still be the guard. Payload/exe/cgroup/PIDFD/invocation
//! proof and the final same-epoch native/manager observation are separate.
use super::manager::{
    FileState, Freezer, Job, LoadedObservation, ServiceOutcome, UnitKey, UnitPhase,
};
use serde::de::DeserializeOwned;
use std::num::NonZeroU32;
use zbus::{
    Message, OwnedObjectPath, Type as VariantType,
    message::{Flags, Type},
};

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const JOB_PREFIX: &str = "/org/freedesktop/systemd1/job/";
const MAX_BODY: usize = 1024;
// Check the already received raw message before decoding. As in the passive
// adapter, this is not a claim about zbus's upstream wire allocation cap.
const MAX_MESSAGE: usize = MAX_BODY + 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    Start,
    Stop,
    TryRestart,
}
impl Operation {
    pub(super) fn method(self) -> &'static str {
        match self {
            Self::Start => "StartUnit",
            Self::Stop => "StopUnit",
            // RestartUnit could start a service which is no longer active.
            Self::TryRestart => "TryRestartUnit",
        }
    }
    pub(super) fn mode(self) -> &'static str {
        "fail"
    }
}

// Private projection of a typed LoadedObservation. Fixtures exercise the
// pure shapes directly but cannot construct an actual local authority or
// transport proof. Production callers use before()/after() only.
#[derive(Debug, Eq, PartialEq)]
struct Shape {
    key: UnitKey,
    file_state: FileState,
    phase: UnitPhase,
    freezer: Freezer,
    job: Job,
    invocation: [u8; 16],
    main_pid: u32,
    control_pid: u32,
    outcome: ServiceOutcome,
    configuration_argv: Vec<String>,
    requires: Vec<String>,
    wants: Vec<String>,
}
impl From<&LoadedObservation> for Shape {
    fn from(value: &LoadedObservation) -> Self {
        let unit = value.unit();
        Self {
            key: unit.key().clone(),
            file_state: unit.file_state(),
            phase: unit.phase(),
            freezer: unit.freezer(),
            job: unit.job(),
            invocation: *unit.invocation_id(),
            main_pid: value.main_pid(),
            control_pid: value.control_pid(),
            outcome: value.outcome(),
            configuration_argv: value.configuration_argv().to_vec(),
            requires: unit.dependencies().requires().to_vec(),
            wants: unit.dependencies().wants().to_vec(),
        }
    }
}
impl Shape {
    fn idle_thawed(&self) -> bool {
        self.job == Job::Idle && self.freezer == Freezer::Running
    }
    fn stable_no_pid(&self) -> bool {
        self.idle_thawed()
            && matches!(self.phase, UnitPhase::Inactive | UnitPhase::Failed)
            && self.main_pid == 0
            && self.control_pid == 0
    }
    fn stable_running(&self) -> bool {
        self.idle_thawed()
            && self.phase == UnitPhase::Running
            && self.main_pid != 0
            && self.control_pid == 0
            && self.invocation != [0; 16]
    }
    fn same_owned_shape(&self, other: &Self) -> bool {
        self.key == other.key
            && self.file_state == other.file_state
            && self.configuration_argv == other.configuration_argv
            && self.requires == other.requires
            && self.wants == other.wants
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BeforeBlock {
    BusyOrFrozen,
    WrongPhase,
    InconsistentProcesses,
}

/// Candidate manager observation only: this is not the actual positive or
/// reduction permit, and does not establish an empty cgroup or payload.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Before {
    operation: Operation,
    shape: Shape,
}
impl Before {
    pub(super) fn operation(&self) -> Operation {
        self.operation
    }
    pub(super) fn key(&self) -> &UnitKey {
        &self.shape.key
    }
    pub(super) fn file_state(&self) -> FileState {
        self.shape.file_state
    }
    pub(super) fn previous_invocation(&self) -> &[u8; 16] {
        &self.shape.invocation
    }
    pub(super) fn previous_main_pid(&self) -> u32 {
        self.shape.main_pid
    }
    pub(super) fn phase(&self) -> UnitPhase {
        self.shape.phase
    }
}

/// Already non-running *as reported by the manager*. There is no Before
/// value and hence no way to arm a stop call using this shape. Only the
/// later actual cgroup/ownership/no-pending-fence proof can justify a
/// no-manager-call result; a populated cgroup needs native intervention.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct StopNoCall {
    shape: Shape,
}
impl StopNoCall {
    pub(super) fn key(&self) -> &UnitKey {
        &self.shape.key
    }
    pub(super) fn file_state(&self) -> FileState {
        self.shape.file_state
    }
    pub(super) fn phase(&self) -> UnitPhase {
        self.shape.phase
    }
    pub(super) fn invocation(&self) -> &[u8; 16] {
        &self.shape.invocation
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Preflight {
    Candidate(Before),
    NotRunningNeedsEmptyCgroup(StopNoCall),
    Blocked(BeforeBlock),
}
fn before_shape(operation: Operation, shape: Shape) -> Preflight {
    if !shape.idle_thawed() || shape.phase == UnitPhase::Transitional {
        return Preflight::Blocked(BeforeBlock::BusyOrFrozen);
    }
    match operation {
        Operation::Start => {
            if !matches!(shape.phase, UnitPhase::Inactive | UnitPhase::Failed) {
                return Preflight::Blocked(BeforeBlock::WrongPhase);
            }
            if !shape.stable_no_pid() {
                return Preflight::Blocked(BeforeBlock::InconsistentProcesses);
            }
            // Explicit start from failed is a fresh positive request, not
            // an automatic retry or ResetFailed. Actual empty cgroup is
            // still mandatory, plus current positive authority and fence.
        }
        Operation::TryRestart => {
            if shape.phase != UnitPhase::Running {
                return Preflight::Blocked(BeforeBlock::WrongPhase);
            }
            if !shape.stable_running() {
                return Preflight::Blocked(BeforeBlock::InconsistentProcesses);
            }
        }
        Operation::Stop => {
            if matches!(shape.phase, UnitPhase::Inactive | UnitPhase::Failed) {
                if shape.stable_no_pid() {
                    return Preflight::NotRunningNeedsEmptyCgroup(StopNoCall { shape });
                }
                return Preflight::Blocked(BeforeBlock::InconsistentProcesses);
            }
            if shape.phase != UnitPhase::Running {
                return Preflight::Blocked(BeforeBlock::WrongPhase);
            }
            if !shape.stable_running() {
                return Preflight::Blocked(BeforeBlock::InconsistentProcesses);
            }
            // The reduction lane must later prove exact historical owned
            // config/activation and genuine process/cgroup; it does not
            // borrow a current positive-policy grant.
        }
    }
    Preflight::Candidate(Before { operation, shape })
}
pub(super) fn before(operation: Operation, observed: &LoadedObservation) -> Preflight {
    before_shape(operation, Shape::from(observed))
}

// The exact v257 implementation table (src/core/job.c), not only the
// documented six result names. All except Done are observed non-success;
// even canceled does not necessarily mean the underlying operation stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum JobResult {
    Done,
    Canceled,
    Timeout,
    Failed,
    Dependency,
    Skipped,
    Invalid,
    Assert,
    Unsupported,
    Collected,
    Once,
    Frozen,
}
impl JobResult {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "done" => Self::Done,
            "canceled" => Self::Canceled,
            "timeout" => Self::Timeout,
            "failed" => Self::Failed,
            "dependency" => Self::Dependency,
            "skipped" => Self::Skipped,
            "invalid" => Self::Invalid,
            "assert" => Self::Assert,
            "unsupported" => Self::Unsupported,
            "collected" => Self::Collected,
            "once" => Self::Once,
            "frozen" => Self::Frozen,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExternalLoss {
    Deadline,
    OwnerChanged,
    StreamClosed,
    QueueLoss,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Uncertainty {
    InvalidRequest,
    PreAttemptActivity,
    DuplicateAttempt,
    InvalidReply,
    InvalidEvent,
    DuplicateReply,
    DuplicateEvent,
    MismatchedJob,
    UnknownResult,
    MethodError,
    External(ExternalLoss),
    Incomplete,
    ObservedNonDone { job_id: u32, result: JobResult },
}
type Checked<T> = Result<T, Uncertainty>;

fn unique(value: &str) -> bool {
    value.len() <= 255
        && value.strip_prefix(':').is_some_and(|tail| {
            tail.contains('.')
                && tail.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
        })
}
fn bounded(msg: &Message, error: Uncertainty) -> Checked<()> {
    if msg.data().len() > MAX_MESSAGE
        || msg.body().len() > MAX_BODY
        || msg.header().unix_fds().unwrap_or(0) != 0
        || !msg.data().fds().is_empty()
    {
        return Err(error);
    }
    Ok(())
}
fn body<T>(msg: &Message, error: Uncertainty) -> Checked<T>
where
    T: DeserializeOwned + VariantType,
{
    bounded(msg, error)?;
    let body = msg.body();
    if body.signature() != T::SIGNATURE || body.validate().is_err() {
        return Err(error);
    }
    body.deserialize().map_err(|_| error)
}
fn sender(msg: &Message, value: &str) -> bool {
    msg.header().sender().is_some_and(|s| s.as_str() == value)
}
fn destination(msg: &Message, value: &str) -> bool {
    msg.header()
        .destination()
        .is_some_and(|s| s.as_str() == value)
}

fn request_serial(
    before: &Before,
    owner: &str,
    client: &str,
    request: &Message,
) -> Checked<NonZeroU32> {
    let error = Uncertainty::InvalidRequest;
    bounded(request, error)?;
    let h = request.header();
    if !unique(owner)
        || !unique(client)
        || owner == client
        || request.message_type() != Type::MethodCall
        || !sender(request, client)
        || !destination(request, owner)
        || request.primary_header().flags() != Flags::NO_AUTO_START
        || !h.path().is_some_and(|p| p.as_str() == MANAGER_PATH)
        || !h.interface().is_some_and(|p| p.as_str() == MANAGER)
        || !h
            .member()
            .is_some_and(|p| p.as_str() == before.operation.method())
        || h.reply_serial().is_some()
        || h.error_name().is_some()
    {
        return Err(error);
    }
    let (unit, mode): (String, String) = body(request, error)?;
    if unit != before.key().name() || mode != before.operation.mode() {
        return Err(error);
    }
    Ok(request.primary_header().serial_num())
}
fn job_path(path: &str) -> Option<NonZeroU32> {
    let id = path.strip_prefix(JOB_PREFIX)?;
    if id.is_empty()
        || id.len() > 10
        || id.starts_with('0')
        || !id.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    id.parse::<NonZeroU32>().ok()
}
fn exact_reply(
    msg: &Message,
    owner: &str,
    client: &str,
    serial: NonZeroU32,
) -> Checked<NonZeroU32> {
    let error = Uncertainty::InvalidReply;
    bounded(msg, error)?;
    let h = msg.header();
    if !sender(msg, owner)
        || !destination(msg, client)
        || h.reply_serial() != Some(serial)
        || h.path().is_some()
        || h.interface().is_some()
        || h.member().is_some()
    {
        return Err(error);
    }
    match msg.message_type() {
        Type::MethodReturn if h.error_name().is_none() => {
            let path: OwnedObjectPath = body(msg, error)?;
            job_path(path.as_str()).ok_or(error)
        }
        Type::Error if h.error_name().is_some() => {
            let _: String = body(msg, error)?;
            // An authenticated method error after attempted send does not
            // establish that the durable operation had no effects.
            Err(Uncertainty::MethodError)
        }
        _ => Err(error),
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Removed {
    id: NonZeroU32,
    result: JobResult,
}
fn exact_removed(msg: &Message, owner: &str, key: &UnitKey) -> Checked<Removed> {
    let error = Uncertainty::InvalidEvent;
    bounded(msg, error)?;
    let h = msg.header();
    // v257 dbus-job.c emits this on the API bus as a broadcast signal;
    // no unicast destination or fallback sender/interface is accepted.
    if msg.message_type() != Type::Signal
        || !sender(msg, owner)
        || h.destination().is_some()
        || h.reply_serial().is_some()
        || h.error_name().is_some()
        || !h.path().is_some_and(|p| p.as_str() == MANAGER_PATH)
        || !h.interface().is_some_and(|p| p.as_str() == MANAGER)
        || !h.member().is_some_and(|p| p.as_str() == "JobRemoved")
    {
        return Err(error);
    }
    let (id, path, unit, result): (u32, OwnedObjectPath, String, String) = body(msg, error)?;
    let id = NonZeroU32::new(id).ok_or(error)?;
    if job_path(path.as_str()) != Some(id) || unit != key.name() {
        return Err(Uncertainty::MismatchedJob);
    }
    let result = JobResult::parse(&result).ok_or(Uncertainty::UnknownResult)?;
    Ok(Removed { id, result })
}

/// A bounded pure correlator for one exact *future* request. Constructing it
/// does not arm the real manager watch, authorize an action, or send. The
/// future transport must monitor the owner and target signal from before
/// any attempt, preserve wire order and stop forever on errors or loss.
pub(super) struct Correlator {
    before: Before,
    owner: String,
    client: String,
    serial: NonZeroU32,
    attempted: bool,
    reply: Option<NonZeroU32>,
    removed: Option<Removed>,
    fault: Option<Uncertainty>,
}
impl Correlator {
    pub(super) fn arm(
        before: Before,
        owner: &str,
        client: &str,
        request: &Message,
    ) -> Checked<Self> {
        let serial = request_serial(&before, owner, client, request)?;
        Ok(Self {
            before,
            owner: owner.to_owned(),
            client: client.to_owned(),
            serial,
            attempted: false,
            reply: None,
            removed: None,
            fault: None,
        })
    }
    fn fail(&mut self, fault: Uncertainty) -> Uncertainty {
        *self.fault.get_or_insert(fault)
    }
    /// Pure bookkeeping only; this must be called exactly once immediately
    /// before the future actual send, after independent durable fence and
    /// current ownership/approval/watch proofs. It is not a send permit.
    pub(super) fn mark_attempted(&mut self) -> Checked<()> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        if self.attempted {
            return Err(self.fail(Uncertainty::DuplicateAttempt));
        }
        self.attempted = true;
        Ok(())
    }
    pub(super) fn invalidate(&mut self, loss: ExternalLoss) {
        self.fail(Uncertainty::External(loss));
    }
    pub(super) fn receive(&mut self, msg: &Message) -> Checked<()> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        // A target event/reply while armed but before the attempt is not
        // this operation. No later attempt may reuse this stale state.
        if !self.attempted {
            return Err(self.fail(Uncertainty::PreAttemptActivity));
        }
        if msg.message_type() == Type::Signal {
            if self.removed.is_some() {
                return Err(self.fail(Uncertainty::DuplicateEvent));
            }
            let event = exact_removed(msg, &self.owner, self.before.key())
                .map_err(|fault| self.fail(fault))?;
            if self.reply.is_some_and(|id| id != event.id) {
                return Err(self.fail(Uncertainty::MismatchedJob));
            }
            self.removed = Some(event);
        } else {
            if self.reply.is_some() {
                return Err(self.fail(Uncertainty::DuplicateReply));
            }
            let id = exact_reply(msg, &self.owner, &self.client, self.serial)
                .map_err(|fault| self.fail(fault))?;
            if self.removed.is_some_and(|event| event.id != id) {
                return Err(self.fail(Uncertainty::MismatchedJob));
            }
            self.reply = Some(id);
        }
        Ok(())
    }
    /// The adapter has one exact pair or a sticky fault to reconcile. This
    /// is not success and does not replace its final owner/loss/drain checks.
    pub(super) fn has_pair_or_fault(&self) -> bool {
        self.fault.is_some() || (self.reply.is_some() && self.removed.is_some())
    }
    pub(super) fn finish(self) -> CorrelationOutcome {
        if !self.attempted {
            return CorrelationOutcome::NotAttempted { reason: self.fault };
        }
        if let Some(reason) = self.fault {
            return CorrelationOutcome::AttemptUnknown { reason };
        }
        match (self.reply, self.removed) {
            (Some(id), Some(event)) if event.id == id => {
                if event.result == JobResult::Done {
                    CorrelationOutcome::JobDoneReported(ReportedDone {
                        before: self.before,
                        id,
                    })
                } else {
                    CorrelationOutcome::AttemptUnknown {
                        reason: Uncertainty::ObservedNonDone {
                            job_id: id.get(),
                            result: event.result,
                        },
                    }
                }
            }
            (Some(_), Some(_)) => CorrelationOutcome::AttemptUnknown {
                reason: Uncertainty::MismatchedJob,
            },
            _ => CorrelationOutcome::AttemptUnknown {
                reason: Uncertainty::Incomplete,
            },
        }
    }
}

/// None of these outcomes clears a fence, proves no side effects, or
/// establishes readiness. Even JobDoneReported needs an actual final
/// reconciliation under the same retained manager and local authority.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum CorrelationOutcome {
    NotAttempted { reason: Option<Uncertainty> },
    AttemptUnknown { reason: Uncertainty },
    JobDoneReported(ReportedDone),
}
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ReportedDone {
    before: Before,
    id: NonZeroU32,
}
impl ReportedDone {
    pub(super) fn job_id(&self) -> u32 {
        self.id.get()
    }
    pub(super) fn operation(&self) -> Operation {
        self.before.operation()
    }
    pub(super) fn key(&self) -> &UnitKey {
        self.before.key()
    }
    pub(super) fn file_state(&self) -> FileState {
        self.before.file_state()
    }
    pub(super) fn previous_invocation(&self) -> &[u8; 16] {
        self.before.previous_invocation()
    }
    pub(super) fn previous_main_pid(&self) -> u32 {
        self.before.previous_main_pid()
    }
    pub(super) fn before_phase(&self) -> UnitPhase {
        self.before.phase()
    }
    pub(super) fn after(&self, observed: Option<&LoadedObservation>) -> After {
        self.after_shape(observed.map(Shape::from))
    }
    fn after_shape(&self, observed: Option<Shape>) -> After {
        let Some(after) = observed else {
            return After::Unconfirmed(AfterBlock::NotLoaded);
        };
        let prior = &self.before.shape;
        if !prior.same_owned_shape(&after) {
            return After::Unconfirmed(AfterBlock::OwnedShapeChanged);
        }
        if !after.idle_thawed() || after.phase == UnitPhase::Transitional {
            return After::Unconfirmed(AfterBlock::BusyOrFrozen);
        }
        match self.before.operation {
            Operation::Start | Operation::TryRestart => {
                if !after.stable_running() || after.outcome != ServiceOutcome::Success {
                    return After::Unconfirmed(AfterBlock::UnexpectedProcessShape);
                }
                if after.invocation == prior.invocation {
                    return After::Unconfirmed(AfterBlock::InvocationUnchanged);
                }
                // MainPID may be the guard, and even a reused numeric PID
                // does not identify the previous process. Later actual
                // payload proof + original PIDFD exit for restart required.
                After::RunningNeedsPayloadProof {
                    operation: self.before.operation,
                    main_pid: after.main_pid,
                    invocation: after.invocation,
                    previous_main_pid: prior.main_pid,
                    previous_invocation: prior.invocation,
                }
            }
            Operation::Stop => {
                if !after.stable_no_pid() {
                    return After::Unconfirmed(AfterBlock::UnexpectedProcessShape);
                }
                if after.invocation != [0; 16] && after.invocation != prior.invocation {
                    return After::Unconfirmed(AfterBlock::InvocationChanged);
                }
                // Neither zero MainPID nor an inactive/failed manager unit
                // establishes that its actual cgroup has no descendants.
                After::NotRunningNeedsExitAndEmptyCgroup {
                    phase: after.phase,
                    previous_main_pid: prior.main_pid,
                    previous_invocation: prior.invocation,
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AfterBlock {
    NotLoaded,
    OwnedShapeChanged,
    BusyOrFrozen,
    UnexpectedProcessShape,
    InvocationUnchanged,
    InvocationChanged,
}
/// Explicit manager-reported shapes only; deliberately no Ready, Started,
/// Stopped, or SuccessfulAction variant in this pure classifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum After {
    Unconfirmed(AfterBlock),
    RunningNeedsPayloadProof {
        operation: Operation,
        main_pid: u32,
        invocation: [u8; 16],
        previous_main_pid: u32,
        previous_invocation: [u8; 16],
    },
    NotRunningNeedsExitAndEmptyCgroup {
        phase: UnitPhase,
        previous_main_pid: u32,
        previous_invocation: [u8; 16],
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use zbus::DynamicType;

    const OWNER: &str = ":1.1";
    const CLIENT: &str = ":1.22";
    const ID: u32 = 47;
    fn shape(phase: UnitPhase) -> Shape {
        let running = phase == UnitPhase::Running;
        Shape {
            key: UnitKey::from_id("org.example.worker").unwrap(),
            file_state: FileState::Disabled,
            phase,
            freezer: Freezer::Running,
            job: Job::Idle,
            invocation: if running { [0x11; 16] } else { [0; 16] },
            main_pid: if running { 1234 } else { 0 },
            control_pid: 0,
            outcome: if phase == UnitPhase::Failed {
                ServiceOutcome::KnownFailure
            } else {
                ServiceOutcome::Success
            },
            configuration_argv: vec![
                "/run/bundle-service-guard".into(),
                "v1".into(),
                "fixture-D".into(),
            ],
            requires: vec!["sysinit.target".into(), "system.slice".into()],
            wants: vec![],
        }
    }
    fn candidate(op: Operation, s: Shape) -> Before {
        match before_shape(op, s) {
            Preflight::Candidate(b) => b,
            _ => panic!("shape must be candidate only"),
        }
    }
    fn request(b: &Before) -> Message {
        Message::method_call(MANAGER_PATH, b.operation().method())
            .sender(CLIENT)
            .destination(OWNER)
            .interface(MANAGER)
            .with_flags(Flags::NO_AUTO_START)
            .build(&(b.key().name(), b.operation().mode()))
            .unwrap()
    }
    fn path(id: u32) -> OwnedObjectPath {
        OwnedObjectPath::try_from(format!("{JOB_PREFIX}{id}")).unwrap()
    }
    fn returned(req: &Message, id: u32) -> Message {
        Message::method_return(&req.header())
            .sender(OWNER)
            .build(&path(id))
            .unwrap()
    }
    fn removed(key: &UnitKey, id: u32, result: &str) -> Message {
        Message::signal(MANAGER_PATH, MANAGER, "JobRemoved")
            .sender(OWNER)
            .build(&(id, path(id), key.name(), result))
            .unwrap()
    }
    fn start_correlation() -> (Correlator, Message, UnitKey) {
        let prior = candidate(Operation::Start, shape(UnitPhase::Inactive));
        let key = prior.key().clone();
        let req = request(&prior);
        let c = Correlator::arm(prior, OWNER, CLIENT, &req).unwrap();
        (c, req, key)
    }
    fn end_done(op: Operation, prior: Shape, event_first: bool) -> ReportedDone {
        let prior = candidate(op, prior);
        let key = prior.key().clone();
        let req = request(&prior);
        let mut c = Correlator::arm(prior, OWNER, CLIENT, &req).unwrap();
        assert!(!c.has_pair_or_fault());
        c.mark_attempted().unwrap();
        if event_first {
            c.receive(&removed(&key, ID, "done")).unwrap();
            assert!(!c.has_pair_or_fault());
            c.receive(&returned(&req, ID)).unwrap();
        } else {
            c.receive(&returned(&req, ID)).unwrap();
            assert!(!c.has_pair_or_fault());
            c.receive(&removed(&key, ID, "done")).unwrap();
        }
        assert!(c.has_pair_or_fault());
        match c.finish() {
            CorrelationOutcome::JobDoneReported(done) => done,
            other => panic!("unexpected correlation: {other:?}"),
        }
    }
    fn attempt_unknown(c: Correlator, expected: Uncertainty) {
        assert_eq!(
            c.finish(),
            CorrelationOutcome::AttemptUnknown { reason: expected }
        );
    }

    #[test]
    fn preflight_is_stable_shape_only_and_noop_cannot_arm() {
        for phase in [UnitPhase::Inactive, UnitPhase::Failed] {
            let b = candidate(Operation::Start, shape(phase));
            assert_eq!(b.phase(), phase);
            assert_eq!(b.previous_main_pid(), 0);
            assert_eq!(b.file_state(), FileState::Disabled);
            match before_shape(Operation::Stop, shape(phase)) {
                Preflight::NotRunningNeedsEmptyCgroup(s) => {
                    assert_eq!(s.phase(), phase);
                    assert_eq!(s.key(), b.key());
                    assert_eq!(s.file_state(), b.file_state());
                    assert_eq!(s.invocation(), b.previous_invocation());
                }
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(
                before_shape(Operation::TryRestart, shape(phase)),
                Preflight::Blocked(BeforeBlock::WrongPhase)
            );
        }
        let running = candidate(Operation::TryRestart, shape(UnitPhase::Running));
        assert_eq!(running.operation(), Operation::TryRestart);
        assert_eq!(running.operation().method(), "TryRestartUnit");
        assert_eq!(running.operation().mode(), "fail");
        assert_ne!(running.previous_invocation(), &[0; 16]);
        assert_eq!(
            candidate(Operation::Stop, shape(UnitPhase::Running))
                .operation()
                .method(),
            "StopUnit"
        );
        assert_eq!(
            before_shape(Operation::Start, shape(UnitPhase::Running)),
            Preflight::Blocked(BeforeBlock::WrongPhase)
        );
        for op in [Operation::Start, Operation::Stop, Operation::TryRestart] {
            let mut busy = shape(UnitPhase::Running);
            busy.job = Job::Pending(9);
            assert_eq!(
                before_shape(op, busy),
                Preflight::Blocked(BeforeBlock::BusyOrFrozen)
            );
            let mut frozen = shape(UnitPhase::Inactive);
            frozen.freezer = Freezer::Frozen;
            assert_eq!(
                before_shape(op, frozen),
                Preflight::Blocked(BeforeBlock::BusyOrFrozen)
            );
            assert_eq!(
                before_shape(op, shape(UnitPhase::Transitional)),
                Preflight::Blocked(BeforeBlock::BusyOrFrozen)
            );
        }
        let mut wrong = shape(UnitPhase::Failed);
        wrong.main_pid = 88;
        assert_eq!(
            before_shape(Operation::Start, wrong),
            Preflight::Blocked(BeforeBlock::InconsistentProcesses)
        );
        let mut wrong = shape(UnitPhase::Running);
        wrong.invocation = [0; 16];
        assert_eq!(
            before_shape(Operation::TryRestart, wrong),
            Preflight::Blocked(BeforeBlock::InconsistentProcesses)
        );
        let mut wrong = shape(UnitPhase::Running);
        wrong.control_pid = 77;
        assert_eq!(
            before_shape(Operation::Stop, wrong),
            Preflight::Blocked(BeforeBlock::InconsistentProcesses)
        );
    }

    #[test]
    fn synthetic_request_binds_exact_method_mode_unit_and_epoch() {
        fn check<T: Serialize + DynamicType>(
            method: &str,
            owner: &str,
            client: &str,
            flags: Flags,
            args: &T,
        ) {
            let b = candidate(Operation::TryRestart, shape(UnitPhase::Running));
            let req = Message::method_call(MANAGER_PATH, method)
                .sender(client)
                .destination(owner)
                .interface(MANAGER)
                .with_flags(flags)
                .build(args)
                .unwrap();
            assert!(matches!(
                Correlator::arm(b, OWNER, CLIENT, &req),
                Err(Uncertainty::InvalidRequest)
            ));
        }
        let b = candidate(Operation::TryRestart, shape(UnitPhase::Running));
        let unit = b.key().name().to_owned();
        check(
            "RestartUnit",
            OWNER,
            CLIENT,
            Flags::NO_AUTO_START,
            &(unit.as_str(), "fail"),
        );
        check(
            "TryRestartUnit",
            OWNER,
            CLIENT,
            Flags::empty(),
            &(unit.as_str(), "fail"),
        );
        check(
            "TryRestartUnit",
            OWNER,
            CLIENT,
            Flags::NO_AUTO_START | Flags::ALLOW_INTERACTIVE_AUTH,
            &(unit.as_str(), "fail"),
        );
        check(
            "TryRestartUnit",
            OWNER,
            CLIENT,
            Flags::NO_AUTO_START,
            &(unit.as_str(), "replace"),
        );
        check(
            "TryRestartUnit",
            OWNER,
            CLIENT,
            Flags::NO_AUTO_START,
            &("foreign.service", "fail"),
        );
        check(
            "TryRestartUnit",
            ":1.99",
            CLIENT,
            Flags::NO_AUTO_START,
            &(unit.as_str(), "fail"),
        );
        check(
            "TryRestartUnit",
            OWNER,
            ":1.99",
            Flags::NO_AUTO_START,
            &(unit.as_str(), "fail"),
        );
        check(
            "TryRestartUnit",
            OWNER,
            CLIENT,
            Flags::NO_AUTO_START,
            &(unit.as_str(), "fail", 0u32),
        );
        let req = request(&b);
        assert!(Correlator::arm(b, OWNER, CLIENT, &req).is_ok());
    }

    #[test]
    fn valid_pair_either_order_only_reports_manager_job_done() {
        for event_first in [true, false] {
            let done = end_done(Operation::Start, shape(UnitPhase::Inactive), event_first);
            assert_eq!(done.job_id(), ID);
            assert_eq!(done.before_phase(), UnitPhase::Inactive);
            assert_eq!(done.previous_main_pid(), 0);
            assert_eq!(done.after(None), After::Unconfirmed(AfterBlock::NotLoaded));
            // Even the superficially ideal active manager observation may
            // identify only the guard. No readiness/started variant exists.
            assert_eq!(
                done.after_shape(Some(shape(UnitPhase::Running))),
                After::RunningNeedsPayloadProof {
                    operation: Operation::Start,
                    main_pid: 1234,
                    invocation: [0x11; 16],
                    previous_main_pid: 0,
                    previous_invocation: [0; 16],
                }
            );
        }
    }

    #[test]
    fn pre_attempt_activity_and_duplicate_attempt_never_enable_a_send() {
        let (mut c, req, key) = start_correlation();
        assert_eq!(
            c.receive(&removed(&key, ID, "done")),
            Err(Uncertainty::PreAttemptActivity)
        );
        assert_eq!(c.mark_attempted(), Err(Uncertainty::PreAttemptActivity));
        assert_eq!(
            c.receive(&returned(&req, ID)),
            Err(Uncertainty::PreAttemptActivity)
        );
        assert_eq!(
            c.finish(),
            CorrelationOutcome::NotAttempted {
                reason: Some(Uncertainty::PreAttemptActivity)
            }
        );
        let (c, _, _) = start_correlation();
        assert_eq!(
            c.finish(),
            CorrelationOutcome::NotAttempted { reason: None }
        );
        let (mut c, _, _) = start_correlation();
        c.mark_attempted().unwrap();
        assert_eq!(c.mark_attempted(), Err(Uncertainty::DuplicateAttempt));
        attempt_unknown(c, Uncertainty::DuplicateAttempt);
    }

    #[test]
    fn wrong_sender_serial_path_id_unit_and_duplicate_are_sticky_unknown() {
        let (mut c, req, _key) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::method_return(&req.header())
            .sender(":1.99")
            .build(&path(ID))
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::InvalidReply));
        assert_eq!(
            c.receive(&returned(&req, ID)),
            Err(Uncertainty::InvalidReply)
        );
        attempt_unknown(c, Uncertainty::InvalidReply);

        let (mut c, _, _) = start_correlation();
        c.mark_attempted().unwrap();
        let other = request(&candidate(Operation::Start, shape(UnitPhase::Inactive)));
        assert_eq!(
            c.receive(&returned(&other, ID)),
            Err(Uncertainty::InvalidReply)
        );
        attempt_unknown(c, Uncertainty::InvalidReply);

        let (mut c, req, _) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/047").unwrap();
        let msg = Message::method_return(&req.header())
            .sender(OWNER)
            .build(&wrong)
            .unwrap();
        assert_eq!(c.receive(&msg), Err(Uncertainty::InvalidReply));
        attempt_unknown(c, Uncertainty::InvalidReply);

        let (mut c, req, key) = start_correlation();
        c.mark_attempted().unwrap();
        c.receive(&removed(&key, ID + 1, "done")).unwrap();
        assert_eq!(
            c.receive(&returned(&req, ID)),
            Err(Uncertainty::MismatchedJob)
        );
        attempt_unknown(c, Uncertainty::MismatchedJob);

        let (mut c, _, key) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::signal(MANAGER_PATH, MANAGER, "JobRemoved")
            .sender(OWNER)
            .build(&(ID, path(ID + 1), key.name(), "done"))
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::MismatchedJob));
        attempt_unknown(c, Uncertainty::MismatchedJob);

        let (mut c, _, _) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong_key = UnitKey::from_id("org.example.other").unwrap();
        assert_eq!(
            c.receive(&removed(&wrong_key, ID, "done")),
            Err(Uncertainty::MismatchedJob)
        );
        attempt_unknown(c, Uncertainty::MismatchedJob);

        let (mut c, _, key) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::signal(MANAGER_PATH, MANAGER, "JobRemoved")
            .sender(":1.99")
            .build(&(ID, path(ID), key.name(), "done"))
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::InvalidEvent));
        attempt_unknown(c, Uncertainty::InvalidEvent);

        let (mut c, _, key) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::signal(MANAGER_PATH, MANAGER, "JobRemoved")
            .sender(OWNER)
            .destination(CLIENT)
            .build(&(ID, path(ID), key.name(), "done"))
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::InvalidEvent));
        attempt_unknown(c, Uncertainty::InvalidEvent);

        let (mut c, req, key) = start_correlation();
        c.mark_attempted().unwrap();
        c.receive(&returned(&req, ID)).unwrap();
        c.receive(&removed(&key, ID, "done")).unwrap();
        assert_eq!(
            c.receive(&removed(&key, ID, "done")),
            Err(Uncertainty::DuplicateEvent)
        );
        attempt_unknown(c, Uncertainty::DuplicateEvent);

        let (mut c, req, key) = start_correlation();
        c.mark_attempted().unwrap();
        c.receive(&removed(&key, ID, "done")).unwrap();
        c.receive(&returned(&req, ID)).unwrap();
        assert_eq!(
            c.receive(&returned(&req, ID)),
            Err(Uncertainty::DuplicateReply)
        );
        attempt_unknown(c, Uncertainty::DuplicateReply);
    }

    #[test]
    fn every_non_done_literal_and_method_error_remains_attempt_unknown() {
        let non_done = [
            ("canceled", JobResult::Canceled),
            ("timeout", JobResult::Timeout),
            ("failed", JobResult::Failed),
            ("dependency", JobResult::Dependency),
            ("skipped", JobResult::Skipped),
            ("invalid", JobResult::Invalid),
            ("assert", JobResult::Assert),
            ("unsupported", JobResult::Unsupported),
            ("collected", JobResult::Collected),
            ("once", JobResult::Once),
            ("frozen", JobResult::Frozen),
        ];
        for (literal, result) in non_done {
            let (mut c, req, key) = start_correlation();
            c.mark_attempted().unwrap();
            c.receive(&removed(&key, ID, literal)).unwrap();
            c.receive(&returned(&req, ID)).unwrap();
            attempt_unknown(c, Uncertainty::ObservedNonDone { job_id: ID, result });
        }
        let (mut c, _, key) = start_correlation();
        c.mark_attempted().unwrap();
        assert_eq!(
            c.receive(&removed(&key, ID, "future-result")),
            Err(Uncertainty::UnknownResult)
        );
        attempt_unknown(c, Uncertainty::UnknownResult);
        let (mut c, req, _) = start_correlation();
        c.mark_attempted().unwrap();
        let msg = Message::error(&req.header(), "org.freedesktop.DBus.Error.AccessDenied")
            .sender(OWNER)
            .build(&"private diagnostic")
            .unwrap();
        assert_eq!(c.receive(&msg), Err(Uncertainty::MethodError));
        attempt_unknown(c, Uncertainty::MethodError);
    }

    #[test]
    fn deadlines_owner_loss_and_missing_pair_poison_even_after_done() {
        for loss in [
            ExternalLoss::Deadline,
            ExternalLoss::OwnerChanged,
            ExternalLoss::StreamClosed,
            ExternalLoss::QueueLoss,
        ] {
            let (mut c, req, key) = start_correlation();
            c.mark_attempted().unwrap();
            c.receive(&returned(&req, ID)).unwrap();
            c.receive(&removed(&key, ID, "done")).unwrap();
            c.invalidate(loss);
            assert_eq!(
                c.receive(&returned(&req, ID)),
                Err(Uncertainty::External(loss))
            );
            attempt_unknown(c, Uncertainty::External(loss));
        }
        let (mut c, req, _) = start_correlation();
        c.mark_attempted().unwrap();
        c.receive(&returned(&req, ID)).unwrap();
        attempt_unknown(c, Uncertainty::Incomplete);
        let (mut c, _, key) = start_correlation();
        c.mark_attempted().unwrap();
        c.receive(&removed(&key, ID, "done")).unwrap();
        attempt_unknown(c, Uncertainty::Incomplete);
        let (mut c, _, _) = start_correlation();
        c.invalidate(ExternalLoss::OwnerChanged);
        assert_eq!(
            c.mark_attempted(),
            Err(Uncertainty::External(ExternalLoss::OwnerChanged))
        );
        assert_eq!(
            c.finish(),
            CorrelationOutcome::NotAttempted {
                reason: Some(Uncertainty::External(ExternalLoss::OwnerChanged))
            }
        );
    }

    #[test]
    fn malformed_or_oversized_raw_body_and_noncanonical_zero_job_reject() {
        let (mut c, req, _) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::method_return(&req.header())
            .sender(OWNER)
            .build(&format!("{JOB_PREFIX}{ID}"))
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::InvalidReply));
        attempt_unknown(c, Uncertainty::InvalidReply);
        let (mut c, _, key) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::signal(MANAGER_PATH, MANAGER, "JobRemoved")
            .sender(OWNER)
            .build(&(0u32, path(0), key.name(), "done"))
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::InvalidEvent));
        attempt_unknown(c, Uncertainty::InvalidEvent);
        let (mut c, req, _) = start_correlation();
        c.mark_attempted().unwrap();
        let wrong = Message::method_return(&req.header())
            .sender(OWNER)
            .build(&vec![0u8; MAX_BODY + 1])
            .unwrap();
        assert_eq!(c.receive(&wrong), Err(Uncertainty::InvalidReply));
        attempt_unknown(c, Uncertainty::InvalidReply);
    }

    #[test]
    fn restart_needs_new_invocation_stop_needs_actual_exit_and_empty_cgroup() {
        let done = end_done(Operation::TryRestart, shape(UnitPhase::Running), true);
        assert_eq!(
            done.key().name(),
            UnitKey::from_id("org.example.worker").unwrap().name()
        );
        assert_eq!(done.file_state(), FileState::Disabled);
        assert_eq!(
            done.after_shape(Some(shape(UnitPhase::Running))),
            After::Unconfirmed(AfterBlock::InvocationUnchanged)
        );
        let mut new = shape(UnitPhase::Running);
        new.invocation = [0x22; 16];
        // Numeric PID may be reused. Still require the original exact PIDFD
        // exit and actual new payload identity, not PID inequality.
        assert_eq!(
            done.after_shape(Some(new)),
            After::RunningNeedsPayloadProof {
                operation: Operation::TryRestart,
                main_pid: 1234,
                invocation: [0x22; 16],
                previous_main_pid: 1234,
                previous_invocation: [0x11; 16],
            }
        );
        let mut busy = shape(UnitPhase::Running);
        busy.invocation = [0x22; 16];
        busy.job = Job::Pending(9);
        assert_eq!(
            done.after_shape(Some(busy)),
            After::Unconfirmed(AfterBlock::BusyOrFrozen)
        );
        let mut foreign = shape(UnitPhase::Running);
        foreign.invocation = [0x22; 16];
        foreign.file_state = FileState::Enabled;
        assert_eq!(
            done.after_shape(Some(foreign)),
            After::Unconfirmed(AfterBlock::OwnedShapeChanged)
        );
        let mut changed_config = shape(UnitPhase::Running);
        changed_config.invocation = [0x22; 16];
        changed_config.configuration_argv[2] = "different-D".into();
        assert_eq!(
            done.after_shape(Some(changed_config)),
            After::Unconfirmed(AfterBlock::OwnedShapeChanged)
        );
        let mut changed = shape(UnitPhase::Running);
        changed.invocation = [0x22; 16];
        changed.requires.push("foreign.mount".into());
        assert_eq!(
            done.after_shape(Some(changed)),
            After::Unconfirmed(AfterBlock::OwnedShapeChanged)
        );

        let done = end_done(Operation::Stop, shape(UnitPhase::Running), false);
        for phase in [UnitPhase::Inactive, UnitPhase::Failed] {
            let mut after = shape(phase);
            after.invocation = [0x11; 16];
            assert_eq!(
                done.after_shape(Some(after)),
                After::NotRunningNeedsExitAndEmptyCgroup {
                    phase,
                    previous_main_pid: 1234,
                    previous_invocation: [0x11; 16],
                }
            );
        }
        let mut after = shape(UnitPhase::Inactive);
        after.invocation = [0x44; 16];
        assert_eq!(
            done.after_shape(Some(after)),
            After::Unconfirmed(AfterBlock::InvocationChanged)
        );
        assert_eq!(
            done.after_shape(None),
            After::Unconfirmed(AfterBlock::NotLoaded)
        );
        assert_eq!(
            done.after_shape(Some(shape(UnitPhase::Running))),
            After::Unconfirmed(AfterBlock::UnexpectedProcessShape)
        );
    }
}

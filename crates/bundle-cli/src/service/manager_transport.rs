//! Authenticated system manager transport. One actual fixed
//! native AF_UNIX endpoint, one EXTERNAL connection, one unique systemd
//! owner and one raw bounded message stream for an absolute deadline.
//! Passive observations, one sealed exact RefUnit reference and one
//! correlated own lifecycle job. No environment address, autolaunch,
//! reconnect, generic public method call, LoadUnit/UnrefUnit, reload,
//! enablement or filesystem publication.
//!
//! The zbus decoder may allocate a protocol frame (up to its own 128 MiB
//! bound) before this adapter sees it. The smaller reply/queue limits below
//! bound validation and retained queue count, not upstream wire allocation.
use super::{
    activation_plan::{ActivationPlan, ActivationRecord},
    manager::{
        self, FileState, Freezer, Job, LoadedObservation, ServiceOutcome, UnitKey, UnitObservation,
        UnitPhase,
    },
    manager_jobs::{
        self, Before, CorrelationOutcome, Correlator, ExternalLoss, Operation, ReportedDone,
    },
    store::{
        Administrator, AdministratorAnchor, BootCutRequest, BootDisablePlanningWitness,
        DeactivationCutRequest, HostProof,
    },
};
use futures_util::{FutureExt, StreamExt, future::try_join};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    fmt,
    num::{NonZeroU32, NonZeroUsize},
    ops::AsyncFnOnce,
    os::fd::BorrowedFd,
    sync::Arc,
    time::{Duration, Instant},
};
use zbus::{
    Connection, DynamicType, Fd, Message, MessageStream, OwnedObjectPath, OwnedVariant,
    Type as VariantType,
    connection::{AuthMechanism, Builder as ConnectionBuilder},
    message::{Flags, Type},
};

const DBUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const UNIT: &str = "org.freedesktop.systemd1.Unit";
const SERVICE: &str = "org.freedesktop.systemd1.Service";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const OWNER_MATCH: &str = "type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.systemd1'";
const NO_SUCH_UNIT: &str = "org.freedesktop.systemd1.NoSuchUnit";
const FILE_NOT_FOUND: &str = "org.freedesktop.DBus.Error.FileNotFound";
const MAX_BODY: usize = 256 * 1024;
const MAX_MESSAGE: usize = MAX_BODY + 16 * 1024;
const MAX_SIMPLE_BODY: usize = 4096;
const QUEUE: usize = 4;
const MAX_UNIT_PATHS: usize = 64;
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(45);
const DEFINITION_TIMEOUT: Duration = Duration::from_secs(120);
const DEFINITION_HEADROOM: Duration = Duration::from_secs(60);
const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(180);
const LIFECYCLE_HEADROOM: Duration = Duration::from_secs(90);
const JOB_WAIT: Duration = Duration::from_secs(40);

/// Fixed diagnostic classes. Never expose arbitrary bus error messages,
/// raw paths, manager credentials or the contents of a foreign unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TransportError {
    HostUnavailable,
    HostChanged,
    Unsupported,
    Unavailable,
    Deadline,
    Stale,
    InvalidReply,
    UnexpectedState,
    Properties(manager::CheckError),
    JobCorrelation(manager_jobs::Uncertainty),
}
impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::HostUnavailable => {
                "service manager host endpoint unavailable; requires Linux >=6.5 connected peer pidfd and verified native PID1"
            }
            Self::HostChanged => "service manager host proof changed",
            Self::Unsupported => "service manager version or capabilities unsupported",
            Self::Unavailable => "service manager unavailable",
            Self::Deadline => "service manager observation deadline expired",
            Self::Stale => "service manager connection or owner epoch is stale",
            Self::InvalidReply => "service manager reply was not authenticated or well-formed",
            Self::UnexpectedState => "service manager state differs from the supported owned unit",
            Self::Properties(e) => return fmt::Display::fmt(e, f),
            Self::JobCorrelation(_) => "service manager job result is uncertain",
        };
        f.write_str(text)
    }
}
impl std::error::Error for TransportError {}
impl From<manager::CheckError> for TransportError {
    fn from(e: manager::CheckError) -> Self {
        Self::Properties(e)
    }
}
type Checked<T> = Result<T, TransportError>;

// Failure-only diagnostic evidence; these values neither authorize a
// manager action nor turn an acknowledged RefUnit into a verified result.
// No raw manager error names/values, credential data or local paths.
#[derive(Clone, Copy, Serialize)]
pub(super) struct DefinitionReferenceDiagnostic {
    schema: u8,
    phase: &'static str,
    stage_code: u8,
    stage: &'static str,
    wire_attempted: bool,
    wire_send_completed: bool,
    wire_ack: bool,
    error: &'static str,
    property: Option<&'static str>,
}
#[derive(Default)]
struct DefinitionWireTrace {
    attempted: bool,
    send_completed: bool,
    ack: bool,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum DefinitionStage {
    Preflight = 1,
    InitialPending = 2,
    FullPositive = 3,
    TargetUnloaded = 4,
    PreReferenceCutover = 5,
    PreReferenceAuth = 6,
    WireReference = 7,
    PostAckEpoch = 11,
    PairBefore = 12,
    DisabledBefore = 13,
    FragmentBeforeUnit = 14,
    UnitLookup = 15,
    UnitGetAll = 16,
    UnitProperties = 17,
    UnitExpectation = 18,
    FragmentBeforeService = 19,
    ServiceGetAll = 20,
    ServiceProperties = 21,
    FragmentAfterService = 22,
    UnitRecheckLookup = 23,
    UnitRecheckGetAll = 24,
    UnitRecheckProperties = 25,
    UnitRecheckEquality = 26,
    LoadedShape = 27,
    MountDependencies = 28,
    DisabledAfter = 29,
    PairAfter = 30,
    FinalComparison = 31,
    FinalCutover = 32,
    FinalAuth = 33,
}
impl DefinitionStage {
    fn label(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::InitialPending => "initial_pending",
            Self::FullPositive => "full_positive",
            Self::TargetUnloaded => "target_unloaded",
            Self::PreReferenceCutover => "pre_reference_cutover",
            Self::PreReferenceAuth => "pre_reference_auth",
            Self::WireReference => "wire_reference",
            Self::PostAckEpoch => "post_ack_epoch",
            Self::PairBefore => "pair_before",
            Self::DisabledBefore => "disabled_before",
            Self::FragmentBeforeUnit => "fragment_before_unit",
            Self::UnitLookup => "unit_lookup",
            Self::UnitGetAll => "unit_get_all",
            Self::UnitProperties => "unit_properties",
            Self::UnitExpectation => "unit_expectation",
            Self::FragmentBeforeService => "fragment_before_service",
            Self::ServiceGetAll => "service_get_all",
            Self::ServiceProperties => "service_properties",
            Self::FragmentAfterService => "fragment_after_service",
            Self::UnitRecheckLookup => "unit_recheck_lookup",
            Self::UnitRecheckGetAll => "unit_recheck_get_all",
            Self::UnitRecheckProperties => "unit_recheck_properties",
            Self::UnitRecheckEquality => "unit_recheck_equality",
            Self::LoadedShape => "loaded_shape",
            Self::MountDependencies => "mount_dependencies",
            Self::DisabledAfter => "disabled_after",
            Self::PairAfter => "pair_after",
            Self::FinalComparison => "final_comparison",
            Self::FinalCutover => "final_cutover",
            Self::FinalAuth => "final_auth",
        }
    }
}
pub(super) struct DefinitionTrace {
    final_recheck: bool,
    stage: DefinitionStage,
    wire: DefinitionWireTrace,
}
impl DefinitionTrace {
    pub(super) fn new() -> Self {
        Self {
            final_recheck: false,
            stage: DefinitionStage::Preflight,
            wire: DefinitionWireTrace::default(),
        }
    }
    fn advance(&mut self, stage: DefinitionStage) {
        // Diagnostic stages never move backward, including if a check
        // returns early or a timed-out future is canceled.
        self.stage = self.stage.max(stage);
    }
    fn begin_final_recheck(&mut self) {
        self.final_recheck = true;
        self.stage = DefinitionStage::Preflight;
    }
    pub(super) fn failure(&self, error: TransportError) -> DefinitionReferenceDiagnostic {
        use manager::CheckError;
        let (error, property) = match error {
            TransportError::HostUnavailable => ("host_unavailable", None),
            TransportError::HostChanged => ("host_changed", None),
            TransportError::Unsupported => ("unsupported", None),
            TransportError::Unavailable => ("unavailable", None),
            TransportError::Deadline => ("deadline", None),
            TransportError::Stale => ("stale", None),
            TransportError::InvalidReply => ("invalid_reply", None),
            TransportError::UnexpectedState => ("unexpected_state", None),
            TransportError::JobCorrelation(_) => ("job_correlation", None),
            TransportError::Properties(property) => match property {
                CheckError::InvalidIdentity => ("invalid_identity", None),
                CheckError::InvalidReply => ("invalid_properties_reply", None),
                CheckError::Missing(name) => ("missing_property", Some(name)),
                CheckError::WrongType(name) => ("wrong_property_type", Some(name)),
                CheckError::Mismatch(name) => ("property_mismatch", Some(name)),
            },
        };
        // Wire progress records historical facts independently. A reply
        // may arrive while send is still being polled; ACK is never inferred
        // from send completion or from seeing a later manager state.
        let (stage_code, stage) = if self.stage == DefinitionStage::WireReference {
            if self.wire.ack {
                (10, "wire_ack_drain")
            } else if self.wire.send_completed {
                (9, "wire_reply")
            } else if self.wire.attempted {
                (8, "wire_send")
            } else {
                (7, "wire_pre_send")
            }
        } else {
            (self.stage as u8, self.stage.label())
        };
        DefinitionReferenceDiagnostic {
            schema: 1,
            phase: if self.final_recheck {
                "final_recheck"
            } else {
                "reference"
            },
            stage_code: stage_code + if self.final_recheck { 64 } else { 0 },
            stage,
            wire_attempted: self.wire.attempted,
            wire_send_completed: self.wire.send_completed,
            wire_ack: self.wire.ack,
            error,
            property,
        }
    }
}
fn trace_stage(trace: Option<&mut DefinitionTrace>, stage: DefinitionStage) {
    if let Some(trace) = trace {
        trace.advance(stage);
    }
}
#[derive(Clone, Copy)]
enum UnitRead {
    First,
    Recheck,
}
impl UnitRead {
    fn stages(self) -> (DefinitionStage, DefinitionStage, DefinitionStage) {
        use DefinitionStage::*;
        match self {
            Self::First => (UnitLookup, UnitGetAll, UnitProperties),
            Self::Recheck => (UnitRecheckLookup, UnitRecheckGetAll, UnitRecheckProperties),
        }
    }
}

fn unique_name(value: &str) -> bool {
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
fn hex_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn bounded_message(msg: &Message) -> Checked<()> {
    if msg.data().len() > MAX_MESSAGE
        || msg.body().len() > MAX_BODY
        || !msg.data().fds().is_empty()
        || msg.header().unix_fds().unwrap_or(0) != 0
    {
        return Err(TransportError::InvalidReply);
    }
    Ok(())
}
fn body<T>(msg: &Message, max: usize) -> Checked<T>
where
    T: DeserializeOwned + VariantType,
{
    bounded_message(msg)?;
    let body = msg.body();
    if body.len() > max || body.signature() != T::SIGNATURE || body.validate().is_err() {
        return Err(TransportError::InvalidReply);
    }
    body.deserialize().map_err(|_| TransportError::InvalidReply)
}
fn property_value<T>(msg: &Message, max: usize) -> Checked<T>
where
    T: VariantType + TryFrom<OwnedVariant>,
{
    let value: OwnedVariant = body(msg, max)?;
    if value.value_signature() != T::SIGNATURE {
        return Err(TransportError::InvalidReply);
    }
    T::try_from(value).map_err(|_| TransportError::InvalidReply)
}
fn header_sender(msg: &Message, expected: &str) -> bool {
    msg.header()
        .sender()
        .is_some_and(|s| s.as_str() == expected)
}
fn header_destination(msg: &Message, expected: &str) -> bool {
    msg.header()
        .destination()
        .is_some_and(|s| s.as_str() == expected)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyKind {
    Return,
    NoSuchUnit,
    FileNotFound,
}
fn reply_kind(msg: &Message, sender: &str, client: &str, serial: NonZeroU32) -> Checked<ReplyKind> {
    bounded_message(msg)?;
    let header = msg.header();
    if !header_sender(msg, sender)
        || !header_destination(msg, client)
        || header.reply_serial() != Some(serial)
        || header.path().is_some()
        || header.interface().is_some()
        || header.member().is_some()
    {
        return Err(TransportError::InvalidReply);
    }
    match msg.message_type() {
        Type::MethodReturn if header.error_name().is_none() => Ok(ReplyKind::Return),
        Type::Error => {
            // Preserve the raw authenticated sender for *standard* D-Bus
            // errors as well: Connection::call_method may convert them to
            // an FDO error without the original message.
            let error = header.error_name().ok_or(TransportError::InvalidReply)?;
            let _: String = body(msg, MAX_SIMPLE_BODY)?;
            match error.as_str() {
                NO_SUCH_UNIT => Ok(ReplyKind::NoSuchUnit),
                FILE_NOT_FOUND => Ok(ReplyKind::FileNotFound),
                _ => Err(TransportError::Unavailable),
            }
        }
        _ => Err(TransportError::InvalidReply),
    }
}

struct SignalState {
    own_acquired: bool,
    allow_initial: bool,
}
impl Default for SignalState {
    fn default() -> Self {
        Self {
            own_acquired: false,
            allow_initial: true,
        }
    }
}
impl SignalState {
    fn receive(&mut self, msg: &Message, client: &str) -> Checked<()> {
        bounded_message(msg)?;
        let h = msg.header();
        if msg.message_type() != Type::Signal
            || !header_sender(msg, DBUS)
            || !h.path().is_some_and(|p| p.as_str() == BUS_PATH)
            || !h.interface().is_some_and(|p| p.as_str() == DBUS)
            || h.reply_serial().is_some()
            || h.error_name().is_some()
        {
            return Err(TransportError::Stale);
        }
        match h.member().map(|m| m.as_str()) {
            Some("NameAcquired")
                if self.allow_initial && !self.own_acquired && header_destination(msg, client) =>
            {
                if body::<String>(msg, MAX_SIMPLE_BODY)? != client {
                    return Err(TransportError::Stale);
                }
                self.own_acquired = true;
                Ok(())
            }
            Some("NameOwnerChanged") if h.destination().is_none() => {
                let (name, old, new): (String, String, String) = body(msg, MAX_SIMPLE_BODY)?;
                if name != SYSTEMD
                    || old == new
                    || (!old.is_empty() && !unique_name(&old))
                    || (!new.is_empty() && !unique_name(&new))
                {
                    return Err(TransportError::Stale);
                }
                // Any relevant transition, including an away-and-back
                // before first owner capture, permanently invalidates.
                Err(TransportError::Stale)
            }
            _ => Err(TransportError::Stale),
        }
    }
}

/// Only the fixed held-PIDFD lookup can attach a descriptor. Every
/// existing request/reply/signal remains under the zero-FD guard above.
fn pidfd_lookup_request(owner: &str, client: &str, pidfd: BorrowedFd<'_>) -> Checked<Message> {
    if !unique_name(owner) || !unique_name(client) || owner == client {
        return Err(TransportError::InvalidReply);
    }
    let request = Message::method_call(MANAGER_PATH, "GetUnitByPIDFD")
        .destination(owner)
        .sender(client)
        .interface(MANAGER)
        .with_flags(Flags::NO_AUTO_START)
        .build(&Fd::from(pidfd))
        .map_err(|_| TransportError::InvalidReply)?;
    // zbus's typed FD serializer duplicates exactly this borrowed original
    // into the message-owned SCM_RIGHTS list. No caller-supplied body or
    // descriptor array, raw numeric PID, or additional FD is accepted.
    if request.data().len() > MAX_SIMPLE_BODY
        || request.header().unix_fds() != Some(1)
        || request.data().fds().len() != 1
        || request.body().len() != 4
        || request.body().signature() != Fd::SIGNATURE
        || request.body().validate().is_err()
    {
        return Err(TransportError::InvalidReply);
    }
    Ok(request)
}

enum PidfdTarget<'a> {
    InitScope,
    Own {
        key: &'a UnitKey,
        invocation: &'a [u8; 16],
    },
}
fn check_pidfd_reply(reply: &Message, target: PidfdTarget<'_>) -> Checked<()> {
    let (path, name, invocation): (OwnedObjectPath, String, Vec<u8>) =
        body(reply, MAX_SIMPLE_BODY)?;
    let invocation: [u8; 16] = invocation
        .try_into()
        .map_err(|_| TransportError::InvalidReply)?;
    let matches = match target {
        PidfdTarget::InitScope => {
            // PID1 already belongs to this actual host's init.scope.
            // Early manager initialization may report a zero invocation.
            path.as_str() == "/org/freedesktop/systemd1/unit/init_2escope" && name == "init.scope"
        }
        PidfdTarget::Own {
            key,
            invocation: expected,
        } => {
            *expected != [0; 16]
                && path.as_str() == key.object_path()
                && name == key.name()
                && invocation == *expected
        }
    };
    if !matches {
        return Err(TransportError::UnexpectedState);
    }
    Ok(())
}

enum RawReply {
    Return(Message),
    NoSuchUnit,
    FileNotFound,
}
impl RawReply {
    fn required(self) -> Checked<Message> {
        match self {
            Self::Return(msg) => Ok(msg),
            _ => Err(TransportError::UnexpectedState),
        }
    }
}

// Only the authenticated raw adapter produces RawReply. This checks the
// exact fixed dependency object path before its Unit properties are read;
// FileNotFound, a foreign object, or malformed body is never NotLoaded.
fn dependency_loaded(reply: RawReply, dependency: &manager::DependencyKey) -> Checked<bool> {
    if matches!(reply, RawReply::NoSuchUnit) {
        return Ok(false);
    }
    let path: OwnedObjectPath = body(&reply.required()?, MAX_SIMPLE_BODY)?;
    if path.as_str() != dependency.object_path() {
        return Err(TransportError::UnexpectedState);
    }
    Ok(true)
}

// A single target-specific watch is reserved before its AddMatch.
// Nothing accepts a manager signal before the actual correlated send;
// the existing strict SignalState rejects it during every other call.
struct JobWatch {
    owner: String,
    key: UnitKey,
    subscribed: bool,
    reserved: bool,
}
fn job_match(owner: &str, key: &UnitKey) -> Checked<String> {
    if !unique_name(owner) {
        return Err(TransportError::InvalidReply);
    }
    // Both values are fixed typed selectors, never a raw caller string.
    Ok(format!(
        "type='signal',sender='{owner}',path='{MANAGER_PATH}',interface='{MANAGER}',member='JobRemoved',arg2='{}'",
        key.name()
    ))
}
fn job_request(owner: &str, client: &str, key: &UnitKey, operation: Operation) -> Checked<Message> {
    if !unique_name(owner)
        || !unique_name(client)
        || owner == client
        || !matches!(
            operation,
            Operation::Start | Operation::Stop | Operation::TryRestart
        )
    {
        return Err(TransportError::UnexpectedState);
    }
    let request = Message::method_call(MANAGER_PATH, operation.method())
        .destination(owner)
        .sender(client)
        .interface(MANAGER)
        .with_flags(Flags::NO_AUTO_START)
        .build(&(key.name(), operation.mode()))
        .map_err(|_| TransportError::InvalidReply)?;
    bounded_message(&request)?;
    Ok(request)
}
fn job_receive_deadline(
    absolute: Instant,
    reply_deadline: Instant,
    attempt_at: Option<Instant>,
    replied: bool,
) -> Checked<Instant> {
    if replied {
        let at = attempt_at.ok_or(TransportError::Stale)?;
        Ok(absolute.min(at + JOB_WAIT))
    } else {
        Ok(absolute.min(reply_deadline))
    }
}
fn external_job_loss(error: TransportError) -> ExternalLoss {
    match error {
        TransportError::Deadline => ExternalLoss::Deadline,
        _ => ExternalLoss::StreamClosed,
    }
}

// Retain the raw stream from initial handshake. This avoids both a local
// subscription-insertion gap after AddMatch and zbus's FDO error conversion.
// One outstanding call only, every preceding signal consumed before reply.
struct RawBus {
    conn: Connection,
    stream: MessageStream,
    client: String,
    signals: SignalState,
    deadline: Instant,
    job_watch: Option<JobWatch>,
}
impl RawBus {
    async fn open(stream: std::os::unix::net::UnixStream, deadline: Instant) -> Checked<Self> {
        let stream = ConnectionBuilder::unix_stream(stream)
            .auth_mechanism(AuthMechanism::External)
            .method_timeout(CALL_TIMEOUT)
            .max_queued(NonZeroUsize::new(QUEUE).unwrap())
            .build_message_stream()
            .await
            .map_err(|_| TransportError::Unavailable)?;
        let conn = Connection::from(&stream);
        let client = conn
            .unique_name()
            .ok_or(TransportError::InvalidReply)?
            .as_str()
            .to_owned();
        if !unique_name(&client) || !hex_id(conn.server_guid().as_str()) {
            return Err(TransportError::InvalidReply);
        }
        Ok(Self {
            conn,
            stream,
            client,
            signals: SignalState::default(),
            deadline,
            job_watch: None,
        })
    }
    async fn receive(
        stream: &mut MessageStream,
        signals: &mut SignalState,
        client: &str,
        sender: &str,
        serial: NonZeroU32,
    ) -> Checked<RawReply> {
        loop {
            let msg = stream
                .next()
                .await
                .ok_or(TransportError::Stale)?
                .map_err(|_| TransportError::Stale)?;
            if msg.message_type() == Type::Signal {
                signals.receive(&msg, client)?;
                continue;
            }
            return match reply_kind(&msg, sender, client, serial)? {
                ReplyKind::Return => Ok(RawReply::Return(msg)),
                ReplyKind::NoSuchUnit => Ok(RawReply::NoSuchUnit),
                ReplyKind::FileNotFound => Ok(RawReply::FileNotFound),
            };
        }
    }
    fn drain(&mut self) -> Checked<()> {
        // Do not leave an already queued epoch transition behind a positive
        // observation. Later traffic cannot be made atomic with a prior
        // reply; this is point-in-time evidence, not a future lease.
        for _ in 0..=QUEUE {
            match self.stream.next().now_or_never() {
                None => return Ok(()),
                Some(Some(Ok(msg))) if msg.message_type() == Type::Signal => {
                    self.signals.receive(&msg, &self.client)?
                }
                _ => return Err(TransportError::Stale),
            }
        }
        Err(TransportError::Stale)
    }

    // Private raw helper: only the fixed typed passive calls below use it.
    // No arbitrary method name, destination or body reaches the public
    // service manager interface. No autostart/interactive authorization.
    async fn call<B: Serialize + DynamicType>(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        method: &str,
        args: &B,
    ) -> Checked<RawReply> {
        self.call_inner(destination, path, interface, method, args, None)
            .await
    }
    // Existing passive calls carry no wire trace. The sole private
    // RefUnit call supplies its trace, updated only at actual send/reply.
    async fn call_inner<B: Serialize + DynamicType>(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        method: &str,
        args: &B,
        wire: Option<&mut DefinitionWireTrace>,
    ) -> Checked<RawReply> {
        self.drain()?;
        let now = Instant::now();
        if now >= self.deadline {
            return Err(TransportError::Deadline);
        }
        let call_deadline = self.deadline.min(now + CALL_TIMEOUT);
        let req = Message::method_call(path, method)
            .destination(destination)
            .sender(self.client.as_str())
            .interface(interface)
            .with_flags(Flags::NO_AUTO_START)
            .build(args)
            .map_err(|_| TransportError::InvalidReply)?;
        bounded_message(&req)?;
        let serial = req.primary_header().serial_num();
        let (conn, stream, signals, client) = (
            &self.conn,
            &mut self.stream,
            &mut self.signals,
            &self.client,
        );
        // Poll the raw stream while sending as well as awaiting the reply.
        // Cancellation/timeout poisons the connection at transaction level;
        // never resume an interrupted partial write or retry a method.
        let (attempted, sent, ack) = match wire {
            Some(wire) => (
                Some(&mut wire.attempted),
                Some(&mut wire.send_completed),
                Some(&mut wire.ack),
            ),
            None => (None, None, None),
        };
        let send = async {
            if Instant::now() >= call_deadline {
                return Err(TransportError::Deadline);
            }
            if let Some(attempted) = attempted {
                *attempted = true;
            }
            conn.send(&req).await.map_err(|_| TransportError::Stale)?;
            if let Some(sent) = sent {
                *sent = true;
            }
            Ok::<(), TransportError>(())
        };
        let wait = async {
            let reply = Self::receive(stream, signals, client, destination, serial).await?;
            if let Some(ack) = ack {
                // The authenticated exact empty MethodReturn is historical
                // ACK evidence, even if the subsequent drain fails. No
                // change to the required drain, epoch or local proofs.
                reference_ack(&reply, ack)?;
            }
            Ok::<_, TransportError>(reply)
        };
        let (_, reply) = tokio::time::timeout_at(call_deadline.into(), try_join(send, wait))
            .await
            .map_err(|_| TransportError::Deadline)??;
        // This one fixed startup call closes the NameAcquired exception
        // immediately after authenticating its empty acknowledgement,
        // before any post-ack message can be drained under that exception.
        if !(destination == DBUS && path == BUS_PATH && interface == DBUS && method == "AddMatch") {
            self.drain()?;
        }
        Ok(reply)
    }
    // No generic manager mutation entry point. The sealed definition
    // transaction is the only caller; RefUnit is exactly one fixed s call.
    async fn reference_definition(
        &mut self,
        owner: &str,
        key: &UnitKey,
        wire: &mut DefinitionWireTrace,
    ) -> Checked<()> {
        self.call_inner(
            owner,
            MANAGER_PATH,
            MANAGER,
            "RefUnit",
            &key.name(),
            Some(wire),
        )
        .await?;
        Ok(())
    }
    async fn lookup_pidfd(
        &mut self,
        owner: &str,
        pidfd: BorrowedFd<'_>,
        target: PidfdTarget<'_>,
    ) -> Checked<()> {
        self.drain()?;
        let now = Instant::now();
        if now >= self.deadline {
            return Err(TransportError::Deadline);
        }
        let call_deadline = self.deadline.min(now + CALL_TIMEOUT);
        let request = pidfd_lookup_request(owner, &self.client, pidfd)?;
        let serial = request.primary_header().serial_num();
        let (conn, stream, signals, client) = (
            &self.conn,
            &mut self.stream,
            &mut self.signals,
            &self.client,
        );
        let send = async {
            if Instant::now() >= call_deadline {
                return Err(TransportError::Deadline);
            }
            // zbus negotiates UNIX_FD on this original connection and
            // rejects send if unavailable; never fall back to numeric PID.
            conn.send(&request).await.map_err(|_| TransportError::Stale)
        };
        let wait = Self::receive(stream, signals, client, owner, serial);
        let (_, reply) = tokio::time::timeout_at(call_deadline.into(), try_join(send, wait))
            .await
            .map_err(|_| TransportError::Deadline)??;
        check_pidfd_reply(&reply.required()?, target)?;
        self.drain()
    }
    async fn install_job_watch(&mut self, owner: &str, key: &UnitKey) -> Checked<()> {
        if self.job_watch.is_some() {
            return Err(TransportError::Stale);
        }
        let rule = job_match(owner, key)?;
        self.job_watch = Some(JobWatch {
            owner: owner.to_owned(),
            key: key.clone(),
            subscribed: false,
            reserved: false,
        });
        let ack = self
            .call(DBUS, BUS_PATH, DBUS, "AddMatch", &rule)
            .await?
            .required()?;
        body::<()>(&ack, 0)?;
        // The initial owner watch already closed its only NameAcquired
        // exception. Target events before the actual attempt are stale.
        self.drain()?;
        let ack = self
            .call(owner, MANAGER_PATH, MANAGER, "Subscribe", &())
            .await?
            .required()?;
        body::<()>(&ack, 0)?;
        self.drain()?;
        self.job_watch
            .as_mut()
            .ok_or(TransportError::Stale)?
            .subscribed = true;
        Ok(())
    }
    /// The only lifecycle job send. A private sealed fenced transaction
    /// selects this exact Before/target/operation; no generic job method.
    async fn run_job(
        &mut self,
        owner: &str,
        before: Before,
        attempted: &mut bool,
    ) -> Checked<ReportedDone> {
        self.drain()?;
        let watch = self.job_watch.as_mut().ok_or(TransportError::Stale)?;
        if !watch.subscribed || watch.reserved || watch.owner != owner || &watch.key != before.key()
        {
            return Err(TransportError::Stale);
        }
        watch.reserved = true;
        let request = job_request(owner, &self.client, before.key(), before.operation())?;
        let tracker = RefCell::new(
            Correlator::arm(before, owner, &self.client, &request)
                .map_err(TransportError::JobCorrelation)?,
        );
        let now = Instant::now();
        if now >= self.deadline {
            return Err(TransportError::Deadline);
        }
        let absolute = self.deadline;
        let reply_deadline = absolute.min(now + CALL_TIMEOUT);
        let attempt_at: Cell<Option<Instant>> = Cell::new(None);
        let (conn, stream, signals, client) = (
            &self.conn,
            &mut self.stream,
            &mut self.signals,
            &self.client,
        );
        // This runtime is single-threaded. Tracker borrows are short and
        // never span an await; reply/event can arrive in either order.
        // Read while sending to avoid blocking the only bounded stream.
        let send = async {
            let now = Instant::now();
            if now >= reply_deadline {
                return Err(TransportError::Deadline);
            }
            tracker
                .borrow_mut()
                .mark_attempted()
                .map_err(TransportError::JobCorrelation)?;
            *attempted = true;
            attempt_at.set(Some(now));
            tokio::time::timeout_at(reply_deadline.into(), conn.send(&request))
                .await
                .map_err(|_| TransportError::Deadline)?
                .map_err(|_| TransportError::Stale)
        };
        let wait = async {
            let mut replied = false;
            loop {
                if tracker.borrow().has_pair_or_fault() {
                    return Ok(());
                }
                let deadline =
                    job_receive_deadline(absolute, reply_deadline, attempt_at.get(), replied)?;
                if Instant::now() >= deadline {
                    return Err(TransportError::Deadline);
                }
                let msg = tokio::time::timeout_at(deadline.into(), stream.next())
                    .await
                    .map_err(|_| TransportError::Deadline)?
                    .ok_or(TransportError::Stale)?
                    .map_err(|_| TransportError::Stale)?;
                if msg.message_type() == Type::Signal && header_sender(&msg, DBUS) {
                    if let Err(error) = signals.receive(&msg, client) {
                        tracker.borrow_mut().invalidate(ExternalLoss::OwnerChanged);
                        return Err(error);
                    }
                    continue;
                }
                tracker
                    .borrow_mut()
                    .receive(&msg)
                    .map_err(TransportError::JobCorrelation)?;
                if msg.message_type() != Type::Signal {
                    replied = true;
                }
            }
        };
        let mut result = try_join(send, wait).await.map(|_| ());
        // Retain the watch for the whole same-session final reconciliation.
        // Every later target event/reply (including duplicate JobRemoved)
        // poisons the ordinary strict raw stream rather than being ignored.
        if result.is_ok() {
            result = self.drain();
            if result.is_err() {
                tracker.borrow_mut().invalidate(ExternalLoss::QueueLoss);
            }
        }
        if let Err(error) = result {
            // A typed pure correlation fault is already sticky. Transport
            // loss never becomes a successful pair, even after JobDone.
            if !matches!(error, TransportError::JobCorrelation(_)) {
                tracker.borrow_mut().invalidate(external_job_loss(error));
            }
        }
        match tracker.into_inner().finish() {
            CorrelationOutcome::JobDoneReported(done) if result.is_ok() && *attempted => Ok(done),
            CorrelationOutcome::AttemptUnknown { reason } => {
                Err(TransportError::JobCorrelation(reason))
            }
            CorrelationOutcome::NotAttempted {
                reason: Some(reason),
            } => Err(TransportError::JobCorrelation(reason)),
            _ => Err(result.err().unwrap_or(TransportError::Stale)),
        }
    }
    async fn install_owner_watch(&mut self) -> Checked<()> {
        let msg = self
            .call(DBUS, BUS_PATH, DBUS, "AddMatch", &OWNER_MATCH)
            .await?
            .required()?;
        body::<()>(&msg, 0)?;
        // The authenticated AddMatch acknowledgement is the end of the
        // startup exception, even if NameAcquired was never delivered.
        self.signals.allow_initial = false;
        self.drain()
    }
    async fn bus_id(&mut self) -> Checked<String> {
        let msg = self
            .call(DBUS, BUS_PATH, DBUS, "GetId", &())
            .await?
            .required()?;
        let id: String = body(&msg, 128)?;
        if !hex_id(&id) {
            return Err(TransportError::InvalidReply);
        }
        Ok(id)
    }
    async fn owner(&mut self) -> Checked<String> {
        let msg = self
            .call(DBUS, BUS_PATH, DBUS, "GetNameOwner", &SYSTEMD)
            .await?
            .required()?;
        let owner: String = body(&msg, 512)?;
        if !unique_name(&owner) {
            return Err(TransportError::InvalidReply);
        }
        Ok(owner)
    }
    async fn connection_identity(
        &mut self,
        owner: &str,
        expected_uid: u32,
        expected_pid: u32,
    ) -> Checked<()> {
        let msg = self
            .call(DBUS, BUS_PATH, DBUS, "GetConnectionUnixUser", &owner)
            .await?
            .required()?;
        if body::<u32>(&msg, 4)? != expected_uid {
            return Err(TransportError::Stale);
        }
        let msg = self
            .call(DBUS, BUS_PATH, DBUS, "GetConnectionUnixProcessID", &owner)
            .await?
            .required()?;
        if body::<u32>(&msg, 4)? != expected_pid {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
    async fn manager_property<T>(
        &mut self,
        owner: &str,
        property: &'static str,
        max: usize,
    ) -> Checked<T>
    where
        T: VariantType + TryFrom<OwnedVariant>,
    {
        let msg = self
            .call(owner, MANAGER_PATH, PROPERTIES, "Get", &(MANAGER, property))
            .await?
            .required()?;
        property_value(&msg, max)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum UnitLookup {
    NotLoaded,
    Loaded,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// The authenticated manager's reported unit-file state only. Even its
/// exact FileNotFound error does not prove protected native disk absence.
pub(super) enum UnitFileObservation {
    ReportedAbsent,
    Disabled,
    Enabled,
    OtherKnown,
}
/// Only the two definition-negative transitions; not a generic expected
/// manager state or a positive authority supplied by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DefinitionExpected {
    Absent,
    OwnedUnloaded,
}
impl DefinitionExpected {
    fn file_state(self) -> UnitFileObservation {
        match self {
            Self::Absent => UnitFileObservation::ReportedAbsent,
            Self::OwnedUnloaded => UnitFileObservation::Disabled,
        }
    }
}
fn file_state(value: String) -> Checked<UnitFileObservation> {
    match value.as_str() {
        "disabled" => Ok(UnitFileObservation::Disabled),
        "enabled" => Ok(UnitFileObservation::Enabled),
        "enabled-runtime" | "linked" | "linked-runtime" | "alias" | "masked" | "masked-runtime"
        | "static" | "indirect" | "generated" | "transient" | "bad" => {
            Ok(UnitFileObservation::OtherKnown)
        }
        _ => Err(TransportError::UnexpectedState),
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Manager-reported link inventory, not actual held filesystem links.
#[allow(
    dead_code,
    reason = "Retained for the unfinished corporate service lifecycle"
)]
pub(super) struct UnitFileLinks {
    persistent: bool,
    runtime: bool,
}
#[allow(
    dead_code,
    reason = "Retained for the unfinished corporate service lifecycle"
)]
impl UnitFileLinks {
    pub(super) fn persistent(&self) -> bool {
        self.persistent
    }
    pub(super) fn runtime(&self) -> bool {
        self.runtime
    }
}
fn links(key: &UnitKey, runtime: bool, paths: Vec<String>) -> Checked<bool> {
    if paths.is_empty() {
        return Ok(false);
    }
    let base = if runtime {
        "/run/systemd/system"
    } else {
        "/etc/systemd/system"
    };
    let expected = format!("{base}/multi-user.target.wants/{}", key.name());
    if paths == [expected] {
        Ok(true)
    } else {
        Err(TransportError::UnexpectedState)
    }
}

/// Ordered search path strings reported by this retained manager. They are
/// not native route evidence, and confer no file lookup/absence authority.
pub(super) struct UnitPaths(Vec<String>);
impl UnitPaths {
    pub(super) fn paths(&self) -> &[String] {
        &self.0
    }
}
fn unit_paths(paths: Vec<String>) -> Checked<UnitPaths> {
    let mut keys = std::collections::HashSet::new();
    if paths.is_empty()
        || paths.len() > MAX_UNIT_PATHS
        || paths.iter().any(|path| {
            path.len() > 4096
                || path.chars().any(char::is_control)
                || !path.strip_prefix('/').is_some_and(|tail| {
                    !tail.is_empty()
                        && tail
                            .split('/')
                            .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
                })
                || !keys.insert(path)
        })
    {
        return Err(TransportError::UnexpectedState);
    }
    // Preserve exact order, including distinct lexical aliases. The
    // protected native route walker may later resolve/deduplicate them.
    Ok(UnitPaths(paths))
}

fn reference_ack(reply: &RawReply, observed: &mut bool) -> Checked<()> {
    match reply {
        RawReply::Return(msg) => body::<()>(msg, 0)?,
        _ => return Err(TransportError::UnexpectedState),
    }
    *observed = true;
    Ok(())
}

/// Opaque stable cross-process review epoch. Neither bytes alone nor this
/// value grants authority, and an actual operation still needs the same
/// live retained connection and original administrator evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ManagerEpoch {
    sha256: [u8; 32],
    boot_sha256: [u8; 32],
}
impl ManagerEpoch {
    pub(super) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub(super) fn boot_sha256(&self) -> &[u8; 32] {
        &self.boot_sha256
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep each identity, witness and operation input explicit"
)]
fn stable_manager_epoch(
    host: &[u8; 32],
    boot: &[u8; 32],
    server_guid: &str,
    bus_id: &str,
    owner: &str,
    version: &str,
    features: &str,
    major: u32,
) -> ManagerEpoch {
    let mut h = Sha256::new();
    h.update(b"Bundle.ServiceManagerEpoch.v1\0");
    let major = major.to_be_bytes();
    // All fields ordered, u64 big-endian length then exact bytes. The
    // two independent bus IDs are not collapsed into one identifier.
    for field in [
        host.as_slice(),
        boot.as_slice(),
        server_guid.as_bytes(),
        bus_id.as_bytes(),
        owner.as_bytes(),
        version.as_bytes(),
        features.as_bytes(),
        major.as_slice(),
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field);
    }
    ManagerEpoch {
        sha256: h.finalize().into(),
        boot_sha256: *boot,
    }
}

/// The actual shutdown target observation; truly NotLoaded and a loaded
/// exact inactive/dead/idle target are intentionally distinct stable facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(super) enum BootShutdownState {
    NotLoaded,
    InactiveIdle,
}
#[allow(dead_code)]
impl BootShutdownState {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::NotLoaded => "not_loaded",
            Self::InactiveIdle => "inactive_idle",
        }
    }
}

/// A passive manager-only observation, never an enable or native-file
/// permission. The actual constructor is private to the retained Session.
/// The later composite must independently bind the original native link
/// absence/definition/cgroup/current admission and administrator approval.
#[allow(dead_code)]
pub(super) struct BootManagerObservation {
    key: UnitKey,
    epoch: ManagerEpoch,
    client: String,
    paths: UnitPaths,
    aliases: Vec<String>,
    shutdown: BootShutdownState,
    authority_sha256: [u8; 32],
}
#[allow(dead_code)]
impl BootManagerObservation {
    fn observed(
        key: &UnitKey,
        epoch: ManagerEpoch,
        client: &str,
        paths: UnitPaths,
        aliases: Vec<String>,
        shutdown: BootShutdownState,
    ) -> Self {
        // Versioned fixed ordered framing of actual stable observations.
        // Neither caller/client IDs, time, FD numbers, nor raw replies
        // enter a cross-process approval witness.
        let mut h = Sha256::new();
        h.update(b"Bundle.ServiceBootManagerObservation.v1\0");
        let mut field = |value: &[u8]| {
            h.update((value.len() as u64).to_be_bytes());
            h.update(value);
        };
        field(key.token().as_bytes());
        field(key.name().as_bytes());
        field(epoch.sha256());
        field(epoch.boot_sha256());
        field(&(paths.paths().len() as u64).to_be_bytes());
        for path in paths.paths() {
            field(path.as_bytes());
        }
        field(&(aliases.len() as u64).to_be_bytes());
        for alias in &aliases {
            field(alias.as_bytes());
        }
        field(shutdown.label().as_bytes());
        field(b"not_loaded");
        field(b"disabled");
        field(b"persistent_links_empty");
        field(b"runtime_links_empty");
        Self {
            key: key.clone(),
            epoch,
            client: client.to_owned(),
            paths,
            aliases,
            shutdown,
            authority_sha256: h.finalize().into(),
        }
    }
    fn same(&self, other: &Self) -> bool {
        self.key == other.key
            && self.epoch == other.epoch
            && self.client == other.client
            && self.paths.paths() == other.paths.paths()
            && self.aliases == other.aliases
            && self.shutdown == other.shutdown
            && self.authority_sha256 == other.authority_sha256
    }
    pub(super) fn key(&self) -> &UnitKey {
        &self.key
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.epoch
    }
    pub(super) fn paths(&self) -> &UnitPaths {
        &self.paths
    }
    pub(super) fn aliases(&self) -> &[String] {
        &self.aliases
    }
    pub(super) fn shutdown(&self) -> BootShutdownState {
        self.shutdown
    }
    /// Stable manager observation component only (NOT current native or
    /// manager write authority). Caller also needs actual local evidence.
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
}

/// Fixed boot configuration operations, not manager job requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BootOperation {
    Enable,
    Disable,
}
impl BootOperation {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Enable => "enable_boot",
            Self::Disable => "disable_boot",
        }
    }
    fn cuts(self) -> &'static [BootCutKind] {
        use BootCutKind::*;
        match self {
            Self::Enable => &[
                FenceStageCreate,
                FencePublish,
                RecordStageCreate,
                RecordExchange,
                RecordRetire,
                LinkCreate,
                FenceClear,
            ],
            Self::Disable => &[
                FenceStageCreate,
                FencePublish,
                LinkRemove,
                RecordStageCreate,
                RecordExchange,
                RecordRetire,
                FenceClear,
            ],
        }
    }
    fn disk_enabled(self, cut: BootCutKind) -> Checked<bool> {
        if !self.cuts().contains(&cut) {
            return Err(TransportError::UnexpectedState);
        }
        Ok(match self {
            Self::Enable => cut == BootCutKind::FenceClear,
            Self::Disable => matches!(
                cut,
                BootCutKind::FenceStageCreate | BootCutKind::FencePublish | BootCutKind::LinkRemove
            ),
        })
    }
}

/// Only the separate actual irreversible namespace cuts. The exact
/// original retained session accepts each once, in operation-specific
/// order, and never authorizes a manager mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BootCutKind {
    FenceStageCreate,
    FencePublish,
    RecordStageCreate,
    RecordExchange,
    RecordRetire,
    LinkCreate,
    LinkRemove,
    FenceClear,
}

struct BootDiskSample {
    paths: UnitPaths,
    lookup: UnitLookup,
    aliases: Vec<String>,
    shutdown: BootShutdownState,
}
impl BootDiskSample {
    fn same_targets(&self, other: &Self) -> bool {
        self.paths.paths() == other.paths.paths()
            && self.aliases == other.aliases
            && self.shutdown == other.shutdown
    }
}

/// Initial actual historical disable observation on the original
/// authenticated apply session. A genuinely unloaded unit is distinct
/// from the exact previously captured quiet loaded enabled view.
pub(super) struct BootDisableObservation {
    key: UnitKey,
    epoch: ManagerEpoch,
    client: String,
    disk: BootDiskSample,
    loaded: Option<LoadedObservation>,
    authority_sha256: [u8; 32],
}
impl BootDisableObservation {
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
    fn from_verified(
        key: &UnitKey,
        epoch: ManagerEpoch,
        client: &str,
        disk: BootDiskSample,
        loaded: Option<LoadedObservation>,
    ) -> Self {
        let mut h = Sha256::new();
        h.update(b"Bundle.ServiceDisableBootManagerObservation.v1\0");
        let mut field = |value: &[u8]| {
            h.update((value.len() as u64).to_be_bytes());
            h.update(value);
        };
        field(key.token().as_bytes());
        field(key.name().as_bytes());
        field(epoch.sha256());
        field(epoch.boot_sha256());
        field(&(disk.paths.paths().len() as u64).to_be_bytes());
        for path in disk.paths.paths() {
            field(path.as_bytes());
        }
        field(&(disk.aliases.len() as u64).to_be_bytes());
        for alias in &disk.aliases {
            field(alias.as_bytes());
        }
        field(disk.shutdown.label().as_bytes());
        field(b"enabled_exact_single_persistent_link");
        match &loaded {
            None => field(b"not_loaded"),
            Some(view) => {
                field(b"exact_quiet_loaded_enabled");
                field(view.unit().invocation_id());
                field(match view.unit().phase() {
                    UnitPhase::Inactive => b"inactive",
                    UnitPhase::Failed => b"failed",
                    _ => b"unexpected", // earlier exact quiet check excludes this
                });
                field(match view.outcome() {
                    ServiceOutcome::Success => b"success",
                    ServiceOutcome::KnownFailure => b"known_failure",
                });
                field(&(view.configuration_argv().len() as u64).to_be_bytes());
                for arg in view.configuration_argv() {
                    field(arg.as_bytes());
                }
                for deps in [
                    view.unit().dependencies().requires(),
                    view.unit().dependencies().wants(),
                ] {
                    field(&(deps.len() as u64).to_be_bytes());
                    for name in deps {
                        field(name.as_bytes());
                    }
                }
            }
        }
        Self {
            key: key.clone(),
            epoch,
            client: client.to_owned(),
            disk,
            loaded,
            authority_sha256: h.finalize().into(),
        }
    }
}

/// Both actual baseline types have private constructors on this retained
/// transport. The positive stable H intentionally excludes the client.
#[derive(Clone, Copy)]
pub(super) enum BootBaseline<'a> {
    Enable(&'a BootManagerObservation),
    Disable(&'a BootDisableObservation),
}
impl<'a> BootBaseline<'a> {
    fn operation(self) -> BootOperation {
        match self {
            Self::Enable(_) => BootOperation::Enable,
            Self::Disable(_) => BootOperation::Disable,
        }
    }
    fn key(self) -> &'a UnitKey {
        match self {
            Self::Enable(value) => &value.key,
            Self::Disable(value) => &value.key,
        }
    }
    fn epoch(self) -> &'a ManagerEpoch {
        match self {
            Self::Enable(value) => &value.epoch,
            Self::Disable(value) => &value.epoch,
        }
    }
    fn client(self) -> &'a str {
        match self {
            Self::Enable(value) => &value.client,
            Self::Disable(value) => &value.client,
        }
    }
    fn paths(self) -> &'a UnitPaths {
        match self {
            Self::Enable(value) => &value.paths,
            Self::Disable(value) => &value.disk.paths,
        }
    }
    fn aliases(self) -> &'a [String] {
        match self {
            Self::Enable(value) => &value.aliases,
            Self::Disable(value) => &value.disk.aliases,
        }
    }
    fn shutdown(self) -> BootShutdownState {
        match self {
            Self::Enable(value) => value.shutdown,
            Self::Disable(value) => value.disk.shutdown,
        }
    }
    fn loaded(self) -> Option<&'a LoadedObservation> {
        match self {
            Self::Enable(_) => None,
            Self::Disable(value) => value.loaded.as_ref(),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct BootCutIdentity {
    key: UnitKey,
    operation: BootOperation,
    operation_sha256: String,
    pending_sha256: [u8; 32],
    epoch: ManagerEpoch,
    client: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct BootCutTag {
    identity: BootCutIdentity,
    kind: BootCutKind,
    index: usize,
    slot_sha256: [u8; 32],
}
struct BootCutReservation {
    identity: BootCutIdentity,
    next: usize,
    latest: Option<BootCutTag>,
    unloaded_seen: bool,
}
/// Actual single-use latest observation of a fixed native cut, never a
/// reusable stable plan hash or permission from a different session.
pub(super) struct BootCutObserved {
    tag: BootCutTag,
    paths: UnitPaths,
    loaded_cache: &'static str,
}
impl BootCutObserved {
    pub(super) fn paths(&self) -> &UnitPaths {
        &self.paths
    }
    pub(super) fn key(&self) -> &UnitKey {
        &self.tag.identity.key
    }
    pub(super) fn operation(&self) -> BootOperation {
        self.tag.identity.operation
    }
    pub(super) fn operation_sha256(&self) -> &str {
        &self.tag.identity.operation_sha256
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.tag.identity.pending_sha256
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.tag.identity.epoch
    }
    pub(super) fn kind(&self) -> BootCutKind {
        self.tag.kind
    }
    pub(super) fn slot_sha256(&self) -> &[u8; 32] {
        &self.tag.slot_sha256
    }
    pub(super) fn loaded_cache(&self) -> &'static str {
        self.loaded_cache
    }
}

/// Actual read-only disabled/unloaded historical definition observation.
/// Its stable digest forms only part of the proposed removal plan; the
/// private original client and epoch are necessary for apply's cuts.
pub(super) struct DeactivationBaseline {
    key: UnitKey,
    epoch: ManagerEpoch,
    client: String,
    paths: UnitPaths,
    authority_sha256: [u8; 32],
}
impl DeactivationBaseline {
    fn observed(key: &UnitKey, epoch: ManagerEpoch, client: &str, paths: UnitPaths) -> Self {
        let mut h = Sha256::new();
        h.update(b"Bundle.ServiceDeactivationManagerObservation.v1\0");
        let mut field = |value: &[u8]| {
            h.update((value.len() as u64).to_be_bytes());
            h.update(value);
        };
        field(key.token().as_bytes());
        field(key.name().as_bytes());
        field(epoch.sha256());
        field(epoch.boot_sha256());
        field(&(paths.paths().len() as u64).to_be_bytes());
        for path in paths.paths() {
            field(path.as_bytes());
        }
        field(b"not_loaded");
        field(b"disabled");
        field(b"persistent_links_empty");
        field(b"runtime_links_empty");
        Self {
            key: key.clone(),
            epoch,
            client: client.to_owned(),
            paths,
            authority_sha256: h.finalize().into(),
        }
    }
    pub(super) fn key(&self) -> &UnitKey {
        &self.key
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.epoch
    }
    pub(super) fn paths(&self) -> &UnitPaths {
        &self.paths
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
}

/// Deactivation only removes the exact owned definition, not a job or a
/// boot setting. Keep the successful boot-specific reservation unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DeactivationCutKind {
    FenceStageCreate,
    FencePublish,
    UnitUnlink,
    RecordUnlink,
    FenceClear,
}
const DEACTIVATION_CUTS: &[DeactivationCutKind] = &[
    DeactivationCutKind::FenceStageCreate,
    DeactivationCutKind::FencePublish,
    DeactivationCutKind::UnitUnlink,
    DeactivationCutKind::RecordUnlink,
    DeactivationCutKind::FenceClear,
];
impl DeactivationCutKind {
    fn expected(self) -> DefinitionExpected {
        match self {
            Self::FenceStageCreate | Self::FencePublish | Self::UnitUnlink => {
                DefinitionExpected::OwnedUnloaded
            }
            Self::RecordUnlink | Self::FenceClear => DefinitionExpected::Absent,
        }
    }
    fn marker_cut(self) -> bool {
        matches!(self, Self::FenceStageCreate | Self::FencePublish)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct DeactivationCutIdentity {
    key: UnitKey,
    operation_sha256: String,
    pending_sha256: [u8; 32],
    epoch: ManagerEpoch,
    client: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct DeactivationCutTag {
    identity: DeactivationCutIdentity,
    kind: DeactivationCutKind,
    index: usize,
    slot_sha256: [u8; 32],
}
struct DeactivationCutReservation {
    identity: DeactivationCutIdentity,
    next: usize,
    latest: Option<DeactivationCutTag>,
}
pub(super) struct DeactivationCutObserved {
    tag: DeactivationCutTag,
    paths: UnitPaths,
}
impl DeactivationCutObserved {
    pub(super) fn paths(&self) -> &UnitPaths {
        &self.paths
    }
    pub(super) fn key(&self) -> &UnitKey {
        &self.tag.identity.key
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.tag.identity.epoch
    }
    pub(super) fn operation_sha256(&self) -> &str {
        &self.tag.identity.operation_sha256
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.tag.identity.pending_sha256
    }
    pub(super) fn kind(&self) -> DeactivationCutKind {
        self.tag.kind
    }
    pub(super) fn slot_sha256(&self) -> &[u8; 32] {
        &self.tag.slot_sha256
    }
}

struct HostCustody(Option<Arc<HostProof>>);
impl HostCustody {
    fn proof(&self) -> Checked<&Arc<HostProof>> {
        self.0.as_ref().ok_or(TransportError::Stale)
    }
    fn close(&mut self) {
        if let Some(host) = self.0.take() {
            // The worker may hold another Arc after deadline. Shutdown the
            // same connected socket now, not when its metadata work exits.
            host.shutdown();
        }
    }
}
impl Drop for HostCustody {
    fn drop(&mut self) {
        self.close();
    }
}
struct Epoch {
    host: HostCustody,
    owner: String,
    bus_id: String,
    server_guid: String,
    version: String,
    features: String,
    major: u32,
    stable: ManagerEpoch,
}
async fn host_current(host: &Arc<HostProof>) -> Checked<()> {
    host.caller_current()
        .map_err(|_| TransportError::HostChanged)?;
    let held = Arc::clone(host);
    tokio::task::spawn_blocking(move || held.current().map_err(|_| TransportError::HostChanged))
        .await
        .map_err(|_| TransportError::HostChanged)??;
    host.caller_current()
        .map_err(|_| TransportError::HostChanged)
}
async fn administrator_current(
    host: &Arc<HostProof>,
    original: &Arc<AdministratorAnchor>,
) -> Checked<()> {
    host.caller_current()
        .map_err(|_| TransportError::HostChanged)?;
    let held = Arc::clone(host);
    let original = Arc::clone(original);
    tokio::task::spawn_blocking(move || {
        held.check_administrator(&original)
            .map_err(|_| TransportError::HostChanged)
    })
    .await
    .map_err(|_| TransportError::HostChanged)??;
    host.caller_current()
        .map_err(|_| TransportError::HostChanged)
}

#[derive(Clone, Eq, PartialEq)]
struct DefinitionRefTag {
    key: UnitKey,
    plan_sha256: String,
    epoch: ManagerEpoch,
    // Same actual authenticated retained client, not part of the stable
    // cross-process epoch, marker, or outward report.
    client: String,
    // SHA-256 of the actual canonical held pending marker bytes, including
    // its unique operation nonce. Only the concrete sealed witness supplies it.
    pending_sha256: [u8; 32],
}
impl DefinitionRefTag {
    fn new(
        plan: &ActivationPlan,
        epoch: ManagerEpoch,
        client: &str,
        pending_sha256: [u8; 32],
    ) -> Checked<Self> {
        if !unique_name(client) {
            return Err(TransportError::Stale);
        }
        Ok(Self {
            key: UnitKey::from_id(plan.manager_expectation().id())?,
            plan_sha256: plan.sha256().to_owned(),
            epoch,
            client: client.to_owned(),
            pending_sha256,
        })
    }
    fn current(&self, plan: &ActivationPlan, epoch: ManagerEpoch, client: &str) -> Checked<()> {
        if *self != Self::new(plan, epoch, client, self.pending_sha256)? {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
    fn pending_current(&self, actual: [u8; 32]) -> Checked<()> {
        if actual != self.pending_sha256 {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
}
/// A point-in-time exact disabled/inactive manager observation of the
/// definition held by this reference. Not a fence-clear authorization.
/// Only the final exact same-reference passive recheck marks its stage;
/// the concrete local clear still needs its original exclusive lock,
/// same pending marker and actual protected record/unit/current proof.
#[derive(Eq, PartialEq)]
pub(super) struct DefinitionObserved {
    tag: DefinitionRefTag,
    loaded: LoadedObservation,
    rechecked: bool,
}
impl DefinitionObserved {
    pub(super) fn key(&self) -> &UnitKey {
        &self.tag.key
    }
    pub(super) fn plan_sha256(&self) -> &str {
        &self.tag.plan_sha256
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.tag.epoch
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.tag.pending_sha256
    }
    pub(super) fn is_rechecked(&self) -> bool {
        self.rechecked
    }
    pub(super) fn loaded(&self) -> &LoadedObservation {
        &self.loaded
    }
}
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
pub(super) enum DefinitionRefOutcome {
    NotAttempted(TransportError),
    AttemptUnknown(TransportError),
    ReferencedObserved(DefinitionObserved),
}
fn reference_outcome(result: Checked<DefinitionObserved>, attempted: bool) -> DefinitionRefOutcome {
    match result {
        Ok(observed) if attempted => DefinitionRefOutcome::ReferencedObserved(observed),
        Ok(_) => DefinitionRefOutcome::AttemptUnknown(TransportError::Stale),
        Err(error) if attempted => DefinitionRefOutcome::AttemptUnknown(error),
        Err(error) => DefinitionRefOutcome::NotAttempted(error),
    }
}
// In systemd v257 Manager.ControlGroup is the cached cgroup root
// with the trailing slash removed; the host root is exactly "".
// A full native cgroup2 mount alone does not establish this fact.
fn definition_control_group(value: &str) -> Checked<()> {
    if !value.is_empty() {
        return Err(TransportError::UnexpectedState);
    }
    Ok(())
}
fn fresh_definition_shape(
    phase: UnitPhase,
    job: Job,
    freezer: Freezer,
    invocation: &[u8; 16],
    main_pid: u32,
    control_pid: u32,
    outcome: ServiceOutcome,
) -> Checked<()> {
    // This stricter zero-invocation/success requirement applies only to the
    // fresh definition lane: before RefUnit GetUnit was NotLoaded and the
    // operation never starts the unit. Later lifecycle failures/idle
    // historical invocations are separate reviewed cases.
    if phase != UnitPhase::Inactive
        || job != Job::Idle
        || freezer != Freezer::Running
        || *invocation != [0; 16]
        || main_pid != 0
        || control_pid != 0
        || outcome != ServiceOutcome::Success
    {
        return Err(TransportError::UnexpectedState);
    }
    Ok(())
}
// Historical lifecycle correlation is separate from the original
// definition-only tag. The old activation H is not a fresh Start grant.
#[derive(Clone, Eq, PartialEq)]
struct LifecycleTag {
    key: UnitKey,
    operation: Operation,
    record_sha256: [u8; 32],
    operation_sha256: String,
    epoch: ManagerEpoch,
    client: String,
    pending_sha256: [u8; 32],
}
fn canonical_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl LifecycleTag {
    fn new(
        record: &ActivationRecord,
        operation: Operation,
        operation_sha256: &str,
        epoch: ManagerEpoch,
        client: &str,
        pending_sha256: [u8; 32],
    ) -> Checked<Self> {
        if !matches!(
            operation,
            Operation::Start | Operation::Stop | Operation::TryRestart
        ) || !canonical_sha256(operation_sha256)
            || !unique_name(client)
        {
            return Err(TransportError::UnexpectedState);
        }
        let key = UnitKey::from_id(record.id())?;
        if key.name() != record.unit_name() || key.token() != record.token() {
            return Err(TransportError::UnexpectedState);
        }
        let bytes = record
            .encode()
            .map_err(|_| TransportError::UnexpectedState)?;
        Ok(Self {
            key,
            operation,
            record_sha256: Sha256::digest(bytes).into(),
            operation_sha256: operation_sha256.to_owned(),
            epoch,
            client: client.to_owned(),
            pending_sha256,
        })
    }
    fn current(
        &self,
        record: &ActivationRecord,
        operation: Operation,
        operation_sha256: &str,
        epoch: ManagerEpoch,
        client: &str,
        pending: [u8; 32],
    ) -> Checked<()> {
        if self != &Self::new(record, operation, operation_sha256, epoch, client, pending)? {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
}
/// Actual same-session reference only, not a Start/Stop permission or fence
/// clear. No caller can synthesize this from a historical JSON record.
pub(super) struct LifecycleReferenced {
    tag: LifecycleTag,
    before: Before,
}
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
pub(super) enum LifecycleRefOutcome {
    NotAttempted(TransportError),
    AttemptUnknown(TransportError),
    ReferencedObserved(LifecycleReferenced),
}
/// Exactly one authenticated job completion in this reference and marker.
/// This is explicitly not observed payload execution or stopped cgroup.
pub(super) struct LifecycleJobObserved {
    tag: LifecycleTag,
    done: ReportedDone,
}
impl LifecycleJobObserved {
    pub(super) fn reported(&self) -> &ReportedDone {
        &self.done
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.tag.epoch
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.tag.pending_sha256
    }
    pub(super) fn key(&self) -> &UnitKey {
        &self.tag.key
    }
    pub(super) fn operation(&self) -> Operation {
        self.tag.operation
    }
    pub(super) fn operation_sha256(&self) -> &str {
        &self.tag.operation_sha256
    }
    pub(super) fn record_sha256(&self) -> &[u8; 32] {
        &self.tag.record_sha256
    }
}
/// Actual same-session final observation, constructed only after the
/// concrete post-operation proof, final typed state/held PIDFD and short
/// cutoff. The outer authenticated transaction must still succeed before
/// this can be returned. Native fence clear remains a separate exact
/// original marker/lock/owned proof at the caller.
pub(super) struct LifecycleFinalObserved {
    tag: LifecycleTag,
    job_id: u32,
    loaded: LoadedObservation,
    rechecked: bool,
}
impl LifecycleFinalObserved {
    pub(super) fn key(&self) -> &UnitKey {
        &self.tag.key
    }
    pub(super) fn operation(&self) -> Operation {
        self.tag.operation
    }
    pub(super) fn operation_sha256(&self) -> &str {
        &self.tag.operation_sha256
    }
    pub(super) fn record_sha256(&self) -> &[u8; 32] {
        &self.tag.record_sha256
    }
    pub(super) fn epoch(&self) -> &ManagerEpoch {
        &self.tag.epoch
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.tag.pending_sha256
    }
    pub(super) fn job_id(&self) -> u32 {
        self.job_id
    }
    pub(super) fn loaded(&self) -> &LoadedObservation {
        &self.loaded
    }
    pub(super) fn is_rechecked(&self) -> bool {
        self.rechecked
    }
}
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
pub(super) enum LifecycleJobOutcome {
    // RefUnit was already observed; this means *job send* not attempted,
    // not that the transaction had no effects or may clear/retry a fence.
    JobNotAttempted(TransportError),
    AttemptUnknown(TransportError),
    JobDoneReported(LifecycleJobObserved),
}
#[derive(Clone, Copy)]
enum StartDependencyCut {
    PreFence,
    BeforeJob,
}
impl StartDependencyCut {
    fn allows_unloaded(self, key: &manager::DependencyKey) -> bool {
        // Only genuine authenticated NoSuchUnit for shutdown.target in
        // read-only planning/pre-fence. A missing required unit or any
        // unknown error never passes. The actual job requires the typed
        // loaded shutdown target inactive/dead/idle.
        matches!(self, Self::PreFence) && key.is_shutdown()
    }
}
#[derive(Clone, Copy)]
enum HistoricalObservationLane {
    PassiveReduction,
    PositiveStart,
}
impl HistoricalObservationLane {
    fn for_operation(operation: Operation) -> Checked<Self> {
        match operation {
            Operation::Start | Operation::TryRestart => Ok(Self::PositiveStart),
            Operation::Stop => Ok(Self::PassiveReduction),
        }
    }
}
// Historical effective dynamic limits are a truthful observation but
// do not decide whether exact own historical state can be reduced.
// All unit identity, phase/invocation, configuration and process fields
// used for actual lifecycle reconciliation remain exact.
fn same_lifecycle_observation(a: &LoadedObservation, b: &LoadedObservation) -> bool {
    a.unit() == b.unit()
        && a.main_pid() == b.main_pid()
        && a.control_pid() == b.control_pid()
        && a.outcome() == b.outcome()
        && a.configuration_argv() == b.configuration_argv()
}
fn lifecycle_before(
    operation: Operation,
    observed: Option<&LoadedObservation>,
) -> Checked<Option<Before>> {
    match observed {
        None if operation == Operation::Start => Ok(None),
        Some(observed)
            if operation == Operation::TryRestart
                && observed.outcome() != ServiceOutcome::Success =>
        {
            Err(TransportError::UnexpectedState)
        }
        Some(observed) => match manager_jobs::before(operation, observed) {
            manager_jobs::Preflight::Candidate(before) => Ok(Some(before)),
            _ => Err(TransportError::UnexpectedState),
        },
        None => Err(TransportError::UnexpectedState),
    }
}

/// Only an exact fresh quiescent Start can be manager-reported as
/// genuinely not loaded or as the just-loaded zero-idle state without a
/// different reference baseline. Actual empty native cgroup, original
/// marker and owned record/unit/epoch are still independently required.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum ReferenceBaseline {
    FreshStart,
    Exact(Before),
}
pub(super) fn reference_baseline(
    record: &ActivationRecord,
    operation: Operation,
    observed: Option<&LoadedObservation>,
) -> Checked<ReferenceBaseline> {
    let expected_state = FileState::historical(record);
    // A standing boot grant is not a manual positive Start or Restart
    // authorization. Reject it even when GetUnit reports NotLoaded.
    if expected_state == FileState::Enabled && operation != Operation::Stop {
        return Err(TransportError::UnexpectedState);
    }
    let expectation = record.manager_expectation();
    let key = UnitKey::from_id(expectation.id())?;
    if key.name() != record.unit_name() || key.token() != record.token() {
        return Err(TransportError::UnexpectedState);
    }
    if let Some(loaded) = observed {
        loaded.unit().match_expectation(&expectation)?;
        if loaded.unit().key() != &key
            || loaded.unit().file_state() != expected_state
            || loaded.configuration_argv() != expectation.argv().as_slice()
        {
            return Err(TransportError::UnexpectedState);
        }
    }
    match lifecycle_before(operation, observed)? {
        None => Ok(ReferenceBaseline::FreshStart), // Start only.
        Some(before) => {
            if operation == Operation::Start {
                let loaded = observed.ok_or(TransportError::UnexpectedState)?;
                if fresh_definition_shape(
                    loaded.unit().phase(),
                    loaded.unit().job(),
                    loaded.unit().freezer(),
                    loaded.unit().invocation_id(),
                    loaded.main_pid(),
                    loaded.control_pid(),
                    loaded.outcome(),
                )
                .is_ok()
                {
                    return Ok(ReferenceBaseline::FreshStart);
                }
            }
            // No normalization for failed, nonzero, running/reduction
            // or any other actual loaded historical invocation.
            Ok(ReferenceBaseline::Exact(before))
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct RestartOrigin {
    key: UnitKey,
    pid: u32,
    invocation: [u8; 16],
    authority_sha256: [u8; 32],
}
impl RestartOrigin {
    fn from_process<P: main_pidfd_gate::Sealed>(process: &P) -> Self {
        Self {
            key: process.key().clone(),
            pid: process.pid(),
            invocation: *process.invocation_id(),
            authority_sha256: *process.authority_sha256(),
        }
    }
    fn matches_before(&self, before: &Before) -> bool {
        before.operation() == Operation::TryRestart
            && &self.key == before.key()
            && self.pid != 0
            && self.pid == before.previous_main_pid()
            && self.invocation != [0; 16]
            && &self.invocation == before.previous_invocation()
    }
}

// Private same-session reservation of exactly which actual historical
// unit/native mount set passed the read-only direct prerequisite check.
// Unlike the generic PID1 capability probe, this evidence must never
// satisfy a different target, revision or pre-reference baseline.
#[derive(Eq, PartialEq)]
struct StartDependencyProbe {
    key: UnitKey,
    record_sha256: [u8; 32],
    baseline: ReferenceBaseline,
    actual_mounts: Vec<String>,
    operation: Operation,
    restart_origin: Option<RestartOrigin>,
}
impl StartDependencyProbe {
    fn new(
        record: &ActivationRecord,
        baseline: ReferenceBaseline,
        actual_mounts: Vec<String>,
        operation: Operation,
        restart_origin: Option<RestartOrigin>,
    ) -> Checked<Self> {
        let key = UnitKey::from_id(record.id())?;
        if key.name() != record.unit_name() || key.token() != record.token() {
            return Err(TransportError::UnexpectedState);
        }
        match (&baseline, operation, &restart_origin) {
            (ReferenceBaseline::FreshStart, Operation::Start, None) => {}
            (ReferenceBaseline::Exact(before), Operation::Start, None)
                if before.operation() == Operation::Start && before.key() == &key => {}
            (ReferenceBaseline::Exact(before), Operation::TryRestart, Some(origin))
                if origin.matches_before(before) && before.key() == &key => {}
            _ => return Err(TransportError::UnexpectedState),
        }
        let bytes = record
            .encode()
            .map_err(|_| TransportError::UnexpectedState)?;
        Ok(Self {
            key,
            record_sha256: Sha256::digest(bytes).into(),
            baseline,
            actual_mounts,
            operation,
            restart_origin,
        })
    }
    fn check_operation(
        &self,
        operation: Operation,
        restart_origin: &Option<RestartOrigin>,
    ) -> Checked<()> {
        if self.operation != operation || &self.restart_origin != restart_origin {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
    fn check_record(&self, record: &ActivationRecord, key: &UnitKey) -> Checked<()> {
        let bytes = record
            .encode()
            .map_err(|_| TransportError::UnexpectedState)?;
        if &self.key != key || self.record_sha256 != <[u8; 32]>::from(Sha256::digest(bytes)) {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
    fn check_identity(
        &self,
        record: &ActivationRecord,
        key: &UnitKey,
        baseline: &ReferenceBaseline,
    ) -> Checked<()> {
        self.check_record(record, key)?;
        if &self.baseline != baseline {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
    fn check_mounts(&self, actual: &[String]) -> Checked<()> {
        if self.actual_mounts.as_slice() != actual {
            return Err(TransportError::Stale);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn check_restart_reservation_fixture(
    record: &ActivationRecord,
    observed: &LoadedObservation,
) {
    let key = UnitKey::from_id(record.id()).unwrap();
    let baseline = || reference_baseline(record, Operation::TryRestart, Some(observed)).unwrap();
    let mounts = vec!["-.mount".to_owned(), "var.mount".to_owned()];
    let origin = || RestartOrigin {
        key: key.clone(),
        pid: observed.main_pid(),
        invocation: *observed.unit().invocation_id(),
        authority_sha256: [0x55; 32],
    };
    let probe = StartDependencyProbe::new(
        record,
        baseline(),
        mounts.clone(),
        Operation::TryRestart,
        Some(origin()),
    )
    .unwrap();
    assert_eq!(probe.check_identity(record, &key, &baseline()), Ok(()));
    assert_eq!(
        probe.check_operation(Operation::TryRestart, &Some(origin())),
        Ok(())
    );
    assert!(probe.check_operation(Operation::Start, &None).is_err());
    assert!(probe.check_operation(Operation::TryRestart, &None).is_err());
    assert!(
        probe
            .check_identity(record, &key, &ReferenceBaseline::FreshStart)
            .is_err()
    );
    assert!(probe.check_mounts(&["-.mount".to_owned()]).is_err());
    let mut different = origin();
    different.authority_sha256[0] ^= 1;
    assert!(
        probe
            .check_operation(Operation::TryRestart, &Some(different))
            .is_err()
    );
    for wrong in [
        RestartOrigin { pid: 0, ..origin() },
        RestartOrigin {
            pid: observed.main_pid() + 1,
            ..origin()
        },
        RestartOrigin {
            invocation: [0; 16],
            ..origin()
        },
        RestartOrigin {
            key: UnitKey::from_id("org.example.other").unwrap(),
            ..origin()
        },
    ] {
        assert!(
            StartDependencyProbe::new(
                record,
                baseline(),
                mounts.clone(),
                Operation::TryRestart,
                Some(wrong)
            )
            .is_err()
        );
    }
    assert!(
        StartDependencyProbe::new(record, baseline(), mounts.clone(), Operation::Start, None)
            .is_err()
    );
    assert!(
        StartDependencyProbe::new(
            record,
            ReferenceBaseline::FreshStart,
            mounts,
            Operation::TryRestart,
            Some(origin())
        )
        .is_err()
    );
}

struct Session {
    raw: RawBus,
    epoch: Epoch,
    definition_reserved: bool,
    definition_reference: Option<DefinitionRefTag>,
    definition_recheck_reserved: bool,
    lifecycle_reserved: bool,
    lifecycle_reference: Option<LifecycleTag>,
    lifecycle_job_reserved: bool,
    lifecycle_job_id: Option<u32>,
    lifecycle_final_reserved: bool,
    start_pidfd_probe_reserved: bool,
    start_pidfd_probed: bool,
    start_dependency_probe: Option<StartDependencyProbe>,
    boot_cut: Option<BootCutReservation>,
    deactivation_cut: Option<DeactivationCutReservation>,
}
impl Session {
    async fn open(deadline: Instant, purpose: SessionPurpose) -> Checked<Self> {
        let (host, stream) = HostProof::connect()
            .await
            .map_err(|_| TransportError::HostUnavailable)?;
        // Keep custody even if EXTERNAL/Hello, AddMatch or initial epoch
        // verification fails or the outer deadline cancels this future.
        let host = HostCustody(Some(host));
        let mut raw = RawBus::open(stream, deadline).await?;
        raw.install_owner_watch().await?;
        let server_guid = raw.conn.server_guid().as_str().to_owned();
        let bus_id = raw.bus_id().await?;
        let owner = raw.owner().await?;
        raw.connection_identity(&owner, 0, 1).await?;
        let client = raw.client.clone();
        raw.connection_identity(&client, 0, host.proof()?.caller_pid())
            .await?;
        host_current(host.proof()?).await?;
        let version: String = raw.manager_property(&owner, "Version", 512).await?;
        let features: String = raw.manager_property(&owner, "Features", 8192).await?;
        let major = manager::check_manager_values(&version, &features)
            .map_err(|_| TransportError::Unsupported)?;
        let (host_sha, boot_sha) = host.proof()?.stable_epoch_parts();
        let stable = stable_manager_epoch(
            &host_sha,
            &boot_sha,
            &server_guid,
            &bus_id,
            &owner,
            &version,
            &features,
            major,
        );
        let epoch = Epoch {
            host,
            owner,
            bus_id,
            server_guid,
            version,
            features,
            major,
            stable,
        };
        let mut session = Self {
            raw,
            epoch,
            definition_reserved: false,
            definition_reference: None,
            definition_recheck_reserved: false,
            lifecycle_reserved: false,
            lifecycle_reference: None,
            lifecycle_job_reserved: false,
            lifecycle_job_id: None,
            lifecycle_final_reserved: false,
            start_pidfd_probe_reserved: false,
            start_pidfd_probed: false,
            start_dependency_probe: None,
            boot_cut: None,
            deactivation_cut: None,
        };
        session.current(purpose).await?;
        Ok(session)
    }
    async fn require_definition_control_group(&mut self) -> Checked<()> {
        let root: String = self
            .raw
            .manager_property(&self.epoch.owner, "ControlGroup", 512)
            .await?;
        definition_control_group(&root)
    }
    async fn current(&mut self, purpose: SessionPurpose) -> Checked<()> {
        self.raw.drain()?;
        host_current(self.epoch.host.proof()?).await?;
        if self.raw.conn.server_guid().as_str() != self.epoch.server_guid
            || self.raw.bus_id().await? != self.epoch.bus_id
            || self.raw.owner().await? != self.epoch.owner
        {
            return Err(TransportError::Stale);
        }
        self.raw
            .connection_identity(&self.epoch.owner, 0, 1)
            .await?;
        let client = self.raw.client.clone();
        self.raw
            .connection_identity(&client, 0, self.epoch.host.proof()?.caller_pid())
            .await?;
        let version: String = self
            .raw
            .manager_property(&self.epoch.owner, "Version", 512)
            .await?;
        let features: String = self
            .raw
            .manager_property(&self.epoch.owner, "Features", 8192)
            .await?;
        if purpose.requires_host_root() {
            self.require_definition_control_group().await?;
        }
        if version != self.epoch.version
            || features != self.epoch.features
            || manager::check_manager_values(&version, &features)
                .map_err(|_| TransportError::Unsupported)?
                != self.epoch.major
            || self.raw.owner().await? != self.epoch.owner
        {
            return Err(TransportError::Stale);
        }
        host_current(self.epoch.host.proof()?).await?;
        let (host_sha, boot_sha) = self.epoch.host.proof()?.stable_epoch_parts();
        if stable_manager_epoch(
            &host_sha,
            &boot_sha,
            &self.epoch.server_guid,
            &self.epoch.bus_id,
            &self.epoch.owner,
            &version,
            &features,
            self.epoch.major,
        ) != self.epoch.stable
        {
            return Err(TransportError::Stale);
        }
        self.raw.drain()
    }

    async fn preflight_start_pidfd(&mut self, purpose: SessionPurpose) -> Checked<()> {
        if self.start_pidfd_probe_reserved {
            return Err(TransportError::Stale);
        }
        self.start_pidfd_probe_reserved = true;
        let host = Arc::clone(self.epoch.host.proof()?);
        host_current(&host).await?;
        if purpose == SessionPurpose::Passive {
            self.require_definition_control_group().await?;
        }
        self.raw
            .lookup_pidfd(
                &self.epoch.owner,
                host.manager_pidfd(),
                PidfdTarget::InitScope,
            )
            .await?;
        host_current(&host).await?;
        self.start_pidfd_probed = true;
        Ok(())
    }
    /// Positive only: check the actual direct native mount-prefix and
    /// fixed systemd Unit prerequisites without loading any foreign unit.
    /// Normal root-configured transitive systemd dependency processing
    /// remains systemd's responsibility; no exclusive graph claim.
    async fn start_dependencies(
        &mut self,
        loaded: &LoadedObservation,
        actual_mounts: &[String],
    ) -> Checked<()> {
        let keys = manager::start_dependency_keys(loaded.unit(), actual_mounts)?;
        self.check_start_dependency_keys(&keys, StartDependencyCut::BeforeJob)
            .await
    }
    async fn check_start_dependency_keys(
        &mut self,
        keys: &[manager::DependencyKey],
        cut: StartDependencyCut,
    ) -> Checked<()> {
        for dependency in keys {
            let reply = self.dependency_reply(dependency).await?;
            if reply.is_none() && cut.allows_unloaded(dependency) {
                continue;
            }
            let reply = reply.ok_or(TransportError::UnexpectedState)?;
            manager::check_start_dependency_reply(dependency, &reply)?;
        }
        Ok(())
    }
    // Shared exact read-only dependency lookup; only a genuine typed
    // NoSuchUnit returns None. Each fixed caller separately controls if
    // missing is allowed, and checks its own typed Unit properties.
    async fn dependency_reply(
        &mut self,
        dependency: &manager::DependencyKey,
    ) -> Checked<Option<Message>> {
        let reply = self
            .raw
            .call(
                &self.epoch.owner,
                MANAGER_PATH,
                MANAGER,
                "GetUnit",
                &dependency.name(),
            )
            .await?;
        if !dependency_loaded(reply, dependency)? {
            return Ok(None);
        }
        let reply = self
            .raw
            .call(
                &self.epoch.owner,
                dependency.object_path(),
                PROPERTIES,
                "GetAll",
                &UNIT,
            )
            .await?
            .required()?;
        Ok(Some(reply))
    }
    async fn verify_main_pidfd<W: main_pidfd_gate::Sealed>(
        &mut self,
        key: &UnitKey,
        observed: &LoadedObservation,
        process: &W,
    ) -> Checked<()> {
        let invocation = observed.unit().invocation_id();
        if observed.unit().key() != key
            || observed.unit().phase() != UnitPhase::Running
            || observed.unit().job() != Job::Idle
            || observed.unit().freezer() != Freezer::Running
            || observed.main_pid() == 0
            || observed.control_pid() != 0
            || observed.main_pid() != process.pid()
            || process.key() != key
            || process.invocation_id() != invocation
            || *invocation == [0; 16]
        {
            return Err(TransportError::UnexpectedState);
        }
        process.current()?;
        self.raw
            .lookup_pidfd(
                &self.epoch.owner,
                process.pidfd(),
                PidfdTarget::Own { key, invocation },
            )
            .await?;
        process.current()
    }
    async fn lookup(&mut self, key: &UnitKey) -> Checked<UnitLookup> {
        match self
            .raw
            .call(
                &self.epoch.owner,
                MANAGER_PATH,
                MANAGER,
                "GetUnit",
                &key.name(),
            )
            .await?
        {
            RawReply::NoSuchUnit => Ok(UnitLookup::NotLoaded),
            RawReply::Return(msg) => {
                let path: OwnedObjectPath = body(&msg, MAX_SIMPLE_BODY)?;
                if path.as_str() != key.object_path() {
                    return Err(TransportError::UnexpectedState);
                }
                Ok(UnitLookup::Loaded)
            }
            _ => Err(TransportError::UnexpectedState),
        }
    }
    async fn file_state(&mut self, key: &UnitKey) -> Checked<UnitFileObservation> {
        match self
            .raw
            .call(
                &self.epoch.owner,
                MANAGER_PATH,
                MANAGER,
                "GetUnitFileState",
                &key.name(),
            )
            .await?
        {
            RawReply::FileNotFound => Ok(UnitFileObservation::ReportedAbsent),
            RawReply::Return(msg) => file_state(body(&msg, 512)?),
            _ => Err(TransportError::UnexpectedState),
        }
    }
    async fn links(&mut self, key: &UnitKey, runtime: bool) -> Checked<bool> {
        let msg = self
            .raw
            .call(
                &self.epoch.owner,
                MANAGER_PATH,
                MANAGER,
                "GetUnitFileLinks",
                &(key.name(), runtime),
            )
            .await?
            .required()?;
        links(key, runtime, body(&msg, MAX_SIMPLE_BODY)?)
    }
    async fn unit_paths(&mut self) -> Checked<UnitPaths> {
        let paths: Vec<String> = self
            .raw
            .manager_property(&self.epoch.owner, "UnitPath", MAX_BODY)
            .await?;
        unit_paths(paths)
    }
    async fn unit(&mut self, key: &UnitKey, state: FileState) -> Checked<Option<UnitObservation>> {
        self.unit_observed(key, state, None, UnitRead::First).await
    }
    async fn unit_observed(
        &mut self,
        key: &UnitKey,
        state: FileState,
        mut trace: Option<&mut DefinitionTrace>,
        read: UnitRead,
    ) -> Checked<Option<UnitObservation>> {
        let (lookup, get_all, properties) = read.stages();
        trace_stage(trace.as_deref_mut(), lookup);
        if self.lookup(key).await? == UnitLookup::NotLoaded {
            // Does not establish absence on disk, or authorize a load.
            return Ok(None);
        }
        trace_stage(trace.as_deref_mut(), get_all);
        let msg = self
            .raw
            .call(
                &self.epoch.owner,
                key.object_path(),
                PROPERTIES,
                "GetAll",
                &UNIT,
            )
            .await?
            .required()?;
        trace_stage(trace, properties);
        Ok(Some(manager::check_unit_reply(key, state, &msg)?))
    }
    // Intentionally sealed and without an implementation until S3c's held
    // actual protected local fragment/record proof is integrated. Even a
    // matching manager-reported FragmentPath is insufficient to fetch the
    // Service dictionary (which can contain credential bytes). This method
    // cannot be called using an arbitrary unit name, bool or pure plan.
    async fn service<W: fragment_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        state: FileState,
        mut trace: Option<&mut DefinitionTrace>,
    ) -> Checked<Option<LoadedObservation>> {
        trace_stage(trace.as_deref_mut(), DefinitionStage::FragmentBeforeUnit);
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id())?;
        let paths = self.unit_paths().await?;
        witness
            .current(&key, plan, &self.epoch.stable, &paths)
            .await?;
        let Some(unit) = self
            .unit_observed(&key, state, trace.as_deref_mut(), UnitRead::First)
            .await?
        else {
            return Ok(None);
        };
        trace_stage(trace.as_deref_mut(), DefinitionStage::UnitExpectation);
        unit.match_expectation(&expectation)?;
        trace_stage(trace.as_deref_mut(), DefinitionStage::FragmentBeforeService);
        let paths = self.unit_paths().await?;
        witness
            .current(&key, plan, &self.epoch.stable, &paths)
            .await?;
        trace_stage(trace.as_deref_mut(), DefinitionStage::ServiceGetAll);
        let msg = self
            .raw
            .call(
                &self.epoch.owner,
                key.object_path(),
                PROPERTIES,
                "GetAll",
                &SERVICE,
            )
            .await?
            .required()?;
        trace_stage(trace.as_deref_mut(), DefinitionStage::ServiceProperties);
        let got = manager::check_service_reply(&expectation, unit, &msg)?;
        trace_stage(trace.as_deref_mut(), DefinitionStage::FragmentAfterService);
        let paths = self.unit_paths().await?;
        witness
            .current(&key, plan, &self.epoch.stable, &paths)
            .await?;
        // Reject a changed unit observation instead of combining fields
        // from two different observed states.
        let rechecked = self
            .unit_observed(&key, state, trace.as_deref_mut(), UnitRead::Recheck)
            .await?;
        trace_stage(trace, DefinitionStage::UnitRecheckEquality);
        if rechecked.as_ref() != Some(got.unit()) {
            return Err(TransportError::Stale);
        }
        Ok(Some(got))
    }

    // The existing C3 definition path is unchanged. Historical observation
    // has the same exact Unit-before-Service/fragment checks but consumes
    // the frozen historical record, with concrete ownership and, when
    // fenced, exact actual marker custody in its sealed witness.
    async fn historical_service<W: lifecycle_gate::Owned>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        lane: HistoricalObservationLane,
    ) -> Checked<Option<LoadedObservation>> {
        self.historical_service_observed(record, witness, lane, false)
            .await
            .map(|(loaded, _)| loaded)
    }
    // Only the already-correlated post-job observation requests the
    // optional diagnostic. This flag does not select authority, weaken
    // a property predicate, or add a D-Bus call.
    async fn historical_service_observed<W: lifecycle_gate::Owned>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        lane: HistoricalObservationLane,
        post_job: bool,
    ) -> Checked<(
        Option<LoadedObservation>,
        Option<manager::PostJobDiagnostic>,
    )> {
        let expected_state = FileState::historical(record);
        if matches!(lane, HistoricalObservationLane::PositiveStart)
            && expected_state != FileState::Disabled
        {
            return Err(TransportError::UnexpectedState);
        }
        let expectation = record.manager_expectation();
        let key = UnitKey::from_id(expectation.id())?;
        let paths = self.unit_paths().await?;
        witness
            .current_fragment(&key, record, &self.epoch.stable, &paths)
            .await?;
        self.historical_state_links(&key, record).await?;
        let Some(unit) = self.unit(&key, expected_state).await? else {
            let paths = self.unit_paths().await?;
            witness
                .current_fragment(&key, record, &self.epoch.stable, &paths)
                .await?;
            self.historical_state_links(&key, record).await?;
            if self.lookup(&key).await? != UnitLookup::NotLoaded {
                return Err(TransportError::Stale);
            }
            return Ok((None, post_job.then(manager::PostJobDiagnostic::not_loaded)));
        };
        unit.match_expectation(&expectation)?;
        let paths = self.unit_paths().await?;
        witness
            .current_fragment(&key, record, &self.epoch.stable, &paths)
            .await?;
        let message = self
            .raw
            .call(
                &self.epoch.owner,
                key.object_path(),
                PROPERTIES,
                "GetAll",
                &SERVICE,
            )
            .await?
            .required()?;
        let got = match lane {
            HistoricalObservationLane::PassiveReduction => {
                manager::check_historical_service_reply(&expectation, unit, &message)?
            }
            HistoricalObservationLane::PositiveStart => {
                manager::check_service_reply(&expectation, unit, &message)?
            }
        };
        let paths = self.unit_paths().await?;
        witness
            .current_fragment(&key, record, &self.epoch.stable, &paths)
            .await?;
        if self.unit(&key, expected_state).await?.as_ref() != Some(got.unit()) {
            return Err(TransportError::Stale);
        }
        self.historical_state_links(&key, record).await?;
        let diagnostic =
            post_job.then(|| manager::PostJobDiagnostic::from_verified_reply(&got, &message));
        Ok((Some(got), diagnostic))
    }
    async fn observe_positive_preflight<W: lifecycle_gate::StartPlanning>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        operation: Operation,
    ) -> Checked<Option<LoadedObservation>> {
        if FileState::historical(record) != FileState::Disabled {
            return Err(TransportError::UnexpectedState);
        }
        let restart_process = match (operation, witness.restarting_process()) {
            (Operation::Start, None) => None,
            (Operation::TryRestart, Some(process)) => Some(process),
            _ => return Err(TransportError::UnexpectedState),
        };
        let restart_origin = restart_process.map(RestartOrigin::from_process);
        let expectation = record.manager_expectation();
        let key = UnitKey::from_id(expectation.id())?;
        if let Some(prior) = &self.start_dependency_probe {
            // Do not even make native/direct prerequisite queries for
            // a different target/revision on a reserved session.
            prior.check_record(record, &key)?;
            prior.check_operation(operation, &restart_origin)?;
        }
        let paths = self.unit_paths().await?;
        witness
            .current_fragment(&key, record, &self.epoch.stable, &paths)
            .await?;
        let actual = witness
            .actual_start_mount_dependencies(&key, record, &self.epoch.stable, &paths)
            .await?;
        // Truly NotLoaded has no Unit object yet. Use the exact retained
        // historical RootDirectory + actual native mount-boundary list,
        // never a synthetic loaded unit or arbitrary author name.
        let keys = manager::start_plan_dependency_keys(&expectation, None, &actual)?;
        self.check_start_dependency_keys(&keys, StartDependencyCut::PreFence)
            .await?;
        let observed = self
            .historical_service(record, witness, HistoricalObservationLane::PositiveStart)
            .await?;
        let baseline = reference_baseline(record, operation, observed.as_ref())?;
        if let Some(process) = restart_process {
            // The old actual own PIDFD already proves support for the
            // sole typed method; no separate PID1 probe is needed.
            self.verify_main_pidfd(
                &key,
                observed.as_ref().ok_or(TransportError::UnexpectedState)?,
                process,
            )
            .await?;
        }
        let fresh_paths = self.unit_paths().await?;
        if fresh_paths.paths() != paths.paths() {
            return Err(TransportError::Stale);
        }
        // Recheck actual native custody/quiescence and mount candidates
        // after the typed prerequisite and own target observations.
        let fresh_actual = witness
            .actual_start_mount_dependencies(&key, record, &self.epoch.stable, &fresh_paths)
            .await?;
        if fresh_actual != actual {
            return Err(TransportError::Stale);
        }
        // If a real own Unit is loaded, its actual reported Wants set
        // must also correspond to the same native boundaries.
        if manager::start_plan_dependency_keys(
            &expectation,
            observed.as_ref().map(LoadedObservation::unit),
            &fresh_actual,
        )? != keys
        {
            return Err(TransportError::Stale);
        }
        let probe =
            StartDependencyProbe::new(record, baseline, fresh_actual, operation, restart_origin)?;
        // Reserve the first exact successful target on this retained
        // session. A repeated read-only observation must still describe
        // the identical record, native set and safe baseline.
        if self
            .start_dependency_probe
            .as_ref()
            .is_some_and(|prior| prior != &probe)
        {
            return Err(TransportError::Stale);
        }
        self.start_dependency_probe = Some(probe);
        Ok(observed)
    }
    async fn lifecycle_current<W: lifecycle_gate::Fenced>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        tag: &LifecycleTag,
    ) -> Checked<()> {
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pending(&tag.key, record, &tag.epoch, &paths)
            .await?;
        tag.current(
            record,
            witness.operation(),
            witness.operation_sha256(),
            self.epoch.stable,
            &self.raw.client,
            pending,
        )
    }
    async fn lifecycle_preflight<W: lifecycle_gate::Fenced>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        tag: &LifecycleTag,
        observed: Option<&LoadedObservation>,
    ) -> Checked<()> {
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pending(&tag.key, record, &tag.epoch, &paths)
            .await?;
        tag.current(
            record,
            witness.operation(),
            witness.operation_sha256(),
            self.epoch.stable,
            &self.raw.client,
            pending,
        )?;
        // Real native pre-state/cgroup/operation-policy proof, no fake
        // bool or typed manager state treated as local authority.
        witness
            .current_preflight(&tag.key, record, &tag.epoch, &paths, observed)
            .await
    }
    async fn lifecycle_pre_attempt<W: lifecycle_gate::Fenced>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        tag: &LifecycleTag,
        observed: Option<&LoadedObservation>,
    ) -> Checked<()> {
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pre_attempt(&tag.key, record, &tag.epoch, &paths, observed)
            .await?;
        tag.current(
            record,
            witness.operation(),
            witness.operation_sha256(),
            self.epoch.stable,
            &self.raw.client,
            pending,
        )?;
        if Instant::now() >= self.raw.deadline {
            return Err(TransportError::Deadline);
        }
        Ok(())
    }
    fn check_restart_process<'a, W: lifecycle_gate::Fenced>(
        &self,
        witness: &'a W,
    ) -> Checked<&'a W::MainPin> {
        let process = witness
            .stopping_process()
            .ok_or(TransportError::UnexpectedState)?;
        self.start_dependency_probe
            .as_ref()
            .ok_or(TransportError::UnexpectedState)?
            .check_operation(
                Operation::TryRestart,
                &Some(RestartOrigin::from_process(process)),
            )?;
        Ok(process)
    }
    fn require_restart_origin_exited<W: lifecycle_gate::Fenced>(
        &self,
        witness: &W,
        done: &ReportedDone,
    ) -> Checked<()> {
        let process = self.check_restart_process(witness)?;
        if main_pidfd_gate::Sealed::key(process) != done.key()
            || main_pidfd_gate::Sealed::pid(process) != done.previous_main_pid()
            || main_pidfd_gate::Sealed::invocation_id(process) != done.previous_invocation()
            || !main_pidfd_gate::Sealed::exited(process)?
        {
            return Err(TransportError::Stale);
        }
        Ok(())
    }

    async fn reference_lifecycle<W: lifecycle_gate::Fenced>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        previous: Option<&LoadedObservation>,
        wire: &mut DefinitionWireTrace,
    ) -> Checked<LifecycleReferenced> {
        if self.lifecycle_reserved || self.deactivation_cut.is_some() {
            return Err(TransportError::Stale);
        }
        self.lifecycle_reserved = true;
        let operation = witness.operation();
        let lane = HistoricalObservationLane::for_operation(operation)?;
        // The actual apply connection, not a previous passive plan, must
        // have supported the sole held-PIDFD lookup before this start lane.
        if operation == Operation::Start && !self.start_pidfd_probed {
            return Err(TransportError::UnexpectedState);
        }
        let expected = reference_baseline(record, operation, previous)?;
        let key = UnitKey::from_id(record.id())?;
        if matches!(operation, Operation::Start | Operation::TryRestart) {
            let probe = self
                .start_dependency_probe
                .as_ref()
                .ok_or(TransportError::UnexpectedState)?;
            probe.check_identity(record, &key, &expected)?;
            if operation == Operation::TryRestart {
                self.check_restart_process(witness)?;
            } else {
                probe.check_operation(operation, &None)?;
            }
        }
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pending(&key, record, &self.epoch.stable, &paths)
            .await?;
        if matches!(operation, Operation::Start | Operation::TryRestart) {
            // Bind the successful pre-fence check to the same actual
            // native route list now retained by the concrete fenced
            // witness. Still recheck direct dependencies before the job.
            let actual = witness
                .actual_mount_dependencies(&key, record, &self.epoch.stable, &paths)
                .await?;
            self.start_dependency_probe
                .as_ref()
                .ok_or(TransportError::UnexpectedState)?
                .check_mounts(&actual)?;
        }
        let tag = LifecycleTag::new(
            record,
            operation,
            witness.operation_sha256(),
            self.epoch.stable,
            &self.raw.client,
            pending,
        )?;
        let current = self.historical_service(record, witness, lane).await?;
        if reference_baseline(record, operation, current.as_ref())? != expected {
            return Err(TransportError::Stale);
        }
        self.lifecycle_preflight(record, witness, &tag, current.as_ref())
            .await?;
        // One full actual pre-proof, then fresh exact typed manager
        // state and short current original native/marker custody. No
        // long rehash after the last target-state observation.
        let fresh = self.historical_service(record, witness, lane).await?;
        if reference_baseline(record, operation, fresh.as_ref())? != expected {
            return Err(TransportError::Stale);
        }
        if operation == Operation::TryRestart {
            let process = self.check_restart_process(witness)?;
            self.verify_main_pidfd(
                &tag.key,
                fresh.as_ref().ok_or(TransportError::UnexpectedState)?,
                process,
            )
            .await?;
        }
        self.lifecycle_pre_attempt(record, witness, &tag, fresh.as_ref())
            .await?;
        self.current(SessionPurpose::Lifecycle).await?;
        // The exact same sole fixed RefUnit raw helper, now gated by a
        // different actual lifecycle marker and original historical pair.
        self.raw
            .reference_definition(&self.epoch.owner, &tag.key, wire)
            .await?;
        self.current(SessionPurpose::Lifecycle).await?;
        self.lifecycle_current(record, witness, &tag).await?;
        let loaded = self
            .historical_service(record, witness, lane)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        if reference_baseline(record, operation, Some(&loaded))? != expected {
            return Err(TransportError::Stale);
        }
        // Freeze the exact loaded candidate now. The sole actual job
        // must compare this exact Before, never the NotLoaded/zero-idle
        // normalization (which is only for this reference cutover).
        let before =
            lifecycle_before(operation, Some(&loaded))?.ok_or(TransportError::UnexpectedState)?;
        // FreshStart still requires actual own quiescence; a restart
        // must retain the exact original running native process. Same
        // short current pre-state proof, not another full tree rehash.
        if expected == ReferenceBaseline::FreshStart || operation == Operation::TryRestart {
            self.lifecycle_pre_attempt(record, witness, &tag, Some(&loaded))
                .await?;
        } else {
            self.lifecycle_current(record, witness, &tag).await?;
        }
        // Intermediate post-reference is not operation success or grant;
        // the actual job has its own complete current preflight.
        self.lifecycle_reference = Some(tag.clone());
        Ok(LifecycleReferenced { tag, before })
    }
    async fn run_lifecycle_job<W: lifecycle_gate::Fenced>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        previous: &LifecycleReferenced,
        attempted: &mut bool,
    ) -> Checked<LifecycleJobObserved> {
        if self.lifecycle_job_reserved || self.lifecycle_reference.as_ref() != Some(&previous.tag) {
            return Err(TransportError::Stale);
        }
        self.lifecycle_job_reserved = true;
        let tag = &previous.tag;
        let lane = HistoricalObservationLane::for_operation(tag.operation)?;
        self.lifecycle_current(record, witness, tag).await?;
        // Watch established before Subscribe, and both after durable marker
        // and exact own reference. Any preattempt target event is stale.
        self.raw
            .install_job_watch(&self.epoch.owner, &tag.key)
            .await?;
        self.current(SessionPurpose::Lifecycle).await?;
        let loaded = self
            .historical_service(record, witness, lane)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        let before = lifecycle_before(tag.operation, Some(&loaded))?
            .ok_or(TransportError::UnexpectedState)?;
        if before != previous.before {
            return Err(TransportError::Stale);
        }
        self.lifecycle_preflight(record, witness, tag, Some(&loaded))
            .await?;
        // Exactly one full pre-proof at the actual job cutover. Check
        // fresh own typed state *after* that expensive native callback.
        let loaded = self
            .historical_service(record, witness, lane)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        let before = lifecycle_before(tag.operation, Some(&loaded))?
            .ok_or(TransportError::UnexpectedState)?;
        if before != previous.before {
            return Err(TransportError::Stale);
        }
        match tag.operation {
            Operation::Start | Operation::TryRestart => {
                let paths = self.unit_paths().await?;
                let actual = witness
                    .actual_mount_dependencies(&tag.key, record, &tag.epoch, &paths)
                    .await?;
                if tag.operation == Operation::TryRestart {
                    self.start_dependency_probe
                        .as_ref()
                        .ok_or(TransportError::UnexpectedState)?
                        .check_mounts(&actual)?;
                }
                self.start_dependencies(&loaded, &actual).await?;
                if tag.operation == Operation::TryRestart {
                    let process = self.check_restart_process(witness)?;
                    self.verify_main_pidfd(&tag.key, &loaded, process).await?;
                }
            }
            Operation::Stop => {
                let process = witness
                    .stopping_process()
                    .ok_or(TransportError::UnexpectedState)?;
                self.verify_main_pidfd(&tag.key, &loaded, process).await?;
            }
        }
        self.lifecycle_pre_attempt(record, witness, tag, Some(&loaded))
            .await?;
        self.current(SessionPurpose::Lifecycle).await?;
        let done = self
            .raw
            .run_job(&self.epoch.owner, before, attempted)
            .await?;
        self.current(SessionPurpose::Lifecycle).await?;
        // Current marker and exact historical pair may now observe the
        // legitimate native cgroup transition. Pre-state proof no longer
        // applies; actual postconditions will be proven separately.
        self.lifecycle_current(record, witness, tag).await?;
        self.lifecycle_job_id = Some(done.job_id());
        Ok(LifecycleJobObserved {
            tag: tag.clone(),
            done,
        })
    }
    async fn observe_lifecycle_job<W: lifecycle_gate::Fenced>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        result: &LifecycleJobObserved,
    ) -> Checked<(
        Option<LoadedObservation>,
        Option<manager::PostJobDiagnostic>,
    )> {
        if self.lifecycle_final_reserved
            || self.lifecycle_reference.as_ref() != Some(&result.tag)
            || self.lifecycle_job_id != Some(result.done.job_id())
        {
            return Err(TransportError::Stale);
        }
        self.lifecycle_current(record, witness, &result.tag).await?;
        let lane = HistoricalObservationLane::for_operation(result.tag.operation)?;
        let observed = self
            .historical_service_observed(record, witness, lane, true)
            .await?;
        self.lifecycle_current(record, witness, &result.tag).await?;
        Ok(observed)
    }
    // Final read-only reconciliation on the original retained reference,
    // under the caller's reacquired original exclusive Store lock. One
    // attempt, never a second job/reference or an automatic clear.
    async fn recheck_lifecycle_job<W: lifecycle_gate::Fenced, F: lifecycle_gate::Final>(
        &mut self,
        record: &ActivationRecord,
        witness: &W,
        result: &LifecycleJobObserved,
        final_proof: &F,
    ) -> Checked<LifecycleFinalObserved> {
        if self.lifecycle_final_reserved
            || self.lifecycle_reference.as_ref() != Some(&result.tag)
            || self.lifecycle_job_id != Some(result.done.job_id())
        {
            return Err(TransportError::Stale);
        }
        self.lifecycle_final_reserved = true;
        let tag = &result.tag;
        self.lifecycle_current(record, witness, tag).await?;
        let lane = HistoricalObservationLane::for_operation(tag.operation)?;
        let initial = self
            .historical_service(record, witness, lane)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        let after = result.done.after(Some(&initial));
        match (tag.operation, after) {
            (
                operation @ (Operation::Start | Operation::TryRestart),
                manager_jobs::After::RunningNeedsPayloadProof {
                    operation: actual, ..
                },
            ) if operation == actual => {
                if final_proof.started_process().is_none() {
                    return Err(TransportError::UnexpectedState);
                }
                if operation == Operation::TryRestart {
                    self.require_restart_origin_exited(witness, &result.done)?;
                }
            }
            (Operation::Stop, manager_jobs::After::NotRunningNeedsExitAndEmptyCgroup { .. }) => {
                if final_proof.started_process().is_some() {
                    return Err(TransportError::UnexpectedState);
                }
            }
            _ => return Err(TransportError::UnexpectedState),
        }
        let paths = self.unit_paths().await?;
        let pending = final_proof
            .current_final(&tag.key, record, &tag.epoch, &paths, &initial, &result.done)
            .await?;
        tag.current(
            record,
            witness.operation(),
            witness.operation_sha256(),
            self.epoch.stable,
            &self.raw.client,
            pending,
        )?;
        if Instant::now() >= self.raw.deadline {
            return Err(TransportError::Deadline);
        }
        // Full actual post proof BEFORE the final fresh manager state,
        // so a long artifact/payload proof cannot age that observation.
        let fresh = self
            .historical_service(record, witness, lane)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        if !same_lifecycle_observation(&initial, &fresh) || result.done.after(Some(&fresh)) != after
        {
            return Err(TransportError::Stale);
        }
        if let Some(process) = final_proof.started_process() {
            // Positive actual payload's original held MainPID PIDFD,
            // exact own unit+new invocation, no numeric PID fallback.
            self.verify_main_pidfd(&tag.key, &fresh, process).await?;
        }
        let paths = self.unit_paths().await?;
        let pending = final_proof
            .current_cutover(&tag.key, record, &tag.epoch, &paths, &fresh, &result.done)
            .await?;
        if tag.operation == Operation::TryRestart {
            self.require_restart_origin_exited(witness, &result.done)?;
        }
        tag.current(
            record,
            witness.operation(),
            witness.operation_sha256(),
            self.epoch.stable,
            &self.raw.client,
            pending,
        )?;
        if Instant::now() >= self.raw.deadline {
            return Err(TransportError::Deadline);
        }
        // Last concrete native proof, then outer original Admin/current
        // root/owner/raw drain on this exact reference before the result.
        Ok(LifecycleFinalObserved {
            tag: tag.clone(),
            job_id: result.done.job_id(),
            loaded: fresh,
            rechecked: true,
        })
    }

    async fn definition_current<W: definition_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        tag: &DefinitionRefTag,
    ) -> Checked<()> {
        tag.current(plan, self.epoch.stable, &self.raw.client)?;
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pending_definition(&tag.key, plan, &tag.epoch, &paths)
            .await?;
        tag.pending_current(pending)
    }
    async fn definition_state_links(
        &mut self,
        key: &UnitKey,
        expected: UnitFileObservation,
    ) -> Checked<()> {
        if self.file_state(key).await? != expected
            || self.links(key, false).await?
            || self.links(key, true).await?
        {
            return Err(TransportError::UnexpectedState);
        }
        Ok(())
    }
    async fn definition_cutover<W: definition_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        tag: &DefinitionRefTag,
    ) -> Checked<()> {
        tag.current(plan, self.epoch.stable, &self.raw.client)?;
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_cutover_definition(&tag.key, plan, &tag.epoch, &paths)
            .await?;
        // A short current custody/approval check is still actual native
        // I/O; preserve the same absolute deadline at this cutover.
        if Instant::now() >= self.raw.deadline {
            return Err(TransportError::Deadline);
        }
        tag.pending_current(pending)
    }
    async fn definition_positive<W: definition_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        tag: &DefinitionRefTag,
    ) -> Checked<()> {
        tag.current(plan, self.epoch.stable, &self.raw.client)?;
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_positive_definition(&tag.key, plan, &tag.epoch, &paths)
            .await?;
        // Full original positive work is synchronous native evidence.
        // A stalled proof may overrun the absolute session; no later
        // raw mutation or successful observation can use it then.
        if Instant::now() >= self.raw.deadline {
            return Err(TransportError::Deadline);
        }
        tag.pending_current(pending)
    }
    async fn definition_disabled_links(&mut self, key: &UnitKey) -> Checked<()> {
        self.definition_state_links(key, UnitFileObservation::Disabled)
            .await
    }
    // Historical boot-aware disk observation only. The sealed concrete
    // OwnedDefinition separately proves the original actual native link
    // (or strict absence), not just these authenticated manager replies.
    // C3's disabled/negative definition helpers remain unchanged.
    async fn historical_state_links(
        &mut self,
        key: &UnitKey,
        record: &ActivationRecord,
    ) -> Checked<()> {
        if FileState::historical(record) == FileState::Disabled {
            return self.definition_disabled_links(key).await;
        }
        if self.file_state(key).await? != UnitFileObservation::Enabled
            || !self.links(key, false).await?
            || self.links(key, true).await?
        {
            return Err(TransportError::UnexpectedState);
        }
        Ok(())
    }
    async fn definition_unloaded(
        &mut self,
        key: &UnitKey,
        expected: UnitFileObservation,
        purpose: SessionPurpose,
    ) -> Checked<UnitPaths> {
        if self.lookup(key).await? != UnitLookup::NotLoaded {
            return Err(TransportError::UnexpectedState);
        }
        // v257 GetUnitFileLinks is a dry-run disable; ENOENT is
        // non-fatal inside its native scan for leftover symlinks. Require
        // both exact empty array replies even for reported-absent units.
        // This still does not establish actual native absence or ownership.
        self.definition_state_links(key, expected).await?;
        let paths = self.unit_paths().await?;
        // Read-only activation planning uses a passive session budget.
        // Its definition-specific absence observation still requires the
        // same cached host root; actual apply current checks it already.
        if purpose == SessionPurpose::Passive {
            self.require_definition_control_group().await?;
        }
        Ok(paths)
    }
    // Fixed passive boot-enable lane only: the exact owned service must
    // be genuinely NotLoaded and reported disabled, with no links. Do
    // not query its Unit/Service properties, load it or acquire a reference.
    #[allow(dead_code)]
    async fn boot_observation(
        &mut self,
        key: &UnitKey,
        purpose: SessionPurpose,
    ) -> Checked<BootManagerObservation> {
        let paths = self.unit_paths().await?;
        if self.lookup(key).await? != UnitLookup::NotLoaded {
            return Err(TransportError::UnexpectedState);
        }
        let [multi_user, shutdown] = manager::boot_target_keys();
        let multi_reply = self
            .dependency_reply(&multi_user)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        let aliases = manager::check_boot_target_reply(&multi_user, &multi_reply)?;
        let shutdown = match self.dependency_reply(&shutdown).await? {
            None => BootShutdownState::NotLoaded,
            Some(reply) => {
                manager::check_start_dependency_reply(&shutdown, &reply)?;
                BootShutdownState::InactiveIdle
            }
        };
        // Fresh exact own negative state and both link reads after the
        // target observations. They must not silently load or retarget
        // the own unit or change its ordered search paths.
        let final_paths = self
            .definition_unloaded(key, UnitFileObservation::Disabled, purpose)
            .await?;
        if final_paths.paths() != paths.paths() {
            return Err(TransportError::Stale);
        }
        Ok(BootManagerObservation::observed(
            key,
            self.epoch.stable,
            &self.raw.client,
            paths,
            aliases,
            shutdown,
        ))
    }

    async fn boot_disk_state(&mut self, key: &UnitKey, enabled: bool) -> Checked<()> {
        if !enabled {
            return self.definition_disabled_links(key).await;
        }
        if self.file_state(key).await? != UnitFileObservation::Enabled
            || !self.links(key, false).await?
            || self.links(key, true).await?
        {
            return Err(TransportError::UnexpectedState);
        }
        Ok(())
    }

    // Fixed target and fresh own disk/link observation. This is not a
    // loaded-service proof, and never loads an own unit or calls GetAll
    // on its Service object before the concrete actual native custody.
    async fn boot_disk_sample(&mut self, key: &UnitKey, enabled: bool) -> Checked<BootDiskSample> {
        let paths = self.unit_paths().await?;
        let lookup = self.lookup(key).await?;
        let [target, shutdown] = manager::boot_target_keys();
        let target_reply = self
            .dependency_reply(&target)
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        let aliases = manager::check_boot_target_reply(&target, &target_reply)?;
        let shutdown = match self.dependency_reply(&shutdown).await? {
            None => BootShutdownState::NotLoaded,
            Some(reply) => {
                manager::check_start_dependency_reply(&shutdown, &reply)?;
                BootShutdownState::InactiveIdle
            }
        };
        self.boot_disk_state(key, enabled).await?;
        if self.lookup(key).await? != lookup || self.unit_paths().await?.paths() != paths.paths() {
            return Err(TransportError::Stale);
        }
        Ok(BootDiskSample {
            paths,
            lookup,
            aliases,
            shutdown,
        })
    }

    // The old loaded Enabled cache is separate from the freshly
    // observed disk links. Historical Disable is a reduction, not
    // positive current policy or executable trust. The loaded view may
    // remain the exact old inactive/failed enabled view after unlink;
    // never fall back to accepting the opposite cached UnitFileState.
    async fn quiet_boot_loaded(
        &mut self,
        key: &UnitKey,
        original: &ActivationRecord,
        paths: &UnitPaths,
        check_short: impl FnOnce(&UnitPaths) -> bundle_core::Result<()>,
    ) -> Checked<LoadedObservation> {
        if FileState::historical(original) != FileState::Enabled {
            return Err(TransportError::UnexpectedState);
        }
        let expectation = original.manager_expectation();
        let unit = self
            .unit(key, FileState::Enabled)
            .await?
            .ok_or(TransportError::Stale)?;
        unit.match_expectation(&expectation)?;
        let fresh_paths = self.unit_paths().await?;
        if fresh_paths.paths() != paths.paths() {
            return Err(TransportError::Stale);
        }
        // Exact actual original owned fragment/record/link-phase proof.
        // The historical static predicates below are still mandatory.
        check_short(&fresh_paths).map_err(|_| TransportError::HostChanged)?;
        let message = self
            .raw
            .call(
                &self.epoch.owner,
                key.object_path(),
                PROPERTIES,
                "GetAll",
                &SERVICE,
            )
            .await?
            .required()?;
        let loaded = manager::check_historical_service_reply(&expectation, unit, &message)?;
        if !matches!(
            manager_jobs::before(Operation::Stop, &loaded),
            manager_jobs::Preflight::NotRunningNeedsEmptyCgroup(_)
        ) || self.unit(key, FileState::Enabled).await?.as_ref() != Some(loaded.unit())
        {
            return Err(TransportError::UnexpectedState);
        }
        Ok(loaded)
    }

    async fn disable_boot_baseline(
        &mut self,
        witness: &BootDisablePlanningWitness<'_>,
    ) -> Checked<BootDisableObservation> {
        if witness.epoch() != &self.epoch.stable {
            return Err(TransportError::Stale);
        }
        let key = witness.key();
        let before = self.boot_disk_sample(key, true).await?;
        witness
            .current_full(&before.paths)
            .map_err(|_| TransportError::HostChanged)?;
        let after = self.boot_disk_sample(key, true).await?;
        if !before.same_targets(&after)
            || (before.lookup == UnitLookup::NotLoaded && after.lookup != UnitLookup::NotLoaded)
        {
            return Err(TransportError::Stale);
        }
        let loaded = if after.lookup == UnitLookup::Loaded {
            Some(
                self.quiet_boot_loaded(key, witness.record(), &after.paths, |paths| {
                    witness.current_short(paths)
                })
                .await?,
            )
        } else {
            None
        };
        // Only the loaded lane had intervening Unit/Service reads.
        // For genuine NotLoaded, the already fresh exact after-sample
        // is the final disk/target observation.
        let final_disk = if loaded.is_some() {
            let final_disk = self.boot_disk_sample(key, true).await?;
            if !after.same_targets(&final_disk) || after.lookup != final_disk.lookup {
                return Err(TransportError::Stale);
            }
            final_disk
        } else {
            after
        };
        witness
            .current_short(&final_disk.paths)
            .map_err(|_| TransportError::HostChanged)?;
        Ok(BootDisableObservation::from_verified(
            key,
            self.epoch.stable,
            &self.raw.client,
            final_disk,
            loaded,
        ))
    }

    async fn observe_boot_cut(
        &mut self,
        request: &BootCutRequest<'_, '_>,
    ) -> Checked<BootCutObserved> {
        let baseline = request.baseline();
        let key = request.key();
        let kind = request.kind();
        let operation = request.operation();
        if baseline.operation() != operation
            || baseline.key() != key
            || baseline.epoch() != &self.epoch.stable
            || baseline.client() != self.raw.client
            || request.epoch() != &self.epoch.stable
            || self.definition_reserved
            || self.lifecycle_reserved
            || self.lifecycle_job_reserved
            || self.raw.job_watch.is_some()
            || self.deactivation_cut.is_some()
        {
            return Err(TransportError::Stale);
        }
        let identity = BootCutIdentity {
            key: key.clone(),
            operation,
            operation_sha256: request.operation_sha256().to_owned(),
            pending_sha256: *request.pending_sha256(),
            epoch: self.epoch.stable,
            client: self.raw.client.clone(),
        };
        let (index, unloaded_seen) = match &self.boot_cut {
            None => (0, baseline.loaded().is_none()),
            Some(state) if state.identity == identity && state.latest.is_none() => {
                (state.next, state.unloaded_seen)
            }
            _ => return Err(TransportError::Stale),
        };
        if operation.cuts().get(index) != Some(&kind) {
            return Err(TransportError::UnexpectedState);
        }
        let enabled = operation.disk_enabled(kind)?;
        let validate = |sample: &BootDiskSample| -> Checked<()> {
            if sample.paths.paths() != baseline.paths().paths()
                || sample.aliases != baseline.aliases()
                || sample.shutdown != baseline.shutdown()
                || (unloaded_seen && sample.lookup != UnitLookup::NotLoaded)
            {
                return Err(TransportError::Stale);
            }
            Ok(())
        };
        let before = self.boot_disk_sample(key, enabled).await?;
        validate(&before)?;
        // One full actual native phase, before any loaded Service read,
        // between exact fresh authenticated target/disk observations.
        request
            .current_full(&before.paths)
            .map_err(|_| TransportError::HostChanged)?;
        let after = self.boot_disk_sample(key, enabled).await?;
        validate(&after)?;
        if !before.same_targets(&after)
            || (before.lookup == UnitLookup::NotLoaded && after.lookup != UnitLookup::NotLoaded)
        {
            return Err(TransportError::Stale);
        }
        if after.lookup == UnitLookup::Loaded {
            let original = baseline.loaded().ok_or(TransportError::Stale)?;
            let fresh = self
                .quiet_boot_loaded(key, request.record(), &after.paths, |paths| {
                    request.current_short(paths)
                })
                .await?;
            if !same_lifecycle_observation(original, &fresh) {
                return Err(TransportError::Stale);
            }
        }
        let final_disk = if after.lookup == UnitLookup::Loaded {
            // The actual loaded historical view needs another fresh
            // disk/target observation after the intervening Service read.
            let final_disk = self.boot_disk_sample(key, enabled).await?;
            validate(&final_disk)?;
            if !after.same_targets(&final_disk) || after.lookup != final_disk.lookup {
                return Err(TransportError::Stale);
            }
            final_disk
        } else {
            // No loaded Service read or intervening action: keep the
            // already fresh exact NotLoaded after-sample.
            after
        };
        request
            .current_short(&final_disk.paths)
            .map_err(|_| TransportError::HostChanged)?;
        let tag = BootCutTag {
            identity: identity.clone(),
            kind,
            index,
            slot_sha256: request.slot_sha256(),
        };
        self.boot_cut = Some(BootCutReservation {
            identity,
            next: index,
            latest: Some(tag.clone()),
            unloaded_seen: unloaded_seen || final_disk.lookup == UnitLookup::NotLoaded,
        });
        let loaded_cache = match final_disk.lookup {
            UnitLookup::NotLoaded => "unloaded",
            UnitLookup::Loaded => "retained_old_enabled",
        };
        Ok(BootCutObserved {
            tag,
            paths: final_disk.paths,
            loaded_cache,
        })
    }

    async fn observe_deactivation_cut(
        &mut self,
        request: &DeactivationCutRequest<'_, '_>,
    ) -> Checked<DeactivationCutObserved> {
        let baseline = request.baseline();
        let key = request.key();
        let kind = request.kind();
        if baseline.key() != key
            || baseline.epoch() != &self.epoch.stable
            || baseline.client != self.raw.client
            || request.epoch() != &self.epoch.stable
            || self.definition_reserved
            || self.lifecycle_reserved
            || self.lifecycle_job_reserved
            || self.raw.job_watch.is_some()
            || self.boot_cut.is_some()
        {
            return Err(TransportError::Stale);
        }
        let identity = DeactivationCutIdentity {
            key: key.clone(),
            operation_sha256: request.operation_sha256().into(),
            pending_sha256: *request.pending_sha256(),
            epoch: self.epoch.stable,
            client: self.raw.client.clone(),
        };
        let index = match &self.deactivation_cut {
            None => 0,
            Some(state) if state.identity == identity && state.latest.is_none() => state.next,
            _ => return Err(TransportError::Stale),
        };
        if DEACTIVATION_CUTS.get(index) != Some(&kind) {
            return Err(TransportError::UnexpectedState);
        }
        let expected = kind.expected().file_state();
        let before = self
            .definition_unloaded(key, expected, SessionPurpose::Lifecycle)
            .await?;
        if before.paths() != baseline.paths().paths() {
            return Err(TransportError::Stale);
        }
        request
            .current_full(&before)
            .map_err(|_| TransportError::HostChanged)?;
        if Instant::now() >= self.raw.deadline {
            return Err(TransportError::Deadline);
        }
        let after = self
            .definition_unloaded(key, expected, SessionPurpose::Lifecycle)
            .await?;
        if after.paths() != before.paths() || self.epoch.stable != identity.epoch {
            return Err(TransportError::Stale);
        }
        request
            .current_short(&after)
            .map_err(|_| TransportError::HostChanged)?;
        let tag = DeactivationCutTag {
            identity: identity.clone(),
            kind,
            index,
            slot_sha256: request.slot_sha256(),
        };
        self.deactivation_cut = Some(DeactivationCutReservation {
            identity,
            next: index,
            latest: Some(tag.clone()),
        });
        Ok(DeactivationCutObserved { tag, paths: after })
    }

    async fn observe_definition<W: definition_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        tag: &DefinitionRefTag,
        trace: &mut DefinitionTrace,
    ) -> Checked<DefinitionObserved> {
        trace.advance(DefinitionStage::PairBefore);
        self.definition_current(plan, witness, tag).await?;
        trace.advance(DefinitionStage::DisabledBefore);
        self.definition_disabled_links(&tag.key).await?;
        let loaded = self
            .service(plan, witness, FileState::Disabled, Some(&mut *trace))
            .await?
            .ok_or(TransportError::UnexpectedState)?;
        trace.advance(DefinitionStage::LoadedShape);
        fresh_definition_shape(
            loaded.unit().phase(),
            loaded.unit().job(),
            loaded.unit().freezer(),
            loaded.unit().invocation_id(),
            loaded.main_pid(),
            loaded.control_pid(),
            loaded.outcome(),
        )?;
        trace.advance(DefinitionStage::MountDependencies);
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pending_definition(&tag.key, plan, &tag.epoch, &paths)
            .await?;
        tag.pending_current(pending)?;
        let actual = witness
            .actual_mount_dependencies(&tag.key, plan, &tag.epoch, &paths)
            .await?;
        loaded.unit().check_actual_mount_dependencies(&actual)?;
        trace.advance(DefinitionStage::DisabledAfter);
        self.definition_disabled_links(&tag.key).await?;
        trace.advance(DefinitionStage::PairAfter);
        self.definition_current(plan, witness, tag).await?;
        Ok(DefinitionObserved {
            tag: tag.clone(),
            loaded,
            rechecked: false,
        })
    }
    async fn reference_definition<W: definition_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        trace: &mut DefinitionTrace,
    ) -> Checked<DefinitionObserved> {
        if self.definition_reserved || self.deactivation_cut.is_some() {
            return Err(TransportError::Stale);
        }
        // One-shot reservation consumed even if a preflight check fails.
        // Any failure poisons the connection at Manager transaction level.
        self.definition_reserved = true;
        trace.advance(DefinitionStage::InitialPending);
        let key = UnitKey::from_id(plan.manager_expectation().id())?;
        let paths = self.unit_paths().await?;
        let pending = witness
            .current_pending_definition(&key, plan, &self.epoch.stable, &paths)
            .await?;
        let tag = DefinitionRefTag::new(plan, self.epoch.stable, &self.raw.client, pending)?;
        // Full original positive proof only at the actual RefUnit
        // cutover. Perform the final exact manager-negative observation
        // *after* this potentially expensive proof, with fresh ordered
        // UnitPaths and the same short original pending/owned pin.
        trace.advance(DefinitionStage::FullPositive);
        self.definition_positive(plan, witness, &tag).await?;
        trace.advance(DefinitionStage::TargetUnloaded);
        // Definition bytes are already durably owned by the witness.
        // Manager-reported NotLoaded is not a filesystem absence proof.
        if self.lookup(&tag.key).await? != UnitLookup::NotLoaded {
            return Err(TransportError::UnexpectedState);
        }
        self.definition_disabled_links(&tag.key).await?;
        trace.advance(DefinitionStage::PreReferenceCutover);
        self.definition_cutover(plan, witness, &tag).await?;
        trace.advance(DefinitionStage::PreReferenceAuth);
        self.current(SessionPurpose::Definition).await?;
        trace.advance(DefinitionStage::WireReference);
        self.raw
            .reference_definition(&self.epoch.owner, &tag.key, &mut trace.wire)
            .await?;
        trace.advance(DefinitionStage::PostAckEpoch);
        self.current(SessionPurpose::Definition).await?;
        let observed = self.observe_definition(plan, witness, &tag, trace).await?;
        self.definition_reference = Some(tag);
        Ok(observed)
    }
    // After native lock reacquisition, re-observe under the exact same
    // still-held reference. No second RefUnit or other manager mutation.
    async fn recheck_referenced_definition<W: definition_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        previous: &DefinitionObserved,
        trace: &mut DefinitionTrace,
    ) -> Checked<DefinitionObserved> {
        if self.definition_recheck_reserved
            || previous.rechecked
            || self.definition_reference.as_ref() != Some(&previous.tag)
        {
            return Err(TransportError::Stale);
        }
        self.definition_recheck_reserved = true;
        previous
            .tag
            .current(plan, self.epoch.stable, &self.raw.client)?;
        // One final full positive proof under the reacquired original
        // lock BEFORE the exact final typed loaded observation and short
        // original pins. No long full rehash can age that observation.
        trace.advance(DefinitionStage::FullPositive);
        self.definition_positive(plan, witness, &previous.tag)
            .await?;
        let mut observed = self
            .observe_definition(plan, witness, &previous.tag, trace)
            .await?;
        trace.advance(DefinitionStage::FinalComparison);
        if observed.tag != previous.tag || observed.loaded != previous.loaded {
            return Err(TransportError::Stale);
        }
        trace.advance(DefinitionStage::FinalCutover);
        self.definition_cutover(plan, witness, &previous.tag)
            .await?;
        // The outer transaction still rechecks the original Admin,
        // authenticated current epoch and raw drain before the result.
        observed.rechecked = true;
        Ok(observed)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        // Explicit ordering: shutdown the actual retained socket before
        // RawBus's stream/connection fields are released. HostCustody's
        // subsequent Drop is a no-op, so no repeated shutdown or retry.
        self.epoch.host.close();
    }
}

// Only the concrete native retained ServiceMainPin can implement this.
// No arbitrary File or fixture can become actual process authority.
mod main_pidfd_gate {
    use super::*;
    pub(in crate::service) trait Sealed {
        fn pid(&self) -> u32;
        fn key(&self) -> &UnitKey;
        fn invocation_id(&self) -> &[u8; 16];
        fn pidfd(&self) -> BorrowedFd<'_>;
        fn current(&self) -> Checked<()>;
        fn authority_sha256(&self) -> &[u8; 32];
        fn exited(&self) -> Checked<bool>;
    }
}
// The concrete lifecycle proofs retain the actual root-owned historical
// pair and, for a mutation, the operation-specific durable fence.
// No caller raw name, synthetic record/plan or bool supplies authority.
mod lifecycle_gate {
    use super::*;
    pub(in crate::service) trait Owned {
        async fn current_fragment(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<()>;
    }
    // Actual positive planning witness, separately retaining the native
    // historical root/mount boundaries and either quiescence for Start
    // or the current exact own running signed payload for TryRestart.
    // No current-policy approval synthesized by the manager, no arbitrary
    // mount list or status-only witness as a StartPlanning proof.
    pub(in crate::service) trait StartPlanning: Owned {
        type MainPin: main_pidfd_gate::Sealed;
        fn restarting_process(&self) -> Option<&Self::MainPin>;
        async fn actual_start_mount_dependencies(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<Vec<String>>;
    }
    pub(in crate::service) trait Fenced: Owned {
        type MainPin: main_pidfd_gate::Sealed;
        fn operation(&self) -> Operation;
        fn operation_sha256(&self) -> &str;
        // Actual canonical held pending bytes SHA, including nonce. The
        // exact own historical pair/marker remains valid across legitimate
        // cgroup state transitions; preflight separately proves pre-state.
        async fn current_pending(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<[u8; 32]>;
        async fn current_preflight(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
            observed: Option<&LoadedObservation>,
        ) -> Checked<()>;
        // Short actual current original marker/pre-state and (Start)
        // positive policy/account/guard/held artifact custody AFTER
        // final target state/dependencies or old PIDFD membership.
        // Stop requires historical own reduction only, no new policy.
        async fn current_pre_attempt(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
            observed: Option<&LoadedObservation>,
        ) -> Checked<[u8; 32]>;
        async fn actual_mount_dependencies(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<Vec<String>>;
        fn stopping_process(&self) -> Option<&Self::MainPin>;
    }
    // A different concrete proof for actual post-operation state, same
    // original FencedLifecycle and correlated job. No synthetic bool,
    // process number alone, raw hash, or caller-created FinalObserved.
    pub(in crate::service) trait Final {
        type MainPin: main_pidfd_gate::Sealed;
        fn started_process(&self) -> Option<&Self::MainPin>;
        // Full actual post: Start current positive+new signed payload,
        // actual populated cgroup/resource and genuine PIDFD; Stop
        // original pidfd exit and actual own absent/recursive empty.
        async fn current_final(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
            observed: &LoadedObservation,
            job: &ReportedDone,
        ) -> Checked<[u8; 32]>;
        // Short actual custody/post-state after fresh typed manager and
        // PIDFD mapping, no duplicate full tree/hash. Same marker SHA.
        async fn current_cutover(
            &self,
            key: &UnitKey,
            record: &ActivationRecord,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
            observed: &LoadedObservation,
            job: &ReportedDone,
        ) -> Checked<[u8; 32]>;
    }
}

// Sole concrete lifecycle/native adapters. The manager never manufactures
// a local proof or accepts a digest/boolean as its substitute. Every
// inherent method validates the actual retained store/process/fence
// evidence; only the fixed error class crosses the manager boundary.
impl main_pidfd_gate::Sealed for super::store::ServiceMainPin<'_> {
    fn pid(&self) -> u32 {
        super::store::ServiceMainPin::pid(self)
    }
    fn key(&self) -> &UnitKey {
        super::store::ServiceMainPin::key(self)
    }
    fn invocation_id(&self) -> &[u8; 16] {
        super::store::ServiceMainPin::invocation_id(self)
    }
    fn pidfd(&self) -> BorrowedFd<'_> {
        super::store::ServiceMainPin::pidfd(self)
    }
    fn current(&self) -> Checked<()> {
        super::store::ServiceMainPin::current(self).map_err(|_| TransportError::HostChanged)
    }
    fn authority_sha256(&self) -> &[u8; 32] {
        super::store::ServiceMainPin::authority_sha256(self)
    }
    fn exited(&self) -> Checked<bool> {
        super::store::ServiceMainPin::exited(self).map_err(|_| TransportError::HostChanged)
    }
}

impl lifecycle_gate::Owned for super::store::OwnedObservation<'_> {
    async fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<()> {
        super::store::OwnedObservation::current_fragment(self, key, record, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
}

impl lifecycle_gate::Owned for super::store::StartPlanningWitness<'_> {
    async fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<()> {
        super::store::StartPlanningWitness::current_fragment(self, key, record, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
}
impl<'a> lifecycle_gate::StartPlanning for super::store::StartPlanningWitness<'a> {
    type MainPin = super::store::ServiceMainPin<'a>;
    fn restarting_process(&self) -> Option<&Self::MainPin> {
        None
    }
    async fn actual_start_mount_dependencies(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<Vec<String>> {
        super::store::StartPlanningWitness::actual_start_mount_dependencies(
            self, key, record, epoch, paths,
        )
        .map_err(|_| TransportError::HostChanged)
    }
}

impl lifecycle_gate::Owned for super::store::RestartPlanningWitness<'_> {
    async fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<()> {
        super::store::RestartPlanningWitness::current_fragment(self, key, record, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
}
impl<'a> lifecycle_gate::StartPlanning for super::store::RestartPlanningWitness<'a> {
    type MainPin = super::store::ServiceMainPin<'a>;
    fn restarting_process(&self) -> Option<&Self::MainPin> {
        super::store::RestartPlanningWitness::restarting_process(self)
    }
    async fn actual_start_mount_dependencies(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<Vec<String>> {
        super::store::RestartPlanningWitness::actual_start_mount_dependencies(
            self, key, record, epoch, paths,
        )
        .map_err(|_| TransportError::HostChanged)
    }
}

impl lifecycle_gate::Owned for super::store::FencedLifecycle<'_> {
    async fn current_fragment(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<()> {
        super::store::FencedLifecycle::current_fragment(self, key, record, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
}
impl<'a> lifecycle_gate::Fenced for super::store::FencedLifecycle<'a> {
    type MainPin = super::store::ServiceMainPin<'a>;

    fn operation(&self) -> Operation {
        super::store::FencedLifecycle::operation(self)
    }
    fn operation_sha256(&self) -> &str {
        super::store::FencedLifecycle::operation_sha256(self)
    }
    async fn current_pending(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<[u8; 32]> {
        super::store::FencedLifecycle::current_pending(self, key, record, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
    async fn current_preflight(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: Option<&LoadedObservation>,
    ) -> Checked<()> {
        super::store::FencedLifecycle::current_preflight(self, key, record, epoch, paths, observed)
            .map_err(|_| TransportError::HostChanged)
    }
    async fn current_pre_attempt(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: Option<&LoadedObservation>,
    ) -> Checked<[u8; 32]> {
        super::store::FencedLifecycle::current_pre_attempt(
            self, key, record, epoch, paths, observed,
        )
        .map_err(|_| TransportError::HostChanged)
    }
    async fn actual_mount_dependencies(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<Vec<String>> {
        super::store::FencedLifecycle::actual_mount_dependencies(self, key, record, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
    fn stopping_process(&self) -> Option<&Self::MainPin> {
        super::store::FencedLifecycle::stopping_process(self)
    }
}

impl<'a> lifecycle_gate::Final for super::store::FinalLifecycleProof<'a> {
    type MainPin = super::store::ServiceMainPin<'a>;

    fn started_process(&self) -> Option<&Self::MainPin> {
        super::store::FinalLifecycleProof::started_process(self)
    }
    async fn current_final(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: &LoadedObservation,
        job: &ReportedDone,
    ) -> Checked<[u8; 32]> {
        super::store::FinalLifecycleProof::current_final(
            self, key, record, epoch, paths, observed, job,
        )
        .map_err(|_| TransportError::HostChanged)
    }
    async fn current_cutover(
        &self,
        key: &UnitKey,
        record: &ActivationRecord,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
        observed: &LoadedObservation,
        job: &ReportedDone,
    ) -> Checked<[u8; 32]> {
        super::store::FinalLifecycleProof::current_cutover(
            self, key, record, epoch, paths, observed, job,
        )
        .map_err(|_| TransportError::HostChanged)
    }
}

// The sole definition implementor owns its exact protected record/unit
// and retained native descriptors with the original durable marker.
mod fragment_gate {
    use super::*;
    pub(in crate::service) trait Sealed {
        async fn current(
            &self,
            key: &UnitKey,
            plan: &ActivationPlan,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<()>;
    }
}

// The concrete PublishedDefinition additionally proves actual native
// mount boundaries from the held installation, separately from strings.
mod definition_gate {
    use super::*;
    pub(in crate::service) trait Sealed: fragment_gate::Sealed {
        // Actual original short pair/fence/UnitPath/cgroup proof, with
        // canonical pending bytes SHA. Intermediate observation does not
        // need another positive policy/account/guard/tree traversal.
        async fn current_pending_definition(
            &self,
            key: &UnitKey,
            plan: &ActivationPlan,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<[u8; 32]>;
        // Short actual current policy/account/guard/held-artifact and
        // original pair/marker/cgroup/search custody AFTER final typed
        // manager state, without another full artifact/tree rehash.
        async fn current_cutover_definition(
            &self,
            key: &UnitKey,
            plan: &ActivationPlan,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<[u8; 32]>;
        // Exact complete original positive proof, same retained native
        // pair/marker/key/epoch/paths; only the two actual cutovers.
        async fn current_positive_definition(
            &self,
            key: &UnitKey,
            plan: &ActivationPlan,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<[u8; 32]>;
        async fn actual_mount_dependencies(
            &self,
            key: &UnitKey,
            plan: &ActivationPlan,
            epoch: &ManagerEpoch,
            paths: &UnitPaths,
        ) -> Checked<Vec<String>>;
    }
}

impl fragment_gate::Sealed for super::store::PublishedDefinition<'_, '_> {
    async fn current(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<()> {
        self.current_fragment(key, plan, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
}
impl definition_gate::Sealed for super::store::PublishedDefinition<'_, '_> {
    async fn current_pending_definition(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<[u8; 32]> {
        super::store::PublishedDefinition::current_pending_definition(self, key, plan, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
    async fn current_cutover_definition(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<[u8; 32]> {
        super::store::PublishedDefinition::current_cutover_definition(self, key, plan, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
    async fn current_positive_definition(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<[u8; 32]> {
        // Explicit concrete caller; no generic flag or proof constructor.
        super::store::PublishedDefinition::current_positive_definition(
            self, key, plan, epoch, paths,
        )
        .map_err(|_| TransportError::HostChanged)
    }
    async fn actual_mount_dependencies(
        &self,
        key: &UnitKey,
        plan: &ActivationPlan,
        epoch: &ManagerEpoch,
        paths: &UnitPaths,
    ) -> Checked<Vec<String>> {
        super::store::PublishedDefinition::actual_mount_dependencies(self, key, plan, epoch, paths)
            .map_err(|_| TransportError::HostChanged)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SessionPurpose {
    Passive,
    Definition,
    Lifecycle,
}
impl SessionPurpose {
    fn limit(self) -> Duration {
        match self {
            Self::Passive => TRANSACTION_TIMEOUT,
            Self::Definition => DEFINITION_TIMEOUT,
            Self::Lifecycle => LIFECYCLE_TIMEOUT,
        }
    }
    fn requires_host_root(self) -> bool {
        matches!(self, Self::Definition | Self::Lifecycle)
    }
    fn lifecycle_headroom(self, remaining: Duration) -> Checked<()> {
        if self != Self::Lifecycle {
            return Err(TransportError::UnexpectedState);
        }
        if remaining < LIFECYCLE_HEADROOM {
            return Err(TransportError::Deadline);
        }
        Ok(())
    }
    fn definition_headroom(self, remaining: Duration) -> Checked<()> {
        if self != Self::Definition {
            return Err(TransportError::UnexpectedState);
        }
        if remaining < DEFINITION_HEADROOM {
            return Err(TransportError::Deadline);
        }
        Ok(())
    }
}

/// One non-reconnectable private manager observation/reference session.
/// Any transport, endpoint, property or timeout failure poisons it. The
/// runtime and the retained stream are dropped together without waiting for
/// a read-only metadata worker that may have stalled at a kernel boundary.
pub(super) struct Manager {
    runtime: Option<tokio::runtime::Runtime>,
    session: Option<Session>,
    deadline: Instant,
    purpose: SessionPurpose,
}
impl Manager {
    pub(super) fn open() -> Checked<Self> {
        Self::open_for(SessionPurpose::Passive)
    }
    // Definition transaction only. A fixed initial 120s manager budget,
    // never renewed or reconnected; per-call limit remains five seconds.
    // This does not preempt a stalled synchronous native storage syscall
    // in the concrete future witness. Every raw send independently checks
    // the original deadline, so no new send can occur after expiry.
    pub(super) fn open_definition() -> Checked<Self> {
        Self::open_for(SessionPurpose::Definition)
    }
    #[allow(dead_code)] // Concrete lifecycle caller is not yet wired.
    pub(super) fn open_lifecycle() -> Checked<Self> {
        Self::open_for(SessionPurpose::Lifecycle)
    }
    fn open_for(purpose: SessionPurpose) -> Checked<Self> {
        let deadline = Instant::now() + purpose.limit();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| TransportError::Unavailable)?;
        let result = runtime.block_on(async {
            tokio::time::timeout_at(deadline.into(), Session::open(deadline, purpose))
                .await
                .map_err(|_| TransportError::Deadline)?
        });
        match result {
            Ok(session) if Instant::now() < deadline => Ok(Self {
                runtime: Some(runtime),
                session: Some(session),
                deadline,
                purpose,
            }),
            Ok(session) => {
                drop(session);
                runtime.shutdown_background();
                Err(TransportError::Deadline)
            }
            Err(e) => {
                runtime.shutdown_background();
                Err(e)
            }
        }
    }
    fn transact<T>(&mut self, action: impl AsyncFnOnce(&mut Session) -> Checked<T>) -> Checked<T> {
        let deadline = self.deadline;
        let purpose = self.purpose;
        if Instant::now() >= deadline {
            self.poison();
            return Err(TransportError::Deadline);
        }
        let session = self.session.as_mut().ok_or(TransportError::Stale)?;
        let runtime = self.runtime.as_ref().ok_or(TransportError::Stale)?;
        let result = runtime.block_on(async {
            tokio::time::timeout_at(deadline.into(), async {
                session.current(purpose).await?;
                let value = action(session).await?;
                session.current(purpose).await?;
                Ok(value)
            })
            .await
            .map_err(|_| TransportError::Deadline)?
        });
        if result.is_err() || Instant::now() >= deadline {
            self.poison();
            return result.and(Err(TransportError::Deadline));
        }
        result
    }
    fn poison(&mut self) {
        drop(self.session.take());
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
    fn administrator_anchor(&mut self, admin: &Administrator) -> Checked<Arc<AdministratorAnchor>> {
        let result = (|| {
            if Instant::now() >= self.deadline {
                return Err(TransportError::Deadline);
            }
            self.session
                .as_ref()
                .ok_or(TransportError::Stale)?
                .epoch
                .host
                .proof()?
                .administrator_anchor(admin)
                .map_err(|_| TransportError::HostChanged)
        })();
        if result.is_err() {
            self.poison();
        }
        result
    }
    /// Check the original passive observation deadline after the final
    /// synchronous native custody/render. No new query, new session,
    /// renewal or authority to perform any mutation.
    pub(super) fn require_passive_live(&mut self) -> Checked<()> {
        let result = if self.session.is_none() {
            Err(TransportError::Stale)
        } else if self.purpose != SessionPurpose::Passive {
            Err(TransportError::UnexpectedState)
        } else if Instant::now() >= self.deadline {
            Err(TransportError::Deadline)
        } else {
            Ok(())
        };
        if result.is_err() {
            self.poison();
        }
        result
    }
    /// Check the original absolute definition deadline after a full
    /// synchronous native proof and immediately before the next actual
    /// definition stage/publication/reference/clear operation. This does
    /// not extend the session, interrupt native I/O, or confer authority.
    pub(super) fn require_definition_live(&mut self) -> Checked<()> {
        let result = if self.session.is_none() {
            Err(TransportError::Stale)
        } else if self.purpose != SessionPurpose::Definition {
            Err(TransportError::UnexpectedState)
        } else if Instant::now() >= self.deadline {
            Err(TransportError::Deadline)
        } else {
            Ok(())
        };
        if result.is_err() {
            self.poison();
        }
        result
    }
    /// Call before the first inert pending stage and again before the
    /// sole durable fence publication, after the actual current proofs.
    /// Time only, not a manager/ownership authorization or new deadline.
    pub(super) fn require_definition_headroom(&mut self) -> Checked<()> {
        let result = if self.session.is_none() {
            Err(TransportError::Stale)
        } else {
            self.purpose
                .definition_headroom(self.deadline.saturating_duration_since(Instant::now()))
        };
        if result.is_err() {
            self.poison();
        }
        result
    }
    /// Actual fixed lifecycle deadline immediately after synchronous
    /// native proof and before a real marker/publication/clear syscall.
    /// No renewal, native I/O cancellation, or authorization.
    #[allow(dead_code)] // Concrete lifecycle caller is not yet wired.
    pub(super) fn require_lifecycle_live(&mut self) -> Checked<()> {
        let result = if self.session.is_none() {
            Err(TransportError::Stale)
        } else if self.purpose != SessionPurpose::Lifecycle {
            Err(TransportError::UnexpectedState)
        } else if Instant::now() >= self.deadline {
            Err(TransportError::Deadline)
        } else {
            Ok(())
        };
        if result.is_err() {
            self.poison();
        }
        result
    }
    /// Final guarded lifecycle marker unlink only, after the concrete
    /// same-reference/job/native reconciliation. Reject an already queued
    /// owner change, target event, unexpected reply or stream loss on
    /// this original watch. This is not a new D-Bus query or a promise
    /// that trusted host activity cannot race a later filesystem syscall.
    pub(super) fn require_lifecycle_clear(
        &mut self,
        observed: &LifecycleFinalObserved,
    ) -> Checked<()> {
        self.require_lifecycle_live()?;
        let result = (|| {
            let runtime = self.runtime.as_ref().ok_or(TransportError::Stale)?;
            let session = self.session.as_mut().ok_or(TransportError::Stale)?;
            let tag = session
                .lifecycle_reference
                .as_ref()
                .ok_or(TransportError::Stale)?;
            let watch = session
                .raw
                .job_watch
                .as_ref()
                .ok_or(TransportError::Stale)?;
            if !observed.rechecked
                || !session.lifecycle_final_reserved
                || !session.lifecycle_job_reserved
                || &observed.tag != tag
                || session.lifecycle_job_id != Some(observed.job_id)
                || tag.epoch != session.epoch.stable
                || tag.client != session.raw.client
                || watch.owner != session.epoch.owner
                || watch.key != tag.key
                || !watch.subscribed
                || !watch.reserved
            {
                return Err(TransportError::Stale);
            }
            // Exactly the existing bounded, non-waiting queue drain on
            // the original connection/runtime, after final local custody.
            runtime.block_on(async { session.raw.drain() })
        })();
        if let Err(error) = result {
            self.poison();
            return Err(error);
        }
        // Keep the original monotonic deadline immediately before unlink.
        self.require_lifecycle_live()
    }
    /// Fixed non-renewable 180s lifecycle session and native fence
    /// cutover headroom. No proof/authority or timeout extension.
    #[allow(dead_code)] // Concrete lifecycle caller is not yet wired.
    pub(super) fn require_lifecycle_headroom(&mut self) -> Checked<()> {
        let result = if self.session.is_none() {
            Err(TransportError::Stale)
        } else {
            self.purpose
                .lifecycle_headroom(self.deadline.saturating_duration_since(Instant::now()))
        };
        if result.is_err() {
            self.poison();
        }
        result
    }
    pub(super) fn activation_epoch(&mut self, admin: &Administrator) -> Checked<ManagerEpoch> {
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let epoch = s.epoch.stable;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            // The read-only activation plan also requires the same actual
            // cached root. Generic passive observations remain unchanged;
            // definition-purpose current already checks it before/after.
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            Ok(epoch)
        })
    }
    /// Positive Start feature probe only, before the durable marker.
    /// Passive status never calls it, and no new descriptor is acquired.
    #[allow(dead_code)] // S3d concrete caller is not yet wired.
    pub(super) fn preflight_start_pidfd(&mut self, admin: &Administrator) -> Checked<()> {
        if self.purpose == SessionPurpose::Definition {
            self.poison();
            return Err(TransportError::UnexpectedState);
        }
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            s.preflight_start_pidfd(purpose).await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await
        })
    }
    /// Bind a previously observed own live MainPID to the exact invocation
    /// using only the retained genuine native PIDFD; no readiness claim.
    #[allow(dead_code)] // S3d concrete native pin is not yet wired.
    pub(super) fn verify_main_pidfd<W: main_pidfd_gate::Sealed>(
        &mut self,
        admin: &Administrator,
        key: &UnitKey,
        observed: &LoadedObservation,
        process: &W,
    ) -> Checked<()> {
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            s.verify_main_pidfd(key, observed, process).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            administrator_current(s.epoch.host.proof()?, &anchor).await
        })
    }
    /// Passive status/historical inspection: no RefUnit, Subscribe,
    /// positive policy or PID1 feature probe.
    #[allow(dead_code)] // Concrete historical caller not yet wired.
    pub(super) fn observe_historical<W: lifecycle_gate::Owned>(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &W,
    ) -> Checked<Option<LoadedObservation>> {
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            let observed = s
                .historical_service(record, witness, HistoricalObservationLane::PassiveReduction)
                .await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })
    }
    /// Read-only positive Start planning and actual pre-fence observation.
    /// One retained authenticated session; no foreign loads, reference,
    /// job, status PID1 probe, or generic unit name.
    #[allow(dead_code)] // Concrete planning caller not yet wired.
    pub(super) fn observe_start_preflight(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &super::store::StartPlanningWitness<'_>,
    ) -> Checked<Option<LoadedObservation>> {
        self.observe_positive_preflight(admin, record, witness, Operation::Start)
    }

    /// Read-only positive restart, never normalize an unloaded/zero-idle
    /// target; original actual running MainPID pin is required.
    pub(super) fn observe_restart_preflight(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &super::store::RestartPlanningWitness<'_>,
    ) -> Checked<LoadedObservation> {
        self.observe_positive_preflight(admin, record, witness, Operation::TryRestart)?
            .ok_or(TransportError::UnexpectedState)
    }

    fn observe_positive_preflight<W: lifecycle_gate::StartPlanning>(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &W,
        operation: Operation,
    ) -> Checked<Option<LoadedObservation>> {
        if self.purpose == SessionPurpose::Definition {
            self.poison();
            return Err(TransportError::UnexpectedState);
        }
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            let observed = s
                .observe_positive_preflight(record, witness, operation)
                .await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            Ok(observed)
        })
    }
    #[allow(dead_code)] // Concrete lifecycle caller not yet wired.
    pub(super) fn reference_lifecycle<W: lifecycle_gate::Fenced>(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &W,
        previous: Option<&LoadedObservation>,
    ) -> LifecycleRefOutcome {
        if let Err(error) = self.require_lifecycle_live() {
            return LifecycleRefOutcome::NotAttempted(error);
        }
        let anchor = match self.administrator_anchor(admin) {
            Ok(anchor) => anchor,
            Err(error) => return LifecycleRefOutcome::NotAttempted(error),
        };
        let mut wire = DefinitionWireTrace::default();
        let result = self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s
                .reference_lifecycle(record, witness, previous, &mut wire)
                .await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        });
        match result {
            Ok(observed) if wire.attempted => LifecycleRefOutcome::ReferencedObserved(observed),
            Ok(_) => LifecycleRefOutcome::AttemptUnknown(TransportError::Stale),
            Err(error) if wire.attempted => LifecycleRefOutcome::AttemptUnknown(error),
            Err(error) => LifecycleRefOutcome::NotAttempted(error),
        }
    }
    #[allow(dead_code)] // Concrete lifecycle caller not yet wired.
    pub(super) fn run_lifecycle_job<W: lifecycle_gate::Fenced>(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &W,
        previous: &LifecycleReferenced,
    ) -> LifecycleJobOutcome {
        if let Err(error) = self.require_lifecycle_live() {
            return LifecycleJobOutcome::JobNotAttempted(error);
        }
        let anchor = match self.administrator_anchor(admin) {
            Ok(anchor) => anchor,
            Err(error) => return LifecycleJobOutcome::JobNotAttempted(error),
        };
        let mut attempted = false;
        let result = self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s
                .run_lifecycle_job(record, witness, previous, &mut attempted)
                .await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        });
        match result {
            Ok(observed) if attempted => LifecycleJobOutcome::JobDoneReported(observed),
            Ok(_) => LifecycleJobOutcome::AttemptUnknown(TransportError::Stale),
            Err(error) if attempted => LifecycleJobOutcome::AttemptUnknown(error),
            Err(error) => LifecycleJobOutcome::JobNotAttempted(error),
        }
    }
    /// Same retained reference and watch, passive actual observation after
    /// the correlated manager job. The caller still needs actual native
    /// payload/PIDFD/cgroup or stopped-cgroup proof, final lock reacquire
    /// and exact locally sealed fence-clear reconciliation. This result
    /// alone never authorizes marker removal or a retry.
    #[allow(dead_code)] // Concrete lifecycle caller not yet wired.
    pub(super) fn observe_lifecycle_job<W: lifecycle_gate::Fenced>(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &W,
        result: &LifecycleJobObserved,
        diagnostic: &mut Option<manager::PostJobDiagnostic>,
    ) -> Checked<Option<LoadedObservation>> {
        if self.purpose != SessionPurpose::Lifecycle {
            self.poison();
            return Err(TransportError::UnexpectedState);
        }
        let anchor = self.administrator_anchor(admin)?;
        let (observed, post_diagnostic) = self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s.observe_lifecycle_job(record, witness, result).await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })?;
        // Retain only actual completed authenticated observations. If a
        // later observation fails, the caller keeps its prior evidence
        // as historical, not as a subsequent verified current state.
        *diagnostic = post_diagnostic;
        Ok(observed)
    }
    /// Final same-reference, same-job, same-marker actual reconciliation.
    /// Concrete caller retains the original reacquired exclusive lock and
    /// uses a separate short actual original marker check before unlink.
    #[allow(dead_code)] // Concrete lifecycle caller not yet wired.
    pub(super) fn recheck_lifecycle_job<W: lifecycle_gate::Fenced, F: lifecycle_gate::Final>(
        &mut self,
        admin: &Administrator,
        record: &ActivationRecord,
        witness: &W,
        result: &LifecycleJobObserved,
        final_proof: &F,
    ) -> Checked<LifecycleFinalObserved> {
        if self.purpose != SessionPurpose::Lifecycle {
            self.poison();
            return Err(TransportError::UnexpectedState);
        }
        let anchor = self.administrator_anchor(admin)?;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s
                .recheck_lifecycle_job(record, witness, result, final_proof)
                .await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })
    }
    pub(super) fn reference_definition<W: definition_gate::Sealed>(
        &mut self,
        admin: &Administrator,
        plan: &ActivationPlan,
        witness: &W,
        trace: &mut DefinitionTrace,
    ) -> DefinitionRefOutcome {
        // Each reference call begins with no historical wire facts. The
        // subsequent same-reference recheck preserves only this call's trace.
        *trace = DefinitionTrace::new();
        if let Err(error) = self.require_definition_live() {
            return DefinitionRefOutcome::NotAttempted(error);
        }
        let anchor = match self.administrator_anchor(admin) {
            Ok(anchor) => anchor,
            Err(error) => return DefinitionRefOutcome::NotAttempted(error),
        };
        let result = self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s.reference_definition(plan, witness, &mut *trace).await?;
            trace.advance(DefinitionStage::FinalAuth);
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        });
        reference_outcome(result, trace.wire.attempted)
    }
    pub(super) fn recheck_referenced_definition<W: definition_gate::Sealed>(
        &mut self,
        admin: &Administrator,
        plan: &ActivationPlan,
        witness: &W,
        previous: &DefinitionObserved,
        trace: &mut DefinitionTrace,
    ) -> Checked<DefinitionObserved> {
        trace.begin_final_recheck();
        if self.purpose != SessionPurpose::Definition {
            self.poison();
            return Err(TransportError::UnexpectedState);
        }
        let anchor = self.administrator_anchor(admin)?;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s
                .recheck_referenced_definition(plan, witness, previous, &mut *trace)
                .await?;
            trace.advance(DefinitionStage::FinalAuth);
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn major(&mut self) -> Checked<u32> {
        self.transact(async |s| Ok(s.epoch.major))
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn lookup(&mut self, key: &UnitKey) -> Checked<UnitLookup> {
        self.transact(async |s| s.lookup(key).await)
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn file_state(&mut self, key: &UnitKey) -> Checked<UnitFileObservation> {
        self.transact(async |s| s.file_state(key).await)
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn links(&mut self, key: &UnitKey) -> Checked<UnitFileLinks> {
        self.transact(async |s| {
            Ok(UnitFileLinks {
                persistent: s.links(key, false).await?,
                runtime: s.links(key, true).await?,
            })
        })
    }
    pub(super) fn unit_paths(&mut self) -> Checked<UnitPaths> {
        self.transact(async |s| s.unit_paths().await)
    }
    /// One exact grouped negative-definition observation. The concrete
    /// caller performs its actual native positive/stage/search checks in
    /// this callback; the final retained authenticated epoch/drain occurs
    /// after it. No repeated full manager epoch transactions, no raw paths
    /// or generic mutating method, no synthetic filesystem authority.
    pub(super) fn check_definition_observation(
        &mut self,
        admin: &Administrator,
        key: &UnitKey,
        expected: DefinitionExpected,
        expected_epoch: Option<&ManagerEpoch>,
        check: impl FnOnce(&ManagerEpoch, &UnitPaths) -> bundle_core::Result<()>,
    ) -> Checked<(ManagerEpoch, UnitPaths)> {
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let epoch = s.epoch.stable;
            if expected_epoch.is_some_and(|expected| expected != &epoch) {
                return Err(TransportError::Stale);
            }
            // Resolve the actual ordered UnitPath for the native
            // callback, then repeat that same inventory WITH the final
            // exact negative target state after the long native work.
            let paths = s.unit_paths().await?;
            check(&epoch, &paths).map_err(|_| TransportError::HostChanged)?;
            // The native callback is synchronous and may exceed the
            // original deadline. Do not initiate another observation
            // or allow a later mutation on an expired session.
            if Instant::now() >= s.raw.deadline {
                return Err(TransportError::Deadline);
            }
            let final_paths = s
                .definition_unloaded(key, expected.file_state(), purpose)
                .await?;
            if final_paths.paths() != paths.paths() {
                return Err(TransportError::Stale);
            }
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            if s.epoch.stable != epoch {
                return Err(TransportError::Stale);
            }
            Ok((epoch, paths))
        })
    }
    /// One retained authenticated read-only boot enable observation. The
    /// original administrator and epoch, exact own unloaded/disabled/no
    /// link replies and fixed targets bracket the actual native callback.
    /// No LoadUnit, RefUnit, job, reload, enable or filesystem mutation.
    /// Returns only the stable manager evidence component, not authority.
    #[allow(dead_code)]
    pub(super) fn check_boot_observation(
        &mut self,
        admin: &Administrator,
        key: &UnitKey,
        expected_epoch: &ManagerEpoch,
        native: impl FnOnce(&UnitPaths) -> bundle_core::Result<()>,
    ) -> Checked<BootManagerObservation> {
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            if &s.epoch.stable != expected_epoch {
                return Err(TransportError::Stale);
            }
            let before = s.boot_observation(key, purpose).await?;
            native(before.paths()).map_err(|_| TransportError::HostChanged)?;
            // The synchronous actual native proof may overrun the
            // original session. Never query again on an expired budget.
            if Instant::now() >= s.raw.deadline {
                return Err(TransportError::Deadline);
            }
            let after = s.boot_observation(key, purpose).await?;
            if !before.same(&after) || &s.epoch.stable != expected_epoch {
                return Err(TransportError::Stale);
            }
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            // Manager::transact then performs the original Session.current
            // host/owner/epoch/raw drain under its unchanged deadline.
            Ok(after)
        })
    }
    pub(super) fn check_disable_boot_observation(
        &mut self,
        admin: &Administrator,
        witness: &BootDisablePlanningWitness<'_>,
    ) -> Checked<BootDisableObservation> {
        self.require_lifecycle_live()?;
        let anchor = self.administrator_anchor(admin)?;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s.disable_boot_baseline(witness).await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })
    }

    /// Only the concrete caller's original actual prepared operation
    /// and exact typed marker/record/link phase can request a cut.
    /// Manager observations are read-only, not the native mutation permit.
    pub(super) fn check_boot_cut(
        &mut self,
        admin: &Administrator,
        request: &BootCutRequest<'_, '_>,
    ) -> Checked<BootCutObserved> {
        self.require_lifecycle_live()?;
        let anchor = self.administrator_anchor(admin)?;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s.observe_boot_cut(request).await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })
    }

    /// Consume the exact latest actual single-use cut on the retained
    /// lifecycle session, drain queued owner changes without a new
    /// message, and enforce the same original deadline immediately
    /// before a separate concrete native mutation. No manager mutation.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep each identity, witness and operation input explicit"
    )]
    pub(super) fn require_boot_cut(
        &mut self,
        cut: &BootCutObserved,
        key: &UnitKey,
        operation: BootOperation,
        operation_sha256: &str,
        pending_sha256: &[u8; 32],
        kind: BootCutKind,
        slot_sha256: &[u8; 32],
    ) -> Checked<()> {
        self.require_lifecycle_live()?;
        if matches!(
            kind,
            BootCutKind::FenceStageCreate | BootCutKind::FencePublish
        ) {
            self.require_lifecycle_headroom()?;
        }
        let result = (|| {
            let runtime = self.runtime.as_ref().ok_or(TransportError::Stale)?;
            let session = self.session.as_mut().ok_or(TransportError::Stale)?;
            let state = session.boot_cut.as_mut().ok_or(TransportError::Stale)?;
            let identity = &cut.tag.identity;
            if state.latest.as_ref() != Some(&cut.tag)
                || state.identity != *identity
                || state.next != cut.tag.index
                || identity.key != *key
                || identity.operation != operation
                || identity.operation_sha256 != operation_sha256
                || &identity.pending_sha256 != pending_sha256
                || identity.epoch != session.epoch.stable
                || identity.client != session.raw.client
                || cut.tag.kind != kind
                || &cut.tag.slot_sha256 != slot_sha256
                || operation.cuts().get(state.next) != Some(&kind)
            {
                return Err(TransportError::Stale);
            }
            runtime.block_on(async { session.raw.drain() })?;
            state.latest = None;
            state.next += 1;
            Ok(())
        })();
        if let Err(error) = result {
            self.poison();
            return Err(error);
        }
        if matches!(
            kind,
            BootCutKind::FenceStageCreate | BootCutKind::FencePublish
        ) {
            self.require_lifecycle_headroom()
        } else {
            self.require_lifecycle_live()
        }
    }

    /// Group the complete passive manager-negative observation under the
    /// same retained authenticated epoch. The caller must separately prove
    /// native UnitPath target/link absence; these replies alone are not it.
    /// Original retained passive/apply historical negative observation.
    /// The stable result is plan evidence, never a cut or write authority.
    pub(super) fn check_deactivation_baseline(
        &mut self,
        admin: &Administrator,
        key: &UnitKey,
        expected_epoch: &ManagerEpoch,
        native_full: impl FnOnce(&UnitPaths) -> bundle_core::Result<()>,
        native_short: impl FnOnce(&UnitPaths) -> bundle_core::Result<()>,
    ) -> Checked<DeactivationBaseline> {
        let anchor = self.administrator_anchor(admin)?;
        let purpose = self.purpose;
        if !matches!(purpose, SessionPurpose::Passive | SessionPurpose::Lifecycle) {
            return Err(TransportError::UnexpectedState);
        }
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if &s.epoch.stable != expected_epoch
                || s.boot_cut.is_some()
                || s.deactivation_cut.is_some()
            {
                return Err(TransportError::Stale);
            }
            let before = s
                .definition_unloaded(key, UnitFileObservation::Disabled, purpose)
                .await?;
            native_full(&before).map_err(|_| TransportError::HostChanged)?;
            if Instant::now() >= s.raw.deadline {
                return Err(TransportError::Deadline);
            }
            let after = s
                .definition_unloaded(key, UnitFileObservation::Disabled, purpose)
                .await?;
            if after.paths() != before.paths() || &s.epoch.stable != expected_epoch {
                return Err(TransportError::Stale);
            }
            native_short(&after).map_err(|_| TransportError::HostChanged)?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            if purpose == SessionPurpose::Passive {
                s.require_definition_control_group().await?;
            }
            Ok(DeactivationBaseline::observed(
                key,
                s.epoch.stable,
                &s.raw.client,
                after,
            ))
        })
    }
    /// The only mutating-service coordinator requesting this read-only
    /// observed cut presents a concrete original typed native phase.
    pub(super) fn check_deactivation_cut(
        &mut self,
        admin: &Administrator,
        request: &DeactivationCutRequest<'_, '_>,
    ) -> Checked<DeactivationCutObserved> {
        self.require_lifecycle_live()?;
        let anchor = self.administrator_anchor(admin)?;
        self.transact(async |s| {
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            let observed = s.observe_deactivation_cut(request).await?;
            administrator_current(s.epoch.host.proof()?, &anchor).await?;
            Ok(observed)
        })
    }
    /// Same latest single-use retained client/epoch/key/R+pending+typed
    /// slot cut, raw nonwaiting drain, original deadline before syscall.
    pub(super) fn require_deactivation_cut(
        &mut self,
        cut: &DeactivationCutObserved,
        key: &UnitKey,
        operation_sha256: &str,
        pending_sha256: &[u8; 32],
        kind: DeactivationCutKind,
        slot_sha256: &[u8; 32],
    ) -> Checked<()> {
        self.require_lifecycle_live()?;
        if kind.marker_cut() {
            self.require_lifecycle_headroom()?;
        }
        let result = (|| {
            let runtime = self.runtime.as_ref().ok_or(TransportError::Stale)?;
            let session = self.session.as_mut().ok_or(TransportError::Stale)?;
            let state = session
                .deactivation_cut
                .as_mut()
                .ok_or(TransportError::Stale)?;
            let identity = &cut.tag.identity;
            if state.latest.as_ref() != Some(&cut.tag)
                || state.identity != *identity
                || state.next != cut.tag.index
                || identity.key != *key
                || identity.operation_sha256 != operation_sha256
                || &identity.pending_sha256 != pending_sha256
                || identity.epoch != session.epoch.stable
                || identity.client != session.raw.client
                || cut.tag.kind != kind
                || &cut.tag.slot_sha256 != slot_sha256
                || DEACTIVATION_CUTS.get(state.next) != Some(&kind)
            {
                return Err(TransportError::Stale);
            }
            runtime.block_on(async { session.raw.drain() })?;
            state.latest = None;
            state.next += 1;
            Ok(())
        })();
        if let Err(error) = result {
            self.poison();
            return Err(error);
        }
        if kind.marker_cut() {
            self.require_lifecycle_headroom()
        } else {
            self.require_lifecycle_live()
        }
    }

    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn definition_absent(&mut self, key: &UnitKey) -> Checked<UnitPaths> {
        let purpose = self.purpose;
        self.transact(async |s| {
            s.definition_unloaded(key, UnitFileObservation::ReportedAbsent, purpose)
                .await
        })
    }
    /// As above, with the caller's separately proven durable, own unit
    /// already present on disk and the manager still reporting NotLoaded.
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn definition_owned_unloaded(&mut self, key: &UnitKey) -> Checked<UnitPaths> {
        let purpose = self.purpose;
        self.transact(async |s| {
            s.definition_unloaded(key, UnitFileObservation::Disabled, purpose)
                .await
        })
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(super) fn unit(
        &mut self,
        key: &UnitKey,
        state: FileState,
    ) -> Checked<Option<UnitObservation>> {
        self.transact(async |s| s.unit(key, state).await)
    }
    // Remains private, sealed, unwired: no S3b2 caller can supply the
    // actual local fragment witness, and no fake witness is used in tests.
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    fn loaded<W: fragment_gate::Sealed>(
        &mut self,
        plan: &ActivationPlan,
        witness: &W,
        state: FileState,
    ) -> Checked<Option<LoadedObservation>> {
        self.transact(async |s| s.service(plan, witness, state, None).await)
    }
}
impl Drop for Manager {
    fn drop(&mut self) {
        self.poison();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Variant;

    const CLIENT: &str = ":1.24";
    const OWNER: &str = ":1.1";
    fn request() -> Message {
        Message::method_call(MANAGER_PATH, "GetUnit")
            .destination(OWNER)
            .sender(CLIENT)
            .interface(MANAGER)
            .with_flags(Flags::NO_AUTO_START)
            .build(&"bundle-service-test.service")
            .unwrap()
    }
    fn returned<T: Serialize + DynamicType>(request: &Message, sender: &str, body: &T) -> Message {
        Message::method_return(&request.header())
            .sender(sender)
            .build(body)
            .unwrap()
    }
    fn error<T: Serialize + DynamicType>(
        request: &Message,
        sender: &str,
        name: &str,
        body: &T,
    ) -> Message {
        Message::error(&request.header(), name)
            .sender(sender)
            .build(body)
            .unwrap()
    }

    #[test]
    fn passive_boot_dependency_lookup_only_exact_object_or_genuine_absence() {
        let [multi_user, shutdown] = manager::boot_target_keys();
        let req = request();
        // These are local synthetic reply shapes only. The real RawReply
        // boundary separately verifies exact authenticated sender/serial.
        for key in [&multi_user, &shutdown] {
            let path = OwnedObjectPath::try_from(key.object_path()).unwrap();
            assert_eq!(
                dependency_loaded(RawReply::Return(returned(&req, OWNER, &path)), key),
                Ok(true)
            );
            assert_eq!(dependency_loaded(RawReply::NoSuchUnit, key), Ok(false));
            assert_eq!(
                dependency_loaded(RawReply::FileNotFound, key),
                Err(TransportError::UnexpectedState)
            );
            let foreign =
                OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/foreign_2etarget")
                    .unwrap();
            assert_eq!(
                dependency_loaded(RawReply::Return(returned(&req, OWNER, &foreign)), key),
                Err(TransportError::UnexpectedState)
            );
            assert!(
                dependency_loaded(
                    RawReply::Return(returned(&req, OWNER, &key.object_path())),
                    key
                )
                .is_err()
            );
        }
    }

    #[test]
    fn boot_manager_observation_binds_exact_stable_paths_aliases_and_shutdown() {
        // Pure test metadata only, not a manufactured actual observation.
        let key = UnitKey::from_id("org.example.boot").unwrap();
        let epoch = ManagerEpoch {
            sha256: [0x11; 32],
            boot_sha256: [0x22; 32],
        };
        let paths = ["/etc/systemd/system", "/usr/lib/systemd/system"];
        let aliases = ["default.target", "runlevel3.target"];
        let make =
            |key: &UnitKey, epoch: ManagerEpoch, paths: &[&str], aliases: &[&str], shutdown| {
                BootManagerObservation::observed(
                    key,
                    epoch,
                    ":1.77",
                    unit_paths(paths.iter().map(|s| s.to_string()).collect()).unwrap(),
                    aliases.iter().map(|s| s.to_string()).collect(),
                    shutdown,
                )
            };
        let before = make(&key, epoch, &paths, &aliases, BootShutdownState::NotLoaded);
        let same = make(&key, epoch, &paths, &aliases, BootShutdownState::NotLoaded);
        assert!(before.same(&same));
        let other_client = BootManagerObservation::observed(
            &key,
            epoch,
            ":1.78",
            unit_paths(paths.iter().map(|s| s.to_string()).collect()).unwrap(),
            aliases.iter().map(|s| s.to_string()).collect(),
            BootShutdownState::NotLoaded,
        );
        assert_eq!(before.authority_sha256(), other_client.authority_sha256());
        assert!(!before.same(&other_client));
        assert_eq!(before.key(), &key);
        assert_eq!(before.epoch(), &epoch);
        assert_eq!(before.paths().paths(), paths);
        assert_eq!(before.aliases(), aliases);
        assert_eq!(before.shutdown(), BootShutdownState::NotLoaded);
        // Independent exact fixed-order u64be length framing including the
        // counts without relying on the producer's closure implementation.
        let path_count = 2u64.to_be_bytes();
        let alias_count = 2u64.to_be_bytes();
        let fields: &[&[u8]] = &[
            key.token().as_bytes(),
            key.name().as_bytes(),
            &epoch.sha256,
            &epoch.boot_sha256,
            &path_count,
            paths[0].as_bytes(),
            paths[1].as_bytes(),
            &alias_count,
            aliases[0].as_bytes(),
            aliases[1].as_bytes(),
            b"not_loaded",
            b"not_loaded",
            b"disabled",
            b"persistent_links_empty",
            b"runtime_links_empty",
        ];
        let mut frame = b"Bundle.ServiceBootManagerObservation.v1\0".to_vec();
        for field in fields {
            frame.extend_from_slice(&(field.len() as u64).to_be_bytes());
            frame.extend_from_slice(field);
        }
        assert_eq!(
            before.authority_sha256(),
            &<[u8; 32]>::from(Sha256::digest(frame))
        );
        for after in [
            make(
                &UnitKey::from_id("org.example.other").unwrap(),
                epoch,
                &paths,
                &aliases,
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                ManagerEpoch {
                    sha256: [0x33; 32],
                    ..epoch
                },
                &paths,
                &aliases,
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                ManagerEpoch {
                    boot_sha256: [0x33; 32],
                    ..epoch
                },
                &paths,
                &aliases,
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                epoch,
                &[paths[1], paths[0]],
                &aliases,
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                epoch,
                &paths[..1],
                &aliases,
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                epoch,
                &paths,
                &aliases[..1],
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                epoch,
                &paths,
                &["default.target", "runlevel4.target"],
                BootShutdownState::NotLoaded,
            ),
            make(
                &key,
                epoch,
                &paths,
                &aliases,
                BootShutdownState::InactiveIdle,
            ),
        ] {
            assert!(!before.same(&after));
            assert_ne!(before.authority_sha256(), after.authority_sha256());
        }
    }

    #[test]
    fn exact_error_sender_and_reply_serial_are_required_for_absence() {
        let req = request();
        let serial = req.primary_header().serial_num();
        let unit_absent = error(&req, OWNER, NO_SUCH_UNIT, &"not loaded");
        assert_eq!(
            reply_kind(&unit_absent, OWNER, CLIENT, serial),
            Ok(ReplyKind::NoSuchUnit)
        );
        let file_absent = error(&req, OWNER, FILE_NOT_FOUND, &"not found");
        assert_eq!(
            reply_kind(&file_absent, OWNER, CLIENT, serial),
            Ok(ReplyKind::FileNotFound)
        );
        let foreign = error(&req, ":1.99", FILE_NOT_FOUND, &"not found");
        assert_eq!(
            reply_kind(&foreign, OWNER, CLIENT, serial),
            Err(TransportError::InvalidReply)
        );
        assert_eq!(
            reply_kind(&file_absent, OWNER, ":1.99", serial),
            Err(TransportError::InvalidReply)
        );
        assert_eq!(
            reply_kind(
                &file_absent,
                OWNER,
                CLIENT,
                request().primary_header().serial_num()
            ),
            Err(TransportError::InvalidReply)
        );
        let wrong_body = error(&req, OWNER, FILE_NOT_FOUND, &123u32);
        assert_eq!(
            reply_kind(&wrong_body, OWNER, CLIENT, serial),
            Err(TransportError::InvalidReply)
        );
        let generic = error(
            &req,
            OWNER,
            "org.freedesktop.DBus.Error.AccessDenied",
            &"private",
        );
        assert_eq!(
            reply_kind(&generic, OWNER, CLIENT, serial),
            Err(TransportError::Unavailable)
        );
        let oversized = error(
            &req,
            OWNER,
            FILE_NOT_FOUND,
            &"x".repeat(MAX_SIMPLE_BODY + 1),
        );
        assert_eq!(
            reply_kind(&oversized, OWNER, CLIENT, serial),
            Err(TransportError::InvalidReply)
        );
    }

    #[test]
    fn raw_success_is_bound_and_variant_value_exact() {
        let req = request();
        let serial = req.primary_header().serial_num();
        let success = returned(&req, OWNER, &Variant::from("257.5"));
        assert_eq!(
            reply_kind(&success, OWNER, CLIENT, serial),
            Ok(ReplyKind::Return)
        );
        assert_eq!(property_value::<String>(&success, 512).unwrap(), "257.5");
        let wrong = returned(&req, OWNER, &Variant::from(257u32));
        assert_eq!(
            property_value::<String>(&wrong, 512),
            Err(TransportError::InvalidReply)
        );
        let wrong = returned(&req, OWNER, &"257.5");
        assert_eq!(
            property_value::<String>(&wrong, 512),
            Err(TransportError::InvalidReply)
        );
        let large = returned(&req, OWNER, &vec![0u8; MAX_BODY + 1]);
        assert_eq!(
            reply_kind(&large, OWNER, CLIENT, serial),
            Err(TransportError::InvalidReply)
        );
        let foreign = returned(&req, ":1.9", &Variant::from("257.5"));
        assert_eq!(
            reply_kind(&foreign, OWNER, CLIENT, serial),
            Err(TransportError::InvalidReply)
        );
        let bus = returned(&req, DBUS, &"0123456789abcdef0123456789abcdef");
        assert_eq!(
            reply_kind(&bus, DBUS, CLIENT, serial),
            Ok(ReplyKind::Return)
        );
        assert!(hex_id(&body::<String>(&bus, 128).unwrap()));
        assert!(unique_name(CLIENT));
        assert!(!unique_name(DBUS));
    }

    #[test]
    fn definition_control_group_requires_exact_empty_typed_root() {
        let req = Message::method_call(MANAGER_PATH, "Get")
            .destination(OWNER)
            .sender(CLIENT)
            .interface(PROPERTIES)
            .with_flags(Flags::NO_AUTO_START)
            .build(&(MANAGER, "ControlGroup"))
            .unwrap();
        let serial = req.primary_header().serial_num();
        for value in ["", "/", "/init.scope", "/system.slice", " "] {
            let reply = returned(&req, OWNER, &Variant::from(value));
            assert_eq!(
                reply_kind(&reply, OWNER, CLIENT, serial),
                Ok(ReplyKind::Return)
            );
            let got = property_value::<String>(&reply, 512).unwrap();
            assert_eq!(
                definition_control_group(&got),
                if value.is_empty() {
                    Ok(())
                } else {
                    Err(TransportError::UnexpectedState)
                }
            );
        }
        let wrong = returned(&req, OWNER, &Variant::from(0u32));
        assert_eq!(
            property_value::<String>(&wrong, 512),
            Err(TransportError::InvalidReply)
        );
        let raw = returned(&req, OWNER, &"");
        assert_eq!(
            property_value::<String>(&raw, 512),
            Err(TransportError::InvalidReply)
        );
    }

    #[test]
    fn grouped_definition_expectations_are_only_absent_or_own_unloaded() {
        assert_eq!(
            DefinitionExpected::Absent.file_state(),
            UnitFileObservation::ReportedAbsent
        );
        assert_eq!(
            DefinitionExpected::OwnedUnloaded.file_state(),
            UnitFileObservation::Disabled
        );
    }

    #[test]
    fn sole_pidfd_lookup_has_one_fd_and_exact_reply_identity() {
        use std::os::fd::AsFd;
        // Synthetic descriptor solely for serialization/count; never sent
        // and never a native process proof. No manager connection.
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let req = pidfd_lookup_request(OWNER, CLIENT, a.as_fd()).unwrap();
        assert_eq!(req.header().member().unwrap().as_str(), "GetUnitByPIDFD");
        assert_eq!(req.primary_header().flags(), Flags::NO_AUTO_START);
        assert_eq!(req.header().unix_fds(), Some(1));
        assert_eq!(req.data().fds().len(), 1);
        assert!(bounded_message(&req).is_err());
        let serial = req.primary_header().serial_num();
        let initial = returned(
            &req,
            OWNER,
            &(
                OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/init_2escope").unwrap(),
                "init.scope",
                vec![0u8; 16],
            ),
        );
        assert_eq!(
            reply_kind(&initial, OWNER, CLIENT, serial),
            Ok(ReplyKind::Return)
        );
        assert_eq!(check_pidfd_reply(&initial, PidfdTarget::InitScope), Ok(()));
        let key = UnitKey::from_id("org.example.worker").unwrap();
        let invoke = [0x76u8; 16];
        let own = returned(
            &req,
            OWNER,
            &(
                OwnedObjectPath::try_from(key.object_path()).unwrap(),
                key.name(),
                invoke.to_vec(),
            ),
        );
        assert_eq!(
            check_pidfd_reply(
                &own,
                PidfdTarget::Own {
                    key: &key,
                    invocation: &invoke
                }
            ),
            Ok(())
        );
        assert!(
            check_pidfd_reply(
                &own,
                PidfdTarget::Own {
                    key: &key,
                    invocation: &[0u8; 16]
                }
            )
            .is_err()
        );
        assert!(
            check_pidfd_reply(
                &own,
                PidfdTarget::Own {
                    key: &key,
                    invocation: &[1u8; 16]
                }
            )
            .is_err()
        );
        assert!(check_pidfd_reply(&own, PidfdTarget::InitScope).is_err());
        for (name, id) in [
            (key.name(), vec![0x76u8; 15]),
            ("foreign.service", invoke.to_vec()),
        ] {
            let wrong = returned(
                &req,
                OWNER,
                &(
                    OwnedObjectPath::try_from(key.object_path()).unwrap(),
                    name,
                    id,
                ),
            );
            assert!(
                check_pidfd_reply(
                    &wrong,
                    PidfdTarget::Own {
                        key: &key,
                        invocation: &invoke
                    }
                )
                .is_err()
            );
        }
        let foreign = returned(
            &req,
            ":1.99",
            &(
                OwnedObjectPath::try_from(key.object_path()).unwrap(),
                key.name(),
                invoke.to_vec(),
            ),
        );
        assert!(reply_kind(&foreign, OWNER, CLIENT, serial).is_err());
        // Inbound FDs remain rejected even on this fixed method.
        let fd_reply = returned(&req, OWNER, &Fd::from(a.as_fd()));
        assert!(reply_kind(&fd_reply, OWNER, CLIENT, serial).is_err());
    }

    #[test]
    fn lifecycle_correlation_binds_exact_historical_record_operation_epoch_client_and_nonce() {
        let plan = super::super::activation_plan::test_activation_plan();
        let record = ActivationRecord::from_generated(&plan).unwrap();
        let epoch = stable_manager_epoch(
            &[1u8; 32],
            &[2u8; 32],
            "0123456789abcdef0123456789abcdef",
            "abcdef0123456789abcdef0123456789",
            OWNER,
            "257.5",
            "+SECCOMP",
            257,
        );
        let operation_hash = "a".repeat(64);
        let pending = [0x55u8; 32];
        let tag = LifecycleTag::new(
            &record,
            Operation::Start,
            &operation_hash,
            epoch,
            CLIENT,
            pending,
        )
        .unwrap();
        assert_eq!(
            tag.current(
                &record,
                Operation::Start,
                &operation_hash,
                epoch,
                CLIENT,
                pending
            ),
            Ok(())
        );
        assert_ne!(tag.record_sha256, [0u8; 32]);
        assert_eq!(tag.key.name(), record.unit_name());
        for (operation, hash, client, marker) in [
            (Operation::Stop, operation_hash.as_str(), CLIENT, pending),
            (
                Operation::TryRestart,
                operation_hash.as_str(),
                CLIENT,
                pending,
            ),
            (Operation::Start, &"b".repeat(64), CLIENT, pending),
            (Operation::Start, operation_hash.as_str(), ":1.99", pending),
            (
                Operation::Start,
                operation_hash.as_str(),
                CLIENT,
                [0x66u8; 32],
            ),
        ] {
            assert!(
                tag.current(&record, operation, hash, epoch, client, marker)
                    .is_err()
            );
        }
        let restart = LifecycleTag::new(
            &record,
            Operation::TryRestart,
            &operation_hash,
            epoch,
            CLIENT,
            pending,
        )
        .unwrap();
        assert_eq!(
            restart.current(
                &record,
                Operation::TryRestart,
                &operation_hash,
                epoch,
                CLIENT,
                pending
            ),
            Ok(())
        );
        assert!(
            restart
                .current(
                    &record,
                    Operation::Start,
                    &operation_hash,
                    epoch,
                    CLIENT,
                    pending
                )
                .is_err()
        );
        assert!(
            LifecycleTag::new(
                &record,
                Operation::Start,
                &"A".repeat(64),
                epoch,
                CLIENT,
                pending
            )
            .is_err()
        );
        let a = Instant::now();
        let absolute = a + Duration::from_secs(100);
        let reply = a + Duration::from_secs(5);
        assert_eq!(
            job_receive_deadline(absolute, reply, None, false).unwrap(),
            reply
        );
        assert_eq!(
            job_receive_deadline(absolute, reply, Some(a), false).unwrap(),
            reply
        );
        assert_eq!(
            job_receive_deadline(absolute, reply, Some(a), true).unwrap(),
            a + Duration::from_secs(40)
        );
        assert_eq!(
            job_receive_deadline(a + Duration::from_secs(10), reply, Some(a), true).unwrap(),
            a + Duration::from_secs(10)
        );
        assert!(job_receive_deadline(absolute, reply, None, true).is_err());
    }

    #[test]
    fn prereq_probe_is_bound_to_same_historical_target_and_native_mount_set() {
        let plan = super::super::activation_plan::test_activation_plan();
        let record = ActivationRecord::from_generated(&plan).unwrap();
        let key = UnitKey::from_id(record.id()).unwrap();
        let actual = vec!["-.mount".to_owned(), "var.mount".to_owned()];
        let probe = StartDependencyProbe::new(
            &record,
            ReferenceBaseline::FreshStart,
            actual.clone(),
            Operation::Start,
            None,
        )
        .unwrap();
        assert_eq!(
            probe.check_identity(&record, &key, &ReferenceBaseline::FreshStart),
            Ok(())
        );
        assert_eq!(probe.check_mounts(&actual), Ok(()));
        let other = UnitKey::from_id("org.example.other").unwrap();
        assert!(
            probe
                .check_identity(&record, &other, &ReferenceBaseline::FreshStart)
                .is_err()
        );
        assert!(probe.check_mounts(&["-.mount".to_owned()]).is_err());
        let mut different = StartDependencyProbe::new(
            &record,
            ReferenceBaseline::FreshStart,
            actual.clone(),
            Operation::Start,
            None,
        )
        .unwrap();
        different.record_sha256[0] ^= 1;
        assert!(
            different
                .check_identity(&record, &key, &ReferenceBaseline::FreshStart)
                .is_err()
        );
        assert!(probe != different);
    }

    #[test]
    fn only_prefence_shutdown_target_can_be_genuinely_not_loaded() {
        let plan = super::super::activation_plan::test_activation_plan();
        let keys = manager::start_plan_dependency_keys(
            &plan.manager_expectation(),
            None,
            &["-.mount".to_owned()],
        )
        .unwrap();
        for key in &keys {
            assert_eq!(
                StartDependencyCut::PreFence.allows_unloaded(key),
                key.is_shutdown()
            );
            assert!(!StartDependencyCut::BeforeJob.allows_unloaded(key));
        }
    }

    #[test]
    fn lifecycle_job_watch_and_request_are_fixed_exact_owner_and_target() {
        let key = UnitKey::from_id("org.example.worker").unwrap();
        assert_eq!(
            job_match(OWNER, &key).unwrap(),
            format!(
                "type='signal',sender='{OWNER}',path='{MANAGER_PATH}',interface='{MANAGER}',member='JobRemoved',arg2='{}'",
                key.name()
            )
        );
        assert!(job_match("org.freedesktop.systemd1", &key).is_err());
        for op in [Operation::Start, Operation::Stop, Operation::TryRestart] {
            let request = job_request(OWNER, CLIENT, &key, op).unwrap();
            assert_eq!(request.header().member().unwrap().as_str(), op.method());
            assert_eq!(request.primary_header().flags(), Flags::NO_AUTO_START);
            assert_eq!(
                body::<(String, String)>(&request, MAX_SIMPLE_BODY).unwrap(),
                (key.name().to_owned(), "fail".to_owned())
            );
            assert!(header_sender(&request, CLIENT));
            assert!(header_destination(&request, OWNER));
        }
        assert_eq!(
            job_request(OWNER, CLIENT, &key, Operation::TryRestart)
                .unwrap()
                .header()
                .member()
                .unwrap()
                .as_str(),
            "TryRestartUnit"
        );
        assert_eq!(SessionPurpose::Lifecycle.limit(), Duration::from_secs(180));
        assert_eq!(
            SessionPurpose::Lifecycle.lifecycle_headroom(Duration::from_secs(90)),
            Ok(())
        );
        assert_eq!(
            SessionPurpose::Lifecycle.lifecycle_headroom(Duration::from_secs(89)),
            Err(TransportError::Deadline)
        );
        assert_eq!(
            SessionPurpose::Definition.lifecycle_headroom(Duration::from_secs(180)),
            Err(TransportError::UnexpectedState)
        );
        assert_eq!(JOB_WAIT, Duration::from_secs(40));
        assert_eq!(CALL_TIMEOUT, Duration::from_secs(5));
    }

    #[test]
    fn owner_transitions_even_before_capture_are_stale() {
        let mut state = SignalState::default();
        let acquire = Message::signal(BUS_PATH, DBUS, "NameAcquired")
            .sender(DBUS)
            .destination(CLIENT)
            .build(&CLIENT)
            .unwrap();
        assert!(state.receive(&acquire, CLIENT).is_ok());
        assert_eq!(state.receive(&acquire, CLIENT), Err(TransportError::Stale));
        let mut closed = SignalState {
            allow_initial: false,
            ..SignalState::default()
        };
        assert_eq!(closed.receive(&acquire, CLIENT), Err(TransportError::Stale));

        let mut state = SignalState::default();
        for (old, new) in [(OWNER, ":1.2"), (":1.2", OWNER), ("", OWNER), (OWNER, "")] {
            let change = Message::signal(BUS_PATH, DBUS, "NameOwnerChanged")
                .sender(DBUS)
                .build(&(SYSTEMD, old, new))
                .unwrap();
            assert_eq!(state.receive(&change, CLIENT), Err(TransportError::Stale));
        }
        let wrong_sender = Message::signal(BUS_PATH, DBUS, "NameOwnerChanged")
            .sender(":1.9")
            .build(&(SYSTEMD, OWNER, ":1.2"))
            .unwrap();
        assert_eq!(
            state.receive(&wrong_sender, CLIENT),
            Err(TransportError::Stale)
        );
        let malformed = Message::signal(BUS_PATH, DBUS, "NameOwnerChanged")
            .sender(DBUS)
            .build(&(SYSTEMD, 1u32))
            .unwrap();
        assert!(state.receive(&malformed, CLIENT).is_err());
    }

    #[test]
    fn deactivation_baseline_stable_digest_is_not_private_client_identity() {
        let key = UnitKey::from_id("org.example.worker").unwrap();
        let epoch = ManagerEpoch {
            sha256: [1; 32],
            boot_sha256: [2; 32],
        };
        let paths = || {
            unit_paths(vec![
                "/etc/systemd/system".into(),
                "/usr/lib/systemd/system".into(),
            ])
            .unwrap()
        };
        let a = DeactivationBaseline::observed(&key, epoch, ":1.7", paths());
        let b = DeactivationBaseline::observed(&key, epoch, ":1.8", paths());
        assert_eq!(a.authority_sha256(), b.authority_sha256());
        assert_ne!(a.client, b.client);
        let c = DeactivationBaseline::observed(
            &key,
            epoch,
            ":1.7",
            unit_paths(vec![
                "/usr/lib/systemd/system".into(),
                "/etc/systemd/system".into(),
            ])
            .unwrap(),
        );
        assert_ne!(a.authority_sha256(), c.authority_sha256());
    }

    #[test]
    fn deactivation_cut_order_and_expected_disk_are_exact() {
        use DeactivationCutKind::*;
        assert_eq!(
            DEACTIVATION_CUTS,
            &[
                FenceStageCreate,
                FencePublish,
                UnitUnlink,
                RecordUnlink,
                FenceClear
            ]
        );
        for kind in [FenceStageCreate, FencePublish, UnitUnlink] {
            assert_eq!(kind.expected(), DefinitionExpected::OwnedUnloaded);
        }
        for kind in [RecordUnlink, FenceClear] {
            assert_eq!(kind.expected(), DefinitionExpected::Absent);
        }
        assert!(FenceStageCreate.marker_cut() && FencePublish.marker_cut());
        assert!(!UnitUnlink.marker_cut() && !RecordUnlink.marker_cut() && !FenceClear.marker_cut());
    }

    #[test]
    fn boot_cut_order_and_expected_disk_are_operation_specific() {
        use BootCutKind::*;
        assert_eq!(
            BootOperation::Enable.cuts(),
            &[
                FenceStageCreate,
                FencePublish,
                RecordStageCreate,
                RecordExchange,
                RecordRetire,
                LinkCreate,
                FenceClear,
            ]
        );
        assert_eq!(
            BootOperation::Disable.cuts(),
            &[
                FenceStageCreate,
                FencePublish,
                LinkRemove,
                RecordStageCreate,
                RecordExchange,
                RecordRetire,
                FenceClear,
            ]
        );
        for &cut in BootOperation::Enable.cuts() {
            assert_eq!(
                BootOperation::Enable.disk_enabled(cut).unwrap(),
                cut == FenceClear
            );
        }
        for &cut in BootOperation::Disable.cuts() {
            assert_eq!(
                BootOperation::Disable.disk_enabled(cut).unwrap(),
                matches!(cut, FenceStageCreate | FencePublish | LinkRemove)
            );
        }
        assert!(BootOperation::Enable.disk_enabled(LinkRemove).is_err());
        assert!(BootOperation::Disable.disk_enabled(LinkCreate).is_err());
    }

    #[test]
    fn ordered_unit_path_strings_and_exact_links_are_not_authority() {
        let expected = vec![
            "/etc/systemd/system".to_owned(),
            "/lib/systemd/system".to_owned(),
            "/usr/lib/systemd/system".to_owned(),
        ];
        assert_eq!(unit_paths(expected.clone()).unwrap().paths(), expected);
        for bad in [
            vec!["/usr/lib/systemd/system".to_owned(); 2],
            vec!["relative".to_owned()],
            vec!["/etc/../tmp".to_owned()],
            vec!["/etc//systemd".to_owned()],
            vec!["/etc/\n".to_owned()],
            vec![],
        ] {
            assert!(unit_paths(bad).is_err());
        }
        let key = UnitKey::from_id("org.example.worker").unwrap();
        assert_eq!(links(&key, false, vec![]), Ok(false));
        let link = format!("/etc/systemd/system/multi-user.target.wants/{}", key.name());
        assert_eq!(links(&key, false, vec![link.clone()]), Ok(true));
        assert_eq!(
            links(&key, true, vec![link]),
            Err(TransportError::UnexpectedState)
        );
        assert_eq!(
            links(&key, false, vec!["/etc/systemd/system/foreign".to_owned()]),
            Err(TransportError::UnexpectedState)
        );
        assert_eq!(
            file_state("masked".to_owned()),
            Ok(UnitFileObservation::OtherKnown)
        );
        assert_eq!(
            file_state("not-found".to_owned()),
            Err(TransportError::UnexpectedState)
        );
    }

    #[test]
    fn stable_epoch_binds_independent_facts_without_client_identity() {
        let host = [0x11; 32];
        let boot = [0x22; 32];
        let guid = "0123456789abcdef0123456789abcdef";
        let bus = "abcdef0123456789abcdef0123456789";
        let version = "257.5";
        let features = "+PAM +SECCOMP";
        let exact = stable_manager_epoch(&host, &boot, guid, bus, OWNER, version, features, 257);
        assert_eq!(exact.boot_sha256(), &boot);
        assert_eq!(
            exact,
            stable_manager_epoch(&host, &boot, guid, bus, OWNER, version, features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&[0x33; 32], &boot, guid, bus, OWNER, version, features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&host, &[0x33; 32], guid, bus, OWNER, version, features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&host, &boot, bus, bus, OWNER, version, features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&host, &boot, guid, guid, OWNER, version, features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&host, &boot, guid, bus, ":1.99", version, features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&host, &boot, guid, bus, OWNER, "257.6", features, 257)
        );
        assert_ne!(
            exact,
            stable_manager_epoch(
                &host,
                &boot,
                guid,
                bus,
                OWNER,
                version,
                "-PAM +SECCOMP",
                257
            )
        );
        assert_ne!(
            exact,
            stable_manager_epoch(&host, &boot, guid, bus, OWNER, version, features, 258)
        );
        let mut frame = b"Bundle.ServiceManagerEpoch.v1\0".to_vec();
        for field in [
            host.as_slice(),
            boot.as_slice(),
            guid.as_bytes(),
            bus.as_bytes(),
            OWNER.as_bytes(),
            version.as_bytes(),
            features.as_bytes(),
            257u32.to_be_bytes().as_slice(),
        ] {
            frame.extend_from_slice(&(field.len() as u64).to_be_bytes());
            frame.extend_from_slice(field);
        }
        assert_eq!(*exact.sha256(), <[u8; 32]>::from(Sha256::digest(frame)));
    }

    #[test]
    fn ref_unit_ack_is_exact_empty_authenticated_reply_and_unexpected_errors_unknown() {
        let key = UnitKey::from_id("org.example.worker").unwrap();
        let request = Message::method_call(MANAGER_PATH, "RefUnit")
            .destination(OWNER)
            .sender(CLIENT)
            .interface(MANAGER)
            .with_flags(Flags::NO_AUTO_START)
            .build(&key.name())
            .unwrap();
        let serial = request.primary_header().serial_num();
        let msg = returned(&request, OWNER, &());
        assert_eq!(
            reply_kind(&msg, OWNER, CLIENT, serial),
            Ok(ReplyKind::Return)
        );
        let mut observed = false;
        assert!(reference_ack(&RawReply::Return(msg), &mut observed).is_ok());
        assert!(observed);
        let mut observed = false;
        let nonempty = returned(&request, OWNER, &key.object_path());
        assert_eq!(
            reply_kind(&nonempty, OWNER, CLIENT, serial),
            Ok(ReplyKind::Return)
        );
        assert_eq!(
            reference_ack(&RawReply::Return(nonempty), &mut observed),
            Err(TransportError::InvalidReply)
        );
        assert!(!observed);
        let foreign = returned(&request, ":1.99", &());
        assert_eq!(
            reply_kind(&foreign, OWNER, CLIENT, serial),
            Err(TransportError::InvalidReply)
        );
        assert!(reference_ack(&RawReply::NoSuchUnit, &mut observed).is_err());
        assert!(!observed);
        assert!(matches!(
            reference_outcome(Err(TransportError::Deadline), false),
            DefinitionRefOutcome::NotAttempted(TransportError::Deadline)
        ));
        for err in [
            TransportError::Deadline,
            TransportError::Stale,
            TransportError::InvalidReply,
            TransportError::Unavailable,
        ] {
            assert!(
                matches!(reference_outcome(Err(err),true),DefinitionRefOutcome::AttemptUnknown(e) if e==err)
            );
        }
    }

    #[test]
    fn definition_trace_reports_only_fixed_facts_and_monotonic_stages() {
        let mut trace = DefinitionTrace::new();
        let pre = trace.failure(TransportError::Deadline);
        assert_eq!(pre.stage_code, 1);
        assert_eq!(pre.stage, "preflight");
        assert!(!pre.wire_attempted && !pre.wire_send_completed && !pre.wire_ack);

        trace.advance(DefinitionStage::WireReference);
        assert_eq!(trace.failure(TransportError::Stale).stage, "wire_pre_send");
        trace.wire.attempted = true;
        let attempted = trace.failure(TransportError::Stale);
        assert_eq!(attempted.stage_code, 8);
        assert!(attempted.wire_attempted && !attempted.wire_send_completed && !attempted.wire_ack);
        trace.wire.send_completed = true;
        let sent = trace.failure(TransportError::Deadline);
        assert_eq!(sent.stage_code, 9);
        assert_eq!(sent.stage, "wire_reply");
        assert!(sent.wire_send_completed && !sent.wire_ack);
        trace.wire.ack = true;
        let ack = trace.failure(TransportError::Stale);
        assert_eq!(ack.stage_code, 10);
        assert_eq!(ack.stage, "wire_ack_drain");
        assert!(ack.wire_ack);
        trace.advance(DefinitionStage::ServiceProperties);
        trace.advance(DefinitionStage::UnitLookup);
        let mismatch = trace.failure(manager::CheckError::Mismatch("InvocationID").into());
        assert_eq!(mismatch.stage, "service_properties");
        assert_eq!(mismatch.error, "property_mismatch");
        assert_eq!(mismatch.property, Some("InvocationID"));
        assert_eq!(
            serde_json::to_value(mismatch).unwrap(),
            serde_json::json!({
                "schema": 1, "phase": "reference", "stage_code": 21,
                "stage": "service_properties", "wire_attempted": true,
                "wire_send_completed": true, "wire_ack": true,
                "error": "property_mismatch", "property": "InvocationID",
            })
        );

        trace.begin_final_recheck();
        trace.advance(DefinitionStage::FinalAuth);
        let final_failure = trace.failure(TransportError::HostChanged);
        assert_eq!(final_failure.phase, "final_recheck");
        assert_eq!(final_failure.stage_code, 64 + 33);
        assert!(final_failure.wire_ack);
        assert_eq!(final_failure.error, "host_changed");
        assert!(final_failure.property.is_none());
    }

    #[test]
    fn fresh_definition_never_assumes_inactive_from_old_or_busy_state() {
        let valid = |phase, job, freezer, invocation, main, control, outcome| {
            fresh_definition_shape(phase, job, freezer, &invocation, main, control, outcome)
        };
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Idle,
                Freezer::Running,
                [0; 16],
                0,
                0,
                ServiceOutcome::Success
            )
            .is_ok()
        );
        assert!(
            valid(
                UnitPhase::Failed,
                Job::Idle,
                Freezer::Running,
                [0; 16],
                0,
                0,
                ServiceOutcome::KnownFailure
            )
            .is_err()
        );
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Pending(7),
                Freezer::Running,
                [0; 16],
                0,
                0,
                ServiceOutcome::Success
            )
            .is_err()
        );
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Idle,
                Freezer::Frozen,
                [0; 16],
                0,
                0,
                ServiceOutcome::Success
            )
            .is_err()
        );
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Idle,
                Freezer::Running,
                [1; 16],
                0,
                0,
                ServiceOutcome::Success
            )
            .is_err()
        );
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Idle,
                Freezer::Running,
                [0; 16],
                1,
                0,
                ServiceOutcome::Success
            )
            .is_err()
        );
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Idle,
                Freezer::Running,
                [0; 16],
                0,
                1,
                ServiceOutcome::Success
            )
            .is_err()
        );
        assert!(
            valid(
                UnitPhase::Inactive,
                Job::Idle,
                Freezer::Running,
                [0; 16],
                0,
                0,
                ServiceOutcome::KnownFailure
            )
            .is_err()
        );
    }

    #[test]
    fn definition_tag_binds_same_client_and_original_pending_bytes_not_stable_h_alone() {
        use crate::service::activation_plan::test_activation_plan;
        let plan = test_activation_plan();
        let epoch = stable_manager_epoch(
            &[0x11; 32],
            &[0x22; 32],
            "0123456789abcdef0123456789abcdef",
            "abcdef0123456789abcdef0123456789",
            OWNER,
            "257.5",
            "+SECCOMP",
            257,
        );
        // Pure synthetic tag comparison fixture, no actual authority or call.
        let tag = DefinitionRefTag::new(&plan, epoch, CLIENT, [0x33; 32]).unwrap();
        assert!(tag.current(&plan, epoch, CLIENT).is_ok());
        assert!(tag.pending_current([0x33; 32]).is_ok());
        assert_eq!(
            tag.current(&plan, epoch, ":1.99"),
            Err(TransportError::Stale)
        );
        assert_eq!(tag.pending_current([0x44; 32]), Err(TransportError::Stale));
        let other = DefinitionRefTag::new(&plan, epoch, CLIENT, [0x44; 32]).unwrap();
        assert!(other != tag);
        assert_eq!(other.epoch, tag.epoch);
        assert!(DefinitionRefTag::new(&plan, epoch, "org.freedesktop.DBus", [0x33; 32]).is_err());
    }

    #[test]
    fn only_fixed_definition_budget_has_pre_fence_headroom() {
        assert_eq!(SessionPurpose::Passive.limit(), Duration::from_secs(45));
        assert_eq!(SessionPurpose::Definition.limit(), Duration::from_secs(120));
        assert_eq!(CALL_TIMEOUT, Duration::from_secs(5));
        assert!(
            SessionPurpose::Definition
                .definition_headroom(Duration::from_secs(60))
                .is_ok()
        );
        assert_eq!(
            SessionPurpose::Definition.definition_headroom(Duration::from_millis(59_999)),
            Err(TransportError::Deadline)
        );
        assert_eq!(
            SessionPurpose::Passive.definition_headroom(Duration::from_secs(120)),
            Err(TransportError::UnexpectedState)
        );
    }
}

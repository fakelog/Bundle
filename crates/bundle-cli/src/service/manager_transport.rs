//! Authenticated system manager transport. One actual fixed
//! native AF_UNIX endpoint, one EXTERNAL connection, one unique systemd
//! owner and one raw bounded message stream for an absolute deadline.
//! Passive observations plus one sealed, exact RefUnit definition
//! reference. No environment address, autolaunch, reconnect, generic
//! public method call, LoadUnit/UnrefUnit, reload, job, enablement or
//! filesystem publication.
//!
//! The zbus decoder may allocate a protocol frame (up to its own 128 MiB
//! bound) before this adapter sees it. The smaller reply/queue limits below
//! bound validation and retained queue count, not upstream wire allocation.
use super::{
    activation_plan::ActivationPlan,
    manager::{
        self, FileState, Freezer, Job, LoadedObservation, ServiceOutcome, UnitKey, UnitObservation,
        UnitPhase,
    },
    store::{Administrator, AdministratorAnchor, HostProof},
};
use futures_util::{FutureExt, StreamExt, future::try_join};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    num::{NonZeroU32, NonZeroUsize},
    ops::AsyncFnOnce,
    sync::Arc,
    time::{Duration, Instant},
};
use zbus::{
    Connection, DynamicType, Message, MessageStream, OwnedObjectPath, OwnedVariant,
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

// Retain the raw stream from initial handshake. This avoids both a local
// subscription-insertion gap after AddMatch and zbus's FDO error conversion.
// One outstanding call only, every preceding signal consumed before reply.
struct RawBus {
    conn: Connection,
    stream: MessageStream,
    client: String,
    signals: SignalState,
    deadline: Instant,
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
pub(super) struct UnitFileLinks {
    persistent: bool,
    runtime: bool,
}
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
struct Session {
    raw: RawBus,
    epoch: Epoch,
    definition_reserved: bool,
    definition_reference: Option<DefinitionRefTag>,
    definition_recheck_reserved: bool,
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
        if purpose == SessionPurpose::Definition {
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
        if self.definition_reserved {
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

// The only concrete implementor owns exact actual root-owned fragment
// and record bytes, their retained native descriptors and the original
// durable fence. There is no caller-supplied proof or flag.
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
}
impl SessionPurpose {
    fn limit(self) -> Duration {
        match self {
            Self::Passive => TRANSACTION_TIMEOUT,
            Self::Definition => DEFINITION_TIMEOUT,
        }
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
    pub(super) fn major(&mut self) -> Checked<u32> {
        self.transact(async |s| Ok(s.epoch.major))
    }
    pub(super) fn lookup(&mut self, key: &UnitKey) -> Checked<UnitLookup> {
        self.transact(async |s| s.lookup(key).await)
    }
    pub(super) fn file_state(&mut self, key: &UnitKey) -> Checked<UnitFileObservation> {
        self.transact(async |s| s.file_state(key).await)
    }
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
    /// Group the complete passive manager-negative observation under the
    /// same retained authenticated epoch. The caller must separately prove
    /// native UnitPath target/link absence; these replies alone are not it.
    pub(super) fn definition_absent(&mut self, key: &UnitKey) -> Checked<UnitPaths> {
        let purpose = self.purpose;
        self.transact(async |s| {
            s.definition_unloaded(key, UnitFileObservation::ReportedAbsent, purpose)
                .await
        })
    }
    /// As above, with the caller's separately proven durable, own unit
    /// already present on disk and the manager still reporting NotLoaded.
    pub(super) fn definition_owned_unloaded(&mut self, key: &UnitKey) -> Checked<UnitPaths> {
        let purpose = self.purpose;
        self.transact(async |s| {
            s.definition_unloaded(key, UnitFileObservation::Disabled, purpose)
                .await
        })
    }
    pub(super) fn unit(
        &mut self,
        key: &UnitKey,
        state: FileState,
    ) -> Checked<Option<UnitObservation>> {
        self.transact(async |s| s.unit(key, state).await)
    }
    // Remains private, sealed, unwired: no S3b2 caller can supply the
    // actual local fragment witness, and no fake witness is used in tests.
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
    fn owner_transitions_even_before_capture_are_stale() {
        let mut state = SignalState::default();
        let acquire = Message::signal(BUS_PATH, DBUS, "NameAcquired")
            .sender(DBUS)
            .destination(CLIENT)
            .build(&CLIENT)
            .unwrap();
        assert!(state.receive(&acquire, CLIENT).is_ok());
        assert_eq!(state.receive(&acquire, CLIENT), Err(TransportError::Stale));
        let mut closed = SignalState::default();
        closed.allow_initial = false;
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

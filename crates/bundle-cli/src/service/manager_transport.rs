//! Dormant, passive-only authenticated system manager transport. One actual
//! fixed native AF_UNIX endpoint, one EXTERNAL connection, one unique systemd
//! owner and one raw bounded message stream for an absolute deadline. No
//! environment address, autolaunch, reconnect, generic public method call,
//! LoadUnit, daemon reload, job, enablement or filesystem publication.
//!
//! The zbus decoder may allocate a protocol frame (up to its own 128 MiB
//! bound) before this adapter sees it. The smaller reply/queue limits below
//! bound validation and retained queue count, not upstream wire allocation.
use super::{
    activation_plan::ActivationPlan,
    manager::{self, FileState, LoadedObservation, UnitKey, UnitObservation},
    store::HostProof,
};
use futures_util::{FutureExt, StreamExt, future::try_join};
use serde::{Serialize, de::DeserializeOwned};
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
        let send = async { conn.send(&req).await.map_err(|_| TransportError::Stale) };
        let wait = Self::receive(stream, signals, client, destination, serial);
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
    major: u32,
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
struct Session {
    raw: RawBus,
    epoch: Epoch,
}
impl Session {
    async fn open(deadline: Instant) -> Checked<Self> {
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
        let epoch = Epoch {
            host,
            owner,
            bus_id,
            server_guid,
            major,
        };
        let mut session = Self { raw, epoch };
        session.current().await?;
        Ok(session)
    }
    async fn current(&mut self) -> Checked<()> {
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
        if self.raw.owner().await? != self.epoch.owner {
            return Err(TransportError::Stale);
        }
        host_current(self.epoch.host.proof()?).await?;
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
        if self.lookup(key).await? == UnitLookup::NotLoaded {
            // Does not establish absence on disk, or authorize a load.
            return Ok(None);
        }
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
    ) -> Checked<Option<LoadedObservation>> {
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id())?;
        witness.current(&key, plan).await?;
        let Some(unit) = self.unit(&key, state).await? else {
            return Ok(None);
        };
        witness.current(&key, plan).await?;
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
        let got = manager::check_service_reply(&expectation, unit, &msg)?;
        witness.current(&key, plan).await?;
        // Reject a changed unit observation instead of combining fields
        // from two different observed states.
        if self.unit(&key, state).await?.as_ref() != Some(got.unit()) {
            return Err(TransportError::Stale);
        }
        Ok(Some(got))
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

// Deliberately no implementors or constructors in S3b2. The integration
// must establish actual root-owned fragment/record bytes from retained
// native descriptors and implement this sealed check, not a fake flag.
mod fragment_gate {
    use super::*;
    pub(super) trait Sealed {
        async fn current(&self, key: &UnitKey, plan: &ActivationPlan) -> Checked<()>;
    }
}

/// One non-reconnectable private passive manager observation session.
/// Any transport, endpoint, property or timeout failure poisons it. The
/// runtime and the retained stream are dropped together without waiting for
/// a read-only metadata worker that may have stalled at a kernel boundary.
pub(super) struct Manager {
    runtime: Option<tokio::runtime::Runtime>,
    session: Option<Session>,
    deadline: Instant,
}
impl Manager {
    pub(super) fn open() -> Checked<Self> {
        let deadline = Instant::now() + TRANSACTION_TIMEOUT;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| TransportError::Unavailable)?;
        let result = runtime.block_on(async {
            tokio::time::timeout_at(deadline.into(), Session::open(deadline))
                .await
                .map_err(|_| TransportError::Deadline)?
        });
        match result {
            Ok(session) if Instant::now() < deadline => Ok(Self {
                runtime: Some(runtime),
                session: Some(session),
                deadline,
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
        if Instant::now() >= deadline {
            self.poison();
            return Err(TransportError::Deadline);
        }
        let session = self.session.as_mut().ok_or(TransportError::Stale)?;
        let runtime = self.runtime.as_ref().ok_or(TransportError::Stale)?;
        let result = runtime.block_on(async {
            tokio::time::timeout_at(deadline.into(), async {
                session.current().await?;
                let value = action(session).await?;
                session.current().await?;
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
        self.transact(async |s| s.service(plan, witness, state).await)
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
}

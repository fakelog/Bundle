use crate::session_bus::{LeaseExclusion, SessionBusProof};
use bundle_core::Result;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use zbus::{Connection, DynamicType, Message, message::Type};

/// Explicit mode for every async session-bus proof/reconnect. The runtime
/// token excludes an already leased inode; the host mode has no such lease.
/// A profile-v2 host operation still requires the strict epoch contract.
/// No variant stores a profile descriptor or authority to grant permission.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Context {
    Legacy,
    ProfileV2Host,
    ProfileV2Launch(LeaseExclusion),
}
impl Context {
    pub(super) fn host() -> Self {
        Self::Legacy
    }
    pub(super) fn profile_v2_host() -> Self {
        Self::ProfileV2Host
    }
    pub(super) fn profile_v2_launch(exclusion: LeaseExclusion) -> Self {
        Self::ProfileV2Launch(exclusion)
    }
    pub(super) fn is_profile_v2(self) -> bool {
        !matches!(self, Self::Legacy)
    }
    pub(super) fn exclusion(self) -> Option<LeaseExclusion> {
        match self {
            Self::ProfileV2Launch(exclusion) => Some(exclusion),
            _ => None,
        }
    }
    /// Existing source walkers consume only a negative device/inode pair;
    /// conversion is one way: arbitrary numbers cannot construct Context.
    pub(super) fn lease_inode(self) -> Option<(u64, u64)> {
        self.exclusion().map(|x| x.identity().inode_pair())
    }
    pub(super) fn open_proc(self) -> Result<crate::system_profile::Proc> {
        match self {
            Self::ProfileV2Launch(x) => crate::system_profile::Proc::open_for_launch(x.identity()),
            Self::ProfileV2Host => crate::system_profile::Proc::open_profile_v2_host(),
            Self::Legacy => crate::system_profile::Proc::open(),
        }
    }
}

pub(super) const DBUS: &str = "org.freedesktop.DBus";
pub(super) const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The overall deadline, not a transport or protocol failure.
#[derive(Debug)]
pub(super) struct DeadlineExpired;

impl std::fmt::Display for DeadlineExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("D-Bus request timed out")
    }
}

impl std::error::Error for DeadlineExpired {}

pub(super) fn run<T>(limit: Duration, future: impl Future<Output = Result<T>>) -> Result<T> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let start = Instant::now();
        let result = tokio::time::timeout(limit, future)
            .await
            .map_err(|_| DeadlineExpired)?;
        if start.elapsed() >= limit {
            return Err(DeadlineExpired.into());
        }
        result
    });
    // A stalled FUSE syscall must not turn a timeout into an unbounded join.
    runtime.shutdown_background();
    result
}

/// Inspect the same canonical socket and identity proof as native consent,
/// without a connection, address autolaunch, handshake or daemon query.
pub fn consent_address_available() -> bool {
    SessionBusProof::open().is_ok()
}

/// Metadata may involve filesystem calls. Keep it off the async runtime
/// thread so the existing overall request deadline can still expire.
/// A timed-out worker only holds metadata pins; it never connects.
pub(super) async fn session_proof() -> Result<Arc<SessionBusProof>> {
    session_proof_in(Context::host()).await
}

pub(super) async fn session_proof_in(context: Context) -> Result<Arc<SessionBusProof>> {
    let proof = tokio::task::spawn_blocking(move || match context {
        Context::ProfileV2Host => SessionBusProof::open_profile_v2_host(),
        Context::ProfileV2Launch(x) => SessionBusProof::open_with_exclusion(Some(x)),
        Context::Legacy => SessionBusProof::open(),
    })
    .await
    .map_err(|_| "cannot prepare local session-bus proof")??;
    proof.check_local()?;
    Ok(Arc::new(proof))
}

pub(super) async fn recheck_pinned(proof: &Arc<SessionBusProof>) -> Result<()> {
    proof.check_local()?;
    let held = Arc::clone(proof);
    tokio::task::spawn_blocking(move || held.recheck())
        .await
        .map_err(|_| "cannot recheck local session-bus proof")??;
    proof.check_local()?;
    Ok(())
}

/// Connect only to the authenticated held socket inode, with the existing
/// overall bus::run deadline. No path/address resolver or fallback. The
/// peer check precedes the D-Bus SASL exchange: same local UID and a real
/// peer PID are required, not a claim about the daemon executable.
pub(super) async fn connect_pinned(proof: &Arc<SessionBusProof>) -> Result<Connection> {
    connect_pinned_with_timeout(proof, Duration::from_secs(25)).await
}

pub(super) async fn connect_pinned_with_timeout(
    proof: &Arc<SessionBusProof>,
    method_timeout: Duration,
) -> Result<Connection> {
    let held = Arc::clone(proof);
    let target = tokio::task::spawn_blocking(move || held.native_connect_path())
        .await
        .map_err(|_| "cannot check local session-bus endpoint")??;
    proof.check_local()?;
    let stream = tokio::net::UnixStream::connect(target)
        .await
        .map_err(|_| "cannot connect to the authenticated local session-bus socket")?;
    let peer = stream
        .peer_cred()
        .map_err(|_| "cannot authenticate the local session-bus peer")?;
    if peer.uid() != proof.uid() || !peer.pid().is_some_and(|pid| pid > 0) {
        return Err("unexpected local session-bus peer identity".into());
    }
    recheck_pinned(proof).await?;
    let stream = stream
        .into_std()
        .map_err(|_| "cannot prepare local session-bus stream")?;
    let conn = zbus::connection::Builder::unix_stream(stream)
        .auth_mechanism(zbus::connection::AuthMechanism::External)
        .method_timeout(method_timeout)
        .build()
        .await
        .map_err(|_| "cannot authenticate the local session-bus connection")?;
    // The stream builder performs SASL/Hello without an address GUID
    // parameter. Check an explicitly supplied canonical GUID before any
    // portal method can use the connection.
    if proof
        .expected_guid()
        .is_some_and(|guid| conn.server_guid().as_str() != guid)
    {
        return Err("local session-bus GUID mismatch".into());
    }
    recheck_pinned(proof).await?;
    Ok(conn)
}

pub(super) async fn connect() -> Result<Connection> {
    connect_in(Context::host()).await
}

pub(super) async fn connect_in(context: Context) -> Result<Connection> {
    // A connection-only result would immediately discard the original pin.
    // Profile-v2 must explicitly retain its proof (and endpoint epoch).
    if context.is_profile_v2() {
        return Err("profile-v2 requires a retained session-bus proof".into());
    }
    let proof = session_proof_in(context).await?;
    connect_pinned(&proof).await
}

// Exact transport epoch for the new profile-v2 lanes. Captured only after
// connecting to the caller's held native socket proof. A unique service name
// is not a stable identity across a bus restart or replacement.
#[derive(Clone)]
pub(super) struct EndpointEpoch {
    proof: Arc<SessionBusProof>,
    uid: u32,
    service: String,
    owner: String,
    bus_id: String,
    server_guid: String,
}

fn hex32(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn unique_owner(value: &str) -> bool {
    value.len() <= 255
        && value.strip_prefix(':').is_some_and(|tail| {
            tail.contains('.')
                && tail.split('.').all(|component| {
                    !component.is_empty()
                        && component
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
        })
}

async fn strict_bus_id(conn: &Connection) -> Result<String> {
    let reply = call(conn, DBUS, BUS_PATH, DBUS, "GetId", &()).await?;
    let body = reply.body();
    if body.len() > 128 {
        return Err("invalid local session-bus identity".into());
    }
    body.validate()?;
    let value: String = body.deserialize()?;
    if !hex32(&value) {
        return Err("invalid local session-bus identity".into());
    }
    Ok(value)
}

pub(super) async fn strict_owner(conn: &Connection, service: &str) -> Result<String> {
    let reply = owner_reply(conn, service).await?;
    let body = reply.body();
    if body.len() > 512 {
        return Err("invalid local portal owner".into());
    }
    body.validate()?;
    let value: String = body.deserialize()?;
    if !unique_owner(&value) {
        return Err("invalid local portal owner".into());
    }
    Ok(value)
}

impl EndpointEpoch {
    pub(super) async fn capture(
        proof: Arc<SessionBusProof>,
        conn: &Connection,
        service: &str,
        owner: &str,
    ) -> Result<Self> {
        proof.check_local()?;
        let uid = proof.uid();
        let server_guid = conn.server_guid().as_str().to_owned();
        if !proof.is_strict_profile() || uid == 0 || !hex32(&server_guid) || !unique_owner(owner) {
            return Err("invalid local portal session".into());
        }
        let epoch = Self {
            proof,
            uid,
            service: service.to_owned(),
            owner: owner.to_owned(),
            bus_id: strict_bus_id(conn).await?,
            server_guid,
        };
        epoch.current(conn).await?;
        Ok(epoch)
    }

    pub(super) fn owner(&self) -> &str {
        &self.owner
    }
    pub(super) fn bus_id(&self) -> &str {
        &self.bus_id
    }
    pub(super) fn uid(&self) -> u32 {
        self.uid
    }
    pub(super) fn service(&self) -> &str {
        &self.service
    }
    pub(super) fn proof(&self) -> &Arc<SessionBusProof> {
        &self.proof
    }
    pub(super) fn matches_context(&self, ctx: Context) -> bool {
        ctx.is_profile_v2()
            && self.proof.is_strict_profile()
            && self.proof.exclusion() == ctx.exclusion()
    }

    /// Local held-only check for the short final publisher guard. Full
    /// connection owner, UID and bus-epoch round trips belong before/after
    /// that guard, not within it.
    pub(super) fn recheck_short(&self) -> Result<()> {
        if self.proof.uid() != self.uid {
            return Err("local portal session changed".into());
        }
        self.proof.recheck_held_metadata()?;
        Ok(())
    }

    async fn transport(&self, conn: &Connection) -> Result<()> {
        self.proof.check_local()?;
        if self.proof.uid() != self.uid
            || conn.server_guid().as_str() != self.server_guid
            || strict_bus_id(conn).await? != self.bus_id
            || strict_owner(conn, &self.service).await? != self.owner
        {
            return Err("local portal session changed".into());
        }
        let reply = call(
            conn,
            DBUS,
            BUS_PATH,
            DBUS,
            "GetConnectionUnixUser",
            &self.owner,
        )
        .await?;
        let body = reply.body();
        if body.len() != std::mem::size_of::<u32>() {
            return Err("invalid local portal account".into());
        }
        body.validate()?;
        let uid: u32 = body.deserialize()?;
        if uid != self.uid || strict_owner(conn, &self.service).await? != self.owner {
            return Err("local portal session changed".into());
        }
        self.proof.check_local()?;
        Ok(())
    }

    pub(super) async fn current(&self, conn: &Connection) -> Result<()> {
        self.transport(conn).await?;
        recheck_pinned(self.proof()).await?;
        self.transport(conn).await
    }

    pub(super) async fn connect(&self) -> Result<Connection> {
        let conn = connect_pinned(self.proof()).await?;
        self.current(&conn).await?;
        Ok(conn)
    }
}

pub(super) fn token() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub(super) fn authentic(message: &Message, kind: Type, sender: &str) -> bool {
    message.message_type() == kind
        && message
            .header()
            .sender()
            .is_some_and(|s| s.as_str() == sender)
}

pub(super) async fn call<B: serde::Serialize + DynamicType>(
    conn: &Connection,
    destination: &str,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> Result<Message> {
    let reply = conn
        .call_method(Some(destination), path, Some(interface), method, body)
        .await?;
    if !authentic(&reply, Type::MethodReturn, destination) {
        return Err("unexpected D-Bus reply sender".into());
    }
    Ok(reply)
}

pub(super) async fn owner_reply(conn: &Connection, service: &str) -> Result<Message> {
    call(conn, DBUS, BUS_PATH, DBUS, "GetNameOwner", &service).await
}

pub(super) async fn owner(conn: &Connection, service: &str) -> Result<String> {
    let name = owner_reply(conn, service)
        .await?
        .body()
        .deserialize::<String>()?;
    if !name.starts_with(':') {
        return Err("expected a unique D-Bus owner".into());
    }
    Ok(name)
}

pub(super) async fn subscribe(conn: &Connection, rule: &str) -> Result<()> {
    call(conn, DBUS, BUS_PATH, DBUS, "AddMatch", &rule)
        .await?
        .body()
        .deserialize::<()>()?;
    Ok(())
}

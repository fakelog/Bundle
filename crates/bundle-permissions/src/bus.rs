use crate::session_bus::SessionBusProof;
use bundle_core::Result;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use zbus::{Connection, DynamicType, Message, message::Type};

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
    let proof = tokio::task::spawn_blocking(SessionBusProof::open)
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
    let proof = session_proof().await?;
    connect_pinned(&proof).await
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

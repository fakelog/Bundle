use bundle_core::Result;
use std::time::{Duration, Instant};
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

fn consent_address() -> Result<zbus::Address> {
    Ok(match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        Ok(address) if address.starts_with("unix:") && !address.contains(';') => address.parse()?,
        Err(std::env::VarError::NotPresent) => zbus::Address::session()?,
        _ => return Err("a single local D-Bus address is required".into()),
    })
}

/// Resolve the same address as the actual consent transport, without connecting.
pub fn consent_address_available() -> bool {
    consent_address().is_ok()
}

pub(super) async fn connect() -> Result<Connection> {
    Ok(zbus::connection::Builder::address(consent_address()?)
        .method_timeout(Duration::from_secs(25))
        .build()
        .await?)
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

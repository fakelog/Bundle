//! Host-only XDG-style consent frontend. The portal is a UI transport, not a
//! grant authority: the existing per-build policy commits the checked choice.
use super::bus::{self, BUS_PATH, DBUS};
use bundle_core::Result;
use futures_util::StreamExt;
#[cfg(feature = "portal-service")]
use futures_util::future;
#[cfg(feature = "portal-service")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
#[cfg(feature = "portal-service")]
use tokio::sync::Notify;
#[cfg(feature = "portal-service")]
use zbus::message::Header;
use zbus::{Connection, Message, MessageStream, OwnedObjectPath, message::Type};

#[cfg(feature = "portal-service")]
mod backend;

const SERVICE: &str = "io.github.fakelog.Bundle.Portal";
const PATH: &str = "/io/github/fakelog/Bundle/Portal";
const IFACE: &str = "io.github.fakelog.Bundle.Permissions1";
const REQUEST: &str = "io.github.fakelog.Bundle.Request1";
const LIMIT: Duration = Duration::from_secs(210);
#[cfg(feature = "portal-service")]
const DIALOG_LIMIT: Duration = Duration::from_secs(180);
const ONCE: u32 = 0;
const ALWAYS: u32 = 1;
const DENY: u32 = 2;
const CANCEL: u32 = 3;
const FAILED: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Allow,
    AllowOnce,
    Deny,
    Unanswered(NoAnswer),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoAnswer {
    Closed,
    Expired,
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Closed => "permission dialog cancelled without a saved decision",
            Self::Expired => "permission dialog expired",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Permission,
    #[cfg(feature = "portal-service")]
    Publisher,
}
impl Purpose {
    #[cfg(feature = "portal-service")]
    fn parse(s: &str) -> Result<Self> {
        match s {
            "permission" => Ok(Self::Permission),
            "publisher" => Ok(Self::Publisher),
            _ => Err("unknown Bundle Portal purpose".into()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Permission => "permission",
            #[cfg(feature = "portal-service")]
            Self::Publisher => "publisher",
        }
    }
}

fn request_path(sender: &str, token: &str) -> Result<String> {
    // Use the D-Bus unique sender, never a caller-supplied app identity.
    if sender.len() < 2
        || !sender.starts_with(':')
        || !sender[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        || sender.len() > 128
        || token.len() != 32
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid Bundle Portal request handle".into());
    }
    Ok(format!(
        "{PATH}/request/{}/{}",
        sender[1..].replace('.', "_"),
        token
    ))
}

fn validate_request(app_id: &str, body: &str) -> Result<()> {
    bundle_core::validate_id(app_id)?;
    if body.is_empty() || body.len() > 8192 || body.chars().any(|c| c.is_control() && c != '\n') {
        return Err("invalid Bundle Portal dialog description".into());
    }
    Ok(())
}

/// Never treat a missing, malformed or cancelled answer as a decision.
fn decode(code: u32) -> Result<Outcome> {
    match code {
        ONCE => Ok(Outcome::AllowOnce),
        ALWAYS => Ok(Outcome::Allow),
        DENY => Ok(Outcome::Deny),
        CANCEL => Ok(Outcome::Unanswered(NoAnswer::Closed)),
        FAILED => Err("Bundle Portal could not display a verified access dialog; check the desktop portal backend".into()),
        _ => Err("invalid Bundle Portal response".into()),
    }
}

async fn activate(conn: &Connection, name: &str) -> Result<String> {
    if let Ok(owner) = bus::owner(conn, name).await {
        return Ok(owner);
    }
    let reply = bus::call(
        conn,
        DBUS,
        BUS_PATH,
        DBUS,
        "StartServiceByName",
        &(name, 0u32),
    )
    .await?;
    if !matches!(reply.body().deserialize::<u32>()?, 1 | 2) {
        return Err("D-Bus service activation not confirmed".into());
    }
    bus::owner(conn, name).await
}

fn owner_changed(message: &Message, name: &str) -> Result<bool> {
    if !bus::authentic(message, Type::Signal, DBUS) {
        return Ok(false);
    }
    let h = message.header();
    if h.path().is_some_and(|p| p.as_str() == BUS_PATH)
        && h.interface().is_some_and(|i| i.as_str() == DBUS)
        && h.member().is_some_and(|m| m.as_str() == "NameOwnerChanged")
    {
        let (changed, _, _): (String, String, String) = message.body().deserialize()?;
        return Ok(changed == name);
    }
    Ok(false)
}

async fn watch_owner(conn: &Connection, name: &str) -> Result<()> {
    bus::subscribe(conn, &format!("type='signal',sender='{DBUS}',interface='{DBUS}',member='NameOwnerChanged',arg0='{name}'")).await
}

fn response(msg: &Message, owner: &str, path: &str, recipient: &str) -> Result<Option<Outcome>> {
    if !bus::authentic(msg, Type::Signal, owner) {
        return Ok(None);
    }
    let h = msg.header();
    if h.path().is_none_or(|p| p.as_str() != path)
        || h.interface().is_none_or(|i| i.as_str() != REQUEST)
        || h.member().is_none_or(|m| m.as_str() != "Response")
        || h.destination().is_none_or(|d| d.as_str() != recipient)
    {
        return Ok(None);
    }
    if h.signature() != &zbus::signature!("u") {
        return Err("invalid Bundle Portal response signature".into());
    }
    Ok(Some(decode(msg.body().deserialize::<u32>()?)?))
}

async fn request(purpose: Purpose, app_id: &str, body: &str, ctx: bus::Context) -> Result<Outcome> {
    validate_request(app_id, body)?;
    // A profile-v2 runtime or trusted host operation must retain the same
    // authenticated native socket proof through the actual user response.
    // Publisher confirmation and other legacy host callers keep their
    // existing connection-only behavior.
    let proof = if ctx.is_profile_v2() {
        Some(bus::session_proof_in(ctx).await.map_err(|e| {
            format!("cannot connect to the verified local session bus for bundle-portal: {e}")
        })?)
    } else {
        None
    };
    let conn = match &proof {
        Some(proof) => bus::connect_pinned(proof).await,
        None => bus::connect_in(ctx).await,
    }
    .map_err(|e| {
        format!("cannot connect to the verified local session bus for bundle-portal: {e}")
    })?;
    // Subscribe before activation so replies from an owner that changes
    // during the request can never be accepted as a saved decision.
    let mut messages = MessageStream::from(&conn);
    let owner = activate(&conn, SERVICE)
        .await
        .map_err(|_| "bundle-portal unavailable; install the trusted host package bundle-portal")?;
    watch_owner(&conn, SERVICE).await?;
    let epoch = if let Some(proof) = proof {
        let epoch = bus::EndpointEpoch::capture(proof, &conn, SERVICE, &owner).await?;
        if !epoch.matches_context(ctx) {
            return Err("Bundle Portal consent context changed".into());
        }
        Some(epoch)
    } else {
        None
    };
    let caller = conn
        .unique_name()
        .ok_or("missing unique D-Bus identity")?
        .as_str();
    let token = bus::token()?;
    let path = request_path(caller, &token)?;
    bus::subscribe(
        &conn,
        &format!(
            "type='signal',sender='{owner}',interface='{REQUEST}',member='Response',path='{path}'"
        ),
    )
    .await?;
    if bus::owner(&conn, SERVICE).await? != owner {
        return Err("Bundle Portal changed before consent".into());
    }
    let version_reply = bus::call(
        &conn,
        &owner,
        PATH,
        "org.freedesktop.DBus.Properties",
        "Get",
        &(IFACE, "Version"),
    )
    .await?;
    let version: u32 = version_reply
        .body()
        .deserialize::<zbus::OwnedVariant>()?
        .try_into()?;
    if version != 1 {
        return Err("unsupported Bundle Portal protocol version".into());
    }
    if let Some(epoch) = &epoch {
        epoch.current(&conn).await?;
    }
    let reply = bus::call(
        &conn,
        &owner,
        PATH,
        IFACE,
        "RequestConsent",
        &(token.as_str(), purpose.name(), app_id, body),
    )
    .await?;
    if reply.body().deserialize::<OwnedObjectPath>()?.as_str() != path {
        return Err("unexpected Bundle Portal handle".into());
    }
    if let Some(epoch) = &epoch {
        epoch.current(&conn).await?;
    }
    while let Some(message) = messages.next().await {
        let message = message?;
        if owner_changed(&message, SERVICE)? {
            return Err("Bundle Portal changed during consent".into());
        }
        if let Some(outcome) = response(&message, &owner, &path, caller)? {
            if let Some(epoch) = &epoch {
                epoch.current(&conn).await?;
            } else if bus::owner(&conn, SERVICE).await? != owner {
                return Err("Bundle Portal changed after consent".into());
            }
            return Ok(outcome);
        }
    }
    Err("Bundle Portal session disconnected".into())
}

fn ask(purpose: Purpose, app_id: &str, body: &str, ctx: bus::Context) -> Result<Outcome> {
    match bus::run(LIMIT, request(purpose, app_id, body, ctx)) {
        Err(e) if e.is::<bus::DeadlineExpired>() => Ok(Outcome::Unanswered(NoAnswer::Expired)),
        other => other,
    }
}

pub(super) fn request_consent(app_id: &str, body: &str, ctx: bus::Context) -> Result<Outcome> {
    ask(Purpose::Permission, app_id, body, ctx)
}

/// Trusted host opener asks the user to independently verify a new publisher
/// fingerprint. No approval or pin is created by the portal itself.
#[cfg(feature = "portal-service")]
pub fn confirm_publisher(app_id: &str, fingerprint: &[u8; 32]) -> Result<bool> {
    let hex: String = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
    let body = format!(
        "Этот ключ издателя ещё не закреплён. Сверьте отпечаток с независимо полученным ключом разработчика. Подпись не гарантирует безопасности программы.\nSHA-256 ключа: {hex}"
    );
    Ok(ask(Purpose::Publisher, app_id, &body, bus::Context::host())? == Outcome::Allow)
}

#[cfg(feature = "portal-service")]
fn sender(header: &Header<'_>) -> zbus::fdo::Result<String> {
    header
        .sender()
        .map(|s| s.to_string())
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("missing D-Bus caller".into()))
}

#[cfg(feature = "portal-service")]
fn failed() -> zbus::fdo::Error {
    zbus::fdo::Error::Failed("cannot prepare Bundle Portal request".into())
}

#[cfg(feature = "portal-service")]
struct Busy(Arc<AtomicBool>);
#[cfg(feature = "portal-service")]
impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(feature = "portal-service")]
struct PendingRequest {
    owner: String,
    cancelled: Arc<Notify>,
    aborted: Arc<AtomicBool>,
}

#[cfg(feature = "portal-service")]
#[zbus::interface(name = "io.github.fakelog.Bundle.Request1")]
impl PendingRequest {
    async fn close(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<()> {
        if sender(&header)? != self.owner {
            return Err(zbus::fdo::Error::AccessDenied(
                "not the request owner".into(),
            ));
        }
        self.aborted.store(true, Ordering::Release);
        self.cancelled.notify_one();
        Ok(())
    }
    #[zbus(signal)]
    async fn response(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        result: u32,
    ) -> zbus::Result<()>;
}

#[cfg(feature = "portal-service")]
#[derive(Default)]
struct Portal {
    busy: Arc<AtomicBool>,
}

#[cfg(feature = "portal-service")]
#[zbus::interface(name = "io.github.fakelog.Bundle.Permissions1")]
impl Portal {
    #[zbus(property)]
    fn version(&self) -> u32 {
        1
    }

    // Host runtime UI protocol only. The sandbox does not receive this service
    // in its D-Bus allowlist. Caller-supplied app_id is a display label, not
    // authority and never interpreted as a grant destination.
    async fn request_consent(
        &self,
        token: String,
        purpose: String,
        app_id: String,
        body: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let owner = sender(&header)?;
        let path = request_path(&owner, &token).map_err(|_| failed())?;
        let handle = OwnedObjectPath::try_from(path.as_str()).map_err(|_| failed())?;
        let purpose = Purpose::parse(&purpose).map_err(|_| failed())?;
        validate_request(&app_id, &body).map_err(|_| failed())?;
        // SAFETY: geteuid only returns process identity.
        let uid = unsafe { libc::geteuid() };
        let reply = bus::call(conn, DBUS, BUS_PATH, DBUS, "GetConnectionUnixUser", &owner)
            .await
            .map_err(|_| failed())?;
        if uid == 0 || reply.body().deserialize::<u32>().map_err(|_| failed())? != uid {
            return Err(zbus::fdo::Error::AccessDenied(
                "request must be from the local non-root user".into(),
            ));
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(zbus::fdo::Error::LimitsExceeded(
                "already presenting Bundle consent".into(),
            ));
        }
        let busy = Busy(self.busy.clone());
        let cancelled = Arc::new(Notify::new());
        let aborted = Arc::new(AtomicBool::new(false));
        let rule = zbus::MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(DBUS)
            .interface(DBUS)
            .member("NameOwnerChanged")
            .add_arg(owner.as_str())
            .build()
            .map_err(|_| failed())?;
        // This match is removed on drop, including all failed requests.
        let mut messages = MessageStream::for_match_rule(rule, conn, None)
            .await
            .map_err(|_| failed())?;
        if bus::owner(conn, &owner).await.map_err(|_| failed())? != owner {
            return Err(failed());
        }
        let request = PendingRequest {
            owner: owner.clone(),
            cancelled: cancelled.clone(),
            aborted: aborted.clone(),
        };
        if conn
            .object_server()
            .at(path.as_str(), request)
            .await
            .map_err(|_| failed())?
            .is_some()
        {
            return Err(failed());
        }
        let conn = conn.clone();
        tokio::spawn(async move {
            let _busy = busy;
            let lost = async {
                while let Some(Ok(msg)) = messages.next().await {
                    if owner_changed(&msg, &owner).unwrap_or(true) {
                        break;
                    }
                }
                aborted.store(true, Ordering::Release);
            };
            let stop = async {
                let notified = cancelled.notified();
                futures_util::pin_mut!(notified, lost);
                let _ = future::select(notified, lost).await;
            };
            let result = backend::present(purpose, &app_id, &body, stop).await;
            let code = match result {
                _ if aborted.load(Ordering::Acquire) => CANCEL,
                Ok(code) => code,
                Err(error) => {
                    eprintln!("Bundle Portal: {error}");
                    FAILED
                }
            };
            // A targeted result cannot be confused with another caller's
            // answer. The runtime alone may commit it to the policy store.
            let _ = conn
                .emit_signal(
                    Some(owner.as_str()),
                    path.as_str(),
                    REQUEST,
                    "Response",
                    &code,
                )
                .await;
            let _ = conn
                .object_server()
                .remove::<PendingRequest, _>(path.as_str())
                .await;
        });
        Ok(handle)
    }
}

/// D-Bus activation starts the trusted host service; no root or autostart.
#[cfg(feature = "portal-service")]
pub fn serve_portal() -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let conn = tokio::time::timeout(Duration::from_secs(20), bus::connect()).await??;
        conn.object_server().at(PATH, Portal::default()).await?;
        conn.request_name_with_flags(SERVICE, zbus::fdo::RequestNameFlags::DO_NOT_QUEUE)
            .await?;
        // Keep the bus connection inside the lifetime of this process.
        let mut stream = MessageStream::from(&conn);
        while let Some(msg) = stream.next().await {
            msg?;
        }
        Err("Bundle Portal session bus disconnected".into())
    })
}

#[cfg(test)]
mod tests;

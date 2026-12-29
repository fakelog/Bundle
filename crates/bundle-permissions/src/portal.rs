//! Host-only XDG-style consent frontend. The portal is a UI transport, not a
//! grant authority: the existing per-build policy commits the checked choice.
use super::bus::{self, BUS_PATH, DBUS};
use bundle_core::Result;
#[cfg(feature = "portal-service")]
use futures_util::{StreamExt, future};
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
#[cfg(feature = "portal-service")]
use zbus::{Connection, MessageStream, OwnedObjectPath};
use zbus::{Message, message::Type};

mod backend;

#[cfg(feature = "portal-service")]
const SERVICE: &str = "io.github.fakelog.Bundle.Portal";
#[cfg(any(feature = "portal-service", test))]
const PATH: &str = "/io/github/fakelog/Bundle/Portal";
#[cfg(any(feature = "portal-service", test))]
const REQUEST: &str = "io.github.fakelog.Bundle.Request1";
const LIMIT: Duration = Duration::from_secs(210);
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
    Publisher,
    // Internal only: the compatibility service cannot request a URI dispatch.
    OpenUri,
    // Internal only: one instance-bound set of selected writable names.
    SaveBatch,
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
}

#[cfg(any(feature = "portal-service", test))]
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

fn owner_changed(message: &Message, name: &str) -> Result<bool> {
    if !bus::authentic(message, Type::Signal, DBUS) {
        return Ok(false);
    }
    let h = message.header();
    if h.path().is_some_and(|p| p.as_str() == BUS_PATH)
        && h.interface().is_some_and(|i| i.as_str() == DBUS)
        && h.member().is_some_and(|m| m.as_str() == "NameOwnerChanged")
    {
        let body = message.body();
        if h.signature() != &zbus::signature!("(sss)") || body.len() > 1024 {
            return Err("invalid D-Bus owner-change signal".into());
        }
        body.validate()?;
        let (changed, _, _): (String, String, String) = body.deserialize()?;
        return Ok(changed == name);
    }
    Ok(false)
}

// Compatibility fixture for previously embedded v1 clients. New runtimes
// receive authenticated AccessDialog method returns directly.
#[cfg(test)]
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

fn ask(purpose: Purpose, app_id: &str, body: &str, ctx: bus::Context) -> Result<Outcome> {
    validate_request(app_id, body)?;
    match bus::run(LIMIT, async {
        backend::present(
            backend::Session::connect(ctx),
            purpose,
            app_id,
            body,
            futures_util::future::pending(),
        )
        .await
        .map_err(Into::into)
    }) {
        Err(e) if e.is::<bus::DeadlineExpired>() => Ok(Outcome::Unanswered(NoAnswer::Expired)),
        other => other,
    }
}

pub(super) fn request_consent(app_id: &str, body: &str, ctx: bus::Context) -> Result<Outcome> {
    ask(Purpose::Permission, app_id, body, ctx)
}

pub(super) async fn until_cancelled(cancel: &std::sync::atomic::AtomicBool) {
    while !cancel.load(std::sync::atomic::Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// One trusted, non-persistent prompt on the pinned host connection used by
/// this OpenURI operation. The caller must check its exact authority again at
/// dispatch. Never expose this purpose via the public compatibility service.
pub(crate) async fn confirm_open_uri(
    ctx: bus::Context,
    proof: std::sync::Arc<crate::session_bus::SessionBusProof>,
    conn: zbus::Connection,
    app_id: &str,
    body: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Outcome> {
    confirm_once(Purpose::OpenUri, ctx, proof, conn, app_id, body, cancel).await
}

/// Confirm only the exact host-selected parent plus ordered basename list
/// for this one SaveFiles request. No persistent approval or external API.
pub(crate) async fn confirm_save_batch(
    ctx: bus::Context,
    proof: std::sync::Arc<crate::session_bus::SessionBusProof>,
    conn: zbus::Connection,
    app_id: &str,
    body: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Outcome> {
    confirm_once(Purpose::SaveBatch, ctx, proof, conn, app_id, body, cancel).await
}

async fn confirm_once(
    purpose: Purpose,
    ctx: bus::Context,
    proof: std::sync::Arc<crate::session_bus::SessionBusProof>,
    conn: zbus::Connection,
    app_id: &str,
    body: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Outcome> {
    validate_request(app_id, body)?;
    let session = backend::Session::one_shot_connection(ctx, conn, proof)?;
    let stop = until_cancelled(cancel);
    backend::present(async { Ok(session) }, purpose, app_id, body, stop)
        .await
        .map_err(|_| "could not confirm the one-time host dialog".into())
}

/// Trusted host opener asks the user to independently verify a new publisher
/// fingerprint. No approval or pin is created by the portal itself.
#[cfg(feature = "portal-service")]
pub fn confirm_publisher(app_id: &str, fingerprint: &[u8; 32]) -> Result<bool> {
    let hex: String = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
    let body = format!(
        "Этот ключ издателя ещё не закреплён. Сверьте отпечаток с независимо полученным ключом разработчика. Подпись не гарантирует безопасности программы.\nSHA-256 ключа: {hex}"
    );
    Ok(ask(
        Purpose::Publisher,
        app_id,
        &body,
        bus::Context::profile_v2_host(),
    )? == Outcome::Allow)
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
struct Portal {
    // Retain the strict host socket proof for the actual connection on which
    // the old loader requested consent. Do not select a second bus.
    proof: Arc<super::session_bus::SessionBusProof>,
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
        // All bus preparation uses one deadline, even though the shared
        // connection permits a much longer AccessDialog method call.
        // Do not time out partially registered request objects.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        // SAFETY: geteuid only returns process identity.
        let uid = unsafe { libc::geteuid() };
        let reply = tokio::time::timeout_at(
            deadline,
            bus::call(conn, DBUS, BUS_PATH, DBUS, "GetConnectionUnixUser", &owner),
        )
        .await
        .map_err(|_| failed())?
        .map_err(|_| failed())?;
        let reply_body = reply.body();
        if reply.header().signature() != &zbus::signature!("u")
            || reply_body.len() != 4
            || reply_body.validate().is_err()
        {
            return Err(failed());
        }
        if uid == 0 || reply_body.deserialize::<u32>().map_err(|_| failed())? != uid {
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
            .path(BUS_PATH)
            .interface(DBUS)
            .member("NameOwnerChanged")
            .add_arg(owner.as_str())
            .build()
            .map_err(|_| failed())?;
        // This match is removed on drop, including all failed requests.
        let mut messages = tokio::time::timeout_at(deadline, async {
            let messages = MessageStream::for_match_rule(rule, conn, None)
                .await
                .map_err(|_| failed())?;
            if bus::strict_owner(conn, &owner)
                .await
                .map_err(|_| failed())?
                != owner
            {
                return Err(failed());
            }
            Ok::<_, zbus::fdo::Error>(messages)
        })
        .await
        .map_err(|_| failed())??;
        if tokio::time::Instant::now() >= deadline {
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
        let proof = self.proof.clone();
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
            let session = backend::Session::host_connection(conn.clone(), proof);
            let result =
                backend::present(async { Ok(session) }, purpose, &app_id, &body, stop).await;
            let code = match result {
                _ if aborted.load(Ordering::Acquire) => CANCEL,
                Ok(Outcome::Allow) => ALWAYS,
                Ok(Outcome::AllowOnce) => ONCE,
                Ok(Outcome::Deny) => DENY,
                Ok(Outcome::Unanswered(_)) => CANCEL,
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
        let session = tokio::time::timeout(
            Duration::from_secs(20),
            backend::Session::connect(bus::Context::profile_v2_host()),
        )
        .await??;
        let (conn, proof) = session.into_host_parts();
        conn.object_server()
            .at(
                PATH,
                Portal {
                    proof,
                    busy: Default::default(),
                },
            )
            .await?;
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

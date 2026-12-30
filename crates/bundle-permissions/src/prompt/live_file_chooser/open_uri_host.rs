//! Host side of a single OpenURI call. No shell, browser executable, incoming
//! window/activation token or app-supplied D-Bus message reaches the host.
use super::{DESKTOP, PROPS, REQUEST, SERVICE, open_uri};
use crate::{bus, portal};
use bundle_core::Result;
use futures_util::{
    FutureExt, StreamExt,
    future::{self, Either},
};
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use zbus::{
    Connection, Message, MessageStream, OwnedObjectPath, OwnedVariant, Variant, message::Type,
};

const IFACE: &str = "org.freedesktop.portal.OpenURI";
const SETUP: Duration = Duration::from_secs(20);
const UI: Duration = Duration::from_secs(180);
const TOTAL: Duration = Duration::from_secs(440);

fn disclosure(app_id: &str, digest: &[u8; 32], url: &str) -> Result<String> {
    bundle_core::validate_id(app_id)?;
    if !open_uri::valid_url(url) {
        return Err("unsupported link".into());
    }
    let hash = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // Display the same bounded ASCII literal that will be passed to OpenURI.
    // Do not unescape, truncate, resolve or interpolate it as markup.
    Ok(format!(
        "Приложение: {app_id}\nSHA-256 сборки: {hash}\nОткрыть следующий адрес вне песочницы? Ссылка будет передана приложению на компьютере.\n\n{url}"
    ))
}

fn response(message: &Message, owner: &str, path: &str, caller: &str) -> Result<u32> {
    let h = message.header();
    let b = message.body();
    if !bus::authentic(message, Type::Signal, owner)
        || h.path().is_none_or(|p| p.as_str() != path)
        || h.destination().is_none_or(|d| d.as_str() != caller)
        || h.interface().is_none_or(|i| i.as_str() != REQUEST)
        || h.member().is_none_or(|m| m.as_str() != "Response")
        || h.unix_fds().unwrap_or(0) != 0
        || b.len() > 1024
        || b.signature() != &zbus::signature!("(ua{sv})")
    {
        return Err("unexpected host OpenURI response".into());
    }
    b.validate()?;
    let (code, results): (u32, HashMap<String, OwnedVariant>) = b.deserialize()?;
    if !results.is_empty() || code > 2 {
        return Err("unexpected host OpenURI result".into());
    }
    Ok(code)
}

async fn activate(conn: &Connection) -> Result<()> {
    let reply = bus::call(
        conn,
        bus::DBUS,
        bus::BUS_PATH,
        bus::DBUS,
        "StartServiceByName",
        &(SERVICE, 0u32),
    )
    .await?;
    let body = reply.body();
    if reply.header().unix_fds().unwrap_or(0) != 0
        || body.len() != 4
        || body.signature() != &zbus::signature!("u")
    {
        return Err("invalid host portal activation response".into());
    }
    body.validate()?;
    if !matches!(body.deserialize::<u32>()?, 1 | 2) {
        return Err("host portal activation failed".into());
    }
    Ok(())
}

async fn check_version(conn: &Connection, owner: &str, ask: bool) -> Result<()> {
    let reply = bus::call(conn, owner, DESKTOP, PROPS, "Get", &(IFACE, "version")).await?;
    let body = reply.body();
    if body.signature() != &zbus::signature!("v")
        || body.len() > 32
        || reply.header().unix_fds().unwrap_or(0) != 0
    {
        return Err("invalid host OpenURI version".into());
    }
    body.validate()?;
    let version = u32::try_from(body.deserialize::<OwnedVariant>()?)?;
    if version < if ask { 3 } else { 1 } {
        return Err("host OpenURI version does not support request".into());
    }
    Ok(())
}

// Only a fresh affirmative button response can authorize host dispatch.
// An Allow (the legacy persistent permission answer) is not enough.
fn stop_after_consent(answer: portal::Outcome) -> Option<u32> {
    match answer {
        portal::Outcome::AllowOnce => None,
        portal::Outcome::Unanswered(portal::NoAnswer::Closed) | portal::Outcome::Deny => Some(1),
        portal::Outcome::Allow | portal::Outcome::Unanswered(portal::NoAnswer::Expired) => Some(2),
    }
}

pub(super) fn open(
    ctx: bus::Context,
    app_id: &str,
    digest: &[u8; 32],
    url: &str,
    ask: bool,
    cancelled: &AtomicBool,
    begin: impl FnOnce() -> Result<()>,
) -> Result<u32> {
    if !ctx.is_profile_v2() {
        return Err("OpenURI requires strict profile-v2".into());
    }
    let text = disclosure(app_id, digest, url)?;
    if cancelled.load(Ordering::Acquire) {
        return Ok(1);
    }
    // All operations use the original authenticated local connection. Activate
    // the desktop portal and disclose the URL to it only *after* trusted UI.
    // Never relay external error text (it may contain the URL).
    bus::run(TOTAL, async {
        let (proof, conn) = tokio::time::timeout(SETUP, async {
            let proof = bus::session_proof_in(ctx).await?;
            let conn = bus::connect_pinned_with_timeout(&proof, UI).await?;
            Ok::<_, Box<dyn std::error::Error>>((proof, conn))
        })
        .await??;
        let answer =
            portal::confirm_open_uri(ctx, proof.clone(), conn.clone(), app_id, &text, cancelled)
                .await?;
        if let Some(code) = stop_after_consent(answer) {
            return Ok(code);
        }
        if cancelled.load(Ordering::Acquire) {
            return Ok(1);
        }

        let caller = conn.unique_name().ok_or("missing sender")?.as_str();
        let token = format!("bundle_{}", bus::token()?);
        let path = format!(
            "{DESKTOP}/request/{}/{token}",
            caller.trim_start_matches(':').replace('.', "_")
        );
        let (epoch, mut changes, mut replies) = tokio::time::timeout(SETUP, async {
            activate(&conn).await?;
            let changed_rule = zbus::MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(bus::DBUS)
                .path(bus::BUS_PATH)
                .interface(bus::DBUS)
                .member("NameOwnerChanged")
                .add_arg(SERVICE)
                .build()?;
            let changes =
                MessageStream::for_match_rule(changed_rule, &conn, NonZeroUsize::new(8)).await?;
            let owner = bus::strict_owner(&conn, SERVICE).await?;
            let epoch = bus::EndpointEpoch::capture(proof, &conn, SERVICE, &owner).await?;
            if !epoch.matches_context(ctx) {
                return Err("host portal context changed".into());
            }
            let rule = zbus::MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(owner.as_str())
                .path(path.as_str())
                .interface(REQUEST)
                .member("Response")
                .build()?;
            let replies = MessageStream::for_match_rule(rule, &conn, NonZeroUsize::new(4)).await?;
            check_version(&conn, &owner, ask).await?;
            epoch.current(&conn).await?;
            Ok::<_, Box<dyn std::error::Error>>((epoch, changes, replies))
        })
        .await??;
        let owner = epoch.owner();
        let lost = async {
            let cancel = portal::until_cancelled(cancelled);
            futures_util::pin_mut!(cancel);
            // A caller exit or late Close must also end our wait if the
            // upstream chooser is still open. Close is best effort only;
            // never translate a cancellation after begin() to code 1.
            let _ = future::select(cancel, changes.next()).await;
        };
        futures_util::pin_mut!(lost);
        if (&mut lost).now_or_never().is_some() {
            return Err("host portal changed before dispatch".into());
        }
        let mut options = HashMap::from([("handle_token", Variant::from(token.as_str()))]);
        if ask {
            options.insert("ask", Variant::from(true));
        }
        if cancelled.load(Ordering::Acquire) {
            return Ok(1);
        }
        // Linearization point for cancellation and grant revalidation. After
        // this succeeds the request is irrevocably committed. Never retry.
        begin()?;
        let dispatched = async {
            let reply =
                bus::call(&conn, owner, DESKTOP, IFACE, "OpenURI", &("", url, options)).await?;
            let b = reply.body();
            if reply.header().unix_fds().unwrap_or(0) != 0
                || b.signature() != &zbus::signature!("o")
                || b.len() > 512
            {
                return Err("unexpected host OpenURI handle".into());
            }
            b.validate()?;
            if b.deserialize::<OwnedObjectPath>()?.as_str() != path {
                return Err("host OpenURI handle mismatch".into());
            }
            let msg = replies.next().await.ok_or("host OpenURI disconnected")??;
            let code = response(&msg, owner, &path, caller)?;
            epoch.current(&conn).await?;
            Ok::<u32, Box<dyn std::error::Error>>(code)
        };
        let request = tokio::time::timeout(UI, dispatched);
        futures_util::pin_mut!(request);
        let result = match future::select(&mut lost, request).await {
            Either::Right((Ok(r), pending)) => {
                if pending.now_or_never().is_none() {
                    r
                } else {
                    Err("host OpenURI changed during final verification".into())
                }
            }
            _ => Err("host OpenURI could not verify request outcome".into()),
        };
        if result.is_err() {
            // A Close cannot undo an external dispatch. Limit it to the
            // generated handle on the captured unique owner; no fallback.
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                bus::call(&conn, owner, &path, REQUEST, "Close", &()),
            )
            .await;
        }
        result
    })
    .map_err(|_| "could not verify host OpenURI request; not retried".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disclosure_matches_literal_target_and_verified_build() {
        let url = "https://example.org/docs?a=x#help";
        let body = disclosure("org.example.IDE", &[0xcd; 32], url).unwrap();
        assert!(body.ends_with(url));
        assert_eq!(body.matches(url).count(), 1);
        assert!(body.contains("org.example.IDE"));
        assert!(body.contains(&"cd".repeat(32)));
        assert!(disclosure("org.example.IDE", &[0; 32], "file:///home/test").is_err());
    }

    #[test]
    fn expired_cancelled_denied_or_remembered_consent_cannot_dispatch() {
        use portal::{NoAnswer, Outcome};
        assert_eq!(stop_after_consent(Outcome::AllowOnce), None);
        assert_eq!(stop_after_consent(Outcome::Allow), Some(2));
        assert_eq!(stop_after_consent(Outcome::Deny), Some(1));
        assert_eq!(
            stop_after_consent(Outcome::Unanswered(NoAnswer::Expired)),
            Some(2)
        );
        assert_eq!(
            stop_after_consent(Outcome::Unanswered(NoAnswer::Closed)),
            Some(1)
        );
    }

    #[test]
    fn pre_cancelled_invocation_does_not_start_host_io_or_commit() {
        let cancel = AtomicBool::new(true);
        assert_eq!(
            open(
                bus::Context::profile_v2_host(),
                "org.example.IDE",
                &[1; 32],
                "https://example.org",
                false,
                &cancel,
                || panic!("cancelled operation reached dispatch gate")
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn only_the_expected_unicast_host_result_is_accepted() {
        let path = "/org/freedesktop/portal/desktop/request/1_2/bundle_123";
        let signal = |code, values: HashMap<&str, Variant<'_>>| {
            Message::signal(path, REQUEST, "Response")
                .sender(":1.8")
                .destination(":1.2")
                .build(&(code, values))
                .unwrap()
        };
        for code in 0u32..=2 {
            assert_eq!(
                response(&signal(code, HashMap::new()), ":1.8", path, ":1.2").unwrap(),
                code
            );
        }
        let msg = signal(0, HashMap::new());
        assert!(response(&msg, ":1.9", path, ":1.2").is_err());
        assert!(response(&msg, ":1.8", "/other", ":1.2").is_err());
        assert!(response(&msg, ":1.8", path, ":1.3").is_err());
        assert!(response(&signal(3, HashMap::new()), ":1.8", path, ":1.2").is_err());
        assert!(
            response(
                &signal(0, HashMap::from([("uri", Variant::from("ignored"))])),
                ":1.8",
                path,
                ":1.2"
            )
            .is_err()
        );
    }
}

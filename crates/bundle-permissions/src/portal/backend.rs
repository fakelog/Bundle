//! AccessDialog is a backend UI, not a permission store. Use the actual desktop
//! backend, never impersonate XDG Desktop Portal or change portals.conf.
use super::{ALWAYS, CANCEL, DENY, DIALOG_LIMIT, NoAnswer, ONCE, Outcome, Purpose, bus};
use crate::session_bus::SessionBusProof;
use futures_util::future::{self, Either};
use futures_util::{FutureExt, StreamExt};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use std::{collections::HashMap, fmt, future::Future, sync::Arc, time::Duration};
use zbus::{
    Connection, MessageStream, ObjectPath, OwnedVariant, Signature, Type as VariantType, Variant,
    message::Type,
};

const DESKTOP: &str = "/org/freedesktop/portal/desktop";
const ACCESS: &str = "org.freedesktop.impl.portal.Access";
const REQUEST: &str = "org.freedesktop.impl.portal.Request";
const KDE: &str = "org.freedesktop.impl.portal.desktop.kde";
const GTK: &str = "org.freedesktop.impl.portal.desktop.gtk";

type Results = HashMap<String, OwnedVariant>;
type Choices = Vec<(String, String, Vec<(String, String)>, String)>;

// D-Bus dictionaries can have repeated keys. A plain HashMap would silently
// accept an ambiguous answer before the existing checkbox decoder sees it.
struct AccessResults(Results);
impl VariantType for AccessResults {
    const SIGNATURE: &'static Signature = <Results as VariantType>::SIGNATURE;
}
impl<'de> Deserialize<'de> for AccessResults {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AccessResults;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded exact AccessDialog results")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = HashMap::new();
                while let Some(key) = map.next_key::<&str>()? {
                    if key.len() > 255 || values.len() >= 64 || values.contains_key(key) {
                        return Err(A::Error::custom("invalid AccessDialog results"));
                    }
                    values.insert(key.to_owned(), map.next_value::<OwnedVariant>()?);
                }
                Ok(AccessResults(values))
            }
        }
        de.deserialize_map(V)
    }
}

fn choices() -> Choices {
    vec![
        (
            "allow".into(),
            "Разрешить доступ".into(),
            vec![],
            "false".into(),
        ),
        (
            "remember".into(),
            "Запомнить решение для этой сборки".into(),
            vec![],
            "false".into(),
        ),
    ]
}

fn options(purpose: Purpose) -> HashMap<&'static str, Variant<'static>> {
    let mut result = HashMap::from([
        ("modal", Variant::from(true)),
        ("deny_label", Variant::from("Отмена")),
        (
            "grant_label",
            Variant::from(match purpose {
                Purpose::Permission => "Подтвердить выбор",
                Purpose::Publisher => "Доверять ключу издателя",
                Purpose::OpenUri => "Открыть эту ссылку один раз",
                Purpose::SaveBatch => "Разрешить указанные имена",
            }),
        ),
        ("icon", Variant::from("dialog-warning-symbolic")),
    ]);
    if purpose == Purpose::Permission {
        result.insert("choices", Variant::from(choices()));
    }
    result
}

fn decision(purpose: Purpose, response: u32, mut results: Results) -> Result<u32, String> {
    match response {
        // Some backend implementations map Esc/window close to the same code
        // as the negative button. Never persist a denial from that response.
        2 if matches!(purpose, Purpose::OpenUri | Purpose::SaveBatch) => {
            return Err("AccessDialog request failed".into());
        }
        1 | 2 => return Ok(CANCEL),
        0 => {}
        _ => return Err("invalid AccessDialog response".into()),
    }
    let selected: Vec<(String, String)> = match results.remove("choices") {
        Some(value) => value
            .try_into()
            .map_err(|_| "invalid AccessDialog choices")?,
        None if purpose != Purpose::Permission => Vec::new(),
        None => return Err("AccessDialog did not return explicit choices".into()),
    };
    if !results.is_empty() {
        return Err("unexpected AccessDialog response fields".into());
    }
    if purpose != Purpose::Permission {
        return if selected.is_empty() {
            Ok(if purpose == Purpose::Publisher {
                ALWAYS
            } else {
                ONCE
            })
        } else {
            Err("unexpected dialog choices".into())
        };
    }
    let mut allow = None;
    let mut remember = None;
    for (key, value) in selected {
        let value = match value.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err("invalid AccessDialog checkbox value".into()),
        };
        match key.as_str() {
            "allow" if allow.is_none() => allow = Some(value),
            "remember" if remember.is_none() => remember = Some(value),
            _ => return Err("duplicate or unknown AccessDialog choice".into()),
        }
    }
    match (allow, remember) {
        (Some(true), Some(true)) => Ok(ALWAYS),
        (Some(true), Some(false)) => Ok(ONCE),
        (Some(false), Some(true)) => Ok(DENY),
        (Some(false), Some(false)) => Ok(CANCEL),
        _ => Err("incomplete AccessDialog choice".into()),
    }
}

fn backends(desktop: &str) -> &[&'static str] {
    if desktop
        .split(':')
        .any(|name| name.eq_ignore_ascii_case("KDE") || name.eq_ignore_ascii_case("Plasma"))
    {
        &[KDE, GTK]
    } else {
        // A first-run launcher has no parent window. GNOME Shell checks the
        // focused app; use the installed GTK Access backend instead of
        // spoofing a window or identity to get around that check.
        &[GTK]
    }
}

/// Connection and the actual socket proof which established it. Never use
/// an ambient session-bus resolver, including in the optional legacy server.
pub(super) struct Session {
    conn: Connection,
    proof: Arc<SessionBusProof>,
    ctx: bus::Context,
}

impl Session {
    pub(super) async fn connect(ctx: bus::Context) -> Result<Self, String> {
        if !ctx.is_profile_v2() {
            return Err("interactive consent requires a strict local bus context".into());
        }
        let proof = bus::session_proof_in(ctx)
            .await
            .map_err(|e| e.to_string())?;
        let conn = bus::connect_pinned_with_timeout(&proof, DIALOG_LIMIT)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Self { conn, proof, ctx })
    }

    pub(super) fn one_shot_connection(
        ctx: bus::Context,
        conn: Connection,
        proof: Arc<SessionBusProof>,
    ) -> Result<Self, String> {
        if !ctx.is_profile_v2()
            || !proof.is_strict_profile()
            || proof.exclusion() != ctx.exclusion()
        {
            return Err("unexpected one-time host session".into());
        }
        Ok(Self { conn, proof, ctx })
    }

    #[cfg(feature = "portal-service")]
    pub(super) fn into_host_parts(self) -> (Connection, Arc<SessionBusProof>) {
        (self.conn, self.proof)
    }

    #[cfg(feature = "portal-service")]
    pub(super) fn host_connection(conn: Connection, proof: Arc<SessionBusProof>) -> Self {
        Self {
            conn,
            proof,
            ctx: bus::Context::profile_v2_host(),
        }
    }
}

/// Return false only for a bus-authenticated, genuinely unavailable service.
/// A malformed reply, timeout or transport error is not a fallback request.
async fn activate(conn: &Connection, name: &str) -> Result<bool, String> {
    let status = bus::call(
        conn,
        bus::DBUS,
        bus::BUS_PATH,
        bus::DBUS,
        "NameHasOwner",
        &name,
    )
    .await
    .map_err(|e| e.to_string())?;
    let status_body = status.body();
    if status.header().signature() != &zbus::signature!("b") || status_body.len() != 4 {
        return Err("invalid AccessDialog activation status".into());
    }
    status_body.validate().map_err(|e| e.to_string())?;
    if status_body
        .deserialize::<bool>()
        .map_err(|e| e.to_string())?
    {
        return Ok(true);
    }
    match conn
        .call_method(
            Some(bus::DBUS),
            bus::BUS_PATH,
            Some(bus::DBUS),
            "StartServiceByName",
            &(name, 0u32),
        )
        .await
    {
        Ok(reply)
            if bus::authentic(&reply, Type::MethodReturn, bus::DBUS)
                && reply.header().signature() == &zbus::signature!("u")
                && reply.body().len() == 4
                && reply.body().validate().is_ok()
                && matches!(reply.body().deserialize::<u32>(), Ok(1 | 2)) =>
        {
            Ok(true)
        }
        Err(zbus::Error::MethodError(name, _, reply))
            if name.as_str() == "org.freedesktop.DBus.Error.ServiceUnknown"
                && bus::authentic(&reply, Type::Error, bus::DBUS)
                && reply.header().signature() == &zbus::signature!("s")
                && reply.body().len() <= 1024
                && reply.body().validate().is_ok() =>
        {
            Ok(false)
        }
        _ => Err("could not confirm AccessDialog backend activation".into()),
    }
}

async fn prepare(
    session: impl Future<Output = Result<Session, String>>,
) -> Result<(Connection, bus::EndpointEpoch, MessageStream), String> {
    let Session { conn, proof, ctx } = session.await?;
    bus::recheck_pinned(&proof)
        .await
        .map_err(|e| e.to_string())?;
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    for &name in backends(&desktop) {
        if !tokio::time::timeout(Duration::from_secs(7), activate(&conn, name))
            .await
            .map_err(|_| "AccessDialog backend activation timed out")??
        {
            continue;
        }
        // Subscribe *after* activation, before binding the owner. The
        // filtered stream stays live across capture, UI and final recheck.
        let rule = zbus::MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(bus::DBUS)
            .path(bus::BUS_PATH)
            .interface(bus::DBUS)
            .member("NameOwnerChanged")
            .add_arg(name)
            .build()
            .map_err(|e| e.to_string())?;
        let messages = MessageStream::for_match_rule(rule, &conn, std::num::NonZeroUsize::new(8))
            .await
            .map_err(|e| e.to_string())?;
        let owner = bus::strict_owner(&conn, name)
            .await
            .map_err(|e| e.to_string())?;
        let epoch = bus::EndpointEpoch::capture(proof, &conn, name, &owner)
            .await
            .map_err(|e| e.to_string())?;
        if !epoch.matches_context(ctx) {
            return Err("consent bus context changed".into());
        }
        return Ok((conn, epoch, messages));
    }
    Err("no suitable AccessDialog backend; install xdg-desktop-portal-gtk or xdg-desktop-portal-kde".into())
}

async fn close(conn: &Connection, owner: &str, handle: &str) {
    // Best effort, bounded. A disconnected backend may have already closed
    // the request. No consent is applied even if Close cannot be delivered.
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        bus::call(conn, owner, handle, REQUEST, "Close", &()),
    )
    .await;
}

pub(super) async fn present(
    session: impl Future<Output = Result<Session, String>> + Send,
    purpose: Purpose,
    app_id: &str,
    body: &str,
    stop: impl Future<Output = ()> + Send,
) -> Result<Outcome, String> {
    futures_util::pin_mut!(stop);
    let setup = tokio::time::timeout(Duration::from_secs(18), prepare(session));
    futures_util::pin_mut!(setup);
    let (conn, epoch, mut messages) = match future::select(&mut stop, setup).await {
        Either::Left(_) => return Ok(Outcome::Unanswered(NoAnswer::Closed)),
        Either::Right((Ok(result), _)) => result?,
        Either::Right((Err(_), _)) => return Err("AccessDialog backend setup timed out".into()),
    };
    let owner = epoch.owner();
    let lost = async {
        while let Some(message) = messages.next().await {
            let msg = message.map_err(|_| "AccessDialog owner monitor disconnected")?;
            if super::owner_changed(&msg, epoch.service()).map_err(|e| e.to_string())? {
                return Err("AccessDialog backend changed during consent".into());
            }
        }
        Err("AccessDialog owner monitor disconnected".into())
    };
    let abort = async {
        futures_util::pin_mut!(lost);
        match future::select(&mut stop, lost).await {
            Either::Left(_) => Ok(Outcome::Unanswered(NoAnswer::Closed)),
            Either::Right((result, _)) => result,
        }
    };
    futures_util::pin_mut!(abort);
    // In particular reject ownership changes already queued during capture
    // without sending any dialog request.
    if let Some(result) = (&mut abort).now_or_never() {
        return result;
    }
    let sender = conn
        .unique_name()
        .ok_or("no backend client identity")?
        .as_str();
    let token = bus::token().map_err(|e| e.to_string())?;
    let path = format!(
        "{DESKTOP}/request/{}/bundle_{token}",
        sender.trim_start_matches(':').replace('.', "_")
    );
    let handle = ObjectPath::try_from(path.as_str()).map_err(|e| e.to_string())?;
    let subtitle = format!("Запрос Bundle: {app_id}");
    let text = match purpose {
        Purpose::Permission => format!(
            "{body}\nОтметьте «Разрешить доступ», если согласны. «Запомнить решение» сохраняет выбранное разрешение или отказ. Отмена ничего не меняет."
        ),
        Purpose::Publisher | Purpose::OpenUri | Purpose::SaveBatch => body.to_owned(),
    };
    // Never send a caller-supplied printf-format title to older GTK backend.
    let args = (
        handle,
        app_id,
        "",
        "Bundle",
        subtitle,
        text,
        options(purpose),
    );
    let dialog = async {
        let reply = match tokio::time::timeout(
            DIALOG_LIMIT,
            bus::call(&conn, owner, DESKTOP, ACCESS, "AccessDialog", &args),
        )
        .await
        {
            Ok(r) => r.map_err(|e| e.to_string())?,
            Err(_) => return Ok(Outcome::Unanswered(NoAnswer::Expired)),
        };
        let body = reply.body();
        if reply.header().unix_fds().unwrap_or(0) != 0
            || body.len() > 8192
            || reply.header().signature() != &zbus::signature!("(ua{sv})")
        {
            return Err("invalid AccessDialog reply".into());
        }
        body.validate().map_err(|e| e.to_string())?;
        let (code, results): (u32, AccessResults) =
            body.deserialize().map_err(|e| e.to_string())?;
        let outcome =
            super::decode(decision(purpose, code, results.0)?).map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(7), epoch.current(&conn))
            .await
            .map_err(|_| "AccessDialog final verification timed out")?
            .map_err(|e| e.to_string())?;
        Ok(outcome)
    };
    futures_util::pin_mut!(dialog);
    let (result, needs_close) = match future::select(&mut abort, dialog).await {
        Either::Left((result, _)) => (result, true),
        Either::Right((result, _)) => {
            // Reject an owner change already queued before the final
            // verification completed, even if its owner later returned.
            match (&mut abort).now_or_never() {
                Some(changed) => (changed, true),
                None => {
                    let close = result.is_err()
                        || matches!(result, Ok(Outcome::Unanswered(NoAnswer::Expired)));
                    (result, close)
                }
            }
        }
    };
    if needs_close {
        close(&conn, owner, &path).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn selected(allow: &str, remember: &str) -> Results {
        let v = Variant::from(vec![("allow", allow), ("remember", remember)]);
        HashMap::from([("choices".into(), OwnedVariant::try_from(v).unwrap())])
    }

    #[test]
    fn only_an_explicit_complete_choice_commits_a_permission() {
        assert_eq!(
            decision(Purpose::Permission, 0, selected("true", "true")),
            Ok(ALWAYS)
        );
        assert_eq!(
            decision(Purpose::Permission, 0, selected("true", "false")),
            Ok(ONCE)
        );
        assert_eq!(
            decision(Purpose::Permission, 0, selected("false", "true")),
            Ok(DENY)
        );
        assert_eq!(
            decision(Purpose::Permission, 0, selected("false", "false")),
            Ok(CANCEL)
        );
        assert!(decision(Purpose::Permission, 0, Results::new()).is_err());
        assert!(decision(Purpose::Permission, 0, selected("true", "maybe")).is_err());
    }

    #[test]
    fn dismissal_never_persists_decline_or_allow() {
        for code in [1, 2] {
            assert_eq!(
                decision(Purpose::Permission, code, selected("true", "true")),
                Ok(CANCEL)
            );
            assert_eq!(
                decision(Purpose::Publisher, code, Results::new()),
                Ok(CANCEL)
            );
        }
        assert!(decision(Purpose::Permission, 7, Results::new()).is_err());
        assert_eq!(decision(Purpose::Publisher, 0, Results::new()), Ok(ALWAYS));
        assert!(decision(Purpose::Publisher, 0, selected("true", "true")).is_err());
    }

    #[test]
    fn access_dialog_wire_signature_and_choices_are_exact() {
        let handle =
            ObjectPath::try_from("/org/freedesktop/portal/desktop/request/1_2/test").unwrap();
        let message = zbus::Message::method_call(DESKTOP, "AccessDialog")
            .interface(ACCESS)
            .build(&(
                handle,
                "org.example.Test",
                "",
                "Bundle",
                "Access",
                "Body",
                options(Purpose::Permission),
            ))
            .unwrap();
        assert_eq!(
            message.header().signature(),
            &zbus::signature!("(osssssa{sv})")
        );
        let (_, _, _, _, _, _, mut map): (
            zbus::OwnedObjectPath,
            String,
            String,
            String,
            String,
            String,
            Results,
        ) = message.body().deserialize().unwrap();
        let actual: Choices = map.remove("choices").unwrap().try_into().unwrap();
        assert_eq!(actual, choices());
        let out: Results = HashMap::from([(
            "choices".into(),
            OwnedVariant::try_from(Variant::from(vec![
                ("allow", "false"),
                ("allow", "true"),
                ("remember", "true"),
            ]))
            .unwrap(),
        )]);
        assert!(decision(Purpose::Permission, 0, out).is_err());
    }

    #[test]
    fn open_uri_consent_is_for_one_link_and_never_remembered() {
        assert!(!options(Purpose::OpenUri).contains_key("choices"));
        assert_eq!(decision(Purpose::OpenUri, 0, Results::new()), Ok(ONCE));
        // KDE returns an explicitly typed empty choices array even without
        // any checkboxes. GTK commonly omits the key.
        let empty = Variant::from(Vec::<(String, String)>::new());
        assert_eq!(
            decision(
                Purpose::OpenUri,
                0,
                HashMap::from([("choices".into(), OwnedVariant::try_from(empty).unwrap())])
            ),
            Ok(ONCE)
        );
        assert_eq!(decision(Purpose::OpenUri, 1, Results::new()), Ok(CANCEL));
        assert!(decision(Purpose::OpenUri, 2, Results::new()).is_err());
        assert!(decision(Purpose::OpenUri, 0, selected("true", "true")).is_err());
    }

    #[test]
    fn batch_confirmation_cannot_persist_or_accept_nonaffirmative_answer() {
        let p = Purpose::SaveBatch;
        assert!(!options(p).contains_key("choices"));
        assert_eq!(decision(p, 0, Results::new()), Ok(ONCE));
        assert_eq!(decision(p, 1, Results::new()), Ok(CANCEL));
        assert!(decision(p, 2, Results::new()).is_err());
        assert!(decision(p, 0, selected("true", "true")).is_err());
    }

    #[test]
    fn native_backend_selection_does_not_spoof_gnome_shell_focus() {
        assert_eq!(backends("KDE"), &[KDE, GTK]);
        assert_eq!(backends("GNOME"), &[GTK]);
        assert_eq!(backends("Cutefish"), &[GTK]);
    }
}

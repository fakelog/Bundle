//! AccessDialog is a backend UI, not a permission store. Use the actual desktop
//! backend, never impersonate XDG Desktop Portal or change portals.conf.
use super::{ALWAYS, CANCEL, DENY, DIALOG_LIMIT, ONCE, Purpose, activate, bus};
use futures_util::future::{self, Either};
use std::{collections::HashMap, future::Future, time::Duration};
use zbus::{Connection, ObjectPath, OwnedVariant, Variant};

const DESKTOP: &str = "/org/freedesktop/portal/desktop";
const ACCESS: &str = "org.freedesktop.impl.portal.Access";
const REQUEST: &str = "org.freedesktop.impl.portal.Request";
const KDE: &str = "org.freedesktop.impl.portal.desktop.kde";
const GTK: &str = "org.freedesktop.impl.portal.desktop.gtk";

type Results = HashMap<String, OwnedVariant>;
type Choices = Vec<(String, String, Vec<(String, String)>, String)>;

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
        1 | 2 => return Ok(CANCEL),
        0 => {}
        _ => return Err("invalid AccessDialog response".into()),
    }
    let selected: Vec<(String, String)> = match results.remove("choices") {
        Some(value) => value
            .try_into()
            .map_err(|_| "invalid AccessDialog choices")?,
        None if purpose == Purpose::Publisher => Vec::new(),
        None => return Err("AccessDialog did not return explicit choices".into()),
    };
    if !results.is_empty() {
        return Err("unexpected AccessDialog response fields".into());
    }
    if purpose == Purpose::Publisher {
        return if selected.is_empty() {
            Ok(ALWAYS)
        } else {
            Err("unexpected publisher dialog choices".into())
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

async fn prepare() -> Result<(Connection, String, String), String> {
    let proof = bus::session_proof().await.map_err(|e| e.to_string())?;
    let conn = bus::connect_pinned_with_timeout(&proof, DIALOG_LIMIT)
        .await
        .map_err(|e| e.to_string())?;
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    for &name in backends(&desktop) {
        // Select another backend only before sending a dialog call.
        if let Ok(Ok(owner)) =
            tokio::time::timeout(Duration::from_secs(7), activate(&conn, name)).await
        {
            return Ok((conn, name.into(), owner));
        }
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
    purpose: Purpose,
    app_id: &str,
    body: &str,
    stop: impl Future<Output = ()> + Send,
) -> Result<u32, String> {
    futures_util::pin_mut!(stop);
    let setup = tokio::time::timeout(Duration::from_secs(18), prepare());
    futures_util::pin_mut!(setup);
    let (conn, name, owner) = match future::select(setup, &mut stop).await {
        Either::Left((Ok(result), _)) => result?,
        Either::Left((Err(_), _)) => return Err("AccessDialog backend activation timed out".into()),
        Either::Right(_) => return Ok(CANCEL),
    };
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
        Purpose::Publisher => body.to_owned(),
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
    let call = async {
        bus::call(&conn, &owner, DESKTOP, ACCESS, "AccessDialog", &args)
            .await
            .map_err(|e| e.to_string())
    };
    futures_util::pin_mut!(call);
    let response = match future::select(call, &mut stop).await {
        Either::Right(_) => {
            close(&conn, &owner, &path).await;
            return Ok(CANCEL);
        }
        Either::Left((Ok(reply), _)) => reply,
        Either::Left((Err(error), _)) => {
            close(&conn, &owner, &path).await;
            return Err(format!("AccessDialog failed: {error}"));
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), bus::owner(&conn, &name))
        .await
        .map_err(|_| "backend owner check timed out")?
        .map_err(|e| e.to_string())?
        != owner
    {
        return Err("AccessDialog backend changed during consent".into());
    }
    let (code, results): (u32, Results) =
        response.body().deserialize().map_err(|e| e.to_string())?;
    decision(purpose, code, results)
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
    fn native_backend_selection_does_not_spoof_gnome_shell_focus() {
        assert_eq!(backends("KDE"), &[KDE, GTK]);
        assert_eq!(backends("GNOME"), &[GTK]);
        assert_eq!(backends("Cutefish"), &[GTK]);
    }
}

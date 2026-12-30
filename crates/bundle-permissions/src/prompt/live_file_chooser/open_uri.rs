//! Typed private HTTPS subset. Parsed app values are inert data, never a host
//! command, consent text format string, filesystem path or bus address.
use super::{
    Authority, DESKTOP, INVALID, LiveMutationGate, MAX_BODY, NOT_ALLOWED, OpenOptions, PROPS,
    bounded, open_uri_host, path_for,
};
use bundle_core::Result;
use std::collections::HashMap;
use zbus::{Message, Variant};

pub(super) const INTERFACE: &str = "org.freedesktop.portal.OpenURI";
pub(super) const INTRO: &str = r#"<interface name="org.freedesktop.portal.OpenURI"><method name="OpenURI"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method><property name="version" type="u" access="read"/></interface>"#;

pub(super) fn valid_url(url: &str) -> bool {
    let Some(tail) = url.strip_prefix("https://") else {
        return false;
    };
    if url.len() > 256 {
        return false;
    }
    let split = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let (host, resource) = tail.split_at(split);
    let mut labels = host.split('.');
    host.len() <= 253
        && host.contains('.')
        && labels.clone().all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with("xn--")
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && labels
            .next_back()
            .is_some_and(|s| s.len() >= 2 && s.bytes().all(|b| b.is_ascii_lowercase()))
        && resource
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.-_~?=#:+,".contains(&b))
}
pub(super) struct Request {
    pub(super) path: String,
    url: String,
    ask: bool,
}
pub(super) fn parse(message: &Message, sender: &str) -> Result<Request> {
    let b = message.body();
    if b.len() > MAX_BODY
        || message.header().unix_fds().unwrap_or(0) != 0
        || b.signature() != &zbus::signature!("(ssa{sv})")
    {
        return Err("invalid OpenURI wire type".into());
    }
    b.validate()?;
    let (window, url, OpenOptions(opts)): (String, String, OpenOptions<true>) = b.deserialize()?;
    if window.len() > 512 || !valid_url(&url) {
        return Err("unsupported OpenURI arguments".into());
    }
    let ask = opts
        .get("ask")
        .map(bool::try_from)
        .transpose()?
        .unwrap_or(false);
    if opts
        .get("writable")
        .map(bool::try_from)
        .transpose()?
        .unwrap_or(false)
    {
        return Err("writable links unsupported".into());
    }
    if let Some(v) = opts.get("activation_token") {
        let hint = <&str>::try_from(v)?;
        if hint.len() > 512 || hint.chars().any(char::is_control) {
            return Err("invalid activation hint".into());
        }
    }
    // Qt and synchronous GIO may omit handle_token. Async callers expect
    // the path derived from the supplied token; never replace that token.
    let token = match opts.get("handle_token") {
        Some(v) => <&str>::try_from(v)?.to_owned(),
        None => format!("bundle_{}", crate::bus::token()?),
    };
    Ok(Request {
        path: path_for(sender, &token)?,
        url,
        ask,
    })
}

impl Authority<'_> {
    fn uri_grant(&self) -> Result<&super::SavedPortalGrant> {
        if !self.manifest.open_uri_https() {
            return Err("OpenURI not declared".into());
        }
        let grant = self.open_uri.as_ref().ok_or("OpenURI not granted")?;
        self.current()?;
        grant.validate(self.policy, bundle_core::Permission::OpenUriHttps)?;
        Ok(grant)
    }
    pub(super) fn uri_authorized(&self) -> bool {
        self.uri_grant().and_then(|_| self.trusted()).is_ok()
    }
    pub(super) fn open_uri(&self, r: Request, gate: &LiveMutationGate) -> Result<u32> {
        self.uri_grant()?;
        self.trusted()?;
        open_uri_host::open(
            self.policy.consent_context()?,
            &self.policy.app_id,
            &self.policy.digest,
            &r.url,
            r.ask,
            gate.cancelled(),
            || {
                // Serialize the irreversible local dispatch decision with
                // cooperating grant/revoke writers, without holding either
                // policy lock during a UI wait, bus call or host response.
                let choices = self.policy.private_lock_file("permission-choices.lock")?;
                choices
                    .try_lock()
                    .map_err(|_| "OpenURI choices unavailable")?;
                self.policy
                    .validate_lock("permission-choices.lock", &choices)?;
                let _publisher = self
                    .policy
                    .selection_publisher_guard(&self.stamp, Some(&self.publisher))?;
                self.uri_grant()?;
                gate.begin()
            },
        )
    }
}
pub(super) async fn property(
    conn: &zbus::Connection,
    msg: &Message,
    allowed: bool,
) -> Result<bool> {
    let h = msg.header();
    if h.path().is_none_or(|p| p.as_str() != DESKTOP)
        || h.interface().is_none_or(|i| i.as_str() != PROPS)
    {
        return Ok(false);
    }
    let b = msg.body();
    let member = h.member().map(|m| m.as_str());
    let get = member == Some("Get");
    let matches = if get {
        b.deserialize::<(String, String)>()
            .is_ok_and(|(i, k)| i == INTERFACE && k == "version")
    } else {
        member == Some("GetAll") && b.deserialize::<String>().is_ok_and(|i| i == INTERFACE)
    };
    if !matches {
        return Ok(false);
    }
    if !allowed {
        bounded(conn.reply_error(&h, NOT_ALLOWED, &"OpenURI not authorized")).await?;
    } else if b.validate().is_err() || h.unix_fds().unwrap_or(0) != 0 {
        bounded(conn.reply_error(&h, INVALID, &"invalid property request")).await?;
    } else if get {
        bounded(conn.reply(&h, &Variant::from(1u32))).await?;
    } else {
        bounded(conn.reply(&h, &HashMap::from([("version", Variant::from(1u32))]))).await?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn msg(url: &str, options: HashMap<&str, Variant<'_>>) -> Message {
        Message::method_call(DESKTOP, "OpenURI")
            .build(&("", url, options))
            .unwrap()
    }
    #[test]
    fn tokenless_qt_gio_and_tokened_async_calls() {
        let url = "https://docs.example.org/manual?a=x#section";
        let sync = parse(&msg(url, HashMap::new()), ":1.12").unwrap();
        let another = parse(
            &msg(
                url,
                HashMap::from([("activation_token", Variant::from("window-seat"))]),
            ),
            ":1.12",
        )
        .unwrap();
        assert_ne!(sync.path, another.path);
        assert_eq!(sync.url, url);
        assert!(!sync.ask);
        let req = parse(
            &msg(
                url,
                HashMap::from([
                    ("handle_token", Variant::from("gio_123")),
                    ("ask", Variant::from(true)),
                ]),
            ),
            ":1.12",
        )
        .unwrap();
        assert!(req.ask);
        assert_eq!(
            req.path,
            "/org/freedesktop/portal/desktop/request/1_12/gio_123"
        );
    }
    #[test]
    fn unsupported_and_ambiguous_links_do_not_reach_consent() {
        for v in [
            "file:///tmp/x",
            "mailto:x@y.com",
            "https://localhost",
            "https://127.0.0.1/",
            "https://0x7f.1/",
            "https://example.org:443/",
            "https://a.test@b.test/x",
            "https://good.test/foo%0aevil",
            "https://good.test\\bad",
            "https://xn--e1afmkfd.test",
            "https://a.test/x<b>",
            "https://a.test/a\nb",
            "https://a.test/&example;",
            "https://.test",
        ] {
            assert!(!valid_url(v), "{v:?}");
        }
        assert!(!valid_url(&format!("https://a.test/{}", "x".repeat(256))));
        for (k, v) in [
            ("activation_token", Variant::from(true)),
            ("writable", Variant::from(true)),
            ("handle_token", Variant::from("bad/handle")),
            ("weird", Variant::from(true)),
        ] {
            assert!(parse(&msg("https://example.org", HashMap::from([(k, v)])), ":1.1").is_err());
        }
    }
    #[test]
    fn close_before_and_after_dispatch_are_distinct() {
        let early = LiveMutationGate::new();
        assert!(early.try_cancel_before_dispatch());
        assert!(early.begin().is_err());

        let late = LiveMutationGate::new();
        late.begin().unwrap();
        assert!(!late.try_cancel_before_dispatch());
        assert!(late.cancelled().load(std::sync::atomic::Ordering::Acquire));
        assert!(late.begin().is_err()); // NEVER retry an external handoff
    }

    #[test]
    fn duplicate_openuri_options_rejected_before_dialog() {
        struct Duplicate;
        impl zbus::Type for Duplicate {
            const SIGNATURE: &'static zbus::Signature =
                <OpenOptions<true> as zbus::Type>::SIGNATURE;
        }
        impl serde::Serialize for Duplicate {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(2))?;
                m.serialize_entry("ask", &Variant::from(false))?;
                m.serialize_entry("ask", &Variant::from(true))?;
                m.end()
            }
        }
        let request = Message::method_call(DESKTOP, "OpenURI")
            .interface(INTERFACE)
            .build(&("", "https://example.org/help", Duplicate))
            .unwrap();
        assert!(parse(&request, ":1.5").is_err());
    }
}

//! Text-only Notification portal. Private IDs are scoped to one authenticated
//! private-bus sender in one instance and never used as host IDs.
use super::{Authority, DESKTOP, INVALID, NOT_ALLOWED, PROPS, bounded, notification_host::Host};
use bundle_core::{Permission, Result};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use zbus::{Connection, Message, OwnedVariant, Variant, message::Flags};

pub(super) const IFACE: &str = "org.freedesktop.portal.Notification";
pub(super) const INTRO: &str = r#"<interface name="org.freedesktop.portal.Notification"><method name="AddNotification"><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/></method><method name="RemoveNotification"><arg type="s" direction="in"/></method><property name="version" type="u" access="read"/></interface>"#;
const FAILED: &str = "org.freedesktop.portal.Error.Failed";
const MAX_ACTIVE: usize = 8;
const MAX_OPS: usize = 32;
type Key = (String, String);

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn valid_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_alphanumeric() || " .,!?:;()-_".contains(c))
}
#[derive(Debug, Default)]
struct Text {
    title: String,
    body: Option<String>,
}
impl zbus::Type for Text {
    const SIGNATURE: &'static zbus::Signature =
        <HashMap<String, OwnedVariant> as zbus::Type>::SIGNATURE;
}
impl<'de> serde::Deserialize<'de> for Text {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Text;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("one plain title and optional body")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> std::result::Result<Text, A::Error> {
                let mut t = Text::default();
                let mut priority = false;
                while let Some(k) = m.next_key::<&str>()? {
                    if !matches!(k, "title" | "body" | "priority")
                        || (k == "priority" && priority)
                        || (k == "title" && !t.title.is_empty())
                        || (k == "body" && t.body.is_some())
                    {
                        return Err(A::Error::custom("unsupported or duplicate field"));
                    }
                    let v: OwnedVariant = m.next_value()?;
                    let s = <&str>::try_from(&v).map_err(A::Error::custom)?;
                    if k == "priority" {
                        if s != "normal" {
                            return Err(A::Error::custom("unsupported notification priority"));
                        }
                        // GNotification serializes its default. Never forward an urgency hint.
                        priority = true;
                        continue;
                    }
                    if !valid_text(s, if k == "title" { 96 } else { 256 }) {
                        return Err(A::Error::custom("unsupported text"));
                    }
                    if k == "title" {
                        t.title = s.into()
                    } else {
                        t.body = Some(s.into())
                    }
                }
                if t.title.is_empty() {
                    return Err(A::Error::custom("missing title"));
                }
                Ok(t)
            }
        }
        d.deserialize_map(V)
    }
}
pub(super) struct Op {
    key: Key,
    add: Option<Text>,
}
fn parse(sender: &str, member: &str, msg: &Message) -> Result<Op> {
    let b = msg.body();
    if b.len() > 1536 || msg.header().unix_fds().unwrap_or(0) != 0 {
        return Err("notification too large".into());
    }
    b.validate()?;
    let (id, add) = match member {
        "AddNotification" if b.signature() == &zbus::signature!("(sa{sv})") => {
            let (i, t): (String, Text) = b.deserialize()?;
            (i, Some(t))
        }
        "RemoveNotification" if b.signature() == &zbus::signature!("s") => (b.deserialize()?, None),
        _ => return Err("unsupported notification message".into()),
    };
    if !valid_id(&id) {
        return Err("unsupported private notification id".into());
    }
    Ok(Op {
        key: (sender.into(), id),
        add,
    })
}
impl Authority<'_> {
    fn notification_grant(&self) -> Result<()> {
        if !self.manifest.portal_notifications() {
            return Err("notification unavailable".into());
        }
        self.current()?;
        self.notifications
            .as_ref()
            .ok_or("notification not granted")?
            .validate(self.policy, Permission::PortalNotifications)
    }
    pub(super) fn notification_authorized(&self) -> bool {
        self.notifications.is_some()
            && self
                .trusted()
                .and_then(|_| self.notification_grant())
                .is_ok()
    }
    fn authorize_add(&self, closed: impl FnOnce() -> bool) -> Result<()> {
        let choices = self.policy.private_lock_file("permission-choices.lock")?;
        choices
            .try_lock()
            .map_err(|_| "notification choices unavailable")?;
        self.policy
            .validate_lock("permission-choices.lock", &choices)?;
        let _publisher = self
            .policy
            .selection_publisher_guard(&self.stamp, Some(&self.publisher))?;
        self.notification_grant()?;
        // Linearize the decision to send ONE addition here. A later revoke
        // cannot unsend it. No policy lock is held while waiting on the host.
        if closed() {
            return Err("notification instance stopped".into());
        }
        Ok(())
    }
}

pub(super) type Answer = std::result::Result<(), (&'static str, &'static str)>;
const DENIED: Answer = Err((NOT_ALLOWED, "notification unavailable or not authorized"));
fn wants_reply(msg: &Message) -> bool {
    !msg.header()
        .primary()
        .flags()
        .contains(Flags::NO_REPLY_EXPECTED)
}
pub(super) async fn reply(conn: &Connection, msg: &Message, answer: Answer) -> Result<()> {
    if wants_reply(msg) {
        match answer {
            Ok(()) => {
                bounded(conn.reply(&msg.header(), &())).await?;
            }
            Err((name, note)) => {
                bounded(conn.reply_error(&msg.header(), name, &note)).await?;
            }
        }
    }
    Ok(())
}
// GNotification sends fire-and-forget add/replace/remove sequences. Keep a
// small FIFO of accepted calls, including their matching reply headers, so
// a routine adjacent withdrawal is not lost while the host processes Add.
pub(super) const PIPELINE: usize = 4;
fn enqueue(
    op: Op,
    msg: &Message,
    queue: &mpsc::SyncSender<Op>,
    pending: &mut VecDeque<Message>,
) -> bool {
    if pending.len() >= PIPELINE || queue.try_send(op).is_err() {
        return false;
    }
    pending.push_back(msg.clone());
    true
}
pub(super) async fn handle(
    authority: &Authority<'_>,
    conn: &Connection,
    msg: &Message,
    queue: &mpsc::SyncSender<Op>,
    pending: &mut VecDeque<Message>,
) -> Result<bool> {
    let h = msg.header();
    if h.path().is_none_or(|p| p.as_str() != DESKTOP) {
        return Ok(false);
    }
    let member = h.member().map(|m| m.as_str()).unwrap_or("");
    let iface = h.interface().map(|i| i.as_str()).unwrap_or("");
    if iface == PROPS && msg.body().len() <= 192 && h.unix_fds().unwrap_or(0) == 0 {
        let b = msg.body();
        let get = member == "Get"
            && b.signature() == &zbus::signature!("(ss)")
            && b.deserialize::<(String, String)>()
                .is_ok_and(|(i, p)| i == IFACE && p == "version");
        let all = member == "GetAll"
            && b.signature() == &zbus::signature!("s")
            && b.deserialize::<String>().is_ok_and(|i| i == IFACE);
        if !(get || all) {
            return Ok(false);
        }
        if !wants_reply(msg) {
            return Ok(true);
        }
        if !authority.notification_authorized() {
            reply(conn, msg, DENIED).await?;
        } else if b.validate().is_err() {
            reply(conn, msg, Err((INVALID, "invalid property request"))).await?;
        } else if get {
            bounded(conn.reply(&h, &Variant::from(1u32))).await?;
        } else {
            bounded(conn.reply(&h, &HashMap::from([("version", Variant::from(1u32))]))).await?;
        }
        return Ok(true);
    }
    if iface != IFACE || !matches!(member, "AddNotification" | "RemoveNotification") {
        return Ok(false);
    }
    let Some(sender) = h.sender() else {
        return Ok(true);
    };
    if pending.len() >= PIPELINE || !authority.notification_authorized() {
        reply(conn, msg, DENIED).await?;
        return Ok(true);
    }
    match parse(sender.as_str(), member, msg) {
        Ok(op) => {
            if !enqueue(op, msg, queue, pending) {
                reply(conn, msg, DENIED).await?;
            }
        }
        _ => {
            reply(
                conn,
                msg,
                Err((INVALID, "unsupported notification payload")),
            )
            .await?;
        }
    }
    Ok(true)
}

#[derive(Default)]
struct Ledger {
    ids: HashMap<Key, String>,
    ops: usize,
}
impl Ledger {
    fn resolve(&mut self, key: &Key, add: bool) -> Result<String> {
        if add && self.ops >= MAX_OPS {
            return Err("limit".into());
        }
        if let Some(id) = self.ids.get(key) {
            self.ops += usize::from(add);
            return Ok(id.clone());
        }
        if !add || self.ids.len() >= MAX_ACTIVE {
            return Err("unowned or full".into());
        }
        let id = crate::bus::token()?;
        if self.ids.values().any(|v| v == &id) {
            return Err("id collision".into());
        }
        self.ids.insert(key.clone(), id.clone());
        self.ops += 1;
        Ok(id)
    }
}
fn display_title(app: &str, digest: &[u8; 32], title: &str) -> String {
    let short = digest[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("Bundle [{short}] {app}: {title}")
}

/// One bounded worker, one authenticated transport for the entire lifetime.
/// A failed/ambiguous mutation disables the lane. Keep the exact IDs for a
/// best-effort withdrawal on that connection only; never retry an addition.
pub(super) fn worker(
    authority: &Authority<'_>,
    rx: mpsc::Receiver<Op>,
    tx: mpsc::SyncSender<Answer>,
    stop: &AtomicBool,
    ending: &AtomicBool,
) -> std::result::Result<(), &'static str> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start notification worker")?;
    let closed = || stop.load(Ordering::Acquire) || ending.load(Ordering::Acquire);
    let mut host = None;
    let mut ledger = Ledger::default();
    let mut disabled = false;
    let mut next_check = std::time::Instant::now();
    while !closed() {
        if !disabled && !ledger.ids.is_empty() && std::time::Instant::now() >= next_check {
            next_check = std::time::Instant::now() + Duration::from_secs(1);
            if !authority.notification_authorized() {
                break;
            }
        }
        let op = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(op) => op,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            _ => continue,
        };
        let result = if disabled || closed() || !authority.notification_authorized() {
            DENIED
        } else if let Ok(id) = ledger.resolve(&op.key, op.add.is_some()) {
            let result = rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(8), async {
                    if host.is_none() {
                        host = Some(Host::connect(authority.policy.consent_context()?).await?);
                    }
                    let h = host.as_ref().ok_or("missing notification transport")?;
                    if closed() {
                        return Err("instance stopped".into());
                    }
                    match op.add {
                        Some(t) => {
                            h.add(
                                &id,
                                &display_title(
                                    &authority.policy.app_id,
                                    &authority.policy.digest,
                                    &t.title,
                                ),
                                t.body.as_deref(),
                                || authority.authorize_add(closed),
                            )
                            .await?
                        }
                        None => {
                            h.remove(&id).await?;
                            ledger.ids.remove(&op.key);
                        }
                    }
                    Ok::<(), Box<dyn std::error::Error>>(())
                })
                .await
            });
            if matches!(result, Ok(Ok(()))) {
                Ok(())
            } else {
                disabled = true;
                Err((FAILED, "notification outcome unconfirmed; not retried"))
            }
        } else {
            DENIED
        };
        if tx.try_send(result).is_err() {
            break;
        }
        if disabled {
            break;
        }
    }
    if let Some(h) = host {
        rt.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(4), async {
                futures_util::future::join_all(ledger.ids.values().map(|id| h.remove(id))).await
            })
            .await;
        });
    }
    rt.shutdown_background();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn msg(opts: HashMap<&str, Variant>) -> Message {
        Message::method_call(DESKTOP, "AddNotification")
            .build(&("build", opts))
            .unwrap()
    }
    #[test]
    fn wire_subset_and_attribution() {
        let m = msg(HashMap::from([
            ("title", Variant::from("Сборка готова")),
            ("body", Variant::from("3 files.")),
        ]));
        let op = parse(":1.2", "AddNotification", &m).unwrap();
        assert_eq!(op.key, (":1.2".into(), "build".into()));
        assert_eq!(
            display_title("com.example.IDE", &[0xab; 32], &op.add.unwrap().title),
            "Bundle [abababababab] com.example.IDE: Сборка готова"
        );
        for (k, v) in [
            ("icon", Variant::from("symbolic")),
            ("title", Variant::from(2u32)),
            ("title", Variant::from("abc\u{202e}def")),
            ("title", Variant::from("<a>")),
            ("body", Variant::from("missing title")),
            ("default-action", Variant::from("app.open")),
        ] {
            assert!(parse(":1.2", "AddNotification", &msg(HashMap::from([(k, v)]))).is_err());
        }
        assert!(!valid_id(&"x".repeat(65)));
        assert!(!valid_id("a/b"));
    }
    #[test]
    fn duplicate_or_nonstandard_payload_never_enters_ledger() {
        struct Duplicate(&'static str);
        impl zbus::Type for Duplicate {
            const SIGNATURE: &'static zbus::Signature = Text::SIGNATURE;
        }
        impl serde::Serialize for Duplicate {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(if self.0 == "priority" { 3 } else { 2 }))?;
                if self.0 == "priority" {
                    m.serialize_entry("title", &Variant::from("ok"))?;
                }
                m.serialize_entry(self.0, &Variant::from("normal"))?;
                m.serialize_entry(self.0, &Variant::from("normal"))?;
                m.end()
            }
        }
        let dup = Message::method_call(DESKTOP, "AddNotification")
            .build(&("id", Duplicate("title")))
            .unwrap();
        assert!(parse(":1.3", "AddNotification", &dup).is_err());
        let dup_priority = Message::method_call(DESKTOP, "AddNotification")
            .build(&("id", Duplicate("priority")))
            .unwrap();
        assert!(parse(":1.3", "AddNotification", &dup_priority).is_err());
        let wrong = Message::method_call(DESKTOP, "AddNotification")
            .build(&("id", "window", 0u32))
            .unwrap();
        assert!(parse(":1.3", "AddNotification", &wrong).is_err());
        let long = "a".repeat(1800);
        let huge = msg(HashMap::from([("title", Variant::from(long.as_str()))]));
        assert!(parse(":1.3", "AddNotification", &huge).is_err());
        let remove = Message::method_call(DESKTOP, "RemoveNotification")
            .build(&"id")
            .unwrap();
        assert!(
            parse(":1.3", "RemoveNotification", &remove)
                .unwrap()
                .add
                .is_none()
        );
        assert!(parse(":1.3", "AddNotification", &remove).is_err());
        let invalid = Message::method_call(DESKTOP, "RemoveNotification")
            .build(&"not/an/id")
            .unwrap();
        assert!(parse(":1.3", "RemoveNotification", &invalid).is_err());
    }

    #[test]
    fn reply_and_one_way_sequences_preserve_order_and_backpressure() {
        for flags in [Flags::empty(), Flags::NO_REPLY_EXPECTED] {
            let (queue, rx) = mpsc::sync_channel(PIPELINE);
            let mut pending = VecDeque::new();
            let fields = HashMap::from([("title", Variant::from("ok"))]);
            let add = Message::method_call(DESKTOP, "AddNotification")
                .with_flags(flags)
                .build(&("build", fields))
                .unwrap();
            let withdraw = Message::method_call(DESKTOP, "RemoveNotification")
                .with_flags(flags)
                .build(&"build")
                .unwrap();
            for (member, m) in [
                ("AddNotification", &add),
                ("AddNotification", &add),
                ("RemoveNotification", &withdraw),
                ("AddNotification", &add),
            ] {
                assert!(enqueue(
                    parse(":1.2", member, m).unwrap(),
                    m,
                    &queue,
                    &mut pending
                ));
            }
            assert!(!enqueue(
                parse(":1.2", "AddNotification", &add).unwrap(),
                &add,
                &queue,
                &mut pending
            ));
            for expected_add in [true, true, false, true] {
                assert_eq!(rx.try_recv().unwrap().add.is_some(), expected_add);
                let original = pending.pop_front().unwrap();
                assert_eq!(
                    original.header().member().unwrap().as_str() == "AddNotification",
                    expected_add
                );
                assert_eq!(wants_reply(&original), flags.is_empty());
            }
            assert!(pending.is_empty());
            assert!(rx.try_recv().is_err());
        }
    }
    #[test]
    fn toolkit_default_priority_is_an_inert_hint() {
        let m = |v| {
            msg(HashMap::from([
                ("title", Variant::from("ok")),
                ("priority", v),
            ]))
        };
        let text = parse(":1.2", "AddNotification", &m(Variant::from("normal")))
            .unwrap()
            .add
            .unwrap();
        assert_eq!(text.title, "ok");
        assert!(text.body.is_none());
        for value in [
            Variant::from("high"),
            Variant::from("low"),
            Variant::from(1u32),
        ] {
            assert!(parse(":1.2", "AddNotification", &m(value)).is_err());
        }
    }
    #[test]
    fn own_ids_and_lifetime_bounds() {
        let mut ledger = Ledger::default();
        let key = (":1.2".into(), "build".into());
        let other = (":1.3".into(), "build".into());
        assert!(ledger.resolve(&other, false).is_err());
        let own = ledger.resolve(&key, true).unwrap();
        assert_eq!(ledger.resolve(&key, true).unwrap(), own);
        assert_ne!(ledger.resolve(&other, true).unwrap(), own);
        for i in 2..8 {
            ledger
                .resolve(&(":1.2".into(), i.to_string()), true)
                .unwrap();
        }
        assert!(
            ledger
                .resolve(&(":1.2".into(), "overflow".into()), true)
                .is_err()
        );
        while ledger.ops < 32 {
            assert_eq!(ledger.resolve(&key, true).unwrap(), own);
        }
        assert!(ledger.resolve(&key, true).is_err());
        assert_eq!(ledger.resolve(&key, false).unwrap(), own);
        assert!(valid_text("ok", 96));
        assert!(!valid_text(&"x".repeat(97), 96));
    }
}

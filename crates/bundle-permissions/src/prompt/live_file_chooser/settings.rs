//! Independent, read-only standardized appearance settings in a private
//! portal instance. The host side performs only a fixed typed Settings read
//! and listens to the authenticated portal owner; no client D-Bus message,
//! arbitrary namespace/key, signal or FD is forwarded.
use super::{DESKTOP, INVALID, MAX_BODY, NOT_ALLOWED, PROPS, SERVICE, UNKNOWN, bounded};
use crate::{
    Policy, bus,
    prompt::{PublisherStamp, launch_decisions::SavedPortalGrant},
};
use bundle_core::{Manifest, Permission, Result};
use futures_util::StreamExt;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zbus::{Connection, Message, MessageStream, OwnedVariant, Variant, message::Type};

pub(super) const INTERFACE: &str = "org.freedesktop.portal.Settings";
const APPEARANCE: &str = "org.freedesktop.appearance";
const NOT_FOUND: &str = "org.freedesktop.portal.Error.NotFound";
const UNAVAILABLE: &str = "org.freedesktop.portal.Error.Failed";
const KEYS: [&str; 5] = [
    "color-scheme",
    "accent-color",
    "contrast",
    "reduced-motion",
    "button-placement",
];
const MAX_HOST_BODY: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(4);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
const SIGNAL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_AGE: Duration = Duration::from_secs(7);

pub(super) const INTRO: &str = r#"<interface name="org.freedesktop.portal.Settings"><method name="Read"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method><method name="ReadAll"><arg type="as" direction="in"/><arg type="a{sa{sv}}" direction="out"/></method><method name="ReadOne"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method><property name="version" type="u" access="read"/><signal name="SettingChanged"><arg type="s"/><arg type="s"/><arg type="v"/></signal></interface>"#;

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Setting {
    Number(u32),
    Accent((f64, f64, f64)),
    Buttons((Vec<String>, Vec<String>)),
}

impl Setting {
    fn variant(&self) -> Variant<'_> {
        match self {
            Self::Number(n) => Variant::from(*n),
            Self::Accent(rgb) => Variant::from(*rgb),
            Self::Buttons((leading, trailing)) => {
                Variant::from((leading.clone(), trailing.clone()))
            }
        }
    }
}

pub(super) type Values = BTreeMap<&'static str, Setting>;

/// Return only the exact standardized types. Unknown enum values normalize
/// to no preference; unavailable/malformed values are not invented.
fn checked_value(key: &str, value: &OwnedVariant) -> Option<Setting> {
    match key {
        "color-scheme" | "contrast" | "reduced-motion"
            if value.value_signature() == &zbus::signature!("u") =>
        {
            let n = u32::try_from(value).ok()?;
            let max = if key == "color-scheme" { 2 } else { 1 };
            Some(Setting::Number(if n <= max { n } else { 0 }))
        }
        "accent-color" if value.value_signature() == &zbus::signature!("(ddd)") => {
            let rgb = <(f64, f64, f64)>::try_from(&**value).ok()?;
            if [rgb.0, rgb.1, rgb.2]
                .into_iter()
                .all(|c| c.is_finite() && (0.0..=1.0).contains(&c))
            {
                Some(Setting::Accent(rgb))
            } else {
                None
            }
        }
        "button-placement" if value.value_signature() == &zbus::signature!("(asas)") => {
            let (mut leading, mut trailing) =
                <(Vec<String>, Vec<String>)>::try_from(&**value).ok()?;
            if leading.len() > 16
                || trailing.len() > 16
                || leading.iter().chain(&trailing).any(|s| s.len() > 32)
            {
                return None;
            }
            let known = |s: &String| matches!(s.as_str(), "close" | "minimize" | "maximize");
            leading.retain(known);
            trailing.retain(known);
            Some(Setting::Buttons((leading, trailing)))
        }
        _ => None,
    }
}

fn decode_values(reply: &Message) -> Result<Values> {
    let body = reply.body();
    if body.len() > MAX_HOST_BODY
        || body.signature() != &zbus::signature!("a{sa{sv}}")
        || reply.header().unix_fds().unwrap_or(0) != 0
    {
        return Err("invalid host Settings reply".into());
    }
    body.validate()?;
    let raw: HashMap<String, HashMap<String, OwnedVariant>> = body.deserialize()?;
    if raw.len() > 32 || raw.values().any(|v| v.len() > 256) {
        return Err("host Settings reply exceeds bounds".into());
    }
    let mut values = Values::new();
    if let Some(appearance) = raw.get(APPEARANCE) {
        for key in KEYS {
            if let Some(value) = appearance.get(key).and_then(|v| checked_value(key, v)) {
                values.insert(key, value);
            }
        }
    }
    Ok(values)
}

/// Never relay the incoming signal. Authenticated, well-typed known changes
/// merely request another bounded, independently authenticated snapshot.
fn signal_cue(message: &Message, owner: &str) -> bool {
    let h = message.header();
    let body = message.body();
    if !bus::authentic(message, Type::Signal, owner)
        || !h.path().is_some_and(|p| p.as_str() == DESKTOP)
        || !h.interface().is_some_and(|i| i.as_str() == INTERFACE)
        || !h.member().is_some_and(|m| m.as_str() == "SettingChanged")
        || h.unix_fds().unwrap_or(0) != 0
        || body.len() > MAX_BODY
        || body.signature() != &zbus::signature!("(ssv)")
        || body.validate().is_err()
    {
        return false;
    }
    body.deserialize::<(String, String, OwnedVariant)>()
        .is_ok_and(|(namespace, key, value)| {
            namespace == APPEARANCE && checked_value(&key, &value).is_some()
        })
}

fn owner_lost(message: &Message, owner: &str) -> bool {
    let h = message.header();
    let body = message.body();
    bus::authentic(message, Type::Signal, bus::DBUS)
        && h.path().is_some_and(|p| p.as_str() == bus::BUS_PATH)
        && h.interface().is_some_and(|i| i.as_str() == bus::DBUS)
        && h.member().is_some_and(|m| m.as_str() == "NameOwnerChanged")
        && h.unix_fds().unwrap_or(0) == 0
        && body.len() <= 1024
        && body.signature() == &zbus::signature!("(sss)")
        && body.validate().is_ok()
        && body
            .deserialize::<(String, String, String)>()
            .is_ok_and(|(service, old, new)| service == SERVICE && old == owner && new != owner)
}

fn wanted(namespaces: &[String]) -> Result<bool> {
    if namespaces.len() > 32 || namespaces.iter().any(|s| s.len() > 128) {
        return Err("Settings namespace filter exceeds bounds".into());
    }
    if namespaces.is_empty() {
        return Ok(true);
    }
    let mut selected = false;
    for name in namespaces {
        if name.is_empty() || name == "*" {
            selected = true;
            continue;
        }
        let wildcard = name.strip_suffix(".*");
        let prefix = wildcard.unwrap_or(name);
        if prefix.is_empty()
            || !prefix.split('.').all(|c| {
                !c.is_empty()
                    && c.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        {
            return Err("invalid Settings namespace filter".into());
        }
        if name == APPEARANCE
            || wildcard.is_some_and(|p| {
                APPEARANCE
                    .strip_prefix(p)
                    .is_some_and(|tail| tail.starts_with('.'))
            })
        {
            selected = true;
        }
    }
    Ok(selected)
}

#[derive(Debug)]
enum Call {
    Read {
        known: bool,
        key: String,
        legacy: bool,
    },
    All(bool),
    Version,
    Properties,
    Invalid,
    Unknown,
}

/// Exact private endpoint and signatures. Unknown Settings methods aren't
/// forwarded even if their names resemble a permitted host operation.
fn parse(message: &Message) -> Option<Call> {
    let h = message.header();
    if !h.path().is_some_and(|p| p.as_str() == DESKTOP) {
        return None;
    }
    let iface = h.interface().map(|s| s.as_str()).unwrap_or("");
    let member = h.member().map(|s| s.as_str()).unwrap_or("");
    if iface != INTERFACE && iface != PROPS {
        return None;
    }
    let body = message.body();
    let valid = body.len() <= MAX_BODY && h.unix_fds().unwrap_or(0) == 0 && body.validate().is_ok();
    if iface == INTERFACE {
        if !valid {
            return Some(Call::Invalid);
        }
        return Some(match member {
            "Read" | "ReadOne" if body.signature() == &zbus::signature!("(ss)") => {
                match body.deserialize::<(String, String)>() {
                    Ok((namespace, key)) if namespace.len() <= 128 && key.len() <= 128 => {
                        Call::Read {
                            known: namespace == APPEARANCE && KEYS.contains(&key.as_str()),
                            key,
                            legacy: member == "Read",
                        }
                    }
                    _ => Call::Invalid,
                }
            }
            "ReadAll" if body.signature() == &zbus::signature!("as") => {
                match body
                    .deserialize::<Vec<String>>()
                    .ok()
                    .and_then(|v| wanted(&v).ok())
                {
                    Some(wants) => Call::All(wants),
                    None => Call::Invalid,
                }
            }
            "Read" | "ReadOne" | "ReadAll" => Call::Invalid,
            _ => Call::Unknown,
        });
    }
    if iface == PROPS && valid {
        if member == "Get"
            && body.signature() == &zbus::signature!("(ss)")
            && let Ok((target, key)) = body.deserialize::<(String, String)>()
            && target == INTERFACE
        {
            return Some(if key == "version" {
                Call::Version
            } else {
                Call::Unknown
            });
        }
        if member == "GetAll"
            && body.signature() == &zbus::signature!("s")
            && body
                .deserialize::<String>()
                .is_ok_and(|target| target == INTERFACE)
        {
            return Some(Call::Properties);
        }
    }
    None
}

#[derive(Debug)]
enum Reply {
    One(Setting, bool),
    All(Values),
    Version,
    Properties,
    Error(&'static str, &'static str),
}

fn respond(call: Call, authorized: bool, values: Option<&Values>) -> Reply {
    if !authorized {
        return Reply::Error(
            NOT_ALLOWED,
            "desktop-settings is not granted for this instance",
        );
    }
    match call {
        Call::Version => Reply::Version,
        Call::Properties => Reply::Properties,
        Call::Invalid => Reply::Error(INVALID, "invalid appearance Settings request"),
        Call::Unknown => Reply::Error(UNKNOWN, "unsupported Settings operation"),
        Call::Read { known: false, .. } => Reply::Error(NOT_FOUND, "unknown appearance setting"),
        Call::All(false) => Reply::All(Values::new()),
        Call::Read { key, legacy, .. } => match values {
            Some(values) => match values.get(key.as_str()) {
                Some(value) => Reply::One(value.clone(), legacy),
                None => Reply::Error(NOT_FOUND, "appearance setting unavailable"),
            },
            None => Reply::Error(UNAVAILABLE, "authenticated Settings backend unavailable"),
        },
        Call::All(true) => match values {
            Some(values) => Reply::All(values.clone()),
            None => Reply::Error(UNAVAILABLE, "authenticated Settings backend unavailable"),
        },
    }
}

#[derive(Clone)]
struct Sample {
    values: Values,
    observed: Instant,
}

/// Local permission and publisher witness are independent of FileChooser.
/// A future broker without any document mount can reuse this handler for a
/// native ordinary launch, with the same no-escalation rule.
pub(super) struct Settings<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    publisher: [u8; 32],
    stamp: PublisherStamp,
    grant: SavedPortalGrant,
    disabled: AtomicBool,
    epoch: Option<Arc<bus::EndpointEpoch>>,
    sample: Mutex<Option<Sample>>,
}
impl<'p> Settings<'p> {
    pub(super) fn prepare(
        policy: &'p Policy,
        manifest: &'p Manifest,
        publisher: [u8; 32],
        grant: SavedPortalGrant,
    ) -> Result<Self> {
        let stamp = policy.with_captured_publisher(Some(&publisher), Ok)?;
        let mut settings = Self {
            policy,
            manifest,
            publisher,
            stamp,
            grant,
            disabled: AtomicBool::new(false),
            epoch: None,
            sample: Mutex::new(None),
        };
        settings.validate_authority()?;
        // The scope is already explicitly granted for this launch. Backend
        // failure is optional and must neither fail the unrelated FileChooser
        // lane nor result in a replacement raw session-bus proxy.
        match settings.initialize() {
            Ok((epoch, values)) => {
                settings.epoch = Some(epoch);
                settings.publish(values);
            }
            Err(_) => eprintln!("private appearance Settings unavailable"),
        }
        settings.validate_authority()?;
        Ok(settings)
    }

    fn validate_authority(&self) -> Result<()> {
        if self.disabled.load(Ordering::Acquire)
            || self.manifest.id != self.policy.app_id
            || self.manifest.required(Permission::DesktopSettings)
            || !self
                .manifest
                .permission
                .as_ref()
                .is_some_and(|r| r.optional.desktop_settings)
        {
            return Err("private Settings authority unavailable".into());
        }
        self.policy.validate_document_root()?;
        self.grant
            .validate(self.policy, Permission::DesktopSettings)?;
        {
            let _publisher = self
                .policy
                .selection_publisher_guard(&self.stamp, Some(&self.publisher))?;
            self.grant
                .validate(self.policy, Permission::DesktopSettings)?;
        }
        Ok(())
    }

    pub(super) fn authorized(&self) -> bool {
        if self.validate_authority().is_err() {
            // Revocation/replacement (or an unconfirmed authority) cannot
            // later silently re-enable this instance by recreating a marker.
            self.disabled.store(true, Ordering::Release);
            self.clear();
            false
        } else {
            true
        }
    }

    fn clear(&self) {
        if let Ok(mut sample) = self.sample.lock() {
            *sample = None;
        }
    }
    fn publish(&self, values: Values) {
        if let Ok(mut sample) = self.sample.lock()
            && !self.disabled.load(Ordering::Acquire)
        {
            *sample = Some(Sample {
                values,
                observed: Instant::now(),
            });
        }
    }
    fn current_sample(&self) -> Option<Sample> {
        let sample = self.sample.lock().ok()?.clone()?;
        if sample.observed.elapsed() > MAX_AGE {
            if let Ok(mut current) = self.sample.lock()
                && current
                    .as_ref()
                    .is_some_and(|s| s.observed == sample.observed)
            {
                *current = None;
            }
            return None;
        }
        if self.epoch.as_ref()?.recheck_short().is_err() {
            self.clear();
            return None;
        }
        Some(sample)
    }
    fn confirms_sample(&self, sample: &Sample) -> bool {
        self.current_sample()
            .is_some_and(|current| current.observed == sample.observed)
    }

    fn initialize(&self) -> Result<(Arc<bus::EndpointEpoch>, Values)> {
        let exclusion = self
            .policy
            .bus_exclusion()?
            .ok_or("missing native Settings launch lease")?;
        let ctx = bus::Context::profile_v2_launch(exclusion);
        bus::run(DEADLINE, async {
            let proof = bus::session_proof_in(ctx).await?;
            let conn = bus::connect_pinned_with_timeout(&proof, DEADLINE).await?;
            if !self.authorized() {
                return Err("Settings grant changed".into());
            }
            // Only this fixed local service may be activated, never names
            // supplied by a sandbox caller.
            let code = bus::call(
                &conn,
                bus::DBUS,
                bus::BUS_PATH,
                bus::DBUS,
                "StartServiceByName",
                &(SERVICE, 0u32),
            )
            .await?
            .body()
            .deserialize::<u32>()?;
            if !matches!(code, 1 | 2) {
                return Err("Settings service unavailable".into());
            }
            let owner = bus::strict_owner(&conn, SERVICE).await?;
            let epoch = Arc::new(bus::EndpointEpoch::capture(proof, &conn, SERVICE, &owner).await?);
            let reply = bus::call(
                &conn,
                &owner,
                DESKTOP,
                PROPS,
                "Get",
                &(INTERFACE, "version"),
            )
            .await?;
            let body = reply.body();
            if body.signature() != &zbus::signature!("v")
                || body.len() > 64
                || reply.header().unix_fds().unwrap_or(0) != 0
            {
                return Err("invalid host Settings version".into());
            }
            body.validate()?;
            let version: OwnedVariant = body.deserialize()?;
            if version.value_signature() != &zbus::signature!("u") || u32::try_from(&version)? < 1 {
                return Err("host Settings interface unavailable".into());
            }
            let values = self.read_values(&epoch, &conn).await?;
            Ok((epoch, values))
        })
    }

    async fn read_values(&self, epoch: &bus::EndpointEpoch, conn: &Connection) -> Result<Values> {
        if !self.authorized() {
            return Err("Settings grant changed".into());
        }
        epoch.current(conn).await?;
        // The only Settings data call. Wildcards and arbitrary app keys
        // are resolved against sanitized data entirely in the private bus.
        let reply = bus::call(
            conn,
            epoch.owner(),
            DESKTOP,
            INTERFACE,
            "ReadAll",
            &vec![APPEARANCE],
        )
        .await?;
        let values = decode_values(&reply)?;
        epoch.current(conn).await?;
        if !self.authorized() {
            return Err("Settings grant changed".into());
        }
        Ok(values)
    }

    /// Separate host worker: a slow setting query never delays the private
    /// FileChooser's pending Close or chooser result. Signals are cues to
    /// re-sample; periodic refresh coalesces missed or fast transitions.
    pub(super) fn run_host(&self, stop: &AtomicBool) {
        if self.epoch.is_none() {
            return;
        }
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.host_loop(stop)));
        if !matches!(result, Ok(Ok(()))) && !stop.load(Ordering::Acquire) {
            eprintln!("private appearance Settings refresh unavailable");
        }
        self.clear();
    }

    fn host_loop(&self, stop: &AtomicBool) -> Result<()> {
        let epoch = self.epoch.as_deref().ok_or("missing Settings endpoint")?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = rt.block_on(async {
            let (conn,mut messages) = tokio::time::timeout(DEADLINE, async {
                if !self.authorized() { return Err("Settings grant changed".into()); }
                let conn = epoch.connect().await?;
                let messages = MessageStream::from(&conn);
                bus::subscribe(&conn,&format!("type='signal',sender='{}',path='{DESKTOP}',interface='{INTERFACE}',member='SettingChanged'",epoch.owner())).await?;
                bus::subscribe(&conn,&format!("type='signal',sender='{}',path='{}',interface='{}',member='NameOwnerChanged',arg0='{SERVICE}'",bus::DBUS,bus::BUS_PATH,bus::DBUS)).await?;
                epoch.current(&conn).await?;
                Ok::<_,Box<dyn std::error::Error>>((conn,messages))
            }).await??;
            let mut last = Instant::now() - SAMPLE_INTERVAL;
            let mut cue = true;
            while !stop.load(Ordering::Acquire) && self.authorized() {
                if last.elapsed() >= SAMPLE_INTERVAL || cue && last.elapsed() >= SIGNAL_INTERVAL {
                    let values = tokio::time::timeout(DEADLINE,self.read_values(epoch,&conn)).await??;
                    self.publish(values);
                    last = Instant::now();
                    cue = false;
                }
                match tokio::time::timeout(Duration::from_millis(100), messages.next()).await {
                    Ok(Some(message)) => {
                        let message = message?;
                        if owner_lost(&message,epoch.owner()) {
                            self.clear();
                            return Err("Settings owner changed".into());
                        }
                        cue |= signal_cue(&message,epoch.owner());
                    }
                    Ok(None) => return Err("Settings endpoint disconnected".into()),
                    Err(_) => {}
                }
            }
            Ok(())
        });
        rt.shutdown_background();
        result
    }

    /// Called by the private dispatcher. No host calls or remote waits.
    pub(super) fn initial_values(&self) -> Values {
        if self.authorized() {
            self.current_sample().map(|s| s.values).unwrap_or_default()
        } else {
            Values::new()
        }
    }

    pub(super) async fn emit_changes(&self, conn: &Connection, last: &mut Values) -> Result<()> {
        // Do not perform publisher/profile queries on every idle tick unless
        // there is new sampled data to disclose.
        let Some(sample) = self.current_sample() else {
            last.clear();
            return Ok(());
        };
        if &sample.values == last {
            return Ok(());
        }
        for (key, value) in &sample.values {
            if last.get(key) != Some(value) {
                if !self.authorized() {
                    last.clear();
                    return Ok(());
                }
                if !self.confirms_sample(&sample) {
                    // The worker cleared/replaced its witness while preparing
                    // this signal. Do not deliver obsolete sampled data.
                    return Ok(());
                }
                bounded(conn.emit_signal(
                    None::<&str>,
                    DESKTOP,
                    INTERFACE,
                    "SettingChanged",
                    &(APPEARANCE, *key, value.variant()),
                ))
                .await?;
                last.insert(*key, value.clone());
            }
        }
        // Missing keys have no representable standardized removal signal.
        *last = sample.values;
        Ok(())
    }
}

fn wire_one(value: &Setting, legacy: bool) -> Variant<'_> {
    let value = value.variant();
    // The historical Read method really wraps the actual typed value in
    // two D-Bus variants. ReadOne and SettingChanged use one.
    if legacy {
        Variant::Variant(Box::new(value))
    } else {
        value
    }
}

fn wire_all(values: &Values) -> BTreeMap<&'static str, BTreeMap<&'static str, Variant<'_>>> {
    let fields: BTreeMap<_, _> = values.iter().map(|(k, v)| (*k, v.variant())).collect();
    let mut outer = BTreeMap::new();
    if !fields.is_empty() {
        outer.insert(APPEARANCE, fields);
    }
    outer
}

pub(super) async fn handle(
    settings: Option<&Settings<'_>>,
    conn: &Connection,
    message: &Message,
) -> Result<bool> {
    let Some(call) = parse(message) else {
        return Ok(false);
    };
    let authorized = settings.is_some_and(Settings::authorized);
    let needs_sample = matches!(&call, Call::Read { known: true, .. } | Call::All(true));
    let sample = if authorized {
        settings.and_then(Settings::current_sample)
    } else {
        None
    };
    let mut reply = respond(call, authorized, sample.as_ref().map(|s| &s.values));
    // This check is immediately before any value goes to the private bus.
    // No permission acquired after launch may upgrade an absent handler.
    if authorized && !settings.is_some_and(Settings::authorized) {
        reply = Reply::Error(NOT_ALLOWED, "desktop-settings grant changed");
    } else if needs_sample
        && sample
            .as_ref()
            .is_some_and(|s| !settings.is_some_and(|a| a.confirms_sample(s)))
    {
        reply = Reply::Error(UNAVAILABLE, "Settings sample no longer current");
    }
    let h = message.header();
    match reply {
        Reply::One(value, legacy) => {
            bounded(conn.reply(&h, &wire_one(&value, legacy))).await?;
        }
        Reply::All(values) => {
            bounded(conn.reply(&h, &wire_all(&values))).await?;
        }
        Reply::Version => bounded(conn.reply(&h, &Variant::from(2u32))).await?,
        Reply::Properties => {
            bounded(conn.reply(&h, &HashMap::from([("version", Variant::from(2u32))]))).await?
        }
        Reply::Error(name, reason) => bounded(conn.reply_error(&h, name, &reason)).await?,
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn owned(value: Variant<'_>) -> OwnedVariant {
        OwnedVariant::try_from(value).unwrap()
    }
    fn call<B: serde::Serialize + zbus::DynamicType>(method: &str, body: &B) -> Message {
        Message::method_call(DESKTOP, method)
            .interface(INTERFACE)
            .build(body)
            .unwrap()
    }
    #[test]
    fn typed_standardized_appearance_values_only() {
        assert_eq!(
            checked_value("color-scheme", &owned(Variant::from(2u32))),
            Some(Setting::Number(2))
        );
        assert_eq!(
            checked_value("contrast", &owned(Variant::from(7u32))),
            Some(Setting::Number(0))
        );
        assert_eq!(
            checked_value("reduced-motion", &owned(Variant::from(1u32))),
            Some(Setting::Number(1))
        );
        assert!(checked_value("color-scheme", &owned(Variant::from("not-u32"))).is_none());
        assert!(checked_value("accent-color", &owned(Variant::from((0.1, 1.0, 0.0)))).is_some());
        for invalid in [(f64::NAN, 0.0, 0.0), (-1.0, 0.0, 0.0), (1.2, 0.0, 0.0)] {
            assert!(checked_value("accent-color", &owned(Variant::from(invalid))).is_none());
        }
        assert_eq!(
            checked_value(
                "button-placement",
                &owned(Variant::from((
                    vec!["close", "private-host-string"],
                    vec!["maximize"]
                )))
            ),
            Some(Setting::Buttons((
                vec!["close".into()],
                vec!["maximize".into()]
            )))
        );
        assert!(checked_value("private", &owned(Variant::from(1u32))).is_none());
    }
    #[test]
    fn read_filters_and_independent_denial() {
        let values = Values::from([("color-scheme", Setting::Number(1))]);
        for pattern in ["", "*", "org.*", "org.freedesktop.*", APPEARANCE] {
            let msg = call("ReadAll", &vec![pattern]);
            assert!(
                matches!(respond(parse(&msg).unwrap(),true,Some(&values)),Reply::All(v) if v == values)
            );
            assert!(matches!(
                respond(parse(&msg).unwrap(), false, Some(&values)),
                Reply::Error(NOT_ALLOWED, _)
            ));
        }
        assert!(
            matches!(respond(parse(&call("ReadAll",&vec!["org.gnome.*"])).unwrap(),true,Some(&values)),Reply::All(v) if v.is_empty())
        );
        assert!(matches!(
            respond(
                parse(&call("ReadAll", &vec!["org.*.appearance"])).unwrap(),
                true,
                Some(&values)
            ),
            Reply::Error(INVALID, _)
        ));
        for method in ["Read", "ReadOne"] {
            let msg = call(method, &(APPEARANCE, "color-scheme"));
            assert!(
                matches!(respond(parse(&msg).unwrap(),true,Some(&values)),Reply::One(Setting::Number(1),legacy) if legacy == (method == "Read"))
            );
            assert!(matches!(
                respond(parse(&msg).unwrap(), false, Some(&values)),
                Reply::Error(NOT_ALLOWED, _)
            ));
            assert!(matches!(
                respond(parse(&msg).unwrap(), true, None),
                Reply::Error(UNAVAILABLE, _)
            ));
        }
        assert!(matches!(
            respond(
                parse(&call("ReadOne", &("org.private.settings", "anything"))).unwrap(),
                true,
                Some(&values)
            ),
            Reply::Error(NOT_FOUND, _)
        ));
    }

    #[test]
    fn settings_wire_variants_and_allowlisted_dictionary() {
        let request = call("ReadOne", &(APPEARANCE, "color-scheme"));
        let one = Message::method_return(&request.header())
            .build(&wire_one(&Setting::Number(1), false))
            .unwrap();
        assert_eq!(one.body().signature(), &zbus::signature!("v"));
        let value: OwnedVariant = one.body().deserialize().unwrap();
        assert_eq!(value.value_signature(), &zbus::signature!("u"));
        assert_eq!(u32::try_from(&value).unwrap(), 1);
        let old = Message::method_return(&request.header())
            .build(&wire_one(&Setting::Number(1), true))
            .unwrap();
        assert_eq!(old.body().signature(), &zbus::signature!("v"));
        let value: OwnedVariant = old.body().deserialize().unwrap();
        assert!(matches!(&*value, Variant::Variant(inner) if matches!(&**inner, Variant::U32(1))));
        let values = Values::from([
            ("color-scheme", Setting::Number(1)),
            ("accent-color", Setting::Accent((0.2, 0.3, 0.4))),
        ]);
        let all = Message::method_return(&request.header())
            .build(&wire_all(&values))
            .unwrap();
        assert_eq!(all.body().signature(), &zbus::signature!("a{sa{sv}}"));
        assert_eq!(decode_values(&all).unwrap(), values);
        let raw = HashMap::from([
            (
                APPEARANCE,
                HashMap::from([
                    ("color-scheme", Variant::from(2u32)),
                    ("accent-color", Variant::from("malformed")),
                    ("private", Variant::from("private host value")),
                ]),
            ),
            (
                "org.unrelated.host",
                HashMap::from([("contrast", Variant::from(1u32))]),
            ),
        ]);
        let all = Message::method_return(&request.header())
            .build(&raw)
            .unwrap();
        assert_eq!(
            decode_values(&all).unwrap(),
            Values::from([("color-scheme", Setting::Number(2))])
        );
    }

    #[test]
    fn only_epoch_owner_typed_signal_can_trigger_sampling() {
        let signal = |sender: &str, namespace: &str, key: &str, value: Variant<'_>| {
            Message::signal(DESKTOP, INTERFACE, "SettingChanged")
                .sender(sender)
                .build(&(namespace, key, value))
                .unwrap()
        };
        let owner = ":1.42";
        assert!(signal_cue(
            &signal(owner, APPEARANCE, "color-scheme", Variant::from(1u32)),
            owner
        ));
        assert!(!signal_cue(
            &signal(":1.99", APPEARANCE, "color-scheme", Variant::from(1u32)),
            owner
        ));
        assert!(!signal_cue(
            &signal(owner, "org.unrelated", "color-scheme", Variant::from(1u32)),
            owner
        ));
        assert!(!signal_cue(
            &signal(owner, APPEARANCE, "arbitrary", Variant::from(1u32)),
            owner
        ));
        assert!(!signal_cue(
            &signal(owner, APPEARANCE, "color-scheme", Variant::from("bad type")),
            owner
        ));
        let changed = Message::signal(bus::BUS_PATH, bus::DBUS, "NameOwnerChanged")
            .sender(bus::DBUS)
            .build(&(SERVICE, owner, ":1.99"))
            .unwrap();
        assert!(owner_lost(&changed, owner));
        assert!(!owner_lost(&changed, ":1.12"));
    }
}

//! Read-only exact-recipient review and a single conditional rights
//! withdrawal. Portal paths and other recipients never leave this module.
//! Tokens compare a recent observation; they are neither grant authority nor
//! a portal-side CAS, generation or protection against an ABA change.
use super::{DOC_PATH, DOCUMENTS, activate, bus, bus_id, printable_id};
use crate::{document_recipient::DocumentRecipient, session_bus::SessionBusProof};
use bundle_core::{Permission, Result, validate_id};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use zbus::{Connection, Signature, Type};

const MAX_IDS: usize = 4096;
const MAX_PATH: usize = 4097; // raw path, including the terminator if meaningful
const MAX_LIST: usize = 20 * 1024 * 1024;
const MAX_INFO: usize = 1024 * 1024;
const TOTAL: Duration = Duration::from_secs(60);
const MUTATION: Duration = Duration::from_secs(12);
const INVALID: &str = "invalid exact-recipient documents observation";
const CHANGED: &str = "documents portal entry or session changed";
const UNAVAILABLE: &str = "could not confirm this build's documents portal entry";

#[derive(Clone, Serialize)]
pub(crate) struct NamedId {
    pub document_id: String,
    pub name_utf8_hex: Option<String>,
}

#[derive(Clone, Serialize)]
pub(crate) struct Observed {
    pub document_id: String,
    pub name_utf8_hex: Option<String>,
    pub rights: Vec<String>,
    pub entry_state_sha256: String,
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct RevokeOutcome {
    pub status: &'static str,
    pub mutation_attempted: bool,
    pub method_acknowledged: Option<bool>,
    pub selected_absent: Option<bool>,
}
impl RevokeOutcome {
    fn before(status: &'static str) -> Self {
        Self {
            status,
            mutation_attempted: false,
            method_acknowledged: None,
            selected_absent: None,
        }
    }
    fn unconfirmed(acknowledged: bool) -> Self {
        Self {
            status: "unconfirmed",
            mutation_attempted: true,
            method_acknowledged: Some(acknowledged),
            selected_absent: None,
        }
    }
    fn confirmed() -> Self {
        Self {
            status: "confirmed",
            mutation_attempted: true,
            method_acknowledged: Some(true),
            selected_absent: Some(true),
        }
    }
}

// The only way to choose a recipient is the verified build's known
// permission scope. No arbitrary recipient string enters any public API.
struct Target<'a> {
    app_id: &'a str,
    digest: &'a [u8; 32],
    scope: Permission,
    recipient: &'a DocumentRecipient,
    local_current: &'a dyn Fn() -> Result<()>,
}
impl<'a> Target<'a> {
    fn new(
        app_id: &'a str,
        recipient: &'a DocumentRecipient,
        local_current: &'a dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        validate_id(app_id)?;
        Ok(Self {
            app_id,
            digest: recipient.digest(),
            scope: recipient.permission(),
            recipient,
            local_current,
        })
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
fn hex_token(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A display name is optional metadata, not authority. Never resolve a
/// portal path, infer host access from it or expose the parent path. A
/// malformed, relative, hidden or non-printable basename produces null
/// without making an otherwise bounded opaque entry impossible to revoke.
fn display_name(raw: &[u8]) -> Option<String> {
    if raw.len() > MAX_PATH {
        return None;
    }
    let path = raw.strip_suffix(&[0])?.strip_prefix(b"/")?;
    if path.is_empty() || path.len() >= MAX_PATH || path.contains(&0) {
        return None;
    }
    let mut last = None;
    for part in path.split(|b| *b == b'/') {
        if part.is_empty() || part.len() > 255 || part == b"." || part == b".." {
            return None;
        }
        last = Some(part);
    }
    let name = std::str::from_utf8(last?).ok()?;
    // safe_basename applies the established visible-name policy, including
    // Unicode debug-printability, on *this component only*. Explicitly reject
    // common format/bidi ranges as well; no text is rendered directly.
    let safe = super::writable::safe_basename(Path::new(name)).ok()?;
    if safe != name
        || name.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                    | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                    | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                    | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
                )
        })
    {
        return None;
    }
    Some(lower_hex(name.as_bytes()))
}

// List is a dictionary of opaque IDs -> raw portal path byte arrays. Keep
// the raw exact bounded record internally so re-listing can detect a changed
// path even if the optional display name was null.
struct Listed(BTreeMap<String, Vec<u8>>);
impl Type for Listed {
    const SIGNATURE: &'static Signature = <HashMap<String, Vec<u8>> as Type>::SIGNATURE;
}
impl<'de> Deserialize<'de> for Listed {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Listed;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded exact document entries")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Listed, A::Error> {
                let mut rows = BTreeMap::new();
                while let Some(id) = map.next_key::<&str>()? {
                    if rows.len() >= MAX_IDS || !printable_id(id) || rows.contains_key(id) {
                        return Err(A::Error::custom(INVALID));
                    }
                    let raw: &[u8] = map.next_value()?;
                    if raw.len() > MAX_PATH {
                        return Err(A::Error::custom(INVALID));
                    }
                    rows.insert(id.to_owned(), raw.to_vec());
                }
                Ok(Listed(rows))
            }
        }
        de.deserialize_map(V)
    }
}

// Info contains the exact raw path and a recipient -> rights dictionary.
// Reject duplicate recipients and duplicate rights *before* ordinary map
// collection could erase evidence of malformed or ambiguous metadata.
struct Rights(Vec<String>);
impl<'de> Deserialize<'de> for Rights {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Rights;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded unique document rights")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Rights, A::Error> {
                let mut rights = Vec::<String>::new();
                while let Some(right) = seq.next_element::<&str>()? {
                    if rights.len() >= 16
                        || right.is_empty()
                        || right.len() > 64
                        || rights.iter().any(|r| r.as_str() == right)
                    {
                        return Err(A::Error::custom(INVALID));
                    }
                    rights.push(right.to_owned());
                }
                rights.sort_unstable();
                Ok(Rights(rights))
            }
        }
        de.deserialize_seq(V)
    }
}
struct Recipients(BTreeMap<String, Vec<String>>);
impl Type for Recipients {
    const SIGNATURE: &'static Signature = <HashMap<String, Vec<String>> as Type>::SIGNATURE;
}
impl<'de> Deserialize<'de> for Recipients {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Recipients;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded unique document recipients")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Recipients, A::Error> {
                let mut recipients = BTreeMap::new();
                while let Some(recipient) = map.next_key::<&str>()? {
                    if recipients.len() >= MAX_IDS
                        || recipient.len() > 512
                        || recipients.contains_key(recipient)
                    {
                        return Err(A::Error::custom(INVALID));
                    }
                    recipients.insert(recipient.to_owned(), map.next_value::<Rights>()?.0);
                }
                Ok(Recipients(recipients))
            }
        }
        de.deserialize_map(V)
    }
}

/// Strict positive read/folder operations use the same duplicate-detecting
/// bounded wire grammar as passive review; legacy parsing is separate.
pub(super) fn decode_profile_list(reply: &zbus::Message) -> Result<HashMap<String, Vec<u8>>> {
    let body = reply.body();
    if body.len() > MAX_LIST {
        return Err(INVALID.into());
    }
    body.validate()?;
    let listed = body.deserialize::<Listed>()?.0;
    for raw in listed.values() {
        let path = raw.strip_suffix(&[0]).ok_or(INVALID)?;
        if !path.starts_with(b"/") || path.contains(&0) {
            return Err(INVALID.into());
        }
    }
    Ok(listed.into_iter().collect())
}

pub(super) fn decode_profile_info(
    reply: &zbus::Message,
    app: &str,
) -> Result<(std::path::PathBuf, Vec<String>)> {
    let body = reply.body();
    if body.len() > MAX_INFO {
        return Err(INVALID.into());
    }
    body.validate()?;
    let (raw, mut recipients): (Vec<u8>, Recipients) = body.deserialize()?;
    if raw.len() > MAX_PATH {
        return Err(INVALID.into());
    }
    let path = raw.strip_suffix(&[0]).ok_or(INVALID)?;
    if !path.starts_with(b"/") || path.contains(&0) {
        return Err(INVALID.into());
    }
    let rights = chosen_rights(recipients.0.remove(app))?;
    use std::os::unix::ffi::OsStrExt;
    Ok((
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(path)),
        rights,
    ))
}

// The live views retain exact receipt IDs and original List bytes. An
// unchanged document registered for another recipient can remain after our
// reduction; require positively authenticated Info with this recipient key
// absent, not an untyped error, empty rights key, or missing result.
fn decode_profile_info_absence(
    reply: &zbus::Message,
    app: &str,
    expected_path: &[u8],
) -> Result<()> {
    let body = reply.body();
    if reply.header().signature() != &zbus::signature!("(aya{sas})")
        || reply.header().unix_fds().unwrap_or(0) != 0
        || body.len() > MAX_INFO
        || expected_path.len() > MAX_PATH
        || !expected_path
            .strip_suffix(&[0])
            .is_some_and(|p| p.starts_with(b"/") && !p.contains(&0))
    {
        return Err(INVALID.into());
    }
    body.validate()?;
    let (raw, all): (Vec<u8>, Recipients) = body.deserialize()?;
    if raw != expected_path || all.0.contains_key(app) {
        return Err(CHANGED.into());
    }
    Ok(())
}

/// Require a successful unchanged Info path and absent exact recipient key.
/// Portal service/owner epoch and independent List observations are checked
/// by the caller around this single read.
pub(super) async fn confirm_profile_absence(
    conn: &Connection,
    owner: &str,
    app: &str,
    id: &str,
    expected_path: &[u8],
) -> Result<()> {
    if !printable_id(id) {
        return Err(INVALID.into());
    }
    let reply = bus::call(conn, owner, DOC_PATH, DOCUMENTS, "Info", &id).await?;
    decode_profile_info_absence(&reply, app, expected_path)
}

struct Info {
    raw: Vec<u8>,
    rights: Option<Vec<String>>, // target only; never retain other recipients
}
struct Entry {
    listed: Vec<u8>,
    info: Vec<u8>,
    rights: Vec<String>,
}
impl Entry {
    fn exposed(self, session: &Session, target: &Target<'_>, id: &str) -> Observed {
        // Explicit domain and length frames avoid field-delimiter ambiguity.
        // Include only this exact recipient's data, never another app's grants.
        fn frame(hash: &mut Sha256, value: &[u8]) {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value);
        }
        let mut hash = Sha256::new();
        let uid = session.uid.to_be_bytes();
        let count = (self.rights.len() as u64).to_be_bytes();
        for field in [
            b"bundle-doc-entry/v1".as_slice(),
            &uid,
            target.app_id.as_bytes(),
            target.digest.as_slice(),
            target.scope.name().as_bytes(),
            target.recipient.id().as_bytes(),
            session.server_guid.as_bytes(),
            session.bus_id.as_bytes(),
            session.owner.as_bytes(),
            id.as_bytes(),
            self.listed.as_slice(),
            self.info.as_slice(),
            &count,
        ] {
            frame(&mut hash, field);
        }
        for right in &self.rights {
            frame(&mut hash, right.as_bytes());
        }
        Observed {
            document_id: id.to_owned(),
            name_utf8_hex: display_name(&self.listed),
            rights: self.rights,
            entry_state_sha256: lower_hex(&hash.finalize()),
        }
    }
}
fn chosen_rights(rights: Option<Vec<String>>) -> Result<Vec<String>> {
    let rights = rights.ok_or(INVALID)?;
    if rights.is_empty()
        || rights.iter().any(|r| {
            !matches!(
                r.as_str(),
                "read" | "write" | "grant-permissions" | "delete"
            )
        })
    {
        return Err(INVALID.into());
    }
    // Rights' visitor has already rejected duplicates and sorted the tokens.
    Ok(rights)
}

struct Session {
    proof: Arc<SessionBusProof>,
    conn: Connection,
    uid: u32,
    server_guid: String,
    bus_id: String,
    owner: String,
    endpoint: Option<bus::EndpointEpoch>,
}
fn unique_owner(name: &str) -> bool {
    if name.len() > 255 {
        return false;
    }
    let Some(tail) = name.strip_prefix(':') else {
        return false;
    };
    tail.contains('.')
        && tail.split('.').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}
impl Session {
    async fn open(recipient: &DocumentRecipient) -> Result<Self> {
        let scope = crate::DocumentScope::from_permission(recipient.permission())?;
        if !scope.matches_mode(recipient.id(), recipient.is_profile_v2()) {
            return Err(INVALID.into());
        }
        // Canonical native session socket, full UID/GID mapping and
        // same non-root peer credentials before SASL/Hello. No autolaunch,
        // fallback, Registry or desktop/file chooser activation.
        let ctx = if recipient.is_profile_v2() {
            bus::Context::profile_v2_host()
        } else {
            bus::Context::host()
        };
        let proof = bus::session_proof_in(ctx).await?;
        let conn = bus::connect_pinned(&proof).await?;
        let uid = proof.uid();
        let server_guid = conn.server_guid().as_str().to_owned();
        let bus_id = bus_id(&conn).await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        if uid == 0
            || !hex_token(&server_guid, 16)
            || !hex_token(&bus_id, 16)
            || !unique_owner(&owner)
        {
            return Err(INVALID.into());
        }
        let endpoint = if recipient.is_profile_v2() {
            Some(bus::EndpointEpoch::capture(Arc::clone(&proof), &conn, DOCUMENTS, &owner).await?)
        } else {
            None
        };
        let opened = Self {
            proof,
            conn,
            uid,
            server_guid,
            bus_id,
            owner,
            endpoint,
        };
        opened.current().await?;
        Ok(opened)
    }

    /// Authenticate the same live bus, owner and account, not just the
    /// well-known service name. Full native proof has bounded metadata work
    /// on the existing blocking-worker path. No portal mount/file lookup.
    async fn current(&self) -> Result<()> {
        if let Some(endpoint) = &self.endpoint {
            return endpoint.current(&self.conn).await;
        }
        self.proof.check_local()?;
        bus::recheck_pinned(&self.proof).await?;
        if self.proof.uid() != self.uid
            || self.conn.server_guid().as_str() != self.server_guid
            || bus_id(&self.conn).await? != self.bus_id
            || bus::owner(&self.conn, DOCUMENTS).await? != self.owner
        {
            return Err(CHANGED.into());
        }
        let actual: u32 = bus::call(
            &self.conn,
            bus::DBUS,
            bus::BUS_PATH,
            bus::DBUS,
            "GetConnectionUnixUser",
            &self.owner,
        )
        .await?
        .body()
        .deserialize()?;
        if actual != self.uid || bus::owner(&self.conn, DOCUMENTS).await? != self.owner {
            return Err(CHANGED.into());
        }
        self.proof.check_local()?;
        Ok(())
    }

    async fn list(&self, target: &Target<'_>) -> Result<BTreeMap<String, Vec<u8>>> {
        self.current().await?;
        (target.local_current)()?;
        let reply = bus::call(
            &self.conn,
            &self.owner,
            DOC_PATH,
            DOCUMENTS,
            "List",
            &target.recipient.id(),
        )
        .await?;
        (target.local_current)()?;
        let body = reply.body();
        if body.len() > MAX_LIST {
            return Err(INVALID.into());
        }
        body.validate()?;
        let rows = body.deserialize::<Listed>()?.0;
        self.current().await?;
        (target.local_current)()?;
        Ok(rows)
    }

    async fn info(&self, target: &Target<'_>, id: &str) -> Result<Info> {
        self.current().await?;
        (target.local_current)()?;
        let reply = bus::call(&self.conn, &self.owner, DOC_PATH, DOCUMENTS, "Info", &id).await?;
        (target.local_current)()?;
        let body = reply.body();
        if body.len() > MAX_INFO {
            return Err(INVALID.into());
        }
        body.validate()?;
        let (raw, mut all): (Vec<u8>, Recipients) = body.deserialize()?;
        if raw.len() > MAX_PATH {
            return Err(INVALID.into());
        }
        let rights = all.0.remove(target.recipient.id());
        drop(all);
        self.current().await?;
        (target.local_current)()?;
        Ok(Info { raw, rights })
    }

    async fn observe(&self, target: &Target<'_>, id: &str) -> Result<Option<Entry>> {
        let mut first = self.list(target).await?;
        let Some(listed) = first.remove(id) else {
            // Only a successful, coherent observation is an absence.
            if self.list(target).await?.contains_key(id) {
                return Err(CHANGED.into());
            }
            return Ok(None);
        };
        let info = self.info(target, id).await?;
        if info.raw != listed || self.list(target).await?.get(id) != Some(&listed) {
            return Err(CHANGED.into());
        }
        let rights = chosen_rights(info.rights)?;
        Ok(Some(Entry {
            listed,
            info: info.raw,
            rights,
        }))
    }
}

pub(crate) fn inventory(app_id: &str, recipient: &DocumentRecipient) -> Result<Vec<NamedId>> {
    inventory_guarded(app_id, recipient, &|| Ok(()))
}

pub(crate) fn inventory_guarded(
    app_id: &str,
    recipient: &DocumentRecipient,
    current: &dyn Fn() -> Result<()>,
) -> Result<Vec<NamedId>> {
    current()?;
    let target = Target::new(app_id, recipient, current)?;
    bus::run(TOTAL, async {
        let session = Session::open(recipient).await?;
        let rows = session.list(&target).await?;
        if session.list(&target).await? != rows {
            return Err(CHANGED.into());
        }
        Ok(rows
            .into_iter()
            .map(|(document_id, raw)| NamedId {
                document_id,
                name_utf8_hex: display_name(&raw),
            })
            .collect())
    })
    .map_err(|_| UNAVAILABLE.into())
}

pub(crate) fn inspect(
    app_id: &str,
    recipient: &DocumentRecipient,
    id: &str,
) -> Result<Option<Observed>> {
    inspect_guarded(app_id, recipient, id, &|| Ok(()))
}

pub(crate) fn inspect_guarded(
    app_id: &str,
    recipient: &DocumentRecipient,
    id: &str,
    current: &dyn Fn() -> Result<()>,
) -> Result<Option<Observed>> {
    current()?;
    let target = Target::new(app_id, recipient, current)?;
    if !printable_id(id) {
        return Err(INVALID.into());
    }
    bus::run(TOTAL, async {
        let session = Session::open(recipient).await?;
        Ok(session
            .observe(&target, id)
            .await?
            .map(|entry| entry.exposed(&session, &target, id)))
    })
    .map_err(|_| UNAVAILABLE.into())
}

pub(crate) fn writable_name_guarded(
    app_id: &str,
    recipient: &DocumentRecipient,
    id: &str,
    current: &dyn Fn() -> Result<()>,
) -> Result<String> {
    if recipient.permission() != Permission::DocumentsWrite || !printable_id(id) {
        return Err(INVALID.into());
    }
    current()?;
    let target = Target::new(app_id, recipient, current)?;
    bus::run(TOTAL, async {
        let session = Session::open(recipient).await?;
        let entry = session.observe(&target, id).await?.ok_or(INVALID)?;
        if entry.rights.len() != 2 || entry.rights[0] != "read" || entry.rights[1] != "write" {
            return Err(INVALID.into());
        }
        // The session tied the raw path to this exact recipient and rights.
        // Only return the same validated local basename as the legacy view.
        use std::os::unix::ffi::OsStrExt;
        let raw = entry.info.strip_suffix(&[0]).ok_or(INVALID)?;
        if !raw.starts_with(b"/") || raw.contains(&0) {
            return Err(INVALID.into());
        }
        let name =
            super::writable::safe_basename(Path::new(std::ffi::OsStr::from_bytes(raw)))?.to_owned();
        current()?;
        Ok(name)
    })
    .map_err(|_| UNAVAILABLE.into())
}

enum Conditional {
    Stale,
    Confirmed,
}

/// The caller holds the exact existing anchored picker/scope locks. This
/// function issues at most one RevokePermissions against the same fresh
/// observation/session. The before/after callbacks revalidate the caller's
/// guards without opening any new grant path. Neither this token nor an
/// authentic ACK alone proves a durable absence.
pub(crate) fn revoke_if(
    app_id: &str,
    recipient: &DocumentRecipient,
    id: &str,
    expected: &str,
    before_send: impl Fn() -> Result<()>,
    after_send_guard: impl Fn() -> Result<()>,
) -> RevokeOutcome {
    revoke_if_guarded(
        app_id,
        recipient,
        id,
        expected,
        &|| Ok(()),
        before_send,
        after_send_guard,
    )
}

pub(crate) fn revoke_if_guarded(
    app_id: &str,
    recipient: &DocumentRecipient,
    id: &str,
    expected: &str,
    current: &dyn Fn() -> Result<()>,
    before_send: impl Fn() -> Result<()>,
    after_send_guard: impl Fn() -> Result<()>,
) -> RevokeOutcome {
    let Ok(target) = Target::new(app_id, recipient, current) else {
        return RevokeOutcome::before("blocked");
    };
    if !printable_id(id) || !hex_token(expected, 32) {
        return RevokeOutcome::before("blocked");
    }

    // Keep only these progress bits outside the bounded future. A deadline
    // after a validated ACK still leaves the presence of a grant unknown.
    let mut attempted = false;
    let mut acknowledged = false;
    let started = Instant::now();
    let result = bus::run(TOTAL, async {
        current()?;
        let session = Session::open(recipient).await?;
        let Some(entry) = session.observe(&target, id).await? else {
            return Ok(Conditional::Stale);
        };
        let original = entry.listed.clone();
        let observation = entry.exposed(&session, &target, id);
        if observation.entry_state_sha256 != expected {
            return Ok(Conditional::Stale);
        }
        session.current().await?;
        before_send()?;
        // A synchronous caller guard might have consumed the overall
        // budget. Never begin a late mutation merely because the async
        // timeout could not interrupt that metadata check.
        let budget = TOTAL
            .checked_sub(started.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or(CHANGED)?
            .min(MUTATION);
        // This is a single cooperative precondition check, not portal CAS.
        // Any error after dispatch starts is ambiguous and never replayed.
        attempted = true;
        let reply = tokio::time::timeout(
            budget,
            bus::call(
                &session.conn,
                &session.owner,
                DOC_PATH,
                DOCUMENTS,
                "RevokePermissions",
                &(id, target.recipient.id(), &observation.rights),
            ),
        )
        .await??;
        let body = reply.body();
        if !body.is_empty() || body.deserialize::<()>().is_err() {
            return Err(CHANGED.into());
        }
        acknowledged = true;
        current()?;
        session.current().await?;

        // Require both independent successful observations. A portal Info
        // failure (including not-found) is NOT evidence of absent rights.
        // A different path for a reused/recreated ID is equally ambiguous.
        if session.list(&target).await?.contains_key(id) {
            return Err(CHANGED.into());
        }
        let info = session.info(&target, id).await?;
        if info.raw != original || info.rights.is_some() {
            return Err(CHANGED.into());
        }
        if session.list(&target).await?.contains_key(id) {
            return Err(CHANGED.into());
        }
        session.current().await?;
        after_send_guard()?;
        Ok(Conditional::Confirmed)
    });
    match result {
        Ok(Conditional::Stale) if !attempted => RevokeOutcome::before("stale"),
        Ok(Conditional::Confirmed) if attempted && acknowledged => RevokeOutcome::confirmed(),
        _ if attempted => RevokeOutcome::unconfirmed(acknowledged),
        _ => RevokeOutcome::before("blocked"),
    }
}

#[cfg(test)]
mod live_absence_tests {
    use super::*;
    fn observation(path: &[u8], rights: HashMap<&str, Vec<&str>>) -> zbus::Message {
        let before = zbus::Message::method_call(DOC_PATH, "Info")
            .sender(":1.8")
            .build(&"doc1")
            .unwrap();
        zbus::Message::method_return(&before.header())
            .sender(":1.9")
            .build(&(path, rights))
            .unwrap()
    }

    #[test]
    fn live_absence_requires_same_path_and_absent_exact_recipient() {
        let path = b"/home/guest/selected.txt\0";
        let recipient = "org.example.Target";
        assert!(
            decode_profile_info_absence(
                &observation(path, HashMap::from([("org.example.Other", vec!["read"])])),
                recipient,
                path
            )
            .is_ok()
        );
        for rights in [vec![], vec!["read"], vec!["read", "write"]] {
            assert!(
                decode_profile_info_absence(
                    &observation(path, HashMap::from([(recipient, rights)])),
                    recipient,
                    path
                )
                .is_err()
            );
        }
        assert!(
            decode_profile_info_absence(
                &observation(b"/home/guest/replaced.txt\0", HashMap::new()),
                recipient,
                path
            )
            .is_err()
        );
    }
}

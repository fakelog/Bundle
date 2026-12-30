//! Explicit, host-only recovery of a dead live FileChooser supervisor's
//! recipient. No caller ever supplies a portal app, host path, or document ID.
mod storage;
use super::{DOC_PATH, DOCUMENTS, SHORT, Session, bus};
use crate::{Permission, Policy, withdraw::NativeDocumentChain};
use bundle_core::{Manifest, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap, ffi::OsStr, os::unix::ffi::OsStrExt, path::Path, sync::Arc,
    time::Duration,
};
use storage::{Record, SLOTS, Slot};

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum Lane {
    Read = 1,
    Write = 2,
    Workspace = 3,
}
impl Lane {
    fn parse(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Read),
            2 => Ok(Self::Write),
            3 => Ok(Self::Workspace),
            _ => Err("invalid recovery scope".into()),
        }
    }
    fn perm(self) -> Permission {
        match self {
            Self::Read => Permission::Documents,
            Self::Write => Permission::DocumentsWrite,
            Self::Workspace => Permission::DocumentFoldersWrite,
        }
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Read => "io.github.fakelog.Bundle.h2",
            Self::Write => "io.github.fakelog.Bundle.w2",
            Self::Workspace => "io.github.fakelog.Bundle.p2",
        }
    }
    fn limit(self) -> usize {
        match self {
            Self::Read => 128,
            Self::Write => 32,
            Self::Workspace => 16,
        }
    }
    fn enabled(self, m: &Manifest) -> bool {
        (match self {
            Self::Read | Self::Write => m.live_file_chooser_files_v1(),
            Self::Workspace => m.live_file_chooser_directory_write_v1(),
        }) && m.builtins().any(|p| p == self.perm())
    }
    fn rights(self, r: &[String]) -> bool {
        match self {
            Self::Read => r == ["read"],
            Self::Write | Self::Workspace => r == ["read", "write"],
        }
    }
}
fn format_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
fn frame(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_le_bytes());
    hash.update(value);
}
fn epoch(s: &Session) -> Result<[u8; 32]> {
    let e = s
        .endpoint()
        .ok_or("missing authenticated Documents epoch")?;
    let mut h = Sha256::new();
    h.update(b"fakelog.Bundle.RecoveryEpoch.v1\0");
    frame(&mut h, s.conn.server_guid().as_str().as_bytes());
    frame(&mut h, e.bus_id().as_bytes());
    frame(&mut h, e.owner().as_bytes());
    h.update(e.uid().to_le_bytes());
    let socket = crate::system_profile::Identity::read(e.proof().socket())?;
    let (device, inode) = socket.inode_pair();
    h.update(socket.mount.to_le_bytes());
    h.update(device.to_le_bytes());
    h.update(inode.to_le_bytes());
    Ok(h.finalize().into())
}
#[derive(Clone)]
pub(crate) struct Dispatch(Arc<std::sync::Mutex<Record>>);
impl Dispatch {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Record>> {
        self.0
            .lock()
            .map_err(|_| "journal custody unavailable".into())
    }
    pub(crate) fn begin(&self) -> Result<()> {
        self.lock()?.set_pending(true)
    }
    pub(crate) fn settled(&self) -> Result<()> {
        self.lock()?.set_pending(false)
    }
}
pub(crate) struct LiveRecipient {
    record: Dispatch,
    name: String,
    lane: Lane,
    epoch: Arc<bus::EndpointEpoch>,
}
impl LiveRecipient {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
    pub(crate) fn epoch(&self) -> &bus::EndpointEpoch {
        &self.epoch
    }
    pub(crate) fn dispatch(&self) -> Dispatch {
        self.record.clone()
    }
}
pub(crate) struct RecoverySet<'p> {
    records: Vec<LiveRecipient>,
    policy: &'p Policy,
    serving: std::sync::atomic::AtomicBool,
}
impl<'p> RecoverySet<'p> {
    pub(crate) fn prepare(p: &'p Policy, m: &Manifest) -> Result<Self> {
        let mut staged = Self {
            records: Vec::new(),
            policy: p,
            serving: std::sync::atomic::AtomicBool::new(false),
        };
        let lanes: Vec<_> = [Lane::Read, Lane::Write, Lane::Workspace]
            .into_iter()
            .filter(|l| l.enabled(m))
            .collect();
        if lanes.is_empty() {
            return Ok(staged);
        }
        let profile = p.profile.as_ref().ok_or("missing held profile")?;
        let ctx = p.bus_context()?;
        if !p.document_runtime || ctx.exclusion().is_none() || !ctx.is_profile_v2() {
            return Err("journal requires exact acquired native scope".into());
        }
        let (endpoint, id) = bus::run(SHORT, async {
            let s = Session::open(ctx).await?;
            Ok((
                s.endpoint()
                    .ok_or("missing authenticated Documents epoch")?
                    .clone(),
                epoch(&s)?,
            ))
        })?;
        for lane in lanes {
            p.validate_document_root()?;
            let base = p.document_binding.for_permission(lane.perm())?;
            let record = Record::create(profile.clone(), &p.digest, lane, base.id(), &id)?;
            staged.records.push(LiveRecipient {
                name: record.app.clone(),
                lane,
                record: Dispatch(Arc::new(std::sync::Mutex::new(record))),
                epoch: endpoint.clone(),
            });
        }
        p.validate_document_root()?;
        Ok(staged)
    }
    pub(crate) fn recipient(&self, scope: Permission) -> Result<&LiveRecipient> {
        self.records
            .iter()
            .find(|r| r.lane.perm() == scope)
            .ok_or_else(|| "missing durable live recipient receipt".into())
    }
    pub(crate) fn check(&self) -> Result<()> {
        for r in &self.records {
            r.record.lock()?.check()?;
        }
        Ok(())
    }
    pub(crate) fn start_serving(&self) {
        // After service start no destructor may claim the recipient was unused.
        self.serving
            .store(true, std::sync::atomic::Ordering::Release);
    }
    fn remove_empty(&self, r: &LiveRecipient) -> Result<()> {
        let p = self.policy;
        let record = r.record.lock()?;
        record.check()?;
        // Observing an empty List on this connection is not an acknowledgement
        // of an Add issued on a different, now lost worker connection.
        if record.pending() {
            return Err("positive export may still be in flight; retain receipt".into());
        }
        bus::run(SHORT, async {
            p.validate_document_root()?;
            let s = Session::open_pinned(&r.epoch, p.bus_context()?).await?;
            let current = || {
                p.validate_document_root()?;
                record.check()
            };
            if epoch(&s)? != record.epoch() || !s.list(r.name(), &current).await?.is_empty() {
                return Err("live cleanup not confirmed".into());
            }
            s.current().await?;
            current()?;
            record.remove()
        })
    }
    // Normal cleanup already attempted revocation. Never discard a record
    // solely on that return or on process death; require the original epoch.
    pub(crate) fn finish(&self) -> Result<()> {
        let mut ok = true;
        for r in &self.records {
            if self.remove_empty(r).is_err() {
                ok = false;
            }
        }
        if ok {
            Ok(())
        } else {
            Err("live journal retirement not confirmed".into())
        }
    }
}
impl Drop for RecoverySet<'_> {
    fn drop(&mut self) {
        // Failed preparation (including a later lane) may have published an
        // earlier receipt before any service could serve an application.
        // Leave only genuinely unconfirmed receipts; no portal mutation here.
        if !self.serving.load(std::sync::atomic::Ordering::Acquire) && self.finish().is_err() {
            eprintln!("unstarted live recipient cleanup not confirmed; review inactive receipts");
        }
    }
}
#[derive(Serialize)]
pub struct RecoveryItem {
    pub unresolved_export: bool,
    pub record: String,
    pub scope: &'static str,
}
#[derive(Serialize)]
pub struct RecoveryInventory {
    pub schema: u32,
    pub sha256: String,
    pub inactive: Vec<RecoveryItem>,
    pub busy: usize,
    pub unverified: usize,
}
#[derive(Serialize)]
pub struct RecoveryEntry {
    pub document_id: String,
    pub basename_hex: String,
    pub rights: Vec<String>,
}
#[derive(Serialize)]
pub struct RecoveryReview {
    pub unresolved_export: bool,
    pub schema: u32,
    pub sha256: String,
    pub record: String,
    pub scope: &'static str,
    pub entries: Vec<RecoveryEntry>,
    pub state: String,
}
fn admin(m: &Manifest, d: &[u8; 32]) -> Result<Policy> {
    m.validate()?;
    if !(m.live_file_chooser_directory_write_v1() || m.live_file_chooser_files_v1()) {
        return Err("not a live FileChooser build".into());
    }
    // Existing canonical native root only; passive inventory and review cannot
    // create a digest directory, marker, recipient, lease, or portal export.
    NativeDocumentChain::recovery_policy(d, m)
}
fn slot(p: &Policy, m: &Manifest, s: u8, w: bool) -> Result<Slot> {
    p.validate_document_root()?;
    let profile = p
        .profile
        .as_ref()
        .ok_or("missing existing profile")?
        .clone();
    Record::open(
        profile,
        &p.digest,
        s,
        |lane| {
            if !lane.enabled(m) {
                return Err("wrong scope in recovery journal".into());
            }
            Ok(p.document_binding
                .for_permission(lane.perm())?
                .id()
                .to_owned())
        },
        w,
    )
}
pub fn live_recovery_inventory(m: &Manifest, d: &[u8; 32]) -> Result<RecoveryInventory> {
    let p = admin(m, d)?;
    let mut result = RecoveryInventory {
        schema: 1,
        sha256: crate::digest_key(d),
        inactive: Vec::new(),
        busy: 0,
        unverified: 0,
    };
    for i in 0..SLOTS {
        match slot(&p, m, i, false) {
            Ok(Slot::Missing) => (),
            Ok(Slot::Busy) => result.busy += 1,
            Ok(Slot::Owned(r)) => result.inactive.push(RecoveryItem {
                record: r.handle(),
                unresolved_export: r.pending(),
                scope: r.lane.perm().name(),
            }),
            Err(_) => result.unverified += 1,
        }
    }
    p.validate_document_root()?;
    Ok(result)
}
fn find(p: &Policy, m: &Manifest, handle: &str, write: bool) -> Result<Record> {
    if !lower_hex(handle, 32) {
        return Err("invalid live recovery record handle".into());
    }
    for i in 0..SLOTS {
        if let Ok(Slot::Owned(r)) = slot(p, m, i, write)
            && r.handle() == handle
        {
            return Ok(*r);
        }
    }
    Err("exact inactive record unavailable; no change confirmed".into())
}
fn lower_hex(h: &str, n: usize) -> bool {
    h.len() == n
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
type Items = BTreeMap<String, (Vec<u8>, Vec<String>)>;
async fn sample(s: &Session, r: &Record, p: &Policy) -> Result<Items> {
    let current = || {
        p.validate_document_root()?;
        r.check()
    };
    current()?;
    if epoch(s)? != r.epoch() {
        return Err("original Documents service epoch unavailable; retain record".into());
    }
    let raw = s.list(&r.app, &current).await?;
    if raw.len() > r.lane.limit() {
        return Err("unexpected orphan inventory; retain record".into());
    }
    let mut entries = BTreeMap::new();
    for (id, path) in &raw {
        let (_, rights) = s.info(&r.app, id, path, &current).await?;
        if !r.lane.rights(&rights) {
            return Err("unrecognized orphan rights; retain record".into());
        }
        entries.insert(id.clone(), (path.clone(), rights));
    }
    if raw != s.list(&r.app, &current).await? {
        return Err("orphan inventory changed; retain record".into());
    }
    s.current().await?;
    current()?;
    Ok(entries)
}
fn token(r: &Record, items: &Items) -> String {
    let mut h = Sha256::new();
    h.update(b"fakelog.Bundle.ConditionalRecovery.v1\0");
    frame(&mut h, &r.data);
    for (id, (path, rights)) in items {
        frame(&mut h, id.as_bytes());
        frame(&mut h, path);
        h.update((rights.len() as u64).to_le_bytes());
        for right in rights {
            frame(&mut h, right.as_bytes());
        }
    }
    format_hex(&h.finalize())
}
pub fn live_recovery_inspect(m: &Manifest, d: &[u8; 32], handle: &str) -> Result<RecoveryReview> {
    let p = admin(m, d)?;
    let r = find(&p, m, handle, false)?;
    let items = bus::run(SHORT, async {
        let s = Session::open(p.bus_context()?).await?;
        sample(&s, &r, &p).await
    })?;
    let state = token(&r, &items);
    let mut rows = Vec::new();
    for (id, (path, rights)) in items {
        let bare = path.strip_suffix(&[0]).ok_or("invalid orphan entry")?;
        let name = Path::new(OsStr::from_bytes(bare))
            .file_name()
            .ok_or("invalid orphan entry")?;
        rows.push(RecoveryEntry {
            document_id: id,
            basename_hex: format_hex(name.as_bytes()),
            rights,
        });
    }
    Ok(RecoveryReview {
        unresolved_export: r.pending(),
        schema: 1,
        sha256: crate::digest_key(d),
        record: r.handle(),
        scope: r.lane.perm().name(),
        entries: rows,
        state,
    })
}
pub fn live_recovery_cleanup(
    m: &Manifest,
    d: &[u8; 32],
    handle: &str,
    state: &str,
) -> Result<bool> {
    if !lower_hex(state, 64) {
        return Err("invalid recovery review".into());
    }
    let p = admin(m, d)?;
    let mut r = find(&p, m, handle, true)?;
    bus::run(Duration::from_secs(60), async {
        let s = Session::open(p.bus_context()?).await?;
        let items = sample(&s, &r, &p).await?;
        if token(&r, &items) != state {
            return Err("stale recovery review; no change attempted".into());
        }
        // Commit a changed generation before *any* remote mutation, even on
        // subsequent timeout/lost reply. Never retry an old review token.
        r.consume_review()?;
        let current = || {
            p.validate_document_root()?;
            r.check()
        };
        let mut remaining = items
            .iter()
            .map(|(id, (path, _))| (id.clone(), path.clone()))
            .collect();
        for (id, (path, rights)) in &items {
            if s.list(&r.app, &current).await? != remaining
                || s.info(&r.app, id, path, &current).await?.1 != *rights
            {
                return Err("orphan inventory changed; retain record and inspect again".into());
            }
            current()?;
            s.current().await?;
            let reply = bus::call(
                &s.conn,
                &s.owner,
                DOC_PATH,
                DOCUMENTS,
                "RevokePermissions",
                &(id, &r.app, rights),
            )
            .await?;
            let body = reply.body();
            if !body.is_empty() || reply.header().unix_fds().unwrap_or(0) != 0 {
                return Err("uncertain orphan cleanup; retain record".into());
            }
            body.deserialize::<()>()?;
            remaining.remove(id);
            if s.list(&r.app, &current).await? != remaining {
                return Err("uncertain orphan cleanup; retain record".into());
            }
            crate::documents::review::confirm_profile_absence(&s.conn, &s.owner, &r.app, id, path)
                .await?;
            s.current().await?;
            current()?;
        }
        if !s.list(&r.app, &current).await?.is_empty() {
            return Err("orphan recipient not empty; retain record".into());
        }
        s.current().await?;
        current()?;
        if r.pending() {
            return Ok(false);
        }
        r.remove()?;
        Ok(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_recovery_in_flight_survives_crash_and_empty_sample_does_not_permit_retirement()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = Arc::new(std::fs::File::open(temp.path())?);
        let digest = [8; 32];
        let base = "test-file-recipient";
        let mut r = Record::create(dir.clone(), &digest, Lane::Write, base, &[4; 32])?;
        let before = token(&r, &Items::new());
        r.set_pending(true)?;
        assert_ne!(before, token(&r, &Items::new()));
        drop(r); // All process-owned record locks/descriptors are gone.
        let Slot::Owned(mut orphan) = Record::open(dir, &digest, 0, |_| Ok(base.into()), true)?
        else {
            panic!("orphan missing")
        };
        assert!(orphan.pending());
        assert!(
            orphan.remove().is_err(),
            "empty List cannot disprove an outstanding Add"
        );
        let before = token(&orphan, &Items::new());
        orphan.consume_review()?;
        assert_ne!(before, token(&orphan, &Items::new()));
        assert!(orphan.remove().is_err());
        Ok(())
    }
    #[test]
    fn live_recovery_gate_distinguishes_unsent_verified_and_ambiguous_dispatch() -> Result<()> {
        use super::super::folder::LiveMutationGate;
        let temp = tempfile::tempdir()?;
        let profile = Arc::new(std::fs::File::open(temp.path())?);
        let record = Record::create(profile, &[2; 32], Lane::Read, "base", &[3; 32])?;
        let dispatch = Dispatch(Arc::new(std::sync::Mutex::new(record)));
        let gate = LiveMutationGate::journaled(dispatch.clone());
        assert!(
            gate.begin().is_err(),
            "a live export cannot dispatch without a durable premark"
        );
        gate.prepare_export()?;
        assert!(dispatch.lock()?.pending());
        assert!(gate.try_cancel_before_dispatch());
        assert!(gate.begin().is_err());
        gate.finish_export(false)?;
        assert!(
            !dispatch.lock()?.pending(),
            "known no-dispatch cancellation"
        );
        let gate = LiveMutationGate::journaled(dispatch.clone());
        gate.prepare_export()?;
        gate.begin()?;
        gate.prepare_export()?; // other members of same batch
        gate.finish_export(true)?;
        assert!(!dispatch.lock()?.pending(), "all acknowledged and verified");
        let gate = LiveMutationGate::journaled(dispatch.clone());
        gate.prepare_export()?;
        gate.begin()?;
        gate.cancel();
        gate.finish_export(false)?;
        assert!(
            dispatch.lock()?.pending(),
            "Close/timeout after dispatch cannot settle a grant"
        );
        assert!(dispatch.lock()?.remove().is_err());
        Ok(())
    }
    #[test]
    fn live_recovery_review_binds_raw_path_id_rights_lane_and_generation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = Arc::new(std::fs::File::open(temp.path())?);
        let mut r = Record::create(dir.clone(), &[2; 32], Lane::Read, "base", &[3; 32])?;
        let sibling = Record::create(dir, &[2; 32], Lane::Write, "other", &[3; 32])?;
        let items = Items::from([(
            "id".into(),
            (b"/private/file\0".to_vec(), vec!["read".into()]),
        )]);
        let old = token(&r, &items);
        assert_ne!(old, token(&sibling, &items));
        assert_ne!(old, token(&r, &Items::new()));
        let mut moved = items.clone();
        moved.get_mut("id").unwrap().0 = b"/elsewhere/file\0".to_vec();
        assert_ne!(old, token(&r, &moved));
        let mut changed = items.clone();
        changed.get_mut("id").unwrap().1.push("write".into());
        assert_ne!(old, token(&r, &changed));
        assert!(!Lane::Read.rights(&changed["id"].1));
        r.consume_review()?;
        assert_ne!(old, token(&r, &items));
        Ok(())
    }
}

//! Durable *definition-activation* fence. A pending marker is an
//! exclusion/uncertainty record, never permission to load/start/retry a unit.
//! The prepared activation must hold complete exclusive positive and negative
//! authority and its exact approved H, then persist this marker before
//! publishing either definition or invoking RefUnit. No automatic
//! recovery/replay or arbitrary clear operation is provided here.
use super::{
    Leaf, LockState, MAX_RECORD, MAX_RECORDS, Root,
    activation::PublishedDefinition,
    definition_files::{DefinitionStage, PublishedFile},
    definition_targets::LocalDefinitionTargets,
    native::{self, Admin, CHANGED, Stamp},
    policy::{self, hex, valid_sha},
};
use crate::service::{activation_plan::ActivationRecord, manager_transport::DefinitionObserved};
use bundle_core::Result;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::File,
    io::Write,
    os::fd::AsRawFd,
};

const OPERATION: &str = "activate_definition";
const SCHEMA: u32 = 1;
const MAX_PENDING: u64 = 4096;
const MAX_INDEX: usize = 2 * MAX_RECORDS + 1;
const PENDING: &str = "service activation pending or incomplete; inspect before any new operation";
const INVALID: &str = "invalid service activation pending marker";
const LOCK: &str = "service activation requires the original held exclusive Store lock";
const UNCERTAIN: &str = "service activation fence outcome uncertain; inspect before retrying";

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn leaf(token: &str) -> Result<CString> {
    if !valid_sha(token) {
        return Err(INVALID.into());
    }
    native::name(&format!("{token}.pending"))
}
fn random_nonce() -> Result<String> {
    // Existing native getrandom(128 bit) helper; the publication stage uses
    // a separate independent random draw, never an input/clock/PID nonce.
    let name = native::random_stage()?;
    let value = name.to_str()?.strip_prefix(".stage-").ok_or(INVALID)?;
    if !valid_nonce(value) {
        return Err(INVALID.into());
    }
    Ok(value.to_owned())
}

/// Canonical bounded metadata only. The manager and boot values are stable
/// digests from the future authenticated Manager/HostProof epoch (not a
/// client unique name, connection FD/PID or caller supplied path). They
/// cannot prove a suspended transaction safe to resume after a restart.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    schema: u32,
    operation: String,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    activation_plan_sha256: String,
    activation_record_sha256: String,
    unit_sha256: String,
    authority_sha256: String,
    manager_epoch_sha256: String,
    boot_sha256: String,
    nonce: String,
}
impl Body {
    fn from_record(
        record: &ActivationRecord,
        manager_epoch: &[u8; 32],
        boot: &[u8; 32],
        nonce: String,
    ) -> Result<Self> {
        let bytes = record.encode()?;
        if record.unit_name() != format!("bundle-service-{}.service", record.token())
            || hex(&Sha256::digest(record.unit_bytes())) != record.unit_sha256()
        {
            return Err(INVALID.into());
        }
        let body = Self {
            schema: SCHEMA,
            operation: OPERATION.to_owned(),
            id: record.id().to_owned(),
            token: record.token().to_owned(),
            sha256: record.digest().to_owned(),
            publisher: record.publisher().to_owned(),
            activation_plan_sha256: record.plan_sha256().to_owned(),
            activation_record_sha256: hex(&Sha256::digest(&bytes)),
            unit_sha256: record.unit_sha256().to_owned(),
            authority_sha256: record.authority_sha256().to_owned(),
            manager_epoch_sha256: hex(manager_epoch),
            boot_sha256: hex(boot),
            nonce,
        };
        body.validate(record.token())?;
        Ok(body)
    }
    fn validate(&self, expected_token: &str) -> Result<()> {
        if self.schema != SCHEMA
            || self.operation != OPERATION
            || self.token != expected_token
            || !valid_sha(expected_token)
            || policy::token(&self.id)? != self.token
            || !valid_nonce(&self.nonce)
            || ![
                &self.sha256,
                &self.publisher,
                &self.activation_plan_sha256,
                &self.activation_record_sha256,
                &self.unit_sha256,
                &self.authority_sha256,
                &self.manager_epoch_sha256,
                &self.boot_sha256,
            ]
            .iter()
            .all(|s| valid_sha(s))
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.validate(&self.token)?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_PENDING {
            return Err(INVALID.into());
        }
        Ok(bytes)
    }
    fn decode(bytes: &[u8], expected_token: &str) -> Result<Self> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_PENDING {
            return Err(INVALID.into());
        }
        // Derived struct alone would accept a positional array. Never expose
        // its Deserialize directly as an accepted record boundary.
        struct Named(Body);
        impl<'de> Deserialize<'de> for Named {
            fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
                Ok(Self(policy::object(de)?))
            }
        }
        let Named(body) = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        body.validate(expected_token)?;
        if body.encode()? != bytes {
            return Err(INVALID.into());
        }
        Ok(body)
    }
}

/// Exact one-way receipt progress for the future single prepared activation.
/// Attempt states are set BEFORE the corresponding namespace syscall;
/// Durable/Cleared require the actual fsync and final custody checks. This
/// is observation metadata, not permission or a recovery token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum FenceProgress {
    Untouched,
    StageAttempted,
    PublicationAttempted,
    Durable,
    ClearAttempted,
    Cleared,
}

/// One original named, held, exact bounded marker (or its inert stage).
/// No Drop unlink; a failed operation leaves any possible stage/marker for
/// administrator inspection. No mutable phase is stored in the record.
struct Pin {
    file: File,
    stamp: Stamp,
    leaf: CString,
    bytes: Vec<u8>,
    body: Body,
}
impl Pin {
    fn read(admin: &Admin, parent: &File, name: CString, token: &str) -> Result<Self> {
        let (file, stamp) =
            native::held_regular(admin, parent, &name, 0, Some(0), Some(0o600), MAX_PENDING)?;
        let bytes = native::read_exact_bytes(&file, stamp)?;
        let body = Body::decode(&bytes, token)?;
        let pin = Self {
            file,
            stamp,
            leaf: name,
            bytes,
            body,
        };
        pin.current(parent)?;
        Ok(pin)
    }
    fn create_stage(
        parent: &File,
        body: Body,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let bytes = body.encode()?;
        let stage = native::random_stage()?;
        if *progress != FenceProgress::Untouched {
            return Err(UNCERTAIN.into());
        }
        check_live()?;
        *progress = FenceProgress::StageAttempted;
        let (file, initial) = native::create_file(parent, &stage).map_err(|_| UNCERTAIN)?; // one O_EXCL, no retry
        // Even a restrictive caller umask may not change the final mode.
        let mode = if initial.mode == 0o600 {
            initial
        } else {
            native::set_mode(&file, initial, 0o600)?
        };
        let mut writer = &file;
        writer.write_all(&bytes)?;
        let stamp = Stamp::fd(&file)?;
        // The initial named file must still be the same inode with only
        // the expected bytes, mtime and ctime changed by this exact write.
        if (Stamp {
            bytes: bytes.len() as u64,
            modified: stamp.modified,
            changed: stamp.changed,
            ..mode
        }) != stamp
        {
            return Err(UNCERTAIN.into());
        }
        let pin = Self {
            file,
            stamp,
            leaf: stage,
            bytes,
            body,
        };
        pin.current(parent)?;
        pin.file.sync_all()?;
        pin.current(parent)?;
        Ok(pin)
    }
    fn current(&self, parent: &File) -> Result<()> {
        native::native(&self.file)?;
        self.stamp.regular(
            0,
            Some(0),
            Some(0o600),
            Stamp::fd(parent)?.id.mount,
            MAX_PENDING,
        )?;
        self.stamp.check_named(parent, &self.leaf, &self.file)?;
        native::no_acl(&self.file, false)?;
        if native::read_exact_bytes(&self.file, self.stamp)? != self.bytes
            || Body::decode(&self.bytes, &self.body.token)? != self.body
        {
            return Err(CHANGED.into());
        }
        self.stamp.check_named(parent, &self.leaf, &self.file)
    }
    fn publish(
        self,
        parent: &File,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        self.current(parent)?;
        let dest = leaf(&self.body.token)?;
        native::ensure_absent(parent, &dest)?;
        // Exactly one durable-name publication attempt; never remove an
        // uncertain original stage or adopt a replacement on any failure.
        if *progress != FenceProgress::StageAttempted {
            return Err(UNCERTAIN.into());
        }
        check_live()?;
        *progress = FenceProgress::PublicationAttempted;
        native::rename_noreplace(parent, &self.leaf, &dest).map_err(|_| UNCERTAIN)?;
        let after = Stamp::fd(&self.file)?;
        if !renamed(self.stamp, after) {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(parent, &self.leaf)?;
        let pin = Self {
            leaf: dest,
            stamp: after,
            ..self
        };
        pin.current(parent)?;
        Ok(pin)
    }
}
fn renamed(before: Stamp, after: Stamp) -> bool {
    (Stamp {
        changed: after.changed,
        ..before
    }) == after
}
fn unlinked(before: Stamp, after: Stamp) -> bool {
    (Stamp {
        links: 0,
        changed: after.changed,
        ..before
    }) == after
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry<'a> {
    Record(&'a str),
    Pending(&'a str),
    Stage,
}
fn entry(name: &str) -> Result<Entry<'_>> {
    if let Some(t) = name.strip_suffix(".json").filter(|t| valid_sha(t)) {
        return Ok(Entry::Record(t));
    }
    if let Some(t) = name.strip_suffix(".pending").filter(|t| valid_sha(t)) {
        return Ok(Entry::Pending(t));
    }
    if name.strip_prefix(".stage-").is_some_and(valid_nonce) {
        return Ok(Entry::Stage);
    }
    Err(PENDING.into())
}
fn capacity(tokens: &BTreeSet<String>, target: &str) -> Result<()> {
    if tokens.len() > MAX_RECORDS || (!tokens.contains(target) && tokens.len() >= MAX_RECORDS) {
        return Err("service activation record/fence capacity reached".into());
    }
    Ok(())
}
/// The exceptional name is never caller supplied: it must be the exact
/// original held stage or marker Pin and current at each index check.
#[derive(Clone, Copy)]
pub(super) enum DefinitionRecordSlot<'a> {
    Absent,
    Staged(&'a DefinitionStage),
    Published(&'a PublishedFile),
}
#[derive(Clone, Copy)]
enum Exception<'a> {
    None,
    Stage(&'a Pin),
    Marker(&'a Pin, DefinitionRecordSlot<'a>),
    ClearedRecord(&'a PublishedFile),
}
fn registered(admin: &Admin, root: &Root, token: &str) -> Result<()> {
    // The installed authority separately checks the canonical S2 inventory.
    // For an unrelated pending fence require a current registered token's
    // protected actual record metadata only; do not read that record, unit,
    // object, or account/data/config contents.
    let name = native::name(&format!("{token}.json"))?;
    let (file, stamp) = native::held_regular(
        admin,
        &root.records.file,
        &name,
        0,
        Some(0),
        Some(0o600),
        MAX_RECORD,
    )?;
    stamp.check_named(&root.records.file, &name, &file)
}
fn check_index(
    admin: &Admin,
    root: &Root,
    parent: &File,
    target: &str,
    exception: Exception<'_>,
) -> Result<()> {
    if !valid_sha(target) {
        return Err(INVALID.into());
    }
    let record_name = native::name(&format!("{target}.json"))?;
    let (expected_marker, expected_pending_stage, expected_record_stage, expected_record) =
        match exception {
            Exception::None => (None, None, None, None),
            Exception::Stage(pin) => (None, Some(pin), None, None),
            Exception::Marker(pin, DefinitionRecordSlot::Absent) => (Some(pin), None, None, None),
            Exception::Marker(pin, DefinitionRecordSlot::Staged(stage)) => {
                (Some(pin), None, Some(stage), None)
            }
            Exception::Marker(pin, DefinitionRecordSlot::Published(record)) => {
                (Some(pin), None, None, Some(record))
            }
            Exception::ClearedRecord(record) => (None, None, None, Some(record)),
        };
    let names = native::names(parent, MAX_INDEX)?;
    let mut tokens = BTreeSet::new();
    let mut marker_epochs = BTreeMap::new();
    let (mut marker_seen, mut stage_seen, mut record_seen) = (false, false, false);
    let (mut records_count, mut pending_count) = (0usize, 0usize);
    for name in &names {
        match entry(name)? {
            Entry::Record(t) => {
                records_count += 1;
                tokens.insert(t.to_owned());
                if t == target {
                    let record = expected_record.ok_or(PENDING)?;
                    if record_seen || record.leaf() != record_name.as_c_str() {
                        return Err(CHANGED.into());
                    }
                    record.current_record_at(parent, &record_name)?;
                    record_seen = true;
                }
            }
            Entry::Pending(t) => {
                pending_count += 1;
                tokens.insert(t.to_owned());
                if t == target {
                    let pin = expected_marker.ok_or(PENDING)?;
                    if marker_seen || pin.body.token != target || pin.leaf.to_str()? != name {
                        return Err(CHANGED.into());
                    }
                    pin.current(parent)?;
                    marker_seen = true;
                } else {
                    registered(admin, root, t)?;
                    let pin = Pin::read(admin, parent, native::name(name)?, t)?;
                    marker_epochs.insert(pin.leaf.clone(), pin.stamp);
                }
            }
            Entry::Stage => {
                if stage_seen {
                    return Err(PENDING.into());
                }
                if let Some(pin) = expected_pending_stage {
                    if pin.body.token != target || pin.leaf.to_str()? != name {
                        return Err(PENDING.into());
                    }
                    pin.current(parent)?;
                } else if let Some(stage) = expected_record_stage {
                    if stage.leaf().to_str()? != name {
                        return Err(PENDING.into());
                    }
                    stage.current_record_stage_at(parent, &record_name)?;
                } else {
                    return Err(PENDING.into());
                }
                stage_seen = true;
            }
        }
    }
    capacity(&tokens, target)?;
    if records_count > MAX_RECORDS
        || pending_count > MAX_RECORDS
        || marker_seen != expected_marker.is_some()
        || stage_seen != (expected_pending_stage.is_some() || expected_record_stage.is_some())
        || record_seen != expected_record.is_some()
    {
        return Err(CHANGED.into());
    }
    for (name, stamp) in marker_epochs {
        if Stamp::at(parent, &name)? != Some(stamp) {
            return Err(CHANGED.into());
        }
    }
    if native::names(parent, MAX_INDEX)? != names {
        return Err(CHANGED.into());
    }
    if let Some(pin) = expected_marker {
        pin.current(parent)?;
    } else {
        native::ensure_absent(parent, &leaf(target)?)?;
    }
    if let Some(pin) = expected_pending_stage {
        pin.current(parent)?;
    }
    if let Some(stage) = expected_record_stage {
        stage.current_record_stage_at(parent, &record_name)?;
    }
    if let Some(record) = expected_record {
        record.current_record_at(parent, &record_name)?;
    } else {
        native::ensure_absent(parent, &record_name)?;
    }
    Ok(())
}

pub(super) fn check_new_target(
    admin: &Admin,
    root: &Root,
    parent: &File,
    target: &str,
) -> Result<()> {
    check_index(admin, root, parent, target, Exception::None)
}

/// An exclusive original inert stage, only constructed by begin below.
/// Before the only NOREPLACE publication all other local absence proofs and
/// actual freshly authorized manager/guard/store facts must be rechecked.
pub(super) struct PendingStage(Pin);
impl PendingStage {
    pub(super) fn check_index(
        &self,
        admin: &Admin,
        root: &Root,
        parent: &File,
        target: &str,
    ) -> Result<()> {
        check_index(admin, root, parent, target, Exception::Stage(&self.0))
    }
}
/// Exact local preflight phase for the future concrete prepared callback.
/// A staged phase carries the original held stage, not an allowed filename
/// or boolean. The callback may re-check actual UnitPath parent identity
/// through LocalDefinitionTargets's corresponding typed accessor.
pub(super) enum FencePreflight<'a> {
    Absent,
    Staged(&'a PendingStage),
    // Actual absolute original budget gate only, after native custody
    // and immediately before this one namespace attempt.
    CreateNow,
    PublishNow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WaitPhase {
    Held,
    Released,
    Reacquired,
    Cleared,
    Unknown,
}

/// Owns the original marker FD, exact immutable bytes/nonces and duplicate
/// of the original *activation directory* FD, NOT the Store lock FD. The
/// same borrowed original Admin and Root survive the one unlock/reacquire
/// cycle; no fresh path/lock or restart can reconstruct this ownership.
pub(in crate::service) struct PendingFence<'a> {
    admin: &'a Admin,
    root: &'a Root,
    parent: Leaf,
    pin: Pin,
    phase: Cell<WaitPhase>,
}
impl<'a> PendingFence<'a> {
    /// Store-internal only; the actual prepared activation composes the
    /// complete positive/negative proof and exact approval.
    /// The epoch arguments record facts; they are not authority substitutes.
    /// The prepared transaction already held the complete initial proof.
    /// The callback checks exact short custody before inert creation and
    /// full actual positive/manager/guard/epoch/H before visible publication
    /// after stage sync. It also checks the original live deadline immediately
    /// before each actual attempt, after this method's exact typed native
    /// stage/absence checks.
    pub(super) fn begin(
        targets: &LocalDefinitionTargets<'a>,
        record: &ActivationRecord,
        manager_epoch: &[u8; 32],
        boot: &[u8; 32],
        progress: &mut FenceProgress,
        mut before_publish: impl FnMut(FencePreflight<'_>) -> Result<()>,
    ) -> Result<Self> {
        if *progress != FenceProgress::Untouched {
            return Err(UNCERTAIN.into());
        }
        let (admin, root, original) = targets.pending_parts();
        root.require_exclusive(admin)?;
        targets.current_absent()?;
        // Initial prepare already completed the full proof. Short exact
        // custody before inert creation, then full actual grouped proof
        // after sync and before sole marker publication.
        before_publish(FencePreflight::Absent)?;
        root.require_exclusive(admin)?;
        targets.current_absent()?;
        if record.token() != targets.token() {
            return Err(CHANGED.into());
        }
        let body = Body::from_record(record, manager_epoch, boot, random_nonce()?)?;
        let parent = Leaf {
            file: original.file.try_clone()?,
            stamp: original.stamp,
            leaf: original.leaf.clone(),
            data_metadata_only: false,
        };
        parent.current(root.var.end())?;
        let stage = PendingStage(Pin::create_stage(&parent.file, body, progress, || {
            before_publish(FencePreflight::CreateNow)
        })?);
        // Stage-aware original local negative rechecks, not a generic bypass
        // of any unknown stage or an own marker left by an earlier command.
        targets.current_absent_with_stage(&stage)?;
        before_publish(FencePreflight::Staged(&stage))?;
        root.require_exclusive(admin)?;
        targets.current_absent_with_stage(&stage)?;
        parent.current(root.var.end())?;
        let pin = stage.0.publish(&parent.file, progress, || {
            before_publish(FencePreflight::PublishNow)
        })?;
        let fence = Self {
            admin,
            root,
            parent,
            pin,
            phase: Cell::new(WaitPhase::Held),
        };
        fence.current()?;
        fence.parent.file.sync_all().map_err(|_| UNCERTAIN)?;
        root.sync_ancestors(admin).map_err(|_| UNCERTAIN)?;
        fence.current()?;
        targets.current_absent_with_fence(&fence)?;
        *progress = FenceProgress::Durable;
        // Caller may now create record/unit stages; every later error leaves
        // this exact durable marker and no new operation may adopt it.
        Ok(fence)
    }
    // Same held root/activation-parent/original marker facts, regardless
    // of whether the one original OFD is held or deliberately released.
    // Mutation callers must additionally require exclusive phase below.
    fn custody(&self) -> Result<()> {
        self.root.current(self.admin)?;
        self.parent.current(self.root.var.end())?;
        self.pin.current(&self.parent.file)?;
        self.root.current(self.admin)?;
        self.parent.current(self.root.var.end())?;
        self.pin.current(&self.parent.file)
    }
    pub(in crate::service) fn current(&self) -> Result<()> {
        if !matches!(self.phase.get(), WaitPhase::Held | WaitPhase::Reacquired) {
            return Err(LOCK.into());
        }
        self.root.require_exclusive(self.admin)?;
        self.custody()
    }
    /// Read-only exact original marker observation during the authenticated
    /// manager call/wait, while the SAME original flock FD is deliberately
    /// released. Unknown/cleared/poisoned phases are never accepted.
    pub(in crate::service) fn current_observed(&self) -> Result<()> {
        match (self.phase.get(), self.root.lock.get()) {
            (WaitPhase::Held | WaitPhase::Reacquired, LockState::Exclusive) => self.current(),
            (WaitPhase::Released, LockState::Released) => self.custody(),
            _ => Err(LOCK.into()),
        }
    }
    /// Compare the complete exact original marker with regenerated record
    /// metadata and freshly authenticated epoch/boot facts. The original
    /// nonce is retained, never newly generated on a recheck. Observation
    /// while Released is read-only; mutation must separately call current.
    pub(in crate::service) fn current_for_record(
        &self,
        record: &ActivationRecord,
        manager_epoch: &[u8; 32],
        boot: &[u8; 32],
    ) -> Result<()> {
        if Body::from_record(record, manager_epoch, boot, self.pin.body.nonce.clone())?
            != self.pin.body
        {
            return Err(CHANGED.into());
        }
        self.current_observed()
    }
    /// Current exact canonical held bytes (including the original nonce).
    /// The manager's transient correlation tag binds this value; it is not
    /// a substitute for the held marker or the definition proof.
    pub(super) fn canonical_sha256(&self) -> Result<[u8; 32]> {
        self.current_observed()?;
        Ok(Sha256::digest(&self.pin.bytes).into())
    }
    pub(super) fn check_index(
        &self,
        admin: &Admin,
        root: &Root,
        parent: &File,
        target: &str,
    ) -> Result<()> {
        if !std::ptr::eq(admin, self.admin)
            || !std::ptr::eq(root, self.root)
            || self.pin.body.token != target
            || !self.parent.stamp.dir_authority(Stamp::fd(parent)?)
        {
            return Err(CHANGED.into());
        }
        self.current()?;
        check_index(
            admin,
            root,
            parent,
            target,
            Exception::Marker(&self.pin, DefinitionRecordSlot::Absent),
        )
    }
    /// Exact own marker and own record stage/published successor only. In
    /// Released phase this remains observational; it grants no mutation.
    pub(super) fn check_definition_index(
        &self,
        admin: &Admin,
        root: &Root,
        parent: &File,
        target: &str,
        record: DefinitionRecordSlot<'_>,
    ) -> Result<()> {
        if !std::ptr::eq(admin, self.admin)
            || !std::ptr::eq(root, self.root)
            || self.pin.body.token != target
            || !self.parent.stamp.dir_authority(Stamp::fd(parent)?)
        {
            return Err(CHANGED.into());
        }
        self.current_observed()?;
        check_index(
            admin,
            root,
            parent,
            target,
            Exception::Marker(&self.pin, record),
        )?;
        self.current_observed()
    }
    pub(super) fn check_cleared_index(
        &self,
        admin: &Admin,
        root: &Root,
        parent: &File,
        target: &str,
        record: &PublishedFile,
    ) -> Result<()> {
        if !std::ptr::eq(admin, self.admin)
            || !std::ptr::eq(root, self.root)
            || self.pin.body.token != target
            || !self.parent.stamp.dir_authority(Stamp::fd(parent)?)
            || self.phase.get() != WaitPhase::Cleared
        {
            return Err(CHANGED.into());
        }
        self.root.require_exclusive(self.admin)?;
        self.parent.current(self.root.var.end())?;
        let after = Stamp::fd(&self.pin.file)?;
        if !unlinked(self.pin.stamp, after)
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(parent, &self.pin.leaf)?;
        check_index(
            admin,
            root,
            parent,
            target,
            Exception::ClearedRecord(record),
        )?;
        self.parent.current(self.root.var.end())?;
        native::ensure_absent(parent, &self.pin.leaf)?;
        if Stamp::fd(&self.pin.file)? != after
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        Ok(())
    }
    pub(in crate::service) fn token(&self) -> &str {
        &self.pin.body.token
    }
    pub(in crate::service) fn plan_sha256(&self) -> &str {
        &self.pin.body.activation_plan_sha256
    }
    pub(in crate::service) fn record_sha256(&self) -> &str {
        &self.pin.body.activation_record_sha256
    }
    pub(in crate::service) fn unit_sha256(&self) -> &str {
        &self.pin.body.unit_sha256
    }
    pub(in crate::service) fn manager_epoch_sha256(&self) -> &str {
        &self.pin.body.manager_epoch_sha256
    }
    pub(in crate::service) fn boot_sha256(&self) -> &str {
        &self.pin.body.boot_sha256
    }
    /// One release of the SAME original lock FD, after the durable fence
    /// exists. The future caller separately proves the exact pair and owns
    /// the sole authenticated operation before any external wait/call.
    pub(in crate::service) fn release_for_wait(
        &self,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.phase.get() != WaitPhase::Held {
            return Err(LOCK.into());
        }
        self.current()?;
        check_live()?;
        self.phase.set(WaitPhase::Unknown);
        self.root.lock.set(LockState::Poisoned);
        self.root.var.end().unlock().map_err(|_| UNCERTAIN)?;
        self.root.lock.set(LockState::Released);
        self.phase.set(WaitPhase::Released);
        Ok(())
    }
    /// One nonblocking reacquisition on the original open file description,
    /// no lock upgrade, new open, duplicate OFD or retry. If busy or any
    /// custody check fails, marker remains and no automatic clear occurs.
    pub(in crate::service) fn reacquire_once(
        &self,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.phase.get() != WaitPhase::Released || self.root.lock.get() != LockState::Released {
            return Err(LOCK.into());
        }
        check_live()?;
        self.phase.set(WaitPhase::Unknown);
        self.root.lock.set(LockState::Poisoned);
        self.root.var.end().try_lock().map_err(|_| UNCERTAIN)?;
        self.root.lock.set(LockState::Exclusive);
        if let Err(error) = self
            .root
            .require_exclusive(self.admin)
            .and_then(|()| self.custody())
        {
            // The OS lock itself was obtained, but positive custody was
            // not. Keep that OFD pinned until drop and poison the logical
            // lock state so no other cooperating mutation can rely on it.
            self.root.lock.set(LockState::Poisoned);
            return Err(error);
        }
        self.phase.set(WaitPhase::Reacquired);
        Ok(())
    }
    /// Intentionally PRIVATE and uncalled until the reviewed final composite
    /// supplies a concrete sealed definitive correlated RefUnit completion,
    /// exact actual local record/unit, same manager+boot epoch and loaded
    /// disabled/inactive/idle/no-PID proof. No arbitrary public clear API.
    /// Never call just because an old marker exists or a service is inactive.
    pub(super) fn clear_completed(
        &self,
        definition: &PublishedDefinition<'_, '_>,
        observed: &DefinitionObserved,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        definition.confirm_clear(self, observed)?;
        self.clear_original(progress, check_live)
    }
    fn clear_original(
        &self,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.phase.get() != WaitPhase::Reacquired || *progress != FenceProgress::Durable {
            return Err(LOCK.into());
        }
        self.current()?;
        // Root is the trusted administrator; unlinkat is non-CAS at the
        // kernel boundary, so check original exact named+held identity just
        // before the one namespace change under the original flock. No
        // fallback pathname, retry, cleanup or replacement adoption.
        self.pin.current(&self.parent.file)?;
        check_live()?;
        self.phase.set(WaitPhase::Unknown);
        *progress = FenceProgress::ClearAttempted;
        if unsafe { libc::unlinkat(self.parent.file.as_raw_fd(), self.pin.leaf.as_ptr(), 0) } != 0 {
            return Err(UNCERTAIN.into());
        }
        let after = Stamp::fd(&self.pin.file)?;
        if !unlinked(self.pin.stamp, after) {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(&self.parent.file, &self.pin.leaf).map_err(|_| UNCERTAIN)?;
        self.parent.file.sync_all().map_err(|_| UNCERTAIN)?;
        self.root
            .sync_ancestors(self.admin)
            .map_err(|_| UNCERTAIN)?;
        self.root.current(self.admin)?;
        self.parent.current(self.root.var.end())?;
        native::ensure_absent(&self.parent.file, &self.pin.leaf).map_err(|_| UNCERTAIN)?;
        if Stamp::fd(&self.pin.file)? != after {
            return Err(UNCERTAIN.into());
        }
        self.phase.set(WaitPhase::Cleared);
        *progress = FenceProgress::Cleared;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::store::native::Identity;
    fn hash(n: u64) -> String {
        format!("{n:064x}")
    }
    fn fixture() -> Body {
        let id = "org.example.pending".to_owned();
        Body {
            schema: SCHEMA,
            operation: OPERATION.to_owned(),
            token: policy::token(&id).unwrap(),
            id,
            sha256: hash(1),
            publisher: hash(2),
            activation_plan_sha256: hash(3),
            activation_record_sha256: hash(4),
            unit_sha256: hash(5),
            authority_sha256: hash(6),
            manager_epoch_sha256: hash(7),
            boot_sha256: hash(8),
            nonce: "a".repeat(32),
        }
    }
    #[test]
    fn exact_canonical_pending_metadata_roundtrip_and_bounded() {
        let body = fixture();
        let bytes = body.encode().unwrap();
        assert!(bytes.len() as u64 <= MAX_PENDING);
        assert_eq!(Body::decode(&bytes, &body.token).unwrap(), body);
        assert_eq!(
            Body::decode(&bytes, &body.token).unwrap().encode().unwrap(),
            bytes
        );
        let mut noncanonical = bytes.clone();
        noncanonical.push(b'\n');
        assert!(Body::decode(&noncanonical, &body.token).is_err());
        assert!(Body::decode(&vec![b' '; MAX_PENDING as usize + 1], &body.token).is_err());
        assert!(Body::decode(&bytes, &hash(999)).is_err());
    }
    #[test]
    fn strict_shape_does_not_adopt_other_ops_unknown_or_malformed_fences() {
        let body = fixture();
        let bytes = body.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        for bad in [
            text.replacen("\"schema\":1", "\"schema\":1,\"schema\":1", 1),
            text.replacen("\"schema\":1", "\"schema\":2", 1),
            text.replacen(
                "\"operation\":\"activate_definition\"",
                "\"operation\":\"activate_definition_ref\"",
                1,
            ),
            text.replacen("\"schema\":1", "\"schema\":1,\"extra\":null", 1),
            text.replacen(
                &format!("\"nonce\":\"{}\"", body.nonce),
                "\"nonce\":null",
                1,
            ),
            text.replacen(&format!(",\"nonce\":\"{}\"", body.nonce), "", 1),
            text.replacen(
                &format!("\"sha256\":\"{}\"", body.sha256),
                "\"sha256\":\"bad\"",
                1,
            ),
            text.replacen("org.example.pending", "org.example.other", 1),
        ] {
            assert_ne!(bad, text);
            assert!(Body::decode(bad.as_bytes(), &body.token).is_err());
        }
        let positional = serde_json::to_vec(&serde_json::json!([
            1,
            OPERATION,
            body.id,
            body.token,
            body.sha256,
            body.publisher,
            body.activation_plan_sha256,
            body.activation_record_sha256,
            body.unit_sha256,
            body.authority_sha256,
            body.manager_epoch_sha256,
            body.boot_sha256,
            body.nonce
        ]))
        .unwrap();
        assert!(Body::decode(&positional, &body.token).is_err());
    }
    #[test]
    fn marker_hashes_and_nonce_strict() {
        let body = fixture();
        for bad in [
            "A".repeat(64),
            "0".repeat(63),
            "0".repeat(65),
            "/".repeat(64),
        ] {
            let mut b = body.clone();
            b.manager_epoch_sha256 = bad.clone();
            assert!(b.encode().is_err());
            let mut b = body.clone();
            b.boot_sha256 = bad.clone();
            assert!(b.encode().is_err());
            let mut b = body.clone();
            b.authority_sha256 = bad;
            assert!(b.encode().is_err());
        }
        for bad in [
            "A".repeat(32),
            "0".repeat(31),
            "0".repeat(33),
            "/".repeat(32),
        ] {
            let mut b = body.clone();
            b.nonce = bad;
            assert!(b.encode().is_err());
        }
        assert!(valid_nonce(&random_nonce().unwrap()));
    }
    #[test]
    fn fixed_index_grammar_and_capacity() {
        let token = hash(1);
        let name = leaf(&token).unwrap();
        assert_eq!(
            entry(name.to_str().unwrap()).unwrap(),
            Entry::Pending(&token)
        );
        let record = format!("{token}.json");
        assert_eq!(entry(&record).unwrap(), Entry::Record(&token));
        assert_eq!(
            entry(&format!(".stage-{}", "b".repeat(32))).unwrap(),
            Entry::Stage
        );
        for bad in [
            "unknown",
            "../x.pending",
            ".stage-x",
            "x.json",
            "x.pending",
            &format!("{}.pending", "A".repeat(64)),
            &format!("{token}.service"),
            &format!("{token}.pending.old"),
        ] {
            assert!(entry(bad).is_err(), "{bad}");
        }
        let full = (1..=MAX_RECORDS as u64).map(hash).collect::<BTreeSet<_>>();
        assert!(capacity(&full, &hash(1)).is_ok());
        assert!(capacity(&full, &hash(999)).is_err());
        let over = (1..=MAX_RECORDS as u64 + 1)
            .map(hash)
            .collect::<BTreeSet<_>>();
        assert!(capacity(&over, &hash(1)).is_err());
    }
    fn stamp() -> Stamp {
        Stamp {
            id: Identity {
                mount: 10,
                dev: (8, 1),
                ino: 123,
                kind: libc::S_IFREG,
            },
            mode: 0o600,
            uid: 0,
            gid: 0,
            links: 1,
            bytes: 1000,
            modified: (100, 0),
            changed: (200, 0),
        }
    }
    #[test]
    fn namespace_publication_and_clear_only_exact_original_inode_successors() {
        let before = stamp();
        let after = Stamp {
            changed: (201, 0),
            ..before
        };
        assert!(renamed(before, after));
        assert!(unlinked(before, Stamp { links: 0, ..after }));
        let mut different = after;
        different.id.ino += 1;
        assert!(!renamed(before, different));
        let mut different = after;
        different.id.mount += 1;
        assert!(!renamed(before, different));
        let mut different = after;
        different.bytes += 1;
        assert!(!renamed(before, different));
        let mut different = after;
        different.mode = 0o644;
        assert!(!renamed(before, different));
        let mut different = after;
        different.modified = (111, 0);
        assert!(!renamed(before, different));
        assert!(!renamed(before, Stamp { links: 0, ..after }));
        assert!(!unlinked(before, after));
        assert!(!unlinked(before, Stamp { links: 2, ..after }));
        assert!(!unlinked(
            before,
            Stamp {
                links: 0,
                uid: 1,
                ..after
            }
        ));
        assert!(!unlinked(
            before,
            Stamp {
                links: 0,
                bytes: 1001,
                ..after
            }
        ));
    }
}

//! One durable operation fence per service. A pending marker is an
//! exclusion/uncertainty record, never permission to load/start/retry a unit.
//! Definition activation has the original schema1 and exact positive and
//! negative authority. Schema2 identifies concrete Start, Stop, positive
//! running Restart or historical definition removal. All retain the same
//! original Store lock and persist the marker before their operation.
//! No automatic recovery/replay
//! or arbitrary clear operation is provided here.
use super::{
    Leaf, LockState, MAX_RECORD, MAX_RECORDS, Root, StoreLock,
    activation::PublishedDefinition,
    boot::{BootCutRequest, PreparedBoot},
    deactivation::{DeactivationCutRequest, PreparedDeactivation},
    definition_files::{
        BootRecordExchanged, BootRecordStage, CommittedBootRecord, DefinitionStage, HistoricalFile,
        PublishedFile, RemovedActivationRecord,
    },
    definition_targets::LocalDefinitionTargets,
    lifecycle::{FinalLifecycleProof, PreparedRestart, PreparedStart, PreparedStop},
    native::{self, Admin, CHANGED, Stamp},
    owned_definition::OwnedDefinition,
    policy::{self, hex, valid_sha},
};
use crate::service::{
    activation_plan::ActivationRecord,
    manager::{FileState, Freezer, Job, ServiceOutcome, UnitPhase},
    manager_jobs::Operation as ManagerOperation,
    manager_transport::{
        BootCutKind, BootCutObserved, BootOperation, DeactivationCutKind, DeactivationCutObserved,
        DefinitionObserved, LifecycleFinalObserved, Manager, ManagerEpoch, UnitPaths,
    },
};
use bundle_core::Result;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    fs::File,
    io::Write,
    os::fd::AsRawFd,
};

const OPERATION: &str = "activate_definition";
const DEACTIVATION_OPERATION: &str = "deactivate_definition";
const SCHEMA: u32 = 1;
const LIFECYCLE_SCHEMA: u32 = 2;
const BOOT_SCHEMA: u32 = 3;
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

/// Separate boot-only transition metadata. The legacy schema1/2
/// encodings contain no field for this versioned exact successor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootTransition {
    predecessor_boot_generation: u64,
    boot_generation: u64,
    boot_grant_sha256: String,
    successor_record_sha256: String,
}
fn boot_transition_field<'de, D: Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<BootTransition>, D::Error> {
    struct Named(BootTransition);
    impl<'de> Deserialize<'de> for Named {
        fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
            Ok(Self(policy::object(de)?))
        }
    }
    Option::<Named>::deserialize(de).map(|value| value.map(|named| named.0))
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
    // Schema1 byte order is frozen. Schema2 lifecycle/removal uses this
    // required exact operation hash; explicit null/noncanonical/missing
    // schema2 will fail validation/canonical parsing below.
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_sha256: Option<String>,
    activation_record_sha256: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "boot_transition_field"
    )]
    boot_transition: Option<BootTransition>,
    unit_sha256: String,
    // Schema1: the original definition activation authority. Schema2:
    // exact current operation authority (positive start/restart or
    // historical stop), not a rewrite of the old activation authority.
    // The exact raw activation_record_sha256 binds that original authority.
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
            operation_sha256: None,
            activation_record_sha256: hex(&Sha256::digest(&bytes)),
            boot_transition: None,
            unit_sha256: record.unit_sha256().to_owned(),
            authority_sha256: record.authority_sha256().to_owned(),
            manager_epoch_sha256: hex(manager_epoch),
            boot_sha256: hex(boot),
            nonce,
        };
        body.validate(record.token())?;
        Ok(body)
    }
    /// Metadata from the concrete future prepared operation. PRIVATE: no
    /// raw operation hash grants authority. The concrete typed lifecycle
    /// wrapper must compute/recheck the actual operation witness,
    /// manager+boot and native ownership before invoking this builder.
    #[allow(dead_code)]
    fn from_lifecycle(
        owned: &OwnedDefinition<'_>,
        operation: LifecycleOperation,
        operation_sha: &[u8; 32],
        authority: &[u8; 32],
        manager_epoch: &[u8; 32],
        boot: &[u8; 32],
        nonce: String,
    ) -> Result<Self> {
        if operation == LifecycleOperation::Stop && authority != owned.authority_sha256() {
            return Err(CHANGED.into());
        }
        let mut body = Self::from_record(owned.record(), manager_epoch, boot, nonce)?;
        if body.activation_record_sha256 != hex(owned.record_sha256())
            || body.unit_sha256 != hex(owned.unit_sha256())
        {
            return Err(CHANGED.into());
        }
        body.schema = LIFECYCLE_SCHEMA;
        body.operation = operation.name().to_owned();
        body.operation_sha256 = Some(hex(operation_sha));
        body.authority_sha256 = hex(authority);
        body.validate(owned.key().token())?;
        Ok(body)
    }
    /// Exact historical definition reduction, not a lifecycle job. The
    /// same existing schema2 metadata binds the old raw record, R and
    /// actual same manager/boot epoch and original nonce. No new format
    /// fields or synthetic job/boot transition are supplied.
    fn from_deactivation(prepared: &PreparedDeactivation<'_>, nonce: String) -> Result<Self> {
        let owned = prepared.owned();
        let record = owned.record();
        if record.boot_grant().is_some() {
            return Err(CHANGED.into());
        }
        let mut body = Self::from_record(
            record,
            prepared.epoch().sha256(),
            prepared.epoch().boot_sha256(),
            nonce,
        )?;
        if body.activation_record_sha256 != hex(owned.record_sha256())
            || body.unit_sha256 != hex(owned.unit_sha256())
        {
            return Err(CHANGED.into());
        }
        body.schema = LIFECYCLE_SCHEMA;
        body.operation = DEACTIVATION_OPERATION.into();
        body.operation_sha256 = Some(prepared.operation_sha256().into());
        body.authority_sha256 = hex(owned.authority_sha256());
        body.validate(owned.key().token())?;
        Ok(body)
    }
    fn from_boot(prepared: &PreparedBoot<'_>, nonce: String) -> Result<Self> {
        let owned = prepared.owned();
        let old = owned.record();
        let successor = prepared.successor();
        let prior = hex(owned.record_sha256());
        if old.id() != successor.id()
            || old.token() != successor.token()
            || old.plan_sha256() != successor.plan_sha256()
            || old.digest() != successor.digest()
            || old.publisher() != successor.publisher()
            || old.unit_bytes() != successor.unit_bytes()
            || old.unit_sha256() != successor.unit_sha256()
            || prior != hex(&Sha256::digest(old.encode()?))
            || successor.boot_generation() != old.boot_generation().checked_add(1).ok_or(CHANGED)?
        {
            return Err(CHANGED.into());
        }
        let grant = match prepared.operation() {
            BootOperation::Enable if old.boot_grant().is_none() => successor.boot_grant(),
            BootOperation::Disable if successor.boot_grant().is_none() => old.boot_grant(),
            _ => None,
        }
        .ok_or(CHANGED)?;
        if grant.boot_plan_sha256() != prepared.grant_sha256() {
            return Err(CHANGED.into());
        }
        let mut body = Self::from_record(
            old,
            prepared.epoch().sha256(),
            prepared.epoch().boot_sha256(),
            nonce,
        )?;
        body.schema = BOOT_SCHEMA;
        body.operation = prepared.operation().name().into();
        body.operation_sha256 = Some(prepared.operation_sha256().into());
        body.authority_sha256 = hex(prepared.authority_sha256());
        body.boot_transition = Some(BootTransition {
            predecessor_boot_generation: old.boot_generation(),
            boot_generation: successor.boot_generation(),
            boot_grant_sha256: grant.boot_plan_sha256().into(),
            successor_record_sha256: hex(&Sha256::digest(successor.encode()?)),
        });
        body.validate(owned.key().token())?;
        Ok(body)
    }
    fn validate(&self, expected_token: &str) -> Result<()> {
        let supported = match (
            self.schema,
            self.operation.as_str(),
            self.operation_sha256.as_deref(),
            &self.boot_transition,
        ) {
            (SCHEMA, OPERATION, None, None) => true,
            (
                LIFECYCLE_SCHEMA,
                "start" | "stop" | "restart" | DEACTIVATION_OPERATION,
                Some(sha),
                None,
            ) => valid_sha(sha),
            (BOOT_SCHEMA, operation @ ("enable_boot" | "disable_boot"), Some(sha), Some(boot)) => {
                let next = boot.predecessor_boot_generation.checked_add(1);
                let parity = if operation == "enable_boot" {
                    boot.predecessor_boot_generation % 2 == 0
                        && boot.boot_generation % 2 == 1
                        && boot.boot_generation != u64::MAX
                        && sha == boot.boot_grant_sha256
                } else {
                    boot.predecessor_boot_generation % 2 == 1
                        && boot.boot_generation >= 2
                        && boot.boot_generation % 2 == 0
                };
                next == Some(boot.boot_generation)
                    && parity
                    && valid_sha(sha)
                    && valid_sha(&boot.boot_grant_sha256)
                    && valid_sha(&boot.successor_record_sha256)
                    && boot.successor_record_sha256 != self.activation_record_sha256
            }
            _ => false,
        };
        if !supported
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

/// Metadata only; no manager action or authorization constructor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(super) enum LifecycleOperation {
    Start,
    Stop,
    Restart,
}
impl LifecycleOperation {
    fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PendingMetadata {
    pub(super) operation: String,
    pub(super) sha256: String,
    pub(super) publisher: String,
    pub(super) activation_plan_sha256: String,
    pub(super) operation_sha256: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum PendingObservation {
    Absent,
    Present(PendingMetadata),
    Unknown,
}
/// Read only exact target marker metadata, including future schema2, with
/// no recovery/adoption or disclosure of nonce/private raw record bytes.
/// Absent means only this literal marker leaf is absent; it is not proof
/// of an empty activation index, no inert stage, or safe lifecycle action.
#[allow(dead_code)]
pub(super) fn observe_pending(
    admin: &Admin,
    parent: &File,
    target: &str,
) -> Result<PendingObservation> {
    let name = leaf(target)?;
    if Stamp::at(parent, &name)?.is_none() {
        if native::ensure_absent(parent, &name).is_err() {
            return Ok(PendingObservation::Unknown);
        }
        return Ok(PendingObservation::Absent);
    }
    let pin = match Pin::read(admin, parent, name, target) {
        Ok(pin) => pin,
        Err(_) => return Ok(PendingObservation::Unknown),
    };
    if pin.current(parent).is_err() {
        return Ok(PendingObservation::Unknown);
    }
    Ok(PendingObservation::Present(PendingMetadata {
        operation: pin.body.operation.clone(),
        sha256: pin.body.sha256.clone(),
        publisher: pin.body.publisher.clone(),
        activation_plan_sha256: pin.body.activation_plan_sha256.clone(),
        operation_sha256: pin.body.operation_sha256.clone(),
    }))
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
/// Boot replacement slots are exact original held types, never arbitrary
/// accepted stage names. The marker's concrete schema3 wrapper and actual
/// operation permit independently bind original/successor hashes and phase.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) enum BootRecordSlot<'a> {
    Original(&'a HistoricalFile),
    Staged(&'a BootRecordStage<'a>),
    Exchanged(&'a BootRecordExchanged<'a>),
    Retired(&'a CommittedBootRecord<'a>),
}
#[allow(dead_code)]
impl<'a> BootRecordSlot<'a> {
    fn original(self) -> &'a HistoricalFile {
        match self {
            Self::Original(record) => record,
            Self::Staged(stage) => stage.original(),
            Self::Exchanged(record) => record.original(),
            Self::Retired(record) => record.original(),
        }
    }
    fn pending_sha256(self) -> Option<&'a [u8; 32]> {
        match self {
            Self::Original(_) => None,
            Self::Staged(stage) => Some(stage.pending_sha256()),
            Self::Exchanged(record) => Some(record.pending_sha256()),
            Self::Retired(record) => Some(record.pending_sha256()),
        }
    }
}
/// Only the actual original canonical historical record or its exact
/// durable removed successor. The concrete deactivation coordinator also
/// binds the original unit proof, complete marker body, and latest cut.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) enum DeactivationRecordSlot<'a> {
    Original(&'a HistoricalFile),
    Removed(&'a RemovedActivationRecord<'a>),
}
#[allow(dead_code)]
impl<'a> DeactivationRecordSlot<'a> {
    fn original(self) -> &'a HistoricalFile {
        match self {
            Self::Original(record) => record,
            Self::Removed(record) => record.original(),
        }
    }
    fn pending_sha256(self) -> Option<&'a [u8; 32]> {
        match self {
            Self::Original(_) => None,
            Self::Removed(record) => Some(record.pending_sha256()),
        }
    }
}
#[derive(Clone, Copy)]
enum IndexRecord<'a> {
    Published(&'a PublishedFile),
    Historical(&'a HistoricalFile),
    BootExchanged(&'a BootRecordExchanged<'a>),
    BootCommitted(&'a CommittedBootRecord<'a>),
}
impl IndexRecord<'_> {
    fn leaf(&self) -> &std::ffi::CStr {
        match self {
            Self::Published(f) => f.leaf(),
            Self::Historical(f) => f.leaf(),
            Self::BootExchanged(f) => f.leaf(),
            Self::BootCommitted(f) => f.leaf(),
        }
    }
    fn current_record_at(&self, parent: &File, leaf: &std::ffi::CStr) -> Result<()> {
        match self {
            Self::Published(f) => f.current_record_at(parent, leaf),
            Self::Historical(f) => f.current_record_at(parent, leaf),
            Self::BootExchanged(f) => f.current_record_at(parent, leaf),
            Self::BootCommitted(f) => f.current_record_at(parent, leaf),
        }
    }
}
#[derive(Clone, Copy)]
enum IndexStage<'a> {
    Definition(&'a DefinitionStage),
    BootNew(&'a BootRecordStage<'a>),
    BootDisplaced(&'a BootRecordExchanged<'a>),
}
impl IndexStage<'_> {
    fn leaf(&self) -> &std::ffi::CStr {
        match self {
            Self::Definition(stage) => stage.leaf(),
            Self::BootNew(stage) => stage.leaf(),
            Self::BootDisplaced(record) => record.displaced_leaf(),
        }
    }
    fn current_record_stage_at(&self, parent: &File, leaf: &std::ffi::CStr) -> Result<()> {
        match self {
            Self::Definition(stage) => stage.current_record_stage_at(parent, leaf),
            Self::BootNew(stage) => stage.current_record_stage_at(parent, leaf),
            Self::BootDisplaced(record) => record.current_displaced_at(parent, leaf),
        }
    }
}
#[derive(Clone, Copy)]
enum Exception<'a> {
    None,
    Stage(&'a Pin),
    Marker(&'a Pin, DefinitionRecordSlot<'a>),
    ClearedRecord(&'a PublishedFile),
    Historical(&'a HistoricalFile),
    HistoricalStage(&'a HistoricalFile, &'a Pin),
    HistoricalMarker(&'a HistoricalFile, &'a Pin),
    BootMarker(&'a Pin, BootRecordSlot<'a>),
    BootCleared(&'a CommittedBootRecord<'a>),
    DeactivationMarker(&'a Pin, DeactivationRecordSlot<'a>),
    DeactivationCleared(&'a RemovedActivationRecord<'a>),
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
/// Only the positive definition lane verifies unrelated installed-token
/// registration metadata (its full installed inventory is already held).
/// Historical reduction never relies on current records/objects/policy;
/// unrelated markers are strictly canonical bounded admin metadata only.
#[derive(Clone, Copy)]
enum Registry<'a> {
    Positive(&'a Root),
    Historical(&'a StoreLock),
}
fn check_index(
    admin: &Admin,
    registry: Registry<'_>,
    parent: &File,
    target: &str,
    exception: Exception<'_>,
) -> Result<()> {
    if !valid_sha(target) {
        return Err(INVALID.into());
    }
    if let Registry::Historical(store) = registry {
        store.current(admin)?;
    }
    let record_name = native::name(&format!("{target}.json"))?;
    let (expected_marker, expected_pending_stage, expected_record_stage, expected_record) =
        match exception {
            Exception::None => (None, None, None, None),
            Exception::Stage(pin) => (None, Some(pin), None, None),
            Exception::Marker(pin, DefinitionRecordSlot::Absent) => (Some(pin), None, None, None),
            Exception::Marker(pin, DefinitionRecordSlot::Staged(stage)) => {
                (Some(pin), None, Some(IndexStage::Definition(stage)), None)
            }
            Exception::Marker(pin, DefinitionRecordSlot::Published(record)) => {
                (Some(pin), None, None, Some(IndexRecord::Published(record)))
            }
            Exception::ClearedRecord(record) => {
                (None, None, None, Some(IndexRecord::Published(record)))
            }
            Exception::Historical(record) => {
                (None, None, None, Some(IndexRecord::Historical(record)))
            }
            Exception::HistoricalStage(record, pin) => {
                (None, Some(pin), None, Some(IndexRecord::Historical(record)))
            }
            Exception::HistoricalMarker(record, pin) => {
                (Some(pin), None, None, Some(IndexRecord::Historical(record)))
            }
            Exception::BootMarker(pin, slot) => {
                let pending: [u8; 32] = Sha256::digest(&pin.bytes).into();
                if slot.pending_sha256().is_some_and(|sha| sha != &pending) {
                    return Err(CHANGED.into());
                }
                match slot {
                    BootRecordSlot::Original(record) => {
                        (Some(pin), None, None, Some(IndexRecord::Historical(record)))
                    }
                    BootRecordSlot::Staged(stage) => (
                        Some(pin),
                        None,
                        Some(IndexStage::BootNew(stage)),
                        Some(IndexRecord::Historical(stage.original())),
                    ),
                    BootRecordSlot::Exchanged(record) => (
                        Some(pin),
                        None,
                        Some(IndexStage::BootDisplaced(record)),
                        Some(IndexRecord::BootExchanged(record)),
                    ),
                    BootRecordSlot::Retired(record) => (
                        Some(pin),
                        None,
                        None,
                        Some(IndexRecord::BootCommitted(record)),
                    ),
                }
            }
            Exception::BootCleared(record) => {
                (None, None, None, Some(IndexRecord::BootCommitted(record)))
            }
            Exception::DeactivationMarker(pin, slot) => {
                let pending: [u8; 32] = Sha256::digest(&pin.bytes).into();
                if slot.pending_sha256().is_some_and(|sha| sha != &pending) {
                    return Err(CHANGED.into());
                }
                match slot {
                    DeactivationRecordSlot::Original(record) => {
                        (Some(pin), None, None, Some(IndexRecord::Historical(record)))
                    }
                    DeactivationRecordSlot::Removed(_) => (Some(pin), None, None, None),
                }
            }
            Exception::DeactivationCleared(_) => (None, None, None, None),
        };
    // A removed-record slot is not the C3 new-target absence surrogate:
    // retain and verify the exact original unlinked inode as well as
    // literal canonical-record absence, before and after the index scan.
    let removed_record = match exception {
        Exception::DeactivationMarker(_, DeactivationRecordSlot::Removed(record))
        | Exception::DeactivationCleared(record) => Some(record),
        _ => None,
    };
    if let Some(record) = removed_record {
        record.current_record_absent_at(parent, &record_name)?;
    }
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
                    if let Registry::Positive(root) = registry {
                        registered(admin, root, t)?;
                    }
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
    if let Some(record) = removed_record {
        record.current_record_absent_at(parent, &record_name)?;
    }
    Ok(())
}

pub(super) fn check_new_target(
    admin: &Admin,
    root: &Root,
    parent: &File,
    target: &str,
) -> Result<()> {
    check_index(
        admin,
        Registry::Positive(root),
        parent,
        target,
        Exception::None,
    )
}

/// Exact actual historical record already present, no target pending
/// marker or arbitrary stage may be adopted. No current install record
/// or policy directory is opened in this reduction lane.
#[allow(dead_code)]
pub(super) fn check_historical_unfenced(
    admin: &Admin,
    store: &StoreLock,
    parent: &File,
    target: &str,
    record: &HistoricalFile,
) -> Result<()> {
    check_index(
        admin,
        Registry::Historical(store),
        parent,
        target,
        Exception::Historical(record),
    )
}

/// Revision planning cannot proceed alongside ANY unresolved activation
/// operation, unlike the legacy unrelated-marker observation. Retain
/// protected metadata only for all OTHER canonical activation names;
/// never open or read unrelated activation record contents. This is
/// passive evidence, not an activation allocation or write exception.
#[derive(PartialEq, Eq)]
pub(super) struct RevisionQuietIndex {
    records: BTreeMap<String, Stamp>,
}
impl RevisionQuietIndex {
    pub(super) fn tokens(&self) -> impl Iterator<Item = &str> {
        self.records.keys().map(String::as_str)
    }
}

fn revision_record_token<'a>(name: &'a str, target: &str) -> Result<&'a str> {
    match entry(name)? {
        Entry::Record(token) if token != target => Ok(token),
        // Includes the target activation, every pending marker (including
        // unrelated), every inert stage, and malformed names via entry.
        _ => Err(PENDING.into()),
    }
}

fn revision_record_metadata(stamp: Stamp, parent_mount: u64) -> Result<Stamp> {
    let stamp = stamp.regular(0, Some(0), Some(0o600), parent_mount, MAX_RECORD)?;
    if stamp.bytes == 0 {
        return Err(PENDING.into());
    }
    Ok(stamp)
}

fn revision_index_parent(admin: &Admin, store: &StoreLock, activations: &Leaf) -> Result<Stamp> {
    // Same actual original shared Store and typed pre-provisioned
    // activations directory. No positive Root or second lock acquisition.
    if store.lock.get() != LockState::Shared
        || activations.leaf.as_c_str() != c"activations"
        || activations.data_metadata_only
    {
        return Err(CHANGED.into());
    }
    store.current(admin)?;
    activations.current(store.var.end())?;
    let stamp = Stamp::fd(&activations.file)?.dir(
        0,
        Some(0),
        Some(0o700),
        Some(Stamp::fd(store.var.end())?.id.mount),
    )?;
    if !activations.stamp.dir_authority(stamp) {
        return Err(CHANGED.into());
    }
    store.current(admin)?;
    Ok(stamp)
}

pub(super) fn check_revision_unfenced(
    admin: &Admin,
    store: &StoreLock,
    activations: &Leaf,
    target: &str,
) -> Result<RevisionQuietIndex> {
    if !valid_sha(target) {
        return Err(INVALID.into());
    }
    let parent = &activations.file;
    let record_name = native::name(&format!("{target}.json"))?;
    let pending_name = leaf(target)?;
    let before = revision_index_parent(admin, store, activations)?;
    native::ensure_absent(parent, &record_name)?;
    native::ensure_absent(parent, &pending_name)?;
    let names = native::names(parent, MAX_INDEX)?;
    // No new activation slot is requested. Exactly MAX_RECORDS OTHER
    // records is valid; a hypothetical allocation-capacity test is not.
    if names.len() > MAX_RECORDS {
        return Err("service activation index exceeds revision planning bound".into());
    }
    let mut records = BTreeMap::new();
    for name in &names {
        let token = revision_record_token(name, target)?;
        let record = native::name(name)?;
        let stamp =
            revision_record_metadata(Stamp::at(parent, &record)?.ok_or(CHANGED)?, before.id.mount)?;
        if records.insert(token.to_owned(), stamp).is_some() {
            return Err(CHANGED.into());
        }
    }
    if native::names(parent, MAX_INDEX)? != names {
        return Err(CHANGED.into());
    }
    for (token, stamp) in &records {
        let record = native::name(&format!("{token}.json"))?;
        if Stamp::at(parent, &record)? != Some(*stamp) {
            return Err(CHANGED.into());
        }
    }
    native::ensure_absent(parent, &record_name)?;
    native::ensure_absent(parent, &pending_name)?;
    if revision_index_parent(admin, store, activations)? != before {
        return Err(CHANGED.into());
    }
    Ok(RevisionQuietIndex { records })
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
        check_index(
            admin,
            Registry::Positive(root),
            parent,
            target,
            Exception::Stage(&self.0),
        )
    }
    pub(super) fn boot_stage_leaf(&self) -> &CStr {
        &self.0.leaf
    }
    pub(super) fn deactivation_stage_leaf(&self) -> &CStr {
        &self.0.leaf
    }
    pub(super) fn current_deactivation_stage(
        &self,
        prepared: &PreparedDeactivation<'_>,
        pending_sha256: &[u8; 32],
    ) -> Result<()> {
        let owned = prepared.owned();
        let (admin, store, parent, record) = owned.pending_parts();
        store.require_exclusive(admin)?;
        if self.0.body != Body::from_deactivation(prepared, self.0.body.nonce.clone())?
            || &<[u8; 32]>::from(Sha256::digest(&self.0.bytes)) != pending_sha256
        {
            return Err(CHANGED.into());
        }
        prepared.current_original_custody(prepared.paths())?;
        check_index(
            admin,
            Registry::Historical(store),
            &parent.file,
            owned.key().token(),
            Exception::HistoricalStage(record, &self.0),
        )?;
        prepared.current_original_custody(prepared.paths())
    }
    pub(super) fn current_boot_stage(
        &self,
        prepared: &PreparedBoot<'_>,
        pending_sha256: &[u8; 32],
    ) -> Result<()> {
        let owned = prepared.owned();
        let root = boot_root(prepared)?;
        let (admin, _, parent, record) = owned.pending_parts();
        root.require_exclusive(admin)?;
        if self.0.body != Body::from_boot(prepared, self.0.body.nonce.clone())?
            || &<[u8; 32]>::from(Sha256::digest(&self.0.bytes)) != pending_sha256
        {
            return Err(CHANGED.into());
        }
        owned.current_boot_unit(prepared.paths())?;
        check_index(
            admin,
            root.registry(),
            &parent.file,
            owned.key().token(),
            Exception::HistoricalStage(record, &self.0),
        )?;
        owned.current_boot_unit(prepared.paths())
    }
    pub(super) fn current_start(
        &self,
        prepared: &PreparedStart<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.current_lifecycle(LifecycleFacts::start(prepared), paths)
    }
    pub(super) fn current_stop(
        &self,
        prepared: &PreparedStop<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.current_lifecycle(LifecycleFacts::stop(prepared), paths)
    }
    pub(super) fn current_restart(
        &self,
        prepared: &PreparedRestart<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.current_lifecycle(LifecycleFacts::restart(prepared), paths)
    }
    fn current_lifecycle(&self, facts: LifecycleFacts<'_, '_>, paths: &UnitPaths) -> Result<()> {
        self.current_lifecycle_slots(facts, paths)?;
        facts.owned.current(paths)?;
        self.current_lifecycle_slots(facts, paths)
    }
    // Short exact custody surrounding the single full actual stage-aware
    // callback, not a second complete UnitPath inventory or raw allow-name.
    fn current_lifecycle_slots(
        &self,
        facts: LifecycleFacts<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        let (admin, store, parent, record) = facts.owned.pending_parts();
        facts.root.require_exclusive(admin)?;
        if facts.body(self.0.body.nonce.clone())? != self.0.body {
            return Err(CHANGED.into());
        }
        parent.current(store.var.end())?;
        facts.current_pair(paths)?;
        check_index(
            admin,
            facts.root.registry(),
            &parent.file,
            facts.owned.key().token(),
            Exception::HistoricalStage(record, &self.0),
        )?;
        facts.current_pair(paths)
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

/// Store-internal typed lifecycle preflight. The concrete caller sees
/// only its exact original synced stage, never an ignored raw name. The
/// first callback checks short custody, the staged callback full actual
/// operation authority, and the adjacent phases enforce the same deadline.
pub(super) enum LifecyclePreflight<'a> {
    Unfenced,
    Staged(&'a PendingStage),
    // Original lifecycle session deadline, after all local checks and
    // immediately before the one namespace attempt, as in C3.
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

/// Both lanes retain the SAME StoreLock OFD. Full C3/start additionally
/// keep existing positive Root checks; historical stop never opens that
/// Root. The enum carries actual borrowed authority, not a boolean permit.
#[derive(Clone, Copy)]
enum FenceRoot<'a> {
    Full(&'a Root),
    Historical(&'a StoreLock),
}
impl<'a> FenceRoot<'a> {
    fn store(self) -> &'a StoreLock {
        match self {
            Self::Full(root) => root.store_lock(),
            Self::Historical(store) => store,
        }
    }
    fn current(self, admin: &Admin) -> Result<()> {
        match self {
            Self::Full(root) => root.current(admin),
            Self::Historical(store) => store.current(admin),
        }
    }
    fn require_exclusive(self, admin: &Admin) -> Result<()> {
        match self {
            Self::Full(root) => root.require_exclusive(admin),
            Self::Historical(store) => store.require_exclusive(admin),
        }
    }
    fn sync_ancestors(self, admin: &Admin) -> Result<()> {
        match self {
            Self::Full(root) => root.sync_ancestors(admin),
            Self::Historical(store) => store.sync_ancestors(admin),
        }
    }
    fn registry(self) -> Registry<'a> {
        match self {
            Self::Full(root) => Registry::Positive(root),
            Self::Historical(store) => Registry::Historical(store),
        }
    }
    fn is_full(self, root: &Root) -> bool {
        matches!(self,Self::Full(actual) if std::ptr::eq(actual,root))
    }
    fn same(self, other: FenceRoot<'_>) -> bool {
        match (self, other) {
            (Self::Full(a), FenceRoot::Full(b)) => std::ptr::eq(a, b),
            (Self::Historical(a), FenceRoot::Historical(b)) => std::ptr::eq(a, b),
            _ => false,
        }
    }
}

fn boot_root<'a>(prepared: &PreparedBoot<'a>) -> Result<FenceRoot<'a>> {
    let (_, store, _, _) = prepared.owned().pending_parts();
    let root = match (prepared.operation(), prepared.full_root()) {
        (BootOperation::Enable, Some(root)) => FenceRoot::Full(root),
        (BootOperation::Disable, None) => FenceRoot::Historical(store),
        _ => return Err(CHANGED.into()),
    };
    if !std::ptr::eq(root.store(), store) {
        return Err(CHANGED.into());
    }
    Ok(root)
}

/// Same actual original owned canonical pair/index and exclusive Store
/// before this concrete boot operation's own pending stage exists.
pub(super) fn check_boot_unfenced(prepared: &PreparedBoot<'_>) -> Result<()> {
    let owned = prepared.owned();
    let root = boot_root(prepared)?;
    let (admin, _, parent, record) = owned.pending_parts();
    root.require_exclusive(admin)?;
    owned.current_pair_for_fence(prepared.paths())?;
    check_index(
        admin,
        root.registry(),
        &parent.file,
        owned.key().token(),
        Exception::Historical(record),
    )?;
    owned.current_pair_for_fence(prepared.paths())
}

/// Private projection of the only concrete operation preparations.
/// No external constructor from a raw operation, hash, paths or Root.
/// Positive Start/Restart lend their same full Root; Stop lends the same
/// original minimal historical StoreLock, without current admission prerequisites.
#[derive(Clone, Copy)]
struct LifecycleFacts<'p, 'a> {
    owned: &'p OwnedDefinition<'a>,
    root: FenceRoot<'a>,
    paths: &'p UnitPaths,
    operation: LifecycleOperation,
    operation_sha: &'p [u8; 32],
    authority: &'p [u8; 32],
    epoch: &'p ManagerEpoch,
}
impl<'p, 'a> LifecycleFacts<'p, 'a> {
    fn start(prepared: &'p PreparedStart<'a>) -> Self {
        Self {
            owned: prepared.owned(),
            root: FenceRoot::Full(prepared.root()),
            paths: prepared.paths(),
            operation: LifecycleOperation::Start,
            operation_sha: prepared.operation_sha256(),
            authority: prepared.authority_sha256(),
            epoch: prepared.epoch(),
        }
    }
    fn stop(prepared: &'p PreparedStop<'a>) -> Self {
        let owned = prepared.owned();
        let (_, store, _, _) = owned.pending_parts();
        Self {
            owned,
            root: FenceRoot::Historical(store),
            paths: prepared.paths(),
            operation: LifecycleOperation::Stop,
            operation_sha: prepared.operation_sha256(),
            authority: prepared.authority_sha256(),
            epoch: prepared.epoch(),
        }
    }
    fn restart(prepared: &'p PreparedRestart<'a>) -> Self {
        Self {
            owned: prepared.owned(),
            root: FenceRoot::Full(prepared.root()),
            paths: prepared.paths(),
            operation: LifecycleOperation::Restart,
            operation_sha: prepared.operation_sha256(),
            authority: prepared.authority_sha256(),
            epoch: prepared.epoch(),
        }
    }
    fn check_binding(self) -> Result<()> {
        let (_, store, _, _) = self.owned.pending_parts();
        if !std::ptr::eq(self.root.store(), store)
            || !matches!(
                (self.root, self.operation),
                (
                    FenceRoot::Full(_),
                    LifecycleOperation::Start | LifecycleOperation::Restart
                ) | (FenceRoot::Historical(_), LifecycleOperation::Stop)
            )
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn current_pair(self, paths: &UnitPaths) -> Result<()> {
        self.check_binding()?;
        if paths.paths() != self.paths.paths() {
            return Err(CHANGED.into());
        }
        self.owned.current_pair_for_fence(paths)
    }
    fn body(self, nonce: String) -> Result<Body> {
        self.check_binding()?;
        Body::from_lifecycle(
            self.owned,
            self.operation,
            self.operation_sha,
            self.authority,
            self.epoch.sha256(),
            self.epoch.boot_sha256(),
            nonce,
        )
    }
    fn current_unfenced_slots(self) -> Result<()> {
        let (admin, _, parent, record) = self.owned.pending_parts();
        self.root.require_exclusive(admin)?;
        self.current_pair(self.paths)?;
        // Positive Start/Restart always use the full registered-token metadata
        // check; historical Stop uses only the original historical store.
        check_index(
            admin,
            self.root.registry(),
            &parent.file,
            self.owned.key().token(),
            Exception::Historical(record),
        )?;
        self.current_pair(self.paths)
    }
}

/// Owns the original marker FD, exact immutable bytes/nonces and duplicate
/// of the original *activation directory* FD, NOT the Store lock FD. The
/// same borrowed original Admin and Root survive the one unlock/reacquire
/// cycle; no fresh path/lock or restart can reconstruct this ownership.
pub(in crate::service) struct PendingFence<'a> {
    admin: &'a Admin,
    root: FenceRoot<'a>,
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
        parent.current(root.store.var.end())?;
        let stage = PendingStage(Pin::create_stage(&parent.file, body, progress, || {
            before_publish(FencePreflight::CreateNow)
        })?);
        // Stage-aware original local negative rechecks, not a generic bypass
        // of any unknown stage or an own marker left by an earlier command.
        targets.current_absent_with_stage(&stage)?;
        before_publish(FencePreflight::Staged(&stage))?;
        root.require_exclusive(admin)?;
        targets.current_absent_with_stage(&stage)?;
        parent.current(root.store.var.end())?;
        let pin = stage.0.publish(&parent.file, progress, || {
            before_publish(FencePreflight::PublishNow)
        })?;
        let fence = Self {
            admin,
            root: FenceRoot::Full(root),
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
    /// Exact historical definition removal with the same held original
    /// Store from beginning to end. The original planned canonical marker
    /// body/nonce is bound to both latest actual one-shot manager cuts.
    pub(super) fn begin_deactivation(
        prepared: &PreparedDeactivation<'a>,
        manager: &mut Manager,
        progress: &mut FenceProgress,
    ) -> Result<Self> {
        if *progress != FenceProgress::Untouched {
            return Err(UNCERTAIN.into());
        }
        let owned = prepared.owned();
        let (admin, store, original, record) = owned.pending_parts();
        let root = FenceRoot::Historical(store);
        prepared.current_before_fence()?;
        let body = Body::from_deactivation(prepared, random_nonce()?)?;
        let pending_sha256: [u8; 32] = Sha256::digest(body.encode()?).into();
        let request = DeactivationCutRequest::fence_absent(prepared, pending_sha256);
        let cut = manager.check_deactivation_cut(prepared.admin(), &request)?;
        let parent = Leaf {
            file: original.file.try_clone()?,
            stamp: original.stamp,
            leaf: original.leaf.clone(),
            data_metadata_only: false,
        };
        parent.current(store.var.end())?;
        prepared.current_before_fence()?;
        let stage = PendingStage(Pin::create_stage(&parent.file, body, progress, || {
            request.require_cut(manager, &cut)
        })?);
        stage.current_deactivation_stage(prepared, &pending_sha256)?;
        let (cut, slot) = {
            let request = DeactivationCutRequest::fence_staged(prepared, &stage, pending_sha256);
            let cut = manager.check_deactivation_cut(prepared.admin(), &request)?;
            request.current_short(cut.paths())?;
            let slot = request.slot_sha256();
            (cut, slot)
        };
        // The same original stage is consumed, never another pin with
        // matching bytes. Recheck its exact named/held identity and all
        // current historical custody immediately before the live cut.
        stage.current_deactivation_stage(prepared, &pending_sha256)?;
        prepared.current_quiet()?;
        parent.current(store.var.end())?;
        let pin = stage.0.publish(&parent.file, progress, || {
            Ok(manager.require_deactivation_cut(
                &cut,
                owned.key(),
                prepared.operation_sha256(),
                &pending_sha256,
                DeactivationCutKind::FencePublish,
                &slot,
            )?)
        })?;
        let fence = Self {
            admin,
            root,
            parent,
            pin,
            phase: Cell::new(WaitPhase::Held),
        };
        // Once attempted, finish the exact durability barrier without a
        // later time gate or retry. Every following unlink needs its own
        // current native proof and latest manager cut.
        fence.current()?;
        fence.parent.file.sync_all().map_err(|_| UNCERTAIN)?;
        root.sync_ancestors(admin).map_err(|_| UNCERTAIN)?;
        fence.check_deactivation_identity(prepared)?;
        fence.check_deactivation_record_slot(owned, DeactivationRecordSlot::Original(record))?;
        prepared.current_original_custody(prepared.paths())?;
        *progress = FenceProgress::Durable;
        Ok(fence)
    }
    pub(super) fn check_deactivation_identity(
        &self,
        prepared: &PreparedDeactivation<'_>,
    ) -> Result<()> {
        let owned = prepared.owned();
        let (admin, store, parent, _) = owned.pending_parts();
        if !std::ptr::eq(admin, self.admin)
            || !self.root.same(FenceRoot::Historical(store))
            || !std::ptr::eq(self.root.store(), store)
            || self.phase.get() != WaitPhase::Held
            || !self.parent.stamp.dir_authority(Stamp::fd(&parent.file)?)
            || self.pin.body != Body::from_deactivation(prepared, self.pin.body.nonce.clone())?
        {
            return Err(CHANGED.into());
        }
        self.current()
    }

    /// Exact concrete boot configuration. No lock release, no second
    /// marker, no raw callback permit. Its original marker body/nonce
    /// is determined before the two actual authenticated one-shot cuts.
    pub(super) fn begin_boot(
        prepared: &PreparedBoot<'a>,
        manager: &mut Manager,
        progress: &mut FenceProgress,
    ) -> Result<Self> {
        if *progress != FenceProgress::Untouched {
            return Err(UNCERTAIN.into());
        }
        let owned = prepared.owned();
        let root = boot_root(prepared)?;
        let (admin, store, original, record) = owned.pending_parts();
        check_boot_unfenced(prepared)?;
        let body = Body::from_boot(prepared, random_nonce()?)?;
        let pending_sha256: [u8; 32] = Sha256::digest(body.encode()?).into();
        let request = BootCutRequest::fence_absent(prepared, pending_sha256);
        let cut = manager.check_boot_cut(prepared.admin(), &request)?;
        let parent = Leaf {
            file: original.file.try_clone()?,
            stamp: original.stamp,
            leaf: original.leaf.clone(),
            data_metadata_only: false,
        };
        parent.current(store.var.end())?;
        check_boot_unfenced(prepared)?;
        let stage = PendingStage(Pin::create_stage(&parent.file, body, progress, || {
            request.require_cut(manager, &cut)
        })?);
        stage.current_boot_stage(prepared, &pending_sha256)?;
        let (cut, slot) = {
            let request = BootCutRequest::fence_staged(prepared, &stage, pending_sha256);
            let cut = manager.check_boot_cut(prepared.admin(), &request)?;
            request.current_short(cut.paths())?;
            let slot = request.slot_sha256();
            (cut, slot)
        };
        // No borrowed stage crosses its own consuming publication. The
        // already checked actual typed stage fingerprint must match the
        // retained private latest cut. Pin::publish separately rechecks
        // the same actual named+held stage and absent destination.
        stage.current_boot_stage(prepared, &pending_sha256)?;
        parent.current(store.var.end())?;
        let pin = stage.0.publish(&parent.file, progress, || {
            Ok(manager.require_boot_cut(
                &cut,
                owned.key(),
                prepared.operation(),
                prepared.operation_sha256(),
                &pending_sha256,
                BootCutKind::FencePublish,
                &slot,
            )?)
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
        fence.check_boot_identity(prepared)?;
        fence.check_boot_record_slot(owned, BootRecordSlot::Original(record))?;
        *progress = FenceProgress::Durable;
        Ok(fence)
    }

    pub(super) fn check_boot_identity(&self, prepared: &PreparedBoot<'_>) -> Result<()> {
        let owned = prepared.owned();
        let (admin, store, parent, _) = owned.pending_parts();
        if !std::ptr::eq(admin, self.admin)
            || !self.root.same(boot_root(prepared)?)
            || !std::ptr::eq(self.root.store(), store)
            || self.phase.get() != WaitPhase::Held
            || !self.parent.stamp.dir_authority(Stamp::fd(&parent.file)?)
            || self.pin.body != Body::from_boot(prepared, self.pin.body.nonce.clone())?
        {
            return Err(CHANGED.into());
        }
        self.current()
    }
    /// Only local actual root/marker/ancestor verification after a record
    /// namespace attempt. No new manager query, current-policy requirement
    /// or next mutation on an exhausted budget.
    pub(super) fn sync_boot_ancestors(&self, prepared: &PreparedBoot<'_>) -> Result<()> {
        self.check_boot_identity(prepared)?;
        self.root.sync_ancestors(self.admin)?;
        self.check_boot_identity(prepared)
    }

    /// Concrete positive Start preparation only. An operation hash or
    /// historical definition alone cannot construct this mutation permit.
    pub(super) fn begin_start(
        prepared: &PreparedStart<'a>,
        progress: &mut FenceProgress,
        before_publish: impl FnMut(LifecyclePreflight<'_>) -> Result<()>,
    ) -> Result<Self> {
        Self::begin_lifecycle_inner(LifecycleFacts::start(prepared), progress, before_publish)
    }
    /// Concrete running Stop reduction only, retaining the exact historical
    /// StoreLock without opening the current package/policy/account store.
    pub(super) fn begin_stop(
        prepared: &PreparedStop<'a>,
        progress: &mut FenceProgress,
        before_publish: impl FnMut(LifecyclePreflight<'_>) -> Result<()>,
    ) -> Result<Self> {
        Self::begin_lifecycle_inner(LifecycleFacts::stop(prepared), progress, before_publish)
    }
    /// Concrete positive running Restart only. The prepared operation
    /// binds fresh approval, current positive admission and the original
    /// running invocation/PIDFD. Never synthesize stop then start.
    pub(super) fn begin_restart(
        prepared: &PreparedRestart<'a>,
        progress: &mut FenceProgress,
        before_publish: impl FnMut(LifecyclePreflight<'_>) -> Result<()>,
    ) -> Result<Self> {
        Self::begin_lifecycle_inner(LifecycleFacts::restart(prepared), progress, before_publish)
    }
    /// One marker, exact prepared initial proof, short custody before the
    /// inert stage, full concrete operation proof after syncing that exact
    /// stage, and the actual deadline immediately before the two syscalls.
    /// The same original native pair, selected registry and typed stage are
    /// checked on both sides of each callback. No raw authority entrypoint.
    fn begin_lifecycle_inner(
        facts: LifecycleFacts<'_, 'a>,
        progress: &mut FenceProgress,
        mut before_publish: impl FnMut(LifecyclePreflight<'_>) -> Result<()>,
    ) -> Result<Self> {
        if *progress != FenceProgress::Untouched {
            return Err(UNCERTAIN.into());
        }
        let (admin, store, original, _) = facts.owned.pending_parts();
        facts.current_unfenced_slots()?;
        before_publish(LifecyclePreflight::Unfenced)?;
        facts.current_unfenced_slots()?;
        let body = facts.body(random_nonce()?)?;
        let parent = Leaf {
            file: original.file.try_clone()?,
            stamp: original.stamp,
            leaf: original.leaf.clone(),
            data_metadata_only: false,
        };
        parent.current(store.var.end())?;
        let stage = PendingStage(Pin::create_stage(&parent.file, body, progress, || {
            before_publish(LifecyclePreflight::CreateNow)
        })?);
        stage.current_lifecycle_slots(facts, facts.paths)?;
        before_publish(LifecyclePreflight::Staged(&stage))?;
        stage.current_lifecycle_slots(facts, facts.paths)?;
        parent.current(store.var.end())?;
        let pin = stage.0.publish(&parent.file, progress, || {
            before_publish(LifecyclePreflight::PublishNow)
        })?;
        let fence = Self {
            admin,
            root: facts.root,
            parent,
            pin,
            phase: Cell::new(WaitPhase::Held),
        };
        // Once the namespace attempt occurred, finish exact durability
        // even if the original manager deadline expires. No new mutation
        // or reference can rely on this until its own live cutover gate.
        fence.current()?;
        fence.parent.file.sync_all().map_err(|_| UNCERTAIN)?;
        facts.root.sync_ancestors(admin).map_err(|_| UNCERTAIN)?;
        fence.current_lifecycle_slots(facts, facts.paths)?;
        *progress = FenceProgress::Durable;
        Ok(fence)
    }
    /// Full current historical pair, exact marker and fresh native UnitPath
    /// lookup under the retained concrete operation; not a job permit.
    pub(super) fn current_start(
        &self,
        prepared: &PreparedStart<'_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle(LifecycleFacts::start(prepared), paths)
    }
    pub(super) fn current_stop(
        &self,
        prepared: &PreparedStop<'_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle(LifecycleFacts::stop(prepared), paths)
    }
    pub(super) fn current_restart(
        &self,
        prepared: &PreparedRestart<'_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle(LifecycleFacts::restart(prepared), paths)
    }
    /// Short exact original pair/index/marker and ordered paths after
    /// the final full authenticated native/manager operation proof. No
    /// duplicate full scan and no positive trust introduced for Stop.
    pub(super) fn current_start_custody(
        &self,
        prepared: &PreparedStart<'_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle_slots(LifecycleFacts::start(prepared), paths)
    }
    pub(super) fn current_stop_custody(
        &self,
        prepared: &PreparedStop<'_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle_slots(LifecycleFacts::stop(prepared), paths)
    }
    pub(super) fn current_restart_custody(
        &self,
        prepared: &PreparedRestart<'_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle_slots(LifecycleFacts::restart(prepared), paths)
    }
    fn current_lifecycle(
        &self,
        facts: LifecycleFacts<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.current_lifecycle_slots(facts, paths)?;
        facts.owned.current(paths)?;
        self.current_lifecycle_slots(facts, paths)
    }
    fn current_lifecycle_slots(
        &self,
        facts: LifecycleFacts<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<[u8; 32]> {
        self.check_lifecycle_identity(facts)?;
        let (admin, _, parent, record) = facts.owned.pending_parts();
        self.current_observed()?;
        facts.current_pair(paths)?;
        check_index(
            admin,
            self.root.registry(),
            &parent.file,
            facts.owned.key().token(),
            Exception::HistoricalMarker(record, &self.pin),
        )?;
        facts.current_pair(paths)?;
        self.current_observed()?;
        Ok(Sha256::digest(&self.pin.bytes).into())
    }
    /// The same original operation facts and canonical body must match
    /// even after the marker was cleared. A token or pair alone cannot
    /// correlate a different operation, epoch or original nonce.
    fn check_lifecycle_identity(&self, facts: LifecycleFacts<'_, '_>) -> Result<()> {
        let (admin, store, parent, _) = facts.owned.pending_parts();
        if !std::ptr::eq(self.admin, admin)
            || !self.root.same(facts.root)
            || !std::ptr::eq(self.root.store(), store)
            || !self.parent.stamp.dir_authority(Stamp::fd(&parent.file)?)
            || facts.body(self.pin.body.nonce.clone())? != self.pin.body
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    /// Passive final local custody after the sole exact successful clear.
    /// The concrete caller already reconciled actual post-state under the
    /// same authenticated manager epoch. No second clear or mutation.
    pub(super) fn check_cleared_start(
        &self,
        prepared: &PreparedStart<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.check_lifecycle_cleared(LifecycleFacts::start(prepared), paths)
    }
    pub(super) fn check_cleared_stop(
        &self,
        prepared: &PreparedStop<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.check_lifecycle_cleared(LifecycleFacts::stop(prepared), paths)
    }
    pub(super) fn check_cleared_restart(
        &self,
        prepared: &PreparedRestart<'_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        self.check_lifecycle_cleared(LifecycleFacts::restart(prepared), paths)
    }
    fn check_lifecycle_cleared(
        &self,
        facts: LifecycleFacts<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        // Like definition activation, a confirmed clear is followed by one
        // complete historical UnitPath metadata scan, bracketed by exact
        // original unlinked marker and pair/registry custody. Drift here
        // means local verification failed AFTER clear, never clear again.
        self.check_lifecycle_cleared_slots(facts, paths)?;
        facts.owned.current(paths)?;
        self.check_lifecycle_cleared_slots(facts, paths)
    }
    fn check_lifecycle_cleared_slots(
        &self,
        facts: LifecycleFacts<'_, '_>,
        paths: &UnitPaths,
    ) -> Result<()> {
        if self.phase.get() != WaitPhase::Cleared {
            return Err(CHANGED.into());
        }
        self.check_lifecycle_identity(facts)?;
        let (admin, store, parent, record) = facts.owned.pending_parts();
        self.root.require_exclusive(admin)?;
        let after = Stamp::fd(&self.pin.file)?;
        if !unlinked(self.pin.stamp, after)
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(&parent.file, &self.pin.leaf)?;
        facts.current_pair(paths)?;
        check_index(
            admin,
            self.root.registry(),
            &parent.file,
            facts.owned.key().token(),
            Exception::Historical(record),
        )?;
        facts.current_pair(paths)?;
        self.parent.current(store.var.end())?;
        native::ensure_absent(&parent.file, &self.pin.leaf)?;
        if Stamp::fd(&self.pin.file)? != after
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        Ok(())
    }
    /// Only actual same-session final lifecycle reconciliation and the
    /// concrete operation-specific native proof can authorize the sole
    /// original marker unlink. ACK/job Done or an idle manager unit alone
    /// is never sufficient. Keep Stop independent of current admission.
    pub(super) fn clear_completed_lifecycle(
        &self,
        proof: &FinalLifecycleProof<'_>,
        observed: &LifecycleFinalObserved,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.phase.get() != WaitPhase::Reacquired
            || *progress != FenceProgress::Durable
            || self.pin.body.schema != LIFECYCLE_SCHEMA
        {
            return Err(LOCK.into());
        }
        let body = &self.pin.body;
        let loaded = observed.loaded();
        let unit = loaded.unit();
        let expected_file_state = proof.expected_file_state();
        if observed.operation() != ManagerOperation::Stop
            && expected_file_state != FileState::Disabled
        {
            return Err(CHANGED.into());
        }
        let final_shape = match observed.operation() {
            ManagerOperation::Start => {
                body.operation == LifecycleOperation::Start.name()
                    && unit.phase() == UnitPhase::Running
                    && *unit.invocation_id() != [0; 16]
                    && loaded.main_pid() != 0
                    && loaded.outcome() == ServiceOutcome::Success
            }
            ManagerOperation::Stop => {
                body.operation == LifecycleOperation::Stop.name()
                    && matches!(unit.phase(), UnitPhase::Inactive | UnitPhase::Failed)
                    && loaded.main_pid() == 0
            }
            ManagerOperation::TryRestart => {
                body.operation == LifecycleOperation::Restart.name()
                    && unit.phase() == UnitPhase::Running
                    && *unit.invocation_id() != [0; 16]
                    && loaded.main_pid() != 0
                    && loaded.outcome() == ServiceOutcome::Success
            }
        };
        if !final_shape
            || !observed.is_rechecked()
            || observed.job_id() == 0
            || observed.key().token() != body.token.as_str()
            || observed.key().name() != format!("bundle-service-{}.service", body.token)
            || unit.key() != observed.key()
            || unit.file_state() != expected_file_state
            || unit.job() != Job::Idle
            || unit.freezer() != Freezer::Running
            || loaded.control_pid() != 0
            || body.operation_sha256.as_deref() != Some(observed.operation_sha256())
            || body.activation_record_sha256 != hex(observed.record_sha256())
            || body.manager_epoch_sha256 != hex(observed.epoch().sha256())
            || body.boot_sha256 != hex(observed.epoch().boot_sha256())
            || observed.pending_sha256() != &self.canonical_sha256()?
        {
            return Err(CHANGED.into());
        }
        // This concrete proof correlates the actual original job and
        // marker (including complete body/record/unit/authority) and
        // repeats short native post-state under the same held lock. For
        // Restart it must prove original old PIDFD exit and distinct new
        // invocation/PIDFD of the exact verified payload, not just running.
        proof.confirm_clear(self, observed)?;
        self.clear_original(progress, check_live)
    }
    // Same held root/activation-parent/original marker facts, regardless
    // of whether the one original OFD is held or deliberately released.
    // Mutation callers must additionally require exclusive phase below.
    fn custody(&self) -> Result<()> {
        self.root.current(self.admin)?;
        self.parent.current(self.root.store().var.end())?;
        self.pin.current(&self.parent.file)?;
        self.root.current(self.admin)?;
        self.parent.current(self.root.store().var.end())?;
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
        match (self.phase.get(), self.root.store().lock.get()) {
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
            || !self.root.is_full(root)
            || self.pin.body.schema != SCHEMA
            || self.pin.body.token != target
            || !self.parent.stamp.dir_authority(Stamp::fd(parent)?)
        {
            return Err(CHANGED.into());
        }
        self.current()?;
        check_index(
            admin,
            Registry::Positive(root),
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
            || !self.root.is_full(root)
            || self.pin.body.schema != SCHEMA
            || self.pin.body.token != target
            || !self.parent.stamp.dir_authority(Stamp::fd(parent)?)
        {
            return Err(CHANGED.into());
        }
        self.current_observed()?;
        check_index(
            admin,
            Registry::Positive(root),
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
            || !self.root.is_full(root)
            || self.pin.body.schema != SCHEMA
            || self.pin.body.token != target
            || !self.parent.stamp.dir_authority(Stamp::fd(parent)?)
            || self.phase.get() != WaitPhase::Cleared
        {
            return Err(CHANGED.into());
        }
        self.root.require_exclusive(self.admin)?;
        self.parent.current(self.root.store().var.end())?;
        let after = Stamp::fd(&self.pin.file)?;
        if !unlinked(self.pin.stamp, after)
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(parent, &self.pin.leaf)?;
        check_index(
            admin,
            Registry::Positive(root),
            parent,
            target,
            Exception::ClearedRecord(record),
        )?;
        self.parent.current(self.root.store().var.end())?;
        native::ensure_absent(parent, &self.pin.leaf)?;
        if Stamp::fd(&self.pin.file)? != after
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        Ok(())
    }
    /// Exact record-stage/exchange/retirement index for the SAME concrete
    /// boot marker and original OwnedDefinition. A prepared operation's
    /// permit separately checks its complete schema3 body, exact link
    /// phase, immutable successor and originally approved operation. This
    /// local slot comparison alone is never a mutation permission.
    #[allow(dead_code)]
    pub(super) fn check_boot_record_slot(
        &self,
        owned: &OwnedDefinition<'_>,
        slot: BootRecordSlot<'_>,
    ) -> Result<()> {
        let (admin, store, parent, original) = owned.pending_parts();
        if self.pin.body.schema != BOOT_SCHEMA
            || self.phase.get() != WaitPhase::Held
            || !std::ptr::eq(self.admin, admin)
            || !std::ptr::eq(self.root.store(), store)
            || !std::ptr::eq(slot.original(), original)
            || self.pin.body.token != owned.key().token()
            || !self.parent.stamp.dir_authority(Stamp::fd(&parent.file)?)
        {
            return Err(CHANGED.into());
        }
        self.current()?;
        check_index(
            admin,
            self.root.registry(),
            &parent.file,
            owned.key().token(),
            Exception::BootMarker(&self.pin, slot),
        )?;
        self.current()
    }

    /// Read-only final local receipt after the actual concrete boot marker
    /// clear. The same original marker FD must be unlinked and its bytes
    /// must still match the committed record's exact pending SHA. No
    /// canonical foreign record or stale inert stage can be adopted.
    #[allow(dead_code)]
    pub(super) fn check_boot_cleared_slot(
        &self,
        owned: &OwnedDefinition<'_>,
        committed: &CommittedBootRecord<'_>,
    ) -> Result<()> {
        let (admin, store, parent, original) = owned.pending_parts();
        let pending: [u8; 32] = Sha256::digest(&self.pin.bytes).into();
        if self.pin.body.schema != BOOT_SCHEMA
            || self.phase.get() != WaitPhase::Cleared
            || !std::ptr::eq(self.admin, admin)
            || !std::ptr::eq(self.root.store(), store)
            || !std::ptr::eq(committed.original(), original)
            || committed.pending_sha256() != &pending
            || self.pin.body.token != owned.key().token()
            || !self.parent.stamp.dir_authority(Stamp::fd(&parent.file)?)
        {
            return Err(CHANGED.into());
        }
        self.root.require_exclusive(admin)?;
        self.parent.current(store.var.end())?;
        let after = Stamp::fd(&self.pin.file)?;
        if !unlinked(self.pin.stamp, after)
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(&parent.file, &self.pin.leaf)?;
        check_index(
            admin,
            self.root.registry(),
            &parent.file,
            owned.key().token(),
            Exception::BootCleared(committed),
        )?;
        self.root.require_exclusive(admin)?;
        self.parent.current(store.var.end())?;
        native::ensure_absent(&parent.file, &self.pin.leaf)?;
        if Stamp::fd(&self.pin.file)? != after
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        Ok(())
    }
    /// Same historical operation carrier, not a general missing-record
    /// allowance. The concrete prepared coordinator independently
    /// regenerates the complete Body (operation R, original manager/boot
    /// epoch and nonce) and checks exact unit removal/cgroup/manager cut.
    fn check_deactivation_record_identity(
        &self,
        owned: &OwnedDefinition<'_>,
        record: &HistoricalFile,
    ) -> Result<()> {
        let (admin, store, parent, original) = owned.pending_parts();
        let body = &self.pin.body;
        let old = owned.record();
        if body.schema != LIFECYCLE_SCHEMA
            || body.operation != DEACTIVATION_OPERATION
            || body.operation_sha256.is_none()
            || body.boot_transition.is_some()
            || old.boot_grant().is_some()
            || !std::ptr::eq(self.admin, admin)
            || !self.root.same(FenceRoot::Historical(store))
            || !std::ptr::eq(record, original)
            || !self.parent.stamp.dir_authority(Stamp::fd(&parent.file)?)
            || body.id != old.id()
            || body.token != owned.key().token()
            || body.sha256 != old.digest()
            || body.publisher != old.publisher()
            || body.activation_plan_sha256 != old.plan_sha256()
            || body.activation_record_sha256 != hex(owned.record_sha256())
            || body.activation_record_sha256 != hex(&original.sha256())
            || body.unit_sha256 != hex(owned.unit_sha256())
            || body.authority_sha256 != hex(owned.authority_sha256())
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// Only this concrete deactivation's original marker and exact current
    /// original/removed record slot. The Store remains continuously held;
    /// no generic raw stage/name exception or current-policy dependency.
    #[allow(dead_code)]
    pub(super) fn check_deactivation_record_slot(
        &self,
        owned: &OwnedDefinition<'_>,
        slot: DeactivationRecordSlot<'_>,
    ) -> Result<()> {
        if self.phase.get() != WaitPhase::Held {
            return Err(LOCK.into());
        }
        self.check_deactivation_record_identity(owned, slot.original())?;
        let (admin, store, parent, _) = owned.pending_parts();
        self.current()?;
        check_index(
            admin,
            Registry::Historical(store),
            &parent.file,
            owned.key().token(),
            Exception::DeactivationMarker(&self.pin, slot),
        )?;
        self.current()
    }

    /// Passive final local receipt after the one concrete marker clear.
    /// Both original unlinked file FDs and literal canonical-name
    /// absences are verified; no new empty destination or stale foreign
    /// transaction is treated as completed deactivation.
    #[allow(dead_code)]
    pub(super) fn check_deactivation_cleared_slot(
        &self,
        owned: &OwnedDefinition<'_>,
        removed: &RemovedActivationRecord<'_>,
    ) -> Result<()> {
        // canonical_sha256() deliberately requires an observed *named*
        // marker, so after clear compare the retained exact byte hash and
        // separately prove that original inode is now unlinked.
        let pending: [u8; 32] = Sha256::digest(&self.pin.bytes).into();
        if self.phase.get() != WaitPhase::Cleared || removed.pending_sha256() != &pending {
            return Err(CHANGED.into());
        }
        self.check_deactivation_record_identity(owned, removed.original())?;
        let (admin, store, parent, _) = owned.pending_parts();
        self.root.require_exclusive(admin)?;
        self.parent.current(store.var.end())?;
        let after = Stamp::fd(&self.pin.file)?;
        if self.pin.stamp.links != 1 || !unlinked(self.pin.stamp, after) {
            return Err(UNCERTAIN.into());
        }
        native::native(&self.pin.file)?;
        native::no_acl(&self.pin.file, false)?;
        if native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes {
            return Err(UNCERTAIN.into());
        }
        native::ensure_absent(&parent.file, &self.pin.leaf)?;
        check_index(
            admin,
            Registry::Historical(store),
            &parent.file,
            owned.key().token(),
            Exception::DeactivationCleared(removed),
        )?;
        self.root.require_exclusive(admin)?;
        self.parent.current(store.var.end())?;
        native::ensure_absent(&parent.file, &self.pin.leaf)?;
        native::no_acl(&self.pin.file, false)?;
        if Stamp::fd(&self.pin.file)? != after
            || native::read_exact_bytes(&self.pin.file, after)? != self.pin.bytes
        {
            return Err(UNCERTAIN.into());
        }
        Ok(())
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(in crate::service) fn token(&self) -> &str {
        &self.pin.body.token
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(in crate::service) fn plan_sha256(&self) -> &str {
        &self.pin.body.activation_plan_sha256
    }
    pub(in crate::service) fn record_sha256(&self) -> &str {
        &self.pin.body.activation_record_sha256
    }
    pub(in crate::service) fn unit_sha256(&self) -> &str {
        &self.pin.body.unit_sha256
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
    pub(in crate::service) fn manager_epoch_sha256(&self) -> &str {
        &self.pin.body.manager_epoch_sha256
    }
    #[allow(
        dead_code,
        reason = "Retained for the unfinished corporate service lifecycle"
    )]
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
        self.root.store().lock.set(LockState::Poisoned);
        self.root
            .store()
            .var
            .end()
            .unlock()
            .map_err(|_| UNCERTAIN)?;
        self.root.store().lock.set(LockState::Released);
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
        if self.phase.get() != WaitPhase::Released
            || self.root.store().lock.get() != LockState::Released
        {
            return Err(LOCK.into());
        }
        check_live()?;
        self.phase.set(WaitPhase::Unknown);
        self.root.store().lock.set(LockState::Poisoned);
        self.root
            .store()
            .var
            .end()
            .try_lock()
            .map_err(|_| UNCERTAIN)?;
        self.root.store().lock.set(LockState::Exclusive);
        if let Err(error) = self
            .root
            .require_exclusive(self.admin)
            .and_then(|()| self.custody())
        {
            // The OS lock itself was obtained, but positive custody was
            // not. Keep that OFD pinned until drop and poison the logical
            // lock state so no other cooperating mutation can rely on it.
            self.root.store().lock.set(LockState::Poisoned);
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
        if self.pin.body.schema != SCHEMA {
            return Err(CHANGED.into());
        }
        definition.confirm_clear(self, observed)?;
        self.clear_original(progress, check_live)
    }
    /// Concrete boot completion retains its original exclusive lock from
    /// beginning to end. Permit only the exact final typed record/link,
    /// actual quiet cgroup and same private latest manager disk cut.
    pub(super) fn clear_completed_boot(
        &self,
        request: &BootCutRequest<'_, '_>,
        manager: &mut Manager,
        cut: &BootCutObserved,
        progress: &mut FenceProgress,
    ) -> Result<()> {
        if request.kind() != BootCutKind::FenceClear
            || !request.is_original_fence(self)
            || self.pin.body.schema != BOOT_SCHEMA
        {
            return Err(CHANGED.into());
        }
        request.current_short(cut.paths())?;
        self.clear_original_in(WaitPhase::Held, progress, || {
            request.require_cut(manager, cut)
        })
    }
    /// Only the final actual original unit and record removals, same
    /// held historical lock, exact pending marker and latest actual
    /// manager absence observation can authorize this clear.
    pub(super) fn clear_completed_deactivation(
        &self,
        request: &DeactivationCutRequest<'_, '_>,
        manager: &mut Manager,
        cut: &DeactivationCutObserved,
        progress: &mut FenceProgress,
    ) -> Result<()> {
        if request.kind() != DeactivationCutKind::FenceClear
            || !request.is_original_fence(self)
            || self.pin.body.schema != LIFECYCLE_SCHEMA
            || self.pin.body.operation != DEACTIVATION_OPERATION
        {
            return Err(CHANGED.into());
        }
        request.current_short(cut.paths())?;
        self.clear_original_in(WaitPhase::Held, progress, || {
            request.require_cut(manager, cut)
        })
    }
    // Private namespace primitive. Only verified concrete wrappers call
    // it after their operation-specific correlated completion. No generic clear.
    fn clear_original(
        &self,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.clear_original_in(WaitPhase::Reacquired, progress, check_live)
    }
    fn clear_original_in(
        &self,
        expected_phase: WaitPhase,
        progress: &mut FenceProgress,
        check_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.phase.get() != expected_phase || *progress != FenceProgress::Durable {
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
        self.parent.current(self.root.store().var.end())?;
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

    #[test]
    fn revision_global_quiet_index_accepts_only_other_canonical_record_names() {
        let target = "a".repeat(64);
        let other = "b".repeat(64);
        assert_eq!(
            revision_record_token(&format!("{other}.json"), &target).unwrap(),
            other
        );
        for bad in [
            format!("{target}.json"),
            format!("{target}.pending"),
            format!("{other}.pending"),
            format!(".stage-{}", "1".repeat(32)),
            format!("{}.json", "C".repeat(64)),
            format!("{other}.json.backup"),
            "unrecognized".into(),
        ] {
            assert!(revision_record_token(&bad, &target).is_err(), "{bad}");
        }
    }
    #[test]
    fn revision_global_quiet_record_metadata_is_strict_without_contents() {
        use super::super::native::Identity;
        let good = Stamp {
            id: Identity {
                mount: 9,
                dev: (8, 1),
                ino: 123,
                kind: libc::S_IFREG,
            },
            mode: 0o600,
            uid: 0,
            gid: 0,
            links: 1,
            bytes: 12,
            modified: (0, 0),
            changed: (0, 0),
        };
        assert_eq!(revision_record_metadata(good, 9).unwrap(), good);
        for bad in [
            Stamp {
                mode: 0o644,
                ..good
            },
            Stamp { uid: 1000, ..good },
            Stamp { gid: 1000, ..good },
            Stamp { links: 2, ..good },
            Stamp { bytes: 0, ..good },
            Stamp {
                bytes: MAX_RECORD + 1,
                ..good
            },
            Stamp {
                id: Identity {
                    mount: 10,
                    ..good.id
                },
                ..good
            },
            Stamp {
                id: Identity {
                    kind: libc::S_IFLNK,
                    ..good.id
                },
                ..good
            },
        ] {
            assert!(revision_record_metadata(bad, 9).is_err());
        }
    }
    #[test]
    fn revision_quiet_tokens_are_sorted_but_retained_metadata_is_exact() {
        use super::super::native::Identity;
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let stamp = Stamp {
            id: Identity {
                mount: 1,
                dev: (8, 1),
                ino: 3,
                kind: libc::S_IFREG,
            },
            mode: 0o600,
            uid: 0,
            gid: 0,
            links: 1,
            bytes: 32,
            modified: (0, 0),
            changed: (0, 0),
        };
        let one = RevisionQuietIndex {
            records: BTreeMap::from([(b.clone(), stamp), (a.clone(), stamp)]),
        };
        let two = RevisionQuietIndex {
            records: BTreeMap::from([
                (a.clone(), stamp),
                (
                    b.clone(),
                    Stamp {
                        changed: (1, 0),
                        ..stamp
                    },
                ),
            ]),
        };
        assert_eq!(
            one.tokens().collect::<Vec<_>>(),
            vec![a.as_str(), b.as_str()]
        );
        assert!(one != two);
    }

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
            operation_sha256: None,
            activation_record_sha256: hash(4),
            boot_transition: None,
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
    fn schema1_exact_frozen_bytes_and_schema2_required_operation_hash() {
        let legacy = fixture();
        let expected = format!(
            r#"{{"schema":1,"operation":"activate_definition","id":"{}","token":"{}","sha256":"{}","publisher":"{}","activation_plan_sha256":"{}","activation_record_sha256":"{}","unit_sha256":"{}","authority_sha256":"{}","manager_epoch_sha256":"{}","boot_sha256":"{}","nonce":"{}"}}"#,
            legacy.id,
            legacy.token,
            legacy.sha256,
            legacy.publisher,
            legacy.activation_plan_sha256,
            legacy.activation_record_sha256,
            legacy.unit_sha256,
            legacy.authority_sha256,
            legacy.manager_epoch_sha256,
            legacy.boot_sha256,
            legacy.nonce
        );
        assert_eq!(legacy.encode().unwrap(), expected.as_bytes());
        assert_eq!(
            Body::decode(expected.as_bytes(), &legacy.token).unwrap(),
            legacy
        );
        let v1_null =
            expected.replacen("\"schema\":1", "\"schema\":1,\"operation_sha256\":null", 1);
        assert!(Body::decode(v1_null.as_bytes(), &legacy.token).is_err());
        let mut legacy_bad = legacy.clone();
        legacy_bad.operation_sha256 = Some(hash(9));
        assert!(legacy_bad.encode().is_err());
        for op in [
            LifecycleOperation::Start,
            LifecycleOperation::Stop,
            LifecycleOperation::Restart,
        ] {
            let mut body = legacy.clone();
            body.schema = LIFECYCLE_SCHEMA;
            body.operation = op.name().to_owned();
            body.operation_sha256 = Some(hash(9));
            let bytes = body.encode().unwrap();
            assert_eq!(Body::decode(&bytes, &legacy.token).unwrap(), body);
            assert_eq!(body.activation_plan_sha256, legacy.activation_plan_sha256);
            let text = std::str::from_utf8(&bytes).unwrap();
            let exact_op = format!("\"operation_sha256\":\"{}\"", hash(9));
            // Preserve the precise schema1 field order; all lifecycle
            // operations add only the required operation hash and literal.
            let expected_v2 = expected
                .replacen("\"schema\":1", "\"schema\":2", 1)
                .replacen(
                    "\"operation\":\"activate_definition\"",
                    &format!("\"operation\":\"{}\"", op.name()),
                    1,
                )
                .replacen(
                    "\"activation_record_sha256\"",
                    &format!("{exact_op},\"activation_record_sha256\""),
                    1,
                );
            assert_eq!(text, expected_v2);
            for bad in [
                text.replacen(&format!(",{exact_op}"), "", 1),
                text.replacen(&exact_op, "\"operation_sha256\":null", 1),
                text.replacen(&exact_op, &format!("{exact_op},{exact_op}"), 1),
                text.replacen(
                    &exact_op,
                    &format!("\"operation_sha256\":\"{}\"", "A".repeat(64)),
                    1,
                ),
                text.replacen("\"schema\":2", "\"schema\":2,\"extra\":true", 1),
                text.replacen(
                    &format!("\"operation\":\"{}\"", op.name()),
                    "\"operation\":\"try_restart\"",
                    1,
                ),
                text.replacen(
                    &format!("\"operation\":\"{}\"", op.name()),
                    "\"operation\":\"try-restart\"",
                    1,
                ),
                text.replacen(
                    &format!("\"operation\":\"{}\"", op.name()),
                    "\"operation\":\"Restart\"",
                    1,
                ),
                text.replacen("\"schema\":2", "\"schema\":1", 1),
            ] {
                assert_ne!(bad, text);
                assert!(Body::decode(bad.as_bytes(), &legacy.token).is_err());
            }
        }
    }
    #[test]
    fn deactivation_marker_is_exact_schema2_and_requires_operation_hash() {
        let mut body = fixture();
        body.schema = LIFECYCLE_SCHEMA;
        body.operation = DEACTIVATION_OPERATION.to_owned();
        body.operation_sha256 = Some(hash(11));
        let bytes = body.encode().unwrap();
        assert_eq!(Body::decode(&bytes, &body.token).unwrap(), body);
        let mut bad = body.clone();
        bad.operation_sha256 = None;
        assert!(bad.encode().is_err());
        bad = body.clone();
        bad.schema = SCHEMA;
        assert!(bad.encode().is_err());
        bad = body.clone();
        bad.schema = BOOT_SCHEMA;
        assert!(bad.encode().is_err());
        bad = body.clone();
        bad.operation = "deactivate-definition".into();
        assert!(bad.encode().is_err());
    }
    #[test]
    fn schema3_boot_transition_is_strict_and_legacy_bytes_are_unchanged() {
        for (op, predecessor, generation) in [("enable_boot", 0, 1), ("disable_boot", 1, 2)] {
            let mut body = fixture();
            body.schema = BOOT_SCHEMA;
            body.operation = op.to_owned();
            body.operation_sha256 = Some(hash(9));
            body.boot_transition = Some(BootTransition {
                predecessor_boot_generation: predecessor,
                boot_generation: generation,
                boot_grant_sha256: if op == "enable_boot" {
                    hash(9)
                } else {
                    hash(10)
                },
                successor_record_sha256: hash(11),
            });
            let bytes = body.encode().unwrap();
            assert_eq!(Body::decode(&bytes, &body.token).unwrap(), body);
            let mut missing = body.clone();
            missing.boot_transition = None;
            assert!(missing.encode().is_err());
            let mut wrong = body.clone();
            wrong.boot_transition.as_mut().unwrap().boot_generation += 1;
            assert!(wrong.encode().is_err());
            let mut old = body.clone();
            old.schema = LIFECYCLE_SCHEMA;
            assert!(old.encode().is_err());
            let mut same = body.clone();
            same.boot_transition
                .as_mut()
                .unwrap()
                .successor_record_sha256 = same.activation_record_sha256.clone();
            assert!(same.encode().is_err());
            let text = std::str::from_utf8(&bytes).unwrap();
            for bad in [
                text.replacen(r#""boot_transition":{"#, r#""boot_transition":[{"#, 1),
                text.replacen(
                    r#""boot_transition":{"#,
                    r#""boot_transition":{"extra":0,"#,
                    1,
                ),
                text.replacen(
                    &format!(r#""boot_generation":{generation}"#),
                    &format!(r#""boot_generation":{generation},"boot_generation":{generation}"#),
                    1,
                ),
            ] {
                assert_ne!(bad, text);
                assert!(Body::decode(bad.as_bytes(), &body.token).is_err());
            }
            if op == "enable_boot" {
                let mut wrong_b = body.clone();
                wrong_b.operation_sha256 = Some(hash(77));
                assert!(wrong_b.encode().is_err());
            }
        }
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

//! Pure canonical service registration codec and dormant logical transitions.
//! This is metadata, NOT an installed/materialized/admitted authority. The
//! future transaction must independently bind the exact original record,
//! all retained objects, account/data/config identity, current policy and
//! the approved transition plan under the existing exclusive store/fence.
//! No filesystem, NSS, signature, policy, manager, lifecycle or deletion
//! operation is performed here. The existing S2 v1 wire stays unchanged.
#![allow(dead_code)]
use super::{
    MAX_RECORD, Record,
    account::Account,
    policy::{self, Effective, valid_sha},
};
use bundle_core::{Result, service::Resources};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const SCHEMA: u32 = 2;
const MAX_RETIRED_INSTALLED: usize = 8;
const MAX_RETIRED_REMOVED: usize = 10;
pub(super) const MAX_OWNED_REVISIONS_PER_RECORD: usize = MAX_RETIRED_REMOVED;
const INVALID: &str = "invalid service revision record";
const STALE: &str = "service revision or original record changed; re-plan explicitly";
const CAPACITY: &str = "service retired revision capacity reached; explicit cleanup required";
const FINAL_GENERATION: &str = "service revision final generation is reserved for logical removal";

fn valid_hashes(values: &[&str]) -> bool {
    values.iter().all(|v| valid_sha(v))
}
fn valid_nofile(n: u32) -> bool {
    (32..=4096).contains(&n)
}
fn raw_sha256(bytes: &[u8]) -> String {
    policy::hex(&Sha256::digest(bytes))
}
fn binding(id: &str, token: &str, account: &Account, expected_token: &str) -> Result<()> {
    if !valid_sha(token)
        || token != expected_token
        || policy::token(id)? != token
        || account.name != policy::account_name(token)?
        || !policy::valid_account_id(account.uid)
        || !policy::valid_account_id(account.gid)
    {
        return Err(INVALID.into());
    }
    Ok(())
}

/// Exact digest and publisher metadata, not a trust or admission witness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct RevisionId {
    sha256: String,
    publisher: String,
}
impl RevisionId {
    pub(super) fn new(sha256: &str, publisher: &str) -> Result<Self> {
        let result = Self {
            sha256: sha256.to_owned(),
            publisher: publisher.to_owned(),
        };
        result.validate()?;
        Ok(result)
    }
    fn validate(&self) -> Result<()> {
        if !valid_hashes(&[&self.sha256, &self.publisher]) {
            return Err(INVALID.into());
        }
        Ok(())
    }
    pub(super) fn sha256(&self) -> &str {
        &self.sha256
    }
    pub(super) fn publisher(&self) -> &str {
        &self.publisher
    }
}
impl<'de> Deserialize<'de> for RevisionId {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            sha256: String,
            publisher: String,
        }
        let w: Wire = policy::object(de)?;
        Self::new(&w.sha256, &w.publisher).map_err(D::Error::custom)
    }
}

/// One immutable historical materialization row. Fields preserve the old
/// S2 v1 naming and exact meaning: signed resources, then-admitted policy,
/// then-approved materialization plan, then-admitted nofile. A rollback
/// must NOT overwrite any of these with current policy/approval metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Revision {
    sha256: String,
    publisher: String,
    manifest_sha256: String,
    artifact_sha256: String,
    policy_sha256: String,
    install_plan_sha256: String,
    effective: Effective,
}
impl Revision {
    fn from_install_record(record: &Record, expected_token: &str) -> Result<Self> {
        record.validate(expected_token)?;
        let result = Self {
            sha256: record.sha256.clone(),
            publisher: record.publisher.clone(),
            manifest_sha256: record.manifest_sha256.clone(),
            artifact_sha256: record.artifact_sha256.clone(),
            policy_sha256: record.policy_sha256.clone(),
            install_plan_sha256: record.install_plan_sha256.clone(),
            effective: record.effective.clone(),
        };
        result.validate()?;
        Ok(result)
    }
    fn validate(&self) -> Result<()> {
        self.effective.resources.validate()?;
        if !valid_hashes(&[
            &self.sha256,
            &self.publisher,
            &self.manifest_sha256,
            &self.artifact_sha256,
            &self.policy_sha256,
            &self.install_plan_sha256,
        ]) || !valid_nofile(self.effective.limit_nofile)
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
    fn matches(&self, id: &RevisionId) -> bool {
        self.sha256 == id.sha256 && self.publisher == id.publisher
    }
    fn identity(&self) -> RevisionId {
        RevisionId {
            sha256: self.sha256.clone(),
            publisher: self.publisher.clone(),
        }
    }
    pub(super) fn sha256(&self) -> &str {
        &self.sha256
    }
    pub(super) fn publisher(&self) -> &str {
        &self.publisher
    }
    pub(super) fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
    pub(super) fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }
    pub(super) fn materialization_policy_sha256(&self) -> &str {
        &self.policy_sha256
    }
    pub(super) fn materialization_plan_sha256(&self) -> &str {
        &self.install_plan_sha256
    }
    pub(super) fn resources(&self) -> &Resources {
        &self.effective.resources
    }
    pub(super) fn materialization_limit_nofile(&self) -> u32 {
        self.effective.limit_nofile
    }
}
impl<'de> Deserialize<'de> for Revision {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            sha256: String,
            publisher: String,
            manifest_sha256: String,
            artifact_sha256: String,
            policy_sha256: String,
            install_plan_sha256: String,
            effective: Effective,
        }
        let w: Wire = policy::object(de)?;
        let row = Self {
            sha256: w.sha256,
            publisher: w.publisher,
            manifest_sha256: w.manifest_sha256,
            artifact_sha256: w.artifact_sha256,
            policy_sha256: w.policy_sha256,
            install_plan_sha256: w.install_plan_sha256,
            effective: w.effective,
        };
        row.validate().map_err(D::Error::custom)?;
        Ok(row)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Installed,
    Removed,
}
impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(de)?;
        match value.as_str() {
            "installed" => Ok(Self::Installed),
            "removed" => Ok(Self::Removed),
            _ => Err(D::Error::unknown_variant(&value, &["installed", "removed"])),
        }
    }
}

/// Exact latest transition metadata. The generation is the successor of the
/// predecessor, not the build digest (A -> B -> A is still a new generation).
/// The transition hash belongs to the independently approved plan. Neither
/// the old admission nor this historical record authorizes a future start.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(super) enum LastTransition {
    Update {
        from_generation: u64,
        from: RevisionId,
        to: RevisionId,
        policy_sha256: String,
        limit_nofile: u32,
        plan_sha256: String,
    },
    Rollback {
        from_generation: u64,
        from: RevisionId,
        to: RevisionId,
        policy_sha256: String,
        limit_nofile: u32,
        plan_sha256: String,
    },
    Remove {
        from_generation: u64,
        from: RevisionId,
        plan_sha256: String,
    },
    // Deliberately no prune variant (even in decoding) until the actual
    // pending/quarantine/durable-absence transaction is reviewed.
}
impl<'de> Deserialize<'de> for LastTransition {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            Update {
                from_generation: u64,
                from: RevisionId,
                to: RevisionId,
                policy_sha256: String,
                limit_nofile: u32,
                plan_sha256: String,
            },
            Rollback {
                from_generation: u64,
                from: RevisionId,
                to: RevisionId,
                policy_sha256: String,
                limit_nofile: u32,
                plan_sha256: String,
            },
            Remove {
                from_generation: u64,
                from: RevisionId,
                plan_sha256: String,
            },
        }
        Ok(match policy::object(de)? {
            Wire::Update {
                from_generation,
                from,
                to,
                policy_sha256,
                limit_nofile,
                plan_sha256,
            } => Self::Update {
                from_generation,
                from,
                to,
                policy_sha256,
                limit_nofile,
                plan_sha256,
            },
            Wire::Rollback {
                from_generation,
                from,
                to,
                policy_sha256,
                limit_nofile,
                plan_sha256,
            } => Self::Rollback {
                from_generation,
                from,
                to,
                policy_sha256,
                limit_nofile,
                plan_sha256,
            },
            Wire::Remove {
                from_generation,
                from,
                plan_sha256,
            } => Self::Remove {
                from_generation,
                from,
                plan_sha256,
            },
        })
    }
}
impl LastTransition {
    fn from_generation(&self) -> u64 {
        match self {
            Self::Update {
                from_generation, ..
            }
            | Self::Rollback {
                from_generation, ..
            }
            | Self::Remove {
                from_generation, ..
            } => *from_generation,
        }
    }
}

// A serde Option field normally accepts a missing key as None. The explicit
// deserialize_with hook makes absence of the *field* an error while still
// permitting the literal JSON null. It is used on BOTH required slots.
fn required_nullable<'de, D: Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<Revision>, D::Error> {
    Option::<Revision>::deserialize(de)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct RecordV2 {
    schema: u32,
    id: String,
    token: String,
    account: Account,
    generation: u64,
    state: State,
    current: Option<Revision>,
    previous: Option<Revision>,
    retired: Vec<Revision>,
    last_transition: LastTransition,
}
impl<'de> Deserialize<'de> for RecordV2 {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: u32,
            id: String,
            token: String,
            account: Account,
            generation: u64,
            state: State,
            #[serde(deserialize_with = "required_nullable")]
            current: Option<Revision>,
            #[serde(deserialize_with = "required_nullable")]
            previous: Option<Revision>,
            retired: Vec<Revision>,
            last_transition: LastTransition,
        }
        let w: Wire = policy::object(de)?;
        Ok(Self {
            schema: w.schema,
            id: w.id,
            token: w.token,
            account: w.account,
            generation: w.generation,
            state: w.state,
            current: w.current,
            previous: w.previous,
            retired: w.retired,
            last_transition: w.last_transition,
        })
    }
}
impl RecordV2 {
    fn owned(&self) -> impl Iterator<Item = &Revision> {
        self.current
            .iter()
            .chain(self.previous.iter())
            .chain(self.retired.iter())
    }
    fn validate(&self, expected_token: &str) -> Result<()> {
        binding(&self.id, &self.token, &self.account, expected_token)?;
        let from_generation = self.last_transition.from_generation();
        if self.schema != SCHEMA
            || self.generation < 2
            || from_generation == 0
            || from_generation.checked_add(1) != Some(self.generation)
        {
            return Err(INVALID.into());
        }
        match self.state {
            State::Installed
                if self.current.is_none()
                    || self.previous.is_none()
                    || self.retired.len() > MAX_RETIRED_INSTALLED
                    // Every installed record must retain one generation for
                    // a logical removal, even if no more updates are possible.
                    || self.generation == u64::MAX =>
            {
                return Err(INVALID.into());
            }
            State::Removed
                if self.current.is_some()
                    || self.previous.is_some()
                    || self.retired.len() > MAX_RETIRED_REMOVED =>
            {
                return Err(INVALID.into());
            }
            _ => {}
        }
        // A digest reserves an object once regardless of publisher. Rows
        // are disjoint across current, previous and the one retired ledger.
        let mut seen = BTreeSet::new();
        for row in self.owned() {
            row.validate()?;
            if !seen.insert(row.sha256.as_str()) {
                return Err(INVALID.into());
            }
        }
        if self
            .retired
            .windows(2)
            .any(|pair| pair[0].sha256 >= pair[1].sha256)
        {
            return Err(INVALID.into());
        }
        // Generation one owns exactly one row. Only Update adds a row;
        // Rollback and logical Remove retain all rows. Without a supported
        // prune transition, every later Update also retires its previous.
        let total_owned = u64::try_from(seen.len()).map_err(|_| INVALID)?;
        let positive = |from: &RevisionId,
                        to: &RevisionId,
                        p: &str,
                        nofile: u32,
                        plan: &str|
         -> Result<&Revision> {
            from.validate()?;
            to.validate()?;
            if self.state != State::Installed
                || !valid_hashes(&[p, plan])
                || !valid_nofile(nofile)
                || from.sha256 == to.sha256
                || !self.previous.as_ref().is_some_and(|row| row.matches(from))
            {
                return Err(INVALID.into());
            }
            self.current
                .as_ref()
                .filter(|row| row.matches(to))
                .ok_or_else(|| INVALID.into())
        };
        match &self.last_transition {
            LastTransition::Update {
                from,
                to,
                policy_sha256,
                limit_nofile,
                plan_sha256,
                ..
            } => {
                let materialized = positive(from, to, policy_sha256, *limit_nofile, plan_sha256)?;
                // A newly materialized row's historical authorization is
                // exactly this fresh update plan, not another plan hash.
                if materialized.policy_sha256 != *policy_sha256
                    || materialized.effective.limit_nofile != *limit_nofile
                    || materialized.install_plan_sha256 != *plan_sha256
                    || total_owned > self.generation
                    || (from_generation == 1 && !self.retired.is_empty())
                    || (from_generation >= 2 && self.retired.is_empty())
                {
                    return Err(INVALID.into());
                }
            }
            LastTransition::Rollback {
                from,
                to,
                policy_sha256,
                limit_nofile,
                plan_sha256,
                ..
            } => {
                if from_generation < 2 || total_owned > from_generation {
                    return Err(INVALID.into());
                }
                // Fresh policy/H/nofile belong to the transition only.
                positive(from, to, policy_sha256, *limit_nofile, plan_sha256)?;
            }
            LastTransition::Remove {
                from, plan_sha256, ..
            } => {
                from.validate()?;
                if self.state != State::Removed
                    || !valid_sha(plan_sha256)
                    || !self.retired.iter().any(|row| row.matches(from))
                    || total_owned > from_generation
                    || (from_generation == 1 && self.retired.len() != 1)
                    || (from_generation >= 2 && self.retired.len() < 2)
                {
                    return Err(INVALID.into());
                }
            }
        }
        Ok(())
    }
}

/// A validated old v1 record's in-memory semantics, with its original raw
/// bytes held separately. Never fabricate a schema-1 Record from schema-2.
struct Legacy {
    id: String,
    token: String,
    account: Account,
    current: Revision,
}
enum Body {
    V1(Legacy),
    V2(RecordV2),
}

/// Metadata image of one exact canonical on-disk record. For v1 the raw
/// bytes are retained verbatim; only an explicit logical transition returns
/// a new v2 image. Nothing here writes or migrates an existing record.
pub(super) struct RevisionRecord {
    body: Body,
    bytes: Vec<u8>,
    sha256: String,
}
impl RevisionRecord {
    pub(super) fn decode(bytes: &[u8], expected_token: &str) -> Result<Self> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_RECORD || !valid_sha(expected_token) {
            return Err(INVALID.into());
        }
        // These are different strict named-object shapes. A valid v1
        // parse that fails its own validation/canonical check is rejected,
        // not interpreted as v2. Unknown/duplicate fields reject both.
        if let Ok(v1) = serde_json::from_slice::<Record>(bytes) {
            let row = Revision::from_install_record(&v1, expected_token)?;
            binding(&v1.id, &v1.token, &v1.account, expected_token)?;
            if serde_json::to_vec(&v1)? != bytes {
                return Err("noncanonical service record".into());
            }
            return Ok(Self {
                body: Body::V1(Legacy {
                    id: v1.id,
                    token: v1.token,
                    account: v1.account,
                    current: row,
                }),
                bytes: bytes.to_vec(),
                sha256: raw_sha256(bytes),
            });
        }
        let body: RecordV2 = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let result = Self::new_v2(body, expected_token)?;
        if result.bytes != bytes {
            return Err("noncanonical service revision record".into());
        }
        Ok(result)
    }
    fn new_v2(body: RecordV2, expected_token: &str) -> Result<Self> {
        body.validate(expected_token)?;
        let bytes = serde_json::to_vec(&body)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_RECORD {
            return Err(INVALID.into());
        }
        Ok(Self {
            sha256: raw_sha256(&bytes),
            bytes,
            body: Body::V2(body),
        })
    }
    pub(super) fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(super) fn raw_record_sha256(&self) -> &str {
        &self.sha256
    }
    pub(super) fn schema(&self) -> u32 {
        match &self.body {
            Body::V1(_) => 1,
            Body::V2(_) => SCHEMA,
        }
    }
    pub(super) fn id(&self) -> &str {
        match &self.body {
            Body::V1(v) => &v.id,
            Body::V2(v) => &v.id,
        }
    }
    pub(super) fn token(&self) -> &str {
        match &self.body {
            Body::V1(v) => &v.token,
            Body::V2(v) => &v.token,
        }
    }
    pub(super) fn account(&self) -> &Account {
        match &self.body {
            Body::V1(v) => &v.account,
            Body::V2(v) => &v.account,
        }
    }
    pub(super) fn generation(&self) -> u64 {
        match &self.body {
            Body::V1(_) => 1,
            Body::V2(v) => v.generation,
        }
    }
    pub(super) fn state(&self) -> State {
        match &self.body {
            Body::V1(_) => State::Installed,
            Body::V2(v) => v.state,
        }
    }
    /// Current metadata only, never an admission or proof of object custody.
    pub(super) fn current(&self) -> Option<&Revision> {
        match &self.body {
            Body::V1(v) => Some(&v.current),
            Body::V2(v) => v.current.as_ref(),
        }
    }
    pub(super) fn previous(&self) -> Option<&Revision> {
        match &self.body {
            Body::V1(_) => None,
            Body::V2(v) => v.previous.as_ref(),
        }
    }
    pub(super) fn retired(&self) -> &[Revision] {
        match &self.body {
            Body::V1(_) => &[],
            Body::V2(v) => &v.retired,
        }
    }
    pub(super) fn last_transition(&self) -> Option<&LastTransition> {
        match &self.body {
            Body::V1(_) => None,
            Body::V2(v) => Some(&v.last_transition),
        }
    }
    /// All D reservations, including removed/retired rows, for the future
    /// one global inventory. This does not assert any actual object exists.
    pub(super) fn owned_revisions(&self) -> impl Iterator<Item = &Revision> {
        self.current()
            .into_iter()
            .chain(self.previous())
            .chain(self.retired().iter())
    }
    fn checked_predecessor(&self, expected: &ExpectedCurrent) -> Result<(&Revision, u64)> {
        let current = self.current().ok_or(STALE)?;
        if self.state() != State::Installed
            || self.generation() != expected.generation
            || self.raw_record_sha256() != expected.record_sha256
            || !current.matches(&expected.identity)
        {
            return Err(STALE.into());
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or("service revision generation exhausted")?;
        Ok((current, generation))
    }
    fn checked_positive_predecessor(&self, expected: &ExpectedCurrent) -> Result<(&Revision, u64)> {
        let (current, generation) = self.checked_predecessor(expected)?;
        if generation == u64::MAX {
            return Err(FINAL_GENERATION.into());
        }
        Ok((current, generation))
    }
    fn successor(
        &self,
        generation: u64,
        state: State,
        current: Option<Revision>,
        previous: Option<Revision>,
        retired: Vec<Revision>,
        last_transition: LastTransition,
    ) -> Result<Self> {
        Self::new_v2(
            RecordV2 {
                schema: SCHEMA,
                id: self.id().to_owned(),
                token: self.token().to_owned(),
                account: self.account().clone(),
                generation,
                state,
                current,
                previous,
                retired,
                last_transition,
            },
            self.token(),
        )
    }
    /// Logical metadata successor only. The actual caller must separately
    /// verify/admit/materialize the exact target and bind the approved plan.
    /// A D already reserved in any slot is NOT a fresh update (even if the
    /// publisher differs); previous is handled only by explicit rollback.
    pub(super) fn updated(
        &self,
        expected: &ExpectedCurrent,
        expected_target: &RevisionId,
        materialization: &MaterializationMetadata,
        fresh: &TransitionFacts,
    ) -> Result<Self> {
        let (current, generation) = self.checked_positive_predecessor(expected)?;
        fresh.validate()?;
        expected_target.validate()?;
        if materialization.id != self.id()
            || materialization.token != self.token()
            || materialization.account != *self.account()
            || !materialization.row.matches(expected_target)
            || self
                .owned_revisions()
                .any(|row| row.sha256 == expected_target.sha256)
            || materialization.row.policy_sha256 != fresh.policy_sha256
            || materialization.row.install_plan_sha256 != fresh.plan_sha256
            || materialization.row.effective.limit_nofile != fresh.limit_nofile
        {
            return Err("service update materialization differs from exact distinct approved target metadata".into());
        }
        let mut retired = self.retired().to_vec();
        if let Some(previous) = self.previous() {
            if retired.len() >= MAX_RETIRED_INSTALLED {
                return Err(CAPACITY.into());
            }
            retired.push(previous.clone());
            retired.sort_by(|a, b| a.sha256.cmp(&b.sha256));
        }
        self.successor(
            generation,
            State::Installed,
            Some(materialization.row.clone()),
            Some(current.clone()),
            retired,
            LastTransition::Update {
                from_generation: self.generation(),
                from: current.identity(),
                to: expected_target.clone(),
                policy_sha256: fresh.policy_sha256.clone(),
                limit_nofile: fresh.limit_nofile,
                plan_sha256: fresh.plan_sha256.clone(),
            },
        )
    }
    /// Exact previous swap. Newly admitted nofile and policy/H are recorded
    /// only in the transition; neither old immutable row is ever rewritten.
    pub(super) fn rolled_back(
        &self,
        expected: &ExpectedCurrent,
        expected_previous: &RevisionId,
        fresh: &TransitionFacts,
    ) -> Result<Self> {
        let (current, generation) = self.checked_positive_predecessor(expected)?;
        fresh.validate()?;
        expected_previous.validate()?;
        let previous = self
            .previous()
            .filter(|row| row.matches(expected_previous))
            .ok_or(STALE)?;
        self.successor(
            generation,
            State::Installed,
            Some(previous.clone()),
            Some(current.clone()),
            self.retired().to_vec(),
            LastTransition::Rollback {
                from_generation: self.generation(),
                from: current.identity(),
                to: previous.identity(),
                policy_sha256: fresh.policy_sha256.clone(),
                limit_nofile: fresh.limit_nofile,
                plan_sha256: fresh.plan_sha256.clone(),
            },
        )
    }
    /// Logical tombstone. Reserve every original D and account/data/config
    /// identity. No current/previous and no positive authority remain.
    /// No policy/NSS/actual file deletion is needed or performed here.
    pub(super) fn removed(&self, expected: &ExpectedCurrent, plan_sha256: &str) -> Result<Self> {
        let (current, generation) = self.checked_predecessor(expected)?;
        if !valid_sha(plan_sha256) {
            return Err(INVALID.into());
        }
        let mut retired = self.owned_revisions().cloned().collect::<Vec<_>>();
        if retired.len() > MAX_RETIRED_REMOVED {
            return Err(CAPACITY.into());
        }
        retired.sort_by(|a, b| a.sha256.cmp(&b.sha256));
        self.successor(
            generation,
            State::Removed,
            None,
            None,
            retired,
            LastTransition::Remove {
                from_generation: self.generation(),
                from: current.identity(),
                plan_sha256: plan_sha256.to_owned(),
            },
        )
    }
}

/// Exact expected metadata from the independent approved transition plan.
/// Not a lock, policy, file, manager or authorization proof. Bind the raw
/// predecessor as well as generation and D/P so same-build ABA cannot pass.
pub(super) struct ExpectedCurrent {
    generation: u64,
    identity: RevisionId,
    record_sha256: String,
}
impl ExpectedCurrent {
    pub(super) fn new(generation: u64, identity: RevisionId, record_sha256: &str) -> Result<Self> {
        identity.validate()?;
        if generation == 0 || !valid_sha(record_sha256) {
            return Err(INVALID.into());
        }
        Ok(Self {
            generation,
            identity,
            record_sha256: record_sha256.to_owned(),
        })
    }
}

/// Exact fresh transition facts, after independent positive policy admission
/// and plan approval in the future caller. This constructor validates only
/// syntax/bounds; it explicitly does NOT admit a package or grant rights.
pub(super) struct TransitionFacts {
    policy_sha256: String,
    limit_nofile: u32,
    plan_sha256: String,
}
impl TransitionFacts {
    pub(super) fn new(policy_sha256: &str, limit_nofile: u32, plan_sha256: &str) -> Result<Self> {
        let value = Self {
            policy_sha256: policy_sha256.to_owned(),
            limit_nofile,
            plan_sha256: plan_sha256.to_owned(),
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if !valid_hashes(&[&self.policy_sha256, &self.plan_sha256])
            || !valid_nofile(self.limit_nofile)
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

/// Projection of exact S2-shaped materialization metadata. The original
/// verified package, policy, plan, actual object and custody remain separate
/// checks; a value of this type is never their substitute. Reuses the
/// existing internal Record shape without constructing a fake v1 output or
/// a second registry. The update caller supplies the newly admitted facts.
pub(super) struct MaterializationMetadata {
    id: String,
    token: String,
    account: Account,
    row: Revision,
}
impl MaterializationMetadata {
    /// Projection of exact newly verified/admitted target metadata. The
    /// caller supplies the freshly computed approved transition H, not a
    /// synthetic schema-1 record or an invented historical install plan.
    /// This pure value is not materialization/custody/permission proof.
    pub(super) fn from_target(
        original: &RevisionRecord,
        identity: &RevisionId,
        manifest_sha256: &str,
        artifact_sha256: &str,
        fresh: &TransitionFacts,
        resources: Resources,
    ) -> Result<Self> {
        binding(
            original.id(),
            original.token(),
            original.account(),
            original.token(),
        )?;
        identity.validate()?;
        fresh.validate()?;
        if original.state() != State::Installed || original.current().is_none() {
            return Err(INVALID.into());
        }
        let row = Revision {
            sha256: identity.sha256().to_owned(),
            publisher: identity.publisher().to_owned(),
            manifest_sha256: manifest_sha256.to_owned(),
            artifact_sha256: artifact_sha256.to_owned(),
            policy_sha256: fresh.policy_sha256.clone(),
            install_plan_sha256: fresh.plan_sha256.clone(),
            effective: Effective {
                resources,
                limit_nofile: fresh.limit_nofile,
            },
        };
        row.validate()?;
        Ok(Self {
            id: original.id().to_owned(),
            token: original.token().to_owned(),
            account: original.account().clone(),
            row,
        })
    }

    pub(super) fn from_install_facts(facts: &Record, expected_token: &str) -> Result<Self> {
        binding(&facts.id, &facts.token, &facts.account, expected_token)?;
        Ok(Self {
            id: facts.id.clone(),
            token: facts.token.clone(),
            account: facts.account.clone(),
            row: Revision::from_install_record(facts, expected_token)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bundle_core::service::{MIN_MEMORY_BYTES, Network};

    fn hash(n: u64) -> String {
        format!("{n:064x}")
    }
    fn facts(d: u64, p: u64, policy: u64, nofile: u32, plan: u64) -> Record {
        let id = "org.example.revisions".to_owned();
        let token = policy::token(&id).unwrap();
        Record {
            schema: 1,
            id,
            token: token.clone(),
            sha256: hash(d),
            publisher: hash(p),
            manifest_sha256: hash(1000 + d),
            artifact_sha256: hash(2000 + d),
            policy_sha256: hash(policy),
            install_plan_sha256: hash(plan),
            account: Account {
                name: policy::account_name(&token).unwrap(),
                uid: 1001,
                gid: 1002,
            },
            effective: Effective {
                resources: Resources {
                    network: Network::None,
                    cpu_quota_percent: 50,
                    memory_max_bytes: MIN_MEMORY_BYTES,
                    tasks_max: 16,
                },
                limit_nofile: nofile,
            },
        }
    }
    fn initial() -> RevisionRecord {
        let record = facts(1, 11, 101, 64, 201);
        RevisionRecord::decode(&serde_json::to_vec(&record).unwrap(), &record.token).unwrap()
    }
    fn expected(record: &RevisionRecord) -> ExpectedCurrent {
        ExpectedCurrent::new(
            record.generation(),
            record.current().unwrap().identity(),
            record.raw_record_sha256(),
        )
        .unwrap()
    }
    fn update(
        record: &RevisionRecord,
        d: u64,
        p: u64,
        policy: u64,
        nofile: u32,
        plan: u64,
    ) -> Result<RevisionRecord> {
        let target = facts(d, p, policy, nofile, plan);
        record.updated(
            &expected(record),
            &RevisionId::new(&target.sha256, &target.publisher)?,
            &MaterializationMetadata::from_install_facts(&target, record.token())?,
            &TransitionFacts::new(&target.policy_sha256, nofile, &target.install_plan_sha256)?,
        )
    }
    fn body(record: &RevisionRecord) -> RecordV2 {
        match &record.body {
            Body::V2(v) => v.clone(),
            _ => panic!("expected v2"),
        }
    }
    fn roundtrip(record: &RevisionRecord) -> RevisionRecord {
        let decoded = RevisionRecord::decode(record.canonical_bytes(), record.token()).unwrap();
        assert_eq!(decoded.canonical_bytes(), record.canonical_bytes());
        assert_eq!(decoded.raw_record_sha256(), record.raw_record_sha256());
        decoded
    }
    #[test]
    fn exact_v1_bytes_semantic_generation_one_no_migration() {
        let original = facts(1, 11, 101, 64, 201);
        let bytes = serde_json::to_vec(&original).unwrap();
        let parsed = RevisionRecord::decode(&bytes, &original.token).unwrap();
        assert_eq!(parsed.schema(), 1);
        assert_eq!(parsed.generation(), 1);
        assert_eq!(parsed.state(), State::Installed);
        assert_eq!(parsed.canonical_bytes(), bytes);
        assert_eq!(parsed.raw_record_sha256(), raw_sha256(&bytes));
        assert_eq!(
            parsed.current().unwrap(),
            &Revision::from_install_record(&original, &original.token).unwrap()
        );
        assert!(parsed.previous().is_none());
        assert!(parsed.retired().is_empty());
        assert!(parsed.last_transition().is_none());
        assert_eq!(parsed.owned_revisions().count(), 1);
        let mut with_newline = bytes.clone();
        with_newline.push(b'\n');
        assert!(RevisionRecord::decode(&with_newline, &original.token).is_err());
        assert!(RevisionRecord::decode(&bytes, &hash(99)).is_err());
        assert!(
            RevisionRecord::decode(&vec![b' '; MAX_RECORD as usize + 1], &original.token).is_err()
        );
        assert_eq!(roundtrip(&parsed).schema(), 1);
    }
    #[test]
    fn direct_target_metadata_does_not_synthesize_a_legacy_record() -> Result<()> {
        let old = initial();
        let original = old.canonical_bytes().to_vec();
        let target = facts(2, 22, 102, 128, 202);
        let identity = RevisionId::new(&target.sha256, &target.publisher)?;
        let fresh = TransitionFacts::new(
            &target.policy_sha256,
            target.effective.limit_nofile,
            &target.install_plan_sha256,
        )?;
        let metadata = MaterializationMetadata::from_target(
            &old,
            &identity,
            &target.manifest_sha256,
            &target.artifact_sha256,
            &fresh,
            target.effective.resources.clone(),
        )?;
        let next = roundtrip(&old.updated(&expected(&old), &identity, &metadata, &fresh)?);
        // Same exact transition shape as the original bounded fixture,
        // but no production caller has to fabricate a v1 Record.
        assert_eq!(
            next.canonical_bytes(),
            update(&old, 2, 22, 102, 128, 202)?.canonical_bytes()
        );
        assert_eq!(old.canonical_bytes(), original);
        assert_eq!(next.previous(), old.current());
        assert_eq!(next.account(), old.account());
        let current = next.current().unwrap();
        assert_eq!(
            current.materialization_plan_sha256(),
            &target.install_plan_sha256
        );
        assert_eq!(
            current.materialization_policy_sha256(),
            &target.policy_sha256
        );
        assert_eq!(current.materialization_limit_nofile(), 128);
        assert!(
            MaterializationMetadata::from_target(
                &old,
                &identity,
                "invalid",
                &target.artifact_sha256,
                &fresh,
                target.effective.resources.clone(),
            )
            .is_err()
        );
        let mut invalid_resources = target.effective.resources.clone();
        invalid_resources.memory_max_bytes = 0;
        assert!(
            MaterializationMetadata::from_target(
                &old,
                &identity,
                &target.manifest_sha256,
                &target.artifact_sha256,
                &fresh,
                invalid_resources,
            )
            .is_err()
        );
        let removed = old.removed(&expected(&old), &hash(303))?;
        assert!(
            MaterializationMetadata::from_target(
                &removed,
                &identity,
                &target.manifest_sha256,
                &target.artifact_sha256,
                &fresh,
                target.effective.resources,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn exact_update_rollback_preserve_history_and_reject_aba() -> Result<()> {
        let a = initial();
        let expect_a = expected(&a);
        let original_a = a.current().unwrap().clone();
        let b = roundtrip(&update(&a, 2, 22, 102, 128, 202)?);
        assert_eq!(b.schema(), 2);
        assert_eq!(b.generation(), 2);
        assert_eq!(b.previous(), Some(&original_a));
        assert!(b.retired().is_empty());
        let original_b = b.current().unwrap().clone();
        assert_eq!(original_b.materialization_limit_nofile(), 128);
        let fresh = TransitionFacts::new(&hash(103), 32, &hash(203))?;
        let back = roundtrip(&b.rolled_back(&expected(&b), &original_a.identity(), &fresh)?);
        assert_eq!(back.generation(), 3);
        assert_eq!(back.current(), Some(&original_a));
        assert_eq!(back.previous(), Some(&original_b));
        let Some(LastTransition::Rollback {
            from_generation,
            from,
            to,
            policy_sha256,
            limit_nofile,
            plan_sha256,
        }) = back.last_transition()
        else {
            panic!("rollback")
        };
        assert_eq!(*from_generation, 2);
        assert_eq!(*from, original_b.identity());
        assert_eq!(*to, original_a.identity());
        assert_eq!(policy_sha256, &hash(103));
        assert_eq!(*limit_nofile, 32);
        assert_eq!(plan_sha256, &hash(203));
        assert_eq!(original_a.materialization_limit_nofile(), 64);
        assert!(
            back.rolled_back(&expect_a, &original_b.identity(), &fresh)
                .is_err()
        );
        let wrong_raw = ExpectedCurrent::new(
            back.generation(),
            original_a.identity(),
            a.raw_record_sha256(),
        )?;
        assert!(
            back.rolled_back(&wrong_raw, &original_b.identity(), &fresh)
                .is_err()
        );
        assert!(
            back.rolled_back(
                &expected(&back),
                &RevisionId::new(&hash(2), &hash(999))?,
                &fresh
            )
            .is_err()
        );
        assert_eq!(a.schema(), 1);
        assert_eq!(a.current(), Some(&original_a));
        Ok(())
    }
    #[test]
    fn new_update_requires_exact_target_binding_and_fresh_materialization() -> Result<()> {
        let a = initial();
        let b = update(&a, 2, 22, 102, 128, 202)?;
        let c = update(&b, 3, 33, 103, 64, 203)?;
        assert_eq!(c.retired()[0].sha256(), &hash(1));
        for (d, p) in [(1, 999), (2, 222), (3, 333)] {
            assert!(update(&c, d, p, 104, 32, 204).is_err());
        }
        let candidate = facts(4, 44, 104, 512, 204);
        let metadata = MaterializationMetadata::from_install_facts(&candidate, c.token())?;
        let to = RevisionId::new(&candidate.sha256, &candidate.publisher)?;
        for (p, n, h) in [(105, 512, 204), (104, 32, 204), (104, 512, 205)] {
            assert!(
                c.updated(
                    &expected(&c),
                    &to,
                    &metadata,
                    &TransitionFacts::new(&hash(p), n, &hash(h))?
                )
                .is_err()
            );
        }
        let same_p_wrong_d = RevisionId::new(&hash(5), &candidate.publisher)?;
        assert!(
            c.updated(
                &expected(&c),
                &same_p_wrong_d,
                &metadata,
                &TransitionFacts::new(&hash(104), 512, &hash(204))?
            )
            .is_err()
        );
        let mut other_account = candidate.clone();
        other_account.account.uid += 1;
        let wrong = MaterializationMetadata::from_install_facts(&other_account, c.token())?;
        assert!(
            c.updated(
                &expected(&c),
                &to,
                &wrong,
                &TransitionFacts::new(&hash(104), 512, &hash(204))?
            )
            .is_err()
        );
        let mut other_service = candidate.clone();
        other_service.id = "org.example.other".to_owned();
        other_service.token = policy::token(&other_service.id)?;
        other_service.account.name = policy::account_name(&other_service.token)?;
        let other =
            MaterializationMetadata::from_install_facts(&other_service, &other_service.token)?;
        assert!(
            c.updated(
                &expected(&c),
                &to,
                &other,
                &TransitionFacts::new(&hash(104), 512, &hash(204))?
            )
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn ledger_bound_reserved_two_for_removed_state_no_reinstall() -> Result<()> {
        let mut record = initial();
        // Reverse digest order demonstrates deterministic ledger sorting,
        // not insertion order; exactly 8 retired + 2 live rows.
        for d in (2..=10).rev() {
            record = update(&record, d, d + 100, d + 200, 64, d + 300)?;
        }
        assert_eq!(record.retired().len(), MAX_RETIRED_INSTALLED);
        assert_eq!(record.owned_revisions().count(), MAX_RETIRED_REMOVED);
        assert!(
            record
                .retired()
                .windows(2)
                .all(|p| p[0].sha256() < p[1].sha256())
        );
        assert!(update(&record, 11, 111, 211, 64, 311).is_err());
        let account = record.account().clone();
        let mut all = record.owned_revisions().cloned().collect::<Vec<_>>();
        all.sort_by(|a, b| a.sha256.cmp(&b.sha256));
        let selected = record.current().unwrap().identity();
        let removed = roundtrip(&record.removed(&expected(&record), &hash(400))?);
        assert_eq!(removed.state(), State::Removed);
        assert_eq!(removed.generation(), record.generation() + 1);
        assert!(removed.current().is_none() && removed.previous().is_none());
        assert_eq!(removed.retired(), all);
        assert_eq!(removed.account(), &account);
        assert_eq!(removed.owned_revisions().count(), MAX_RETIRED_REMOVED);
        let Some(LastTransition::Remove {
            from, plan_sha256, ..
        }) = removed.last_transition()
        else {
            panic!("remove")
        };
        assert_eq!(from, &selected);
        assert_eq!(plan_sha256, &hash(400));
        assert!(removed.removed(&expected(&record), &hash(401)).is_err());
        assert!(
            removed
                .rolled_back(
                    &expected(&record),
                    &selected,
                    &TransitionFacts::new(&hash(9), 32, &hash(401))?
                )
                .is_err()
        );
        let new = facts(11, 111, 211, 64, 311);
        assert!(
            removed
                .updated(
                    &expected(&record),
                    &RevisionId::new(&new.sha256, &new.publisher)?,
                    &MaterializationMetadata::from_install_facts(&new, removed.token())?,
                    &TransitionFacts::new(&new.policy_sha256, 64, &new.install_plan_sha256)?
                )
                .is_err()
        );
        let first = initial();
        let first_removed = roundtrip(&first.removed(&expected(&first), &hash(404))?);
        assert_eq!(first_removed.retired().len(), 1);
        assert_eq!(first_removed.generation(), 2);
        Ok(())
    }
    #[test]
    fn strict_map_only_nullable_required_and_nested_keys() -> Result<()> {
        let a = initial();
        let b = update(&a, 2, 22, 102, 64, 202)?;
        let removed = a.removed(&expected(&a), &hash(300))?;
        let text = std::str::from_utf8(removed.canonical_bytes())?;
        assert!(text.contains("\"current\":null,\"previous\":null"));
        for modified in [
            text.replacen("\"current\":null,", "", 1),
            text.replacen("\"previous\":null,", "", 1),
            text.replacen("\"current\":null", "\"current\":[]", 1),
            text.replacen("\"previous\":null", "\"previous\":false", 1),
            text.replacen("\"state\":\"removed\"", "\"state\":null", 1),
            text.replacen("\"generation\":2", "\"generation\":2,\"generation\":2", 1),
            text.replacen("\"schema\":2", "\"schema\":2,\"unknown\":0", 1),
            text.replacen(
                "\"operation\":\"remove\"",
                "\"operation\":\"remove\",\"operation\":\"remove\"",
                1,
            ),
            text.replacen(
                "\"operation\":\"remove\"",
                "\"operation\":\"remove\",\"policy_sha256\":null",
                1,
            ),
            text.replacen(
                "\"limit_nofile\":64",
                "\"limit_nofile\":64,\"limit_nofile\":64",
                1,
            ),
            text.replacen(
                "\"network\":\"none\"",
                "\"network\":\"none\",\"bogus\":true",
                1,
            ),
            text.replacen("\"uid\":1001", "\"uid\":1001,\"uid\":1001", 1),
        ] {
            assert_ne!(modified, text);
            // Structural reject directly, not merely noncanonical ordering.
            assert!(
                serde_json::from_str::<RecordV2>(&modified).is_err(),
                "strict map accepted {modified}"
            );
            assert!(RevisionRecord::decode(modified.as_bytes(), a.token()).is_err());
        }
        let v: serde_json::Value = serde_json::from_slice(b.canonical_bytes())?;
        let row = &v["current"];
        let arr = serde_json::json!([
            row["sha256"],
            row["publisher"],
            row["manifest_sha256"],
            row["artifact_sha256"],
            row["policy_sha256"],
            row["install_plan_sha256"],
            row["effective"]
        ]);
        assert!(serde_json::from_value::<Revision>(arr).is_err());
        assert!(serde_json::from_str::<LastTransition>("[\"remove\",1]").is_err());
        assert!(serde_json::from_str::<RevisionId>("[\"a\",\"b\"]").is_err());
        let noncanonical = serde_json::to_vec_pretty(&body(&b))?;
        assert!(serde_json::from_slice::<RecordV2>(&noncanonical).is_ok());
        assert!(RevisionRecord::decode(&noncanonical, a.token()).is_err());
        Ok(())
    }
    #[test]
    fn semantic_invalid_records_fail_even_if_canonical() -> Result<()> {
        let a = initial();
        let b = update(&a, 2, 22, 102, 128, 202)?;
        let c = update(&b, 3, 33, 103, 64, 203)?;
        let mut fake = body(&c);
        fake.generation += 1;
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.account.gid = 0;
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.retired.push(fake.previous.as_ref().unwrap().clone());
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.current.as_mut().unwrap().effective.limit_nofile = 4097;
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        // Both values are individually valid; the latest update must still
        // bind the newly materialized row's exact approved nofile.
        fake.current.as_mut().unwrap().effective.limit_nofile = 128;
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.current.as_mut().unwrap().policy_sha256 = hash(888);
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.current.as_mut().unwrap().install_plan_sha256 = hash(888);
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.previous = None;
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let mut fake = body(&c);
        fake.state = State::Removed;
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let d = update(&c, 4, 44, 104, 64, 204)?;
        let mut fake = body(&d);
        fake.retired.reverse();
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        let removed = a.removed(&expected(&a), &hash(300))?;
        let mut fake = body(&removed);
        fake.retired.clear();
        assert!(RevisionRecord::decode(&serde_json::to_vec(&fake)?, a.token()).is_err());
        Ok(())
    }
    #[test]
    fn canonical_revision_counts_must_be_reachable_without_prune() -> Result<()> {
        fn reject(fake: &RecordV2, token: &str) -> Result<()> {
            // The JSON is exactly the codec's canonical serialization and
            // structurally valid, so the rejection must be semantic.
            let bytes = serde_json::to_vec(fake)?;
            assert_eq!(serde_json::from_slice::<RecordV2>(&bytes)?, *fake);
            assert_eq!(
                RevisionRecord::decode(&bytes, token)
                    .err()
                    .expect("unreachable revision history")
                    .to_string(),
                INVALID
            );
            Ok(())
        }
        let a = initial();
        let b = roundtrip(&update(&a, 2, 22, 102, 64, 202)?);
        let c = roundtrip(&update(&b, 3, 33, 103, 64, 203)?);
        assert!(b.retired().is_empty());
        assert_eq!(c.retired().len(), 1);

        // Even a rollback before an update cannot remove the previous row.
        let mut missing_retired = body(&c);
        missing_retired.retired.clear();
        reject(&missing_retired, a.token())?;

        // An update cannot have materialized more distinct objects than
        // its generation, even with correctly ordered independent rows.
        let fourth = Revision::from_install_record(&facts(4, 44, 104, 64, 204), a.token())?;
        let mut excess_first_update = body(&b);
        excess_first_update.retired.push(fourth.clone());
        reject(&excess_first_update, a.token())?;
        let mut excess_update = body(&c);
        excess_update.retired.push(fourth.clone());
        assert_eq!(excess_update.owned().count(), 4);
        reject(&excess_update, a.token())?;

        // Rollback and Remove add no objects of their own: compare with
        // the predecessor generation, not the successor generation.
        let fresh = TransitionFacts::new(&hash(105), 64, &hash(205))?;
        let back =
            roundtrip(&b.rolled_back(&expected(&b), &a.current().unwrap().identity(), &fresh)?);
        assert!(back.retired().is_empty());
        let mut excess_rollback = body(&back);
        excess_rollback.retired.push(fourth.clone());
        assert_eq!(excess_rollback.owned().count(), 3);
        reject(&excess_rollback, a.token())?;
        let removed = roundtrip(&b.removed(&expected(&b), &hash(300))?);
        let mut excess_remove = body(&removed);
        excess_remove.retired.push(fourth);
        assert_eq!(excess_remove.owned().count(), 3);
        reject(&excess_remove, a.token())?;

        // A genuine later update from a rollback owns fewer rows than its
        // generation but still retires the old previous exactly once.
        let after_rollback = roundtrip(&update(&back, 3, 33, 103, 64, 203)?);
        assert_eq!(after_rollback.generation(), 4);
        assert_eq!(after_rollback.owned_revisions().count(), 3);
        assert_eq!(after_rollback.retired()[0], *b.current().unwrap());
        Ok(())
    }
    #[test]
    fn unsupported_prune_history_and_impossible_remove() -> Result<()> {
        let a = initial();
        let b = update(&a, 2, 22, 102, 64, 202)?;
        let removed = b.removed(&expected(&b), &hash(300))?;
        // Later completed prune histories are not an accepted wire shape
        // until their actual durable cleanup protocol is implemented.
        let unknown = serde_json::json!({"operation":"prune_retired", "from_generation":3,
            "retired": {"sha256":hash(1), "publisher":hash(11)}, "plan_sha256":hash(301)});
        assert!(serde_json::from_value::<LastTransition>(unknown.clone()).is_err());
        let mut invalid: serde_json::Value = serde_json::from_slice(removed.canonical_bytes())?;
        invalid["last_transition"] = unknown;
        let error = RevisionRecord::decode(&serde_json::to_vec(&invalid)?, a.token())
            .err()
            .expect("reject prune");
        assert_eq!(error.to_string(), INVALID);
        // A v2 installed record had both selected slots; its logical
        // remove retains both. Dropping even the non-selected old row is
        // an impossible v2 history in this version.
        let mut invalid = body(&removed);
        invalid.retired.retain(|row| row.sha256 == hash(2));
        assert_eq!(invalid.retired.len(), 1);
        assert!(RevisionRecord::decode(&serde_json::to_vec(&invalid)?, a.token()).is_err());
        Ok(())
    }
    #[test]
    fn final_generation_is_reserved_for_logical_remove() -> Result<()> {
        let a = initial();
        let b = update(&a, 2, 22, 102, 64, 202)?;
        let fresh = TransitionFacts::new(&hash(104), 128, &hash(204))?;
        let back = b.rolled_back(&expected(&b), &a.current().unwrap().identity(), &fresh)?;
        // Repeated exact rollback swaps can reach arbitrarily high
        // generations without adding or rewriting any historical rows.
        let mut near_end = body(&back);
        near_end.generation = u64::MAX - 2;
        let LastTransition::Rollback {
            from_generation, ..
        } = &mut near_end.last_transition
        else {
            panic!("rollback")
        };
        *from_generation = u64::MAX - 3;
        let near_end = roundtrip(&RevisionRecord::decode(
            &serde_json::to_vec(&near_end)?,
            a.token(),
        )?);
        assert_eq!(near_end.generation(), u64::MAX - 2);

        // Either positive operation may use MAX-1; neither may use MAX.
        let last_update = roundtrip(&update(&near_end, 3, 33, 103, 64, 203)?);
        let last_rollback = roundtrip(&near_end.rolled_back(
            &expected(&near_end),
            &b.current().unwrap().identity(),
            &fresh,
        )?);
        for last in [last_update, last_rollback] {
            assert_eq!(last.generation(), u64::MAX - 1);
            assert_eq!(last.state(), State::Installed);
            // Structurally canonical installed MAX is impossible for
            // either latest positive operation, even with valid history.
            let mut invalid = body(&last);
            invalid.generation = u64::MAX;
            match &mut invalid.last_transition {
                LastTransition::Update {
                    from_generation, ..
                }
                | LastTransition::Rollback {
                    from_generation, ..
                } => *from_generation = u64::MAX - 1,
                _ => panic!("positive"),
            }
            let bytes = serde_json::to_vec(&invalid)?;
            assert_eq!(serde_json::from_slice::<RecordV2>(&bytes)?, invalid);
            assert_eq!(
                RevisionRecord::decode(&bytes, a.token())
                    .err()
                    .expect("reject installed MAX")
                    .to_string(),
                INVALID
            );

            let previous = last.previous().unwrap().identity();
            assert_eq!(
                update(&last, 4, 44, 105, 64, 205)
                    .err()
                    .expect("reserve removal generation")
                    .to_string(),
                FINAL_GENERATION
            );
            assert_eq!(
                last.rolled_back(&expected(&last), &previous, &fresh)
                    .err()
                    .expect("reserve removal generation")
                    .to_string(),
                FINAL_GENERATION
            );
            let account = last.account().clone();
            let mut all = last.owned_revisions().cloned().collect::<Vec<_>>();
            all.sort_by(|a, b| a.sha256.cmp(&b.sha256));
            let terminal = roundtrip(&last.removed(&expected(&last), &hash(300))?);
            assert_eq!(terminal.schema(), SCHEMA);
            assert_eq!(terminal.generation(), u64::MAX);
            assert_eq!(terminal.state(), State::Removed);
            assert!(terminal.current().is_none() && terminal.previous().is_none());
            assert_eq!(terminal.retired(), all);
            assert_eq!(terminal.account(), &account);

            // Even an expectation using the exact terminal raw record and
            // its historical current identity cannot mutate a tombstone.
            let expect_terminal = ExpectedCurrent::new(
                terminal.generation(),
                last.current().unwrap().identity(),
                terminal.raw_record_sha256(),
            )?;
            let new = facts(4, 44, 105, 64, 205);
            assert!(terminal.removed(&expect_terminal, &hash(301)).is_err());
            assert!(
                terminal
                    .rolled_back(&expect_terminal, &previous, &fresh)
                    .is_err()
            );
            assert!(
                terminal
                    .updated(
                        &expect_terminal,
                        &RevisionId::new(&new.sha256, &new.publisher)?,
                        &MaterializationMetadata::from_install_facts(&new, terminal.token())?,
                        &TransitionFacts::new(&new.policy_sha256, 64, &new.install_plan_sha256)?,
                    )
                    .is_err()
            );
        }
        Ok(())
    }
}

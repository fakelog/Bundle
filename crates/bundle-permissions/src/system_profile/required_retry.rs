//! Exact reviewed positive actions on a denied canonical required decision.
//! Unlike withdrawal, both require an existing trusted publisher pin and a
//! valid revision. Retry and persistent grant have distinct typed bindings,
//! comparison domains and marker transitions, but share the exact proof and
//! durability protocol. Neither removes the tombstone, initializes a profile,
//! choices or trust directory, or launches an app. All locks are nonblocking.
use super::{
    DirPin, DirStamp, FileStamp, ObservedChoices, Publisher, RequiredMarkers, ReviewedState, User,
    checked_lock_stamp, component, open_at,
    reduction::{Context, Token, open_profile_mode},
    reopen_regular,
    required_revision::{self, RevisionObservation, RevisionReader, pin_leaf},
};
use bundle_core::{Permission, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    fs::{File, Permissions},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::PermissionsExt},
    },
};

const INVALID: &str = "canonical_retry_input_invalid";
const ROOT: &str = "canonical_retry_root_unverified";
const PROFILE: &str = "canonical_retry_profile_unverified";
const CHOICES: &str = "canonical_retry_choices_unverified";
const CHOICE_BUSY: &str = "canonical_choices_busy";
const PROMPT: &str = "canonical_retry_prompt_lock_unverified";
const PROMPT_BUSY: &str = "canonical_prompt_busy";
const TRUST: &str = "canonical_retry_local_trust_unverified";
const STALE: &str = "canonical_retry_state_changed";
const DENIED: &str = "canonical_retry_denial_required";
const REVISION: &str = "canonical_retry_revision_unverified";
const MARKER: &str = "canonical_retry_marker_unconfirmed";
const DURABLE: &str = "canonical_retry_durability_unconfirmed";
const PROMPT_NAME: &CStr = c"permission-prompt.lock";

/// The caller has obtained this exact binding from the protected system slot
/// and current policy. The opaque root witness includes their authenticated
/// origin/stamps; it is comparison material, not a source of authority.
pub struct CanonicalRetryBinding<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
    pub preapproved: bool,
    pub root_witness: &'a [u8; 32],
}

#[derive(Serialize)]
pub struct CanonicalRetryReview {
    pub status: &'static str,
    pub saved_decision: &'static str,
    pub profile_status: &'static str,
    pub revision_status: &'static str,
    pub prompt_lock_status: &'static str,
    pub local_trust: &'static str,
    pub retry_state_sha256: Option<String>,
    pub reason_code: Option<&'static str>,
}

#[derive(Serialize)]
pub struct CanonicalRetryReceipt {
    pub status: &'static str,
    pub before: Option<&'static str>,
    pub after: Option<&'static str>,
    pub revision_change: &'static str,
    pub prompt_lock_provisioning: &'static str,
    pub retry_marker_attempted: bool,
    pub local_trust: &'static str,
    pub reason_code: Option<&'static str>,
}

/// Distinct explicit persistent-grant request for one already denied
/// canonical required scope. The protected root witness is comparison
/// material, not permission or publisher authority.
pub struct CanonicalGrantBinding<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
    pub preapproved: bool,
    pub root_witness: &'a [u8; 32],
}

#[derive(Serialize)]
pub struct CanonicalGrantReview {
    pub status: &'static str,
    pub saved_decision: &'static str,
    pub profile_status: &'static str,
    pub revision_status: &'static str,
    pub prompt_lock_status: &'static str,
    pub local_trust: &'static str,
    pub grant_state_sha256: Option<String>,
    pub reason_code: Option<&'static str>,
}

#[derive(Serialize)]
pub struct CanonicalGrantReceipt {
    pub status: &'static str,
    pub before: Option<&'static str>,
    pub after: Option<&'static str>,
    pub revision_change: &'static str,
    pub prompt_lock_provisioning: &'static str,
    pub grant_marker_attempted: bool,
    pub local_trust: &'static str,
    pub reason_code: Option<&'static str>,
}

// Action is private and chosen exclusively by the distinct typed entry
// points, never inferred from a token, path, marker name or caller string.
#[derive(Clone, Copy)]
enum Action {
    Retry,
    Grant,
}
impl Action {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Retry => b"bundle-system-required-retry/v1",
            Self::Grant => b"bundle-system-required-grant/v1",
        }
    }
    fn destination(self) -> ReviewedState {
        match self {
            Self::Retry => ReviewedState::RetryPending,
            Self::Grant => ReviewedState::Granted,
        }
    }
    fn marker_name(self, scope: Permission) -> Result<std::ffi::CString> {
        match self {
            Self::Retry => component(format!("retry-{}", scope.name()).as_bytes()),
            Self::Grant => component(scope.name().as_bytes()),
        }
    }
    fn with_marker(self, stamp: FileStamp, decided: Option<FileStamp>) -> RequiredMarkers {
        match self {
            Self::Retry => RequiredMarkers(None, Some(stamp), decided),
            Self::Grant => RequiredMarkers(Some(stamp), None, decided),
        }
    }
    fn marker(self, markers: RequiredMarkers) -> Option<FileStamp> {
        match self {
            Self::Retry => markers.1,
            Self::Grant => markers.0,
        }
    }
    fn reason(self, reason: &'static str) -> &'static str {
        // Keep every existing retry code unchanged; map only action-specific
        // codes at the grant wire boundary. Shared account/lock errors retain
        // their established codes and meaning.
        if matches!(self, Self::Retry) {
            return reason;
        }
        match reason {
            INVALID => "canonical_grant_input_invalid",
            ROOT => "canonical_grant_root_unverified",
            PROFILE => "canonical_grant_profile_unverified",
            CHOICES => "canonical_grant_choices_unverified",
            PROMPT => "canonical_grant_prompt_lock_unverified",
            TRUST => "canonical_grant_local_trust_unverified",
            STALE => "canonical_grant_state_changed",
            DENIED => "canonical_grant_denial_required",
            REVISION => "canonical_grant_revision_unverified",
            MARKER => "canonical_grant_marker_unconfirmed",
            DURABLE => "canonical_grant_durability_unconfirmed",
            _ => reason,
        }
    }
}

struct PositiveBinding<'a> {
    action: Action,
    id: &'a str,
    digest: &'a [u8; 32],
    publisher: &'a [u8; 32],
    policy_sha256: &'a [u8; 32],
    scope: Permission,
    preapproved: bool,
    root_witness: &'a [u8; 32],
}
impl<'a> PositiveBinding<'a> {
    fn retry(binding: &CanonicalRetryBinding<'a>) -> Self {
        Self {
            action: Action::Retry,
            id: binding.id,
            digest: binding.digest,
            publisher: binding.publisher,
            policy_sha256: binding.policy_sha256,
            scope: binding.scope,
            preapproved: binding.preapproved,
            root_witness: binding.root_witness,
        }
    }
    fn grant(binding: &CanonicalGrantBinding<'a>) -> Self {
        Self {
            action: Action::Grant,
            id: binding.id,
            digest: binding.digest,
            publisher: binding.publisher,
            policy_sha256: binding.policy_sha256,
            scope: binding.scope,
            preapproved: binding.preapproved,
            root_witness: binding.root_witness,
        }
    }
}

// Internal observations/receipts share mechanics, not serialized fields.
// Only the typed public entry points choose the operation-specific result.
struct PositiveReview {
    status: &'static str,
    saved_decision: &'static str,
    profile_status: &'static str,
    revision_status: &'static str,
    prompt_lock_status: &'static str,
    local_trust: &'static str,
    state_sha256: Option<String>,
    reason_code: Option<&'static str>,
}
struct PositiveReceipt {
    status: &'static str,
    before: Option<&'static str>,
    after: Option<&'static str>,
    revision_change: &'static str,
    prompt_lock_provisioning: &'static str,
    marker_attempted: bool,
    local_trust: &'static str,
    reason_code: Option<&'static str>,
}

#[derive(Clone, Copy)]
struct Failure {
    status: &'static str,
    reason: &'static str,
}
type Step<T> = std::result::Result<T, Failure>;
fn blocked(reason: &'static str) -> Failure {
    Failure {
        status: "blocked",
        reason,
    }
}
fn stale(reason: &'static str) -> Failure {
    Failure {
        status: "stale",
        reason,
    }
}
fn unknown(reason: &'static str) -> Failure {
    Failure {
        status: "unknown",
        reason,
    }
}
fn failed(reason: &'static str) -> Failure {
    Failure {
        status: "error",
        reason,
    }
}

fn allowed(binding: &PositiveBinding<'_>) -> bool {
    bundle_core::validate_id(binding.id).is_ok()
        && required_revision::eligible(binding.scope.name())
        && (!binding.preapproved || crate::batch_scope_allowed(binding.scope.name()))
}
fn state_name(state: ReviewedState) -> &'static str {
    match state {
        ReviewedState::Granted => "granted",
        ReviewedState::Undecided => "undecided",
        ReviewedState::Denied => "denied",
        ReviewedState::RetryPending => "retry_pending",
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}
impl LockMode {
    fn acquire(self, file: &File, busy: &'static str) -> Step<()> {
        match self {
            Self::Shared => file.try_lock_shared(),
            Self::Exclusive => file.try_lock(),
        }
        .map_err(|_| blocked(busy))
    }
    fn flags(self) -> i32 {
        match self {
            Self::Shared => libc::O_RDONLY,
            Self::Exclusive => libc::O_RDWR,
        }
    }
}

// Observe the exact existing regular leaf before any I/O-capable open. Do
// not open a mutable lock name as data or follow a mount/symlink there.
fn read_lock(
    profile: &DirPin,
    user: User,
    name: &CStr,
    mode: LockMode,
    reason: &'static str,
) -> Step<Option<ObservedChoices>> {
    let Some(stamp) = FileStamp::at(&profile.file, name).map_err(|_| unknown(reason))? else {
        if FileStamp::at(&profile.file, name)
            .map_err(|_| unknown(reason))?
            .is_some()
        {
            return Err(stale(STALE));
        }
        return Ok(None);
    };
    stamp
        .private(user.uid, profile.stamp.id.mount)
        .map_err(|_| unknown(reason))?;
    if stamp.mode & 0o7777 != 0o600 || stamp.bytes != 0 {
        return Err(unknown(reason));
    }
    let pin = pin_leaf(&profile.file, name).map_err(|_| unknown(reason))?;
    if checked_lock_stamp(&pin, user.uid, profile.stamp.id.mount).map_err(|_| unknown(reason))?
        != stamp
    {
        return Err(stale(STALE));
    }
    let lock = reopen_regular(&pin, stamp, mode.flags()).map_err(|_| unknown(reason))?;
    let observed = ObservedChoices { lock, stamp };
    confirm_lock(profile, user, name, Some(&observed), reason)?;
    Ok(Some(observed))
}
fn confirm_lock(
    profile: &DirPin,
    user: User,
    name: &CStr,
    lock: Option<&ObservedChoices>,
    reason: &'static str,
) -> Step<()> {
    let expected = lock.map(|value| value.stamp);
    if FileStamp::at(&profile.file, name).map_err(|_| unknown(reason))? != expected {
        return Err(stale(STALE));
    }
    if let Some(lock) = lock
        && checked_lock_stamp(&lock.lock, user.uid, profile.stamp.id.mount)
            .map_err(|_| unknown(reason))?
            != lock.stamp
    {
        return Err(stale(STALE));
    }
    if FileStamp::at(&profile.file, name).map_err(|_| unknown(reason))? != expected {
        return Err(stale(STALE));
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Observation {
    markers: RequiredMarkers,
    revision: RevisionObservation,
    prompt: Option<FileStamp>,
}
impl Observation {
    fn decision(self) -> Step<ReviewedState> {
        self.markers.decision().map_err(|_| unknown(MARKER))
    }
}

struct Proof {
    ctx: Context,
    profile: DirPin,
    choices: ObservedChoices,
    prompt: Option<ObservedChoices>,
    publisher: Publisher,
    revision: RevisionReader,
    passwd_sha256: [u8; 32],
    scope: Permission,
}
impl Proof {
    fn read(
        binding: &PositiveBinding<'_>,
        mode: LockMode,
        check_root: &impl Fn() -> Result<()>,
        check_root_metadata: &impl Fn() -> Result<()>,
        local_trust: &mut &'static str,
    ) -> Step<Self> {
        if !allowed(binding) {
            return Err(blocked(INVALID));
        }
        if User::read().is_err() {
            return Err(blocked("canonical_user_identity_required"));
        }
        check_root().map_err(|_| blocked(ROOT))?;
        let ctx = Context::read_digest(binding.digest).map_err(unknown)?;
        ctx.full(check_root).map_err(unknown)?;
        let stamp = DirStamp::at(&ctx.bundle().file, &ctx.digest_name)
            .map_err(|_| unknown(PROFILE))?
            .ok_or(blocked(PROFILE))?;
        // Review pins only O_PATH; apply opens the sole IO-capable digest FD.
        let profile = open_profile_mode(&ctx, stamp, matches!(mode, LockMode::Exclusive))
            .map_err(|_| unknown(PROFILE))?;
        let choices = read_lock(
            &profile,
            ctx.account.user,
            ObservedChoices::NAME,
            mode,
            CHOICES,
        )?
        .ok_or(blocked(CHOICES))?;
        check_root_metadata().map_err(|_| stale(ROOT))?;
        mode.acquire(&choices.lock, CHOICE_BUSY)?;
        confirm_lock(
            &profile,
            ctx.account.user,
            ObservedChoices::NAME,
            Some(&choices),
            CHOICES,
        )?;
        let prompt = read_lock(&profile, ctx.account.user, PROMPT_NAME, mode, PROMPT)?;
        if let Some(prompt) = &prompt {
            if prompt.stamp.id == choices.stamp.id {
                return Err(stale(STALE));
            }
            mode.acquire(&prompt.lock, PROMPT_BUSY)?;
        }
        confirm_lock(
            &profile,
            ctx.account.user,
            PROMPT_NAME,
            prompt.as_ref(),
            PROMPT,
        )?;
        // Full root/account/proc reads happen outside the publisher lock.
        ctx.full(check_root).map_err(unknown)?;
        let revision = RevisionReader::open(&profile.file, binding.scope.name())
            .map_err(|_| unknown(REVISION))?;
        // Cache only the digest of the already authenticated account bytes
        // outside the short publisher guard. Full proof rechecks those bytes.
        let passwd_sha256: [u8; 32] = Sha256::digest(&ctx.account.bytes).into();
        // Real, existing canonical trust authority only; never provision.
        *local_trust = "not_confirmed";
        let publisher = Publisher::acquire(
            ctx.bundle(),
            ctx.account.user,
            binding.id,
            binding.publisher,
        )
        .map_err(|_| blocked(TRUST))?;
        let proof = Self {
            ctx,
            profile,
            choices,
            prompt,
            publisher,
            revision,
            passwd_sha256,
            scope: binding.scope,
        };
        proof.check(check_root_metadata)?;
        Ok(proof)
    }

    fn check_without_prompt(&self, check_root_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        check_root_metadata().map_err(|_| stale(ROOT))?;
        self.ctx.metadata().map_err(stale)?;
        self.ctx.profile_link(Some(&self.profile)).map_err(stale)?;
        confirm_lock(
            &self.profile,
            self.ctx.account.user,
            ObservedChoices::NAME,
            Some(&self.choices),
            CHOICES,
        )?;
        self.publisher
            .revalidate_bytes(self.ctx.bundle())
            .map_err(|_| stale(TRUST))?;
        self.ctx.profile_link(Some(&self.profile)).map_err(stale)
    }
    fn check(&self, check_root_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        self.check_without_prompt(check_root_metadata)?;
        if self
            .prompt
            .as_ref()
            .is_some_and(|prompt| prompt.stamp.id == self.choices.stamp.id)
        {
            return Err(stale(STALE));
        }
        confirm_lock(
            &self.profile,
            self.ctx.account.user,
            PROMPT_NAME,
            self.prompt.as_ref(),
            PROMPT,
        )?;
        check_root_metadata().map_err(|_| stale(ROOT))
    }
    fn markers(&self) -> Step<RequiredMarkers> {
        let markers = RequiredMarkers::observe(
            &self.profile.file,
            self.ctx.account.user.uid,
            self.profile.stamp.id.mount,
            self.scope.name(),
        )
        .map_err(|_| unknown(MARKER))?;
        markers.decision().map_err(|_| unknown(MARKER))?;
        Ok(markers)
    }
    fn sample(&self, check_root_metadata: &impl Fn() -> Result<()>) -> Step<Observation> {
        self.check(check_root_metadata)?;
        let markers = self.markers()?;
        // Same authenticated procfd proof and tiny bounded nonce data; no
        // passwd/root policy reads or any fsync under the publisher guard.
        let revision = self
            .revision
            .observe(&self.profile.file)
            .map_err(|_| unknown(REVISION))?;
        if self.markers()? != markers {
            return Err(stale(STALE));
        }
        self.check(check_root_metadata)?;
        Ok(Observation {
            markers,
            revision,
            prompt: self.prompt.as_ref().map(|p| p.stamp),
        })
    }
    fn confirm(
        &self,
        expected: Observation,
        check_root_metadata: &impl Fn() -> Result<()>,
    ) -> Step<()> {
        if self.sample(check_root_metadata)? != expected {
            return Err(stale(STALE));
        }
        Ok(())
    }
    fn confirm_markers(
        &self,
        markers: RequiredMarkers,
        check_root_metadata: &impl Fn() -> Result<()>,
    ) -> Step<()> {
        // The revision publisher calls this while replacing its own nonce;
        // it checks that exact old/new revision independently.
        self.check(check_root_metadata)?;
        if self.markers()? != markers {
            return Err(stale(STALE));
        }
        self.check(check_root_metadata)?;
        if self.markers()? != markers {
            return Err(stale(STALE));
        }
        Ok(())
    }
    fn publisher_guard(&self, check_root_metadata: &impl Fn() -> Result<()>) -> Step<File> {
        self.check(check_root_metadata)?;
        let guard = self
            .publisher
            .lock(self.ctx.bundle(), self.ctx.account.user.uid, true)
            .map_err(|_| blocked(TRUST))?;
        self.check(check_root_metadata)?;
        Ok(guard)
    }
    fn unlock_local(&self) -> Step<()> {
        let prompt = self.prompt.as_ref().map(|p| p.lock.unlock()).transpose();
        let choices = self.choices.lock.unlock();
        prompt.map_err(|_| unknown(PROMPT))?;
        choices.map_err(|_| unknown(CHOICES))
    }
    fn relock_shared(&self, check_root_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        self.check(check_root_metadata)?;
        LockMode::Shared.acquire(&self.choices.lock, CHOICE_BUSY)?;
        if let Some(prompt) = &self.prompt {
            LockMode::Shared.acquire(&prompt.lock, PROMPT_BUSY)?;
        }
        self.check(check_root_metadata)
    }

    // Fsync only a separate, already pinned actual bundle parent; never
    // reopen/close the digest inode and never create anything in this path.
    fn sync_parent(&self, check: &impl Fn() -> Step<()>) -> Step<()> {
        let parent = self.ctx.bundle();
        if parent.stamp.id == self.profile.stamp.id {
            return Err(stale(STALE));
        }
        check()?;
        let file = open_at(
            parent.file.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
        .map_err(|_| failed(DURABLE))?;
        if DirStamp::read(&file).map_err(|_| failed(DURABLE))? != parent.stamp {
            return Err(stale(STALE));
        }
        check()?;
        file.sync_all().map_err(|_| failed(DURABLE))?;
        if DirStamp::read(&file).map_err(|_| failed(DURABLE))? != parent.stamp {
            return Err(stale(STALE));
        }
        check()
    }
}

fn token(binding: &PositiveBinding<'_>, proof: &Proof, observed: Observation) -> [u8; 32] {
    let mut hash = Token::new();
    hash.field(binding.action.domain());
    hash.field(binding.root_witness);
    hash.field(binding.id.as_bytes());
    hash.field(binding.digest);
    hash.field(binding.publisher);
    hash.field(binding.policy_sha256);
    hash.field(binding.scope.name().as_bytes());
    hash.present(binding.preapproved);
    hash.u32(proof.ctx.account.user.uid);
    hash.u32(proof.ctx.account.user.gid);
    hash.chain(b"account", &proof.ctx.account.chain);
    hash.field(&proof.passwd_sha256);
    hash.file(proof.ctx.account.stamp);
    hash.field(proof.ctx.base.as_os_str().as_bytes());
    hash.chain(b"canonical-state", &proof.ctx.state);
    hash.field(b"profile");
    hash.dir(proof.profile.stamp);
    hash.field(b"choices");
    hash.file(proof.choices.stamp);
    hash.field(b"prompt");
    hash.maybe_file(observed.prompt);
    hash.field(b"publisher-dir");
    hash.dir(proof.publisher.dir.stamp);
    hash.field(b"publisher-pin");
    hash.file(proof.publisher.stamp);
    hash.field(&proof.publisher.key);
    hash.field(b"grant");
    hash.maybe_file(observed.markers.0);
    hash.field(b"retry");
    hash.maybe_file(observed.markers.1);
    hash.field(b"decided");
    hash.maybe_file(observed.markers.2);
    hash.field(b"selected-required-revision");
    match observed.revision {
        RevisionObservation::Valid { stamp, nonce } => {
            hash.field(b"valid");
            hash.file(stamp);
            hash.field(&nonce);
        }
        RevisionObservation::Missing => hash.field(b"missing"),
        RevisionObservation::Unknown => hash.field(b"unknown"),
    }
    hash.finish()
}

/// Passive: no creation, no prompt, no marker or revision writes. The same
/// existing locks and local witnesses must survive both guarded snapshots
/// with the full root/account proof outside the publisher guard.
fn review_positive(
    binding: &PositiveBinding<'_>,
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> PositiveReview {
    let mut trust = "not_checked";
    let result = (|| -> Step<(Observation, [u8; 32])> {
        let proof = Proof::read(
            binding,
            LockMode::Shared,
            &check_root,
            &check_root_metadata,
            &mut trust,
        )?;
        proof.ctx.full(&check_root).map_err(stale)?;
        let guard = proof.publisher_guard(&check_root_metadata)?;
        let observation = proof.sample(&check_root_metadata)?;
        proof.confirm(observation, &check_root_metadata)?;
        drop(guard);
        proof.unlock_local()?;
        proof.ctx.full(&check_root).map_err(stale)?;
        proof.relock_shared(&check_root_metadata)?;
        let guard = proof.publisher_guard(&check_root_metadata)?;
        proof.confirm(observation, &check_root_metadata)?;
        let sha = token(binding, &proof, observation);
        drop(guard);
        proof.unlock_local()?;
        // Final full account/root proof outside the publisher guard,
        // followed by the same exact local witnesses; never adopt new facts.
        proof.ctx.full(&check_root).map_err(stale)?;
        proof.confirm(observation, &check_root_metadata)?;
        Ok((observation, sha))
    })();
    match result {
        Ok((observed, sha)) => {
            let decision = observed.decision().ok();
            let valid = matches!(observed.revision, RevisionObservation::Valid { .. });
            let eligible = decision == Some(ReviewedState::Denied) && valid;
            PositiveReview {
                status: if eligible { "observed" } else { "blocked" },
                saved_decision: decision.map(state_name).unwrap_or("unknown"),
                profile_status: "existing",
                revision_status: match observed.revision {
                    RevisionObservation::Valid { .. } => "valid",
                    RevisionObservation::Missing => "missing",
                    RevisionObservation::Unknown => "unknown",
                },
                prompt_lock_status: if observed.prompt.is_some() {
                    "existing"
                } else {
                    "absent"
                },
                local_trust: "trusted",
                state_sha256: eligible.then(|| hex(&sha)),
                reason_code: if eligible {
                    None
                } else if !valid {
                    Some(REVISION)
                } else {
                    Some(DENIED)
                },
            }
        }
        Err(error) => PositiveReview {
            status: error.status,
            saved_decision: "unknown",
            profile_status: "unknown",
            revision_status: "unknown",
            prompt_lock_status: "unknown",
            local_trust: trust,
            state_sha256: None,
            reason_code: Some(error.reason),
        },
    }
}

fn original_matches(
    binding: &PositiveBinding<'_>,
    proof: &Proof,
    original: Observation,
    actual: Observation,
    expected: &[u8; 32],
    own_prompt: bool,
) -> Step<()> {
    // Normalize only the new current prompt inode created by this call,
    // never a changed existing lock, marker, pin, or revision.
    let normalized = if own_prompt {
        if original.prompt.is_some() || actual.prompt.is_none() {
            return Err(stale(STALE));
        }
        Observation {
            prompt: None,
            ..actual
        }
    } else {
        actual
    };
    if normalized != original
        || normalized.decision()? != ReviewedState::Denied
        || !matches!(normalized.revision, RevisionObservation::Valid { .. })
        || token(binding, proof, normalized) != *expected
    {
        return Err(stale(STALE));
    }
    Ok(())
}

// Exact freshly exclusive-created empty inode, never an existing leaf. The
// temporary relaxed mode check is only for a restrictive process umask.
fn created_stamp(file: &File, proof: &Proof, name: &CStr, reason: &'static str) -> Step<FileStamp> {
    let stamp = FileStamp::read(file)
        .map_err(|_| failed(reason))?
        .private(proof.ctx.account.user.uid, proof.profile.stamp.id.mount)
        .map_err(|_| failed(reason))?;
    if stamp.bytes != 0
        || FileStamp::at(&proof.profile.file, name).map_err(|_| failed(reason))? != Some(stamp)
    {
        return Err(stale(STALE));
    }
    Ok(stamp)
}
fn create_prompt(
    binding: &PositiveBinding<'_>,
    proof: &mut Proof,
    original: Observation,
    expected: &[u8; 32],
    receipt: &mut PositiveReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<Observation> {
    if proof.prompt.is_some() || original.prompt.is_some() {
        return Err(stale(STALE));
    }
    proof.ctx.full(check_root).map_err(stale)?;
    let guard = proof.publisher_guard(check_root_metadata)?;
    let current = proof.sample(check_root_metadata)?;
    original_matches(binding, proof, original, current, expected, false)?;
    drop(guard);
    // Full root/account/scratch proof immediately outside the publisher
    // section and before the optional exact prompt-lock creation.
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(original, check_root_metadata)?;
    receipt.prompt_lock_provisioning = "unconfirmed";
    // Exactly one exclusive named creation, no wait/adoption/cleanup.
    let file = open_at(
        proof.profile.file.as_raw_fd(),
        PROMPT_NAME,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )
    .map_err(|_| failed(PROMPT))?;
    let mut stamp = created_stamp(&file, proof, PROMPT_NAME, PROMPT)?;
    if stamp.id == proof.choices.stamp.id {
        return Err(stale(STALE));
    }
    LockMode::Exclusive.acquire(&file, PROMPT_BUSY)?;
    if stamp.mode & 0o7777 != 0o600 {
        proof.check_without_prompt(check_root_metadata)?;
        if created_stamp(&file, proof, PROMPT_NAME, PROMPT)? != stamp
            || proof.markers()? != original.markers
            || proof
                .revision
                .observe(&proof.profile.file)
                .map_err(|_| unknown(REVISION))?
                != original.revision
        {
            return Err(stale(STALE));
        }
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| failed(PROMPT))?;
        let changed = created_stamp(&file, proof, PROMPT_NAME, PROMPT)?;
        if changed.id != stamp.id {
            return Err(stale(STALE));
        }
        stamp = changed;
    }
    if checked_lock_stamp(
        &file,
        proof.ctx.account.user.uid,
        proof.profile.stamp.id.mount,
    )
    .map_err(|_| failed(PROMPT))?
        != stamp
    {
        return Err(failed(PROMPT));
    }
    proof.prompt = Some(ObservedChoices { lock: file, stamp });
    let actual = Observation {
        prompt: Some(stamp),
        ..original
    };
    proof.ctx.full(check_root).map_err(stale)?;
    let guard = proof.publisher_guard(check_root_metadata)?;
    proof.confirm(actual, check_root_metadata)?;
    original_matches(binding, proof, original, actual, expected, true)?;
    drop(guard);
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(actual, check_root_metadata)?;
    receipt.prompt_lock_provisioning = "created";
    Ok(actual)
}

// The old denial remains linked and durable before either positive marker.
fn sync_denial(
    proof: &Proof,
    current: Observation,
    own_prompt: bool,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    let decided = current.markers.2.ok_or(blocked(DENIED))?;
    let name = component(format!("decided-{}", proof.scope.name()).as_bytes())
        .map_err(|_| blocked(INVALID))?;
    let check = || proof.confirm(current, check_root_metadata);
    check()?;
    let pin = pin_leaf(&proof.profile.file, &name).map_err(|_| failed(MARKER))?;
    if FileStamp::read(&pin).map_err(|_| failed(MARKER))? != decided {
        return Err(stale(STALE));
    }
    let file = reopen_regular(&pin, decided, libc::O_RDONLY).map_err(|_| failed(MARKER))?;
    check()?;
    file.sync_all().map_err(|_| failed(DURABLE))?;
    if FileStamp::read(&file).map_err(|_| failed(MARKER))? != decided {
        return Err(stale(STALE));
    }
    check()?;
    if own_prompt {
        let prompt = proof.prompt.as_ref().ok_or(failed(PROMPT))?;
        prompt.lock.sync_all().map_err(|_| failed(DURABLE))?;
        check()?;
    }
    proof.profile.file.sync_all().map_err(|_| failed(DURABLE))?;
    check()?;
    proof.sync_parent(&check)?;
    if FileStamp::read(&file).map_err(|_| failed(MARKER))? != decided {
        return Err(stale(STALE));
    }
    check()
}

fn publish_marker(
    action: Action,
    proof: &Proof,
    current: Observation,
    receipt: &mut PositiveReceipt,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<(File, Observation)> {
    proof.confirm(current, check_root_metadata)?;
    if current.decision()? != ReviewedState::Denied {
        return Err(stale(STALE));
    }
    let name = action
        .marker_name(proof.scope)
        .map_err(|_| blocked(INVALID))?;
    // The caller holds the exact short publisher guard plus exclusive local
    // locks. There is no replacement, no removal, and no retry after error.
    receipt.marker_attempted = true;
    let file = open_at(
        proof.profile.file.as_raw_fd(),
        &name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )
    .map_err(|_| failed(MARKER))?;
    let mut stamp = created_stamp(&file, proof, &name, MARKER)?;
    let mut after = Observation {
        markers: action.with_marker(stamp, current.markers.2),
        ..current
    };
    proof.confirm(after, check_root_metadata)?;
    if stamp.mode & 0o7777 != 0o600 {
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| failed(MARKER))?;
        let changed = created_stamp(&file, proof, &name, MARKER)?;
        if changed.id != stamp.id {
            return Err(stale(STALE));
        }
        stamp = changed;
        after.markers = action.with_marker(stamp, current.markers.2);
    }
    if stamp.mode & 0o7777 != 0o600 {
        return Err(failed(MARKER));
    }
    if after.decision()? != action.destination() {
        return Err(failed(MARKER));
    }
    proof.confirm(after, check_root_metadata)?;
    Ok((file, after))
}

fn apply(
    binding: &PositiveBinding<'_>,
    expected: &[u8; 32],
    receipt: &mut PositiveReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    let mut proof = Proof::read(
        binding,
        LockMode::Exclusive,
        check_root,
        check_root_metadata,
        &mut receipt.local_trust,
    )?;
    proof.ctx.full(check_root).map_err(stale)?;
    let guard = proof.publisher_guard(check_root_metadata)?;
    let original = proof.sample(check_root_metadata)?;
    receipt.before = Some(state_name(original.decision()?));
    original_matches(binding, &proof, original, original, expected, false)?;
    drop(guard);
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(original, check_root_metadata)?;
    let own_prompt = original.prompt.is_none();
    let current = if own_prompt {
        create_prompt(
            binding,
            &mut proof,
            original,
            expected,
            receipt,
            check_root,
            check_root_metadata,
        )?
    } else {
        original
    };
    sync_denial(&proof, current, own_prompt, check_root_metadata)?;
    // A fresh short publisher check immediately before version publication;
    // no global publisher lock is held across staging or any fsync.
    proof.ctx.full(check_root).map_err(stale)?;
    let guard = proof.publisher_guard(check_root_metadata)?;
    proof.confirm(current, check_root_metadata)?;
    original_matches(binding, &proof, original, current, expected, own_prompt)?;
    drop(guard);
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(current, check_root_metadata)?;
    receipt.revision_change = "unconfirmed";
    let confirm_markers = || proof.confirm_markers(current.markers, check_root_metadata);
    let published = required_revision::bump_expected_retry(
        &proof.profile.file,
        &proof.choices.lock,
        proof.scope.name(),
        current.revision,
        || confirm_markers().map_err(|error| error.reason.into()),
        || {
            proof
                .sync_parent(&confirm_markers)
                .map_err(|error| error.reason.into())
        },
    )
    .map_err(|_| failed(REVISION))?;
    if !matches!(published, RevisionObservation::Valid { .. }) || current.revision == published {
        return Err(failed(REVISION));
    }
    receipt.revision_change = "advanced";
    let advanced = Observation {
        revision: published,
        ..current
    };
    proof.ctx.full(check_root).map_err(stale)?;
    let guard = proof.publisher_guard(check_root_metadata)?;
    proof.confirm(advanced, check_root_metadata)?;
    original_matches(
        binding,
        &proof,
        original,
        Observation {
            revision: current.revision,
            ..advanced
        },
        expected,
        own_prompt,
    )?;
    let (file, after) = publish_marker(
        binding.action,
        &proof,
        advanced,
        receipt,
        check_root_metadata,
    )?;
    drop(guard);
    // Full scratch/root/account confirmation after the only marker
    // attempt is outside the global publisher guard. On failure the
    // receipt retains attempted=true and never claims unchanged state.
    proof.ctx.full(check_root).map_err(stale)?;
    // Same file, same local locks, exact old decided and new revision. No
    // publisher lock over these durability operations; recheck actual pin.
    let check = || proof.confirm(after, check_root_metadata);
    let marker_stamp = binding.action.marker(after.markers).ok_or(failed(MARKER))?;
    check()?;
    file.sync_all().map_err(|_| failed(DURABLE))?;
    if FileStamp::read(&file).map_err(|_| failed(MARKER))? != marker_stamp {
        return Err(stale(STALE));
    }
    check()?;
    proof.profile.file.sync_all().map_err(|_| failed(DURABLE))?;
    check()?;
    proof.sync_parent(&check)?;
    if FileStamp::read(&file).map_err(|_| failed(MARKER))? != marker_stamp {
        return Err(stale(STALE));
    }
    check()?;
    proof.unlock_local()?;
    proof.ctx.full(check_root).map_err(stale)?;
    proof.relock_shared(check_root_metadata)?;
    let guard = proof.publisher_guard(check_root_metadata)?;
    proof.confirm(after, check_root_metadata)?;
    if FileStamp::read(&file).map_err(|_| failed(MARKER))? != marker_stamp {
        return Err(stale(STALE));
    }
    drop(guard);
    proof.unlock_local()?;
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(after, check_root_metadata)?;
    if FileStamp::read(&file).map_err(|_| failed(MARKER))? != marker_stamp {
        return Err(stale(STALE));
    }
    receipt.after = Some(state_name(binding.action.destination()));
    receipt.local_trust = "trusted";
    Ok(())
}

fn apply_positive(
    binding: &PositiveBinding<'_>,
    expected: &[u8; 32],
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> PositiveReceipt {
    let mut receipt = PositiveReceipt {
        status: "error",
        before: None,
        after: None,
        revision_change: "not_attempted",
        prompt_lock_provisioning: "not_attempted",
        marker_attempted: false,
        local_trust: "not_checked",
        reason_code: None,
    };
    match apply(
        binding,
        expected,
        &mut receipt,
        &check_root,
        &check_root_metadata,
    ) {
        Ok(()) => receipt.status = "confirmed",
        Err(error) => {
            receipt.status = if receipt.prompt_lock_provisioning != "not_attempted"
                || receipt.revision_change != "not_attempted"
                || receipt.marker_attempted
            {
                "unconfirmed"
            } else if error.status == "unknown" {
                "error"
            } else {
                error.status
            };
            receipt.after = None;
            receipt.reason_code = Some(error.reason);
        }
    }
    receipt
}

/// Passive retry review, retaining the exact original token framing.
/// Neither the review nor its token grants access or re-arms a prompt.
pub fn review_required_retry(
    binding: &CanonicalRetryBinding<'_>,
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> CanonicalRetryReview {
    let review = review_positive(
        &PositiveBinding::retry(binding),
        check_root,
        check_root_metadata,
    );
    CanonicalRetryReview {
        status: review.status,
        saved_decision: review.saved_decision,
        profile_status: review.profile_status,
        revision_status: review.revision_status,
        prompt_lock_status: review.prompt_lock_status,
        local_trust: review.local_trust,
        retry_state_sha256: review.state_sha256,
        reason_code: review.reason_code,
    }
}

/// One conditional retry; never grants access or removes the decided marker.
/// The receipt confirms only the durable retry marker and successor revision.
pub fn retry_required_conditionally(
    binding: &CanonicalRetryBinding<'_>,
    expected: &[u8; 32],
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> CanonicalRetryReceipt {
    let receipt = apply_positive(
        &PositiveBinding::retry(binding),
        expected,
        check_root,
        check_root_metadata,
    );
    CanonicalRetryReceipt {
        status: receipt.status,
        before: receipt.before,
        after: receipt.after,
        revision_change: receipt.revision_change,
        prompt_lock_provisioning: receipt.prompt_lock_provisioning,
        retry_marker_attempted: receipt.marker_attempted,
        local_trust: receipt.local_trust,
        reason_code: receipt.reason_code,
    }
}

/// Read-only, explicit persistent-grant review for one already denied scope.
/// Its separate comparison domain cannot be used to perform a retry.
pub fn review_required_grant(
    binding: &CanonicalGrantBinding<'_>,
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> CanonicalGrantReview {
    let review = review_positive(
        &PositiveBinding::grant(binding),
        check_root,
        check_root_metadata,
    );
    CanonicalGrantReview {
        status: review.status,
        saved_decision: review.saved_decision,
        profile_status: review.profile_status,
        revision_status: review.revision_status,
        prompt_lock_status: review.prompt_lock_status,
        local_trust: review.local_trust,
        grant_state_sha256: review.state_sha256,
        reason_code: review
            .reason_code
            .map(|reason| Action::Grant.reason(reason)),
    }
}

/// One exact persistent grant: create only the selected saved grant marker
/// after the reviewed denial, trust and valid successor revision are proven.
/// Never remove the decided marker, create a retry marker or launch an app.
pub fn grant_required_conditionally(
    binding: &CanonicalGrantBinding<'_>,
    expected: &[u8; 32],
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> CanonicalGrantReceipt {
    let receipt = apply_positive(
        &PositiveBinding::grant(binding),
        expected,
        check_root,
        check_root_metadata,
    );
    CanonicalGrantReceipt {
        status: receipt.status,
        before: receipt.before,
        after: receipt.after,
        revision_change: receipt.revision_change,
        prompt_lock_provisioning: receipt.prompt_lock_provisioning,
        grant_marker_attempted: receipt.marker_attempted,
        local_trust: receipt.local_trust,
        reason_code: receipt
            .reason_code
            .map(|reason| Action::Grant.reason(reason)),
    }
}

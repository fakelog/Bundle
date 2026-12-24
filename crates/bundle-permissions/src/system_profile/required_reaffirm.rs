//! Trust-independent reaffirmation of an existing explicit canonical denial
//! whose per-scope revision is genuinely absent. Only the independent
//! non-authority revision may be initialized; no permission marker, profile,
//! lock or publisher pin is created, changed, deleted or repaired.
use super::{
    DirPin, DirStamp, FileStamp, ObservedChoices, RequiredMarkers, ReviewedState, User,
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
    fs::File,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
};

const INVALID: &str = "canonical_reaffirm_input_invalid";
const ROOT: &str = "canonical_reaffirm_root_unverified";
const PROFILE: &str = "canonical_reaffirm_profile_unverified";
const PROFILE_MISSING: &str = "canonical_reaffirm_profile_missing";
const CHOICES: &str = "canonical_reaffirm_choices_unverified";
const CHOICES_MISSING: &str = "canonical_reaffirm_choices_missing";
const CHOICE_BUSY: &str = "canonical_choices_busy";
const PROMPT: &str = "canonical_reaffirm_prompt_lock_unverified";
const PROMPT_BUSY: &str = "canonical_prompt_busy";
const STALE: &str = "canonical_reaffirm_state_changed";
const DENIED: &str = "canonical_reaffirm_denial_required";
const REVISION: &str = "canonical_reaffirm_revision_unverified";
const REVISION_PRESENT: &str = "canonical_reaffirm_revision_present";
const MARKER: &str = "canonical_reaffirm_marker_unverified";
const DURABLE: &str = "canonical_reaffirm_durability_unconfirmed";
const PROMPT_NAME: &CStr = c"permission-prompt.lock";

/// Exact root-slot/policy binding, not a grant or trust receipt. The
/// protected root signer is included in the token, but no local publisher
/// pin or directory is read by either reaffirmation operation.
pub struct CanonicalReaffirmBinding<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
    pub preapproved: bool,
    pub root_witness: &'a [u8; 32],
}

#[derive(Serialize)]
pub struct CanonicalReaffirmReview {
    pub status: &'static str,
    pub saved_decision: &'static str,
    pub profile_status: &'static str,
    pub choices_lock_status: &'static str,
    pub prompt_lock_status: &'static str,
    pub revision_status: &'static str,
    pub reaffirm_state_sha256: Option<String>,
    pub reason_code: Option<&'static str>,
}

#[derive(Serialize)]
pub struct CanonicalReaffirmReceipt {
    pub status: &'static str,
    pub before: Option<&'static str>,
    pub revision_before: Option<&'static str>,
    pub after: Option<&'static str>,
    pub revision_after: Option<&'static str>,
    pub revision_initialization: &'static str,
    pub permission_marker_mutation_attempted: bool,
    pub reason_code: Option<&'static str>,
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

fn allowed(binding: &CanonicalReaffirmBinding<'_>) -> bool {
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
fn revision_name(revision: RevisionObservation) -> &'static str {
    match revision {
        RevisionObservation::Missing => "missing",
        RevisionObservation::Valid { .. } => "valid",
        RevisionObservation::Unknown => "unknown",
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
    fn flags(self) -> i32 {
        match self {
            Self::Shared => libc::O_RDONLY,
            Self::Exclusive => libc::O_RDWR,
        }
    }
    fn acquire(self, file: &File, busy: &'static str) -> Step<()> {
        match self {
            Self::Shared => file.try_lock_shared(),
            Self::Exclusive => file.try_lock(),
        }
        .map_err(|_| blocked(busy))
    }
}

// Existing, exact native empty regular lock only. Inspect the leaf before
// opening any data-capable descriptor, and reopen that authentic procfd
// rather than a mutable path. Repeated genuine ENOENT never creates a lock.
fn read_lock(
    profile: &DirPin,
    user: User,
    name: &CStr,
    mode: LockMode,
    reason: &'static str,
) -> Step<Option<ObservedChoices>> {
    let Some(stamp) = FileStamp::at(&profile.file, name).map_err(|_| unknown(reason))? else {
        confirm_lock(profile, user, name, None, reason)?;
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
    let result = ObservedChoices { lock, stamp };
    confirm_lock(profile, user, name, Some(&result), reason)?;
    Ok(Some(result))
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
}
impl Observation {
    fn decision(self) -> Step<ReviewedState> {
        self.markers.decision().map_err(|_| unknown(MARKER))
    }
    fn eligible(self) -> Step<bool> {
        Ok(self.decision()? == ReviewedState::Denied
            && self.revision == RevisionObservation::Missing)
    }
}

struct Proof {
    ctx: Context,
    profile: DirPin,
    choices: ObservedChoices,
    prompt: Option<ObservedChoices>,
    revision: RevisionReader,
    passwd_sha256: [u8; 32],
    scope: Permission,
}
#[allow(clippy::large_enum_variant)] // Keep the complete owned proof inline; no heap allocation for this short-lived result.
enum Opened {
    Ready(Proof),
    MissingProfile,
    MissingChoices,
}
impl Proof {
    fn read(
        binding: &CanonicalReaffirmBinding<'_>,
        mode: LockMode,
        check_root: &impl Fn() -> Result<()>,
        check_metadata: &impl Fn() -> Result<()>,
    ) -> Step<Opened> {
        if !allowed(binding) {
            return Err(blocked(INVALID));
        }
        if User::read().is_err() {
            return Err(blocked("canonical_user_identity_required"));
        }
        check_root().map_err(|_| blocked(ROOT))?;
        let ctx = Context::read_digest(binding.digest).map_err(unknown)?;
        ctx.full(check_root).map_err(unknown)?;
        let Some(stamp) =
            DirStamp::at(&ctx.bundle().file, &ctx.digest_name).map_err(|_| unknown(PROFILE))?
        else {
            // No marker observation or authority inference from absence.
            // Preserve only the separately revalidated absent-profile fact.
            ctx.profile_link(None).map_err(stale)?;
            ctx.full(check_root).map_err(stale)?;
            check_metadata().map_err(|_| stale(ROOT))?;
            ctx.metadata().map_err(stale)?;
            ctx.profile_link(None).map_err(stale)?;
            ctx.metadata().map_err(stale)?;
            ctx.profile_link(None).map_err(stale)?;
            check_metadata().map_err(|_| stale(ROOT))?;
            return Ok(Opened::MissingProfile);
        };
        // Exactly one pinned digest descriptor: O_PATH during review, or
        // IO-capable on apply to sync the held directory. Never reopen it.
        let profile = open_profile_mode(&ctx, stamp, matches!(mode, LockMode::Exclusive))
            .map_err(|_| unknown(PROFILE))?;
        let Some(choices) = read_lock(
            &profile,
            ctx.account.user,
            ObservedChoices::NAME,
            mode,
            CHOICES,
        )?
        else {
            ctx.profile_link(Some(&profile)).map_err(stale)?;
            ctx.full(check_root).map_err(stale)?;
            check_metadata().map_err(|_| stale(ROOT))?;
            ctx.metadata().map_err(stale)?;
            ctx.profile_link(Some(&profile)).map_err(stale)?;
            confirm_lock(
                &profile,
                ctx.account.user,
                ObservedChoices::NAME,
                None,
                CHOICES,
            )?;
            ctx.metadata().map_err(stale)?;
            ctx.profile_link(Some(&profile)).map_err(stale)?;
            confirm_lock(
                &profile,
                ctx.account.user,
                ObservedChoices::NAME,
                None,
                CHOICES,
            )?;
            check_metadata().map_err(|_| stale(ROOT))?;
            return Ok(Opened::MissingChoices);
        };
        ctx.full(check_root).map_err(stale)?;
        check_metadata().map_err(|_| stale(ROOT))?;
        ctx.profile_link(Some(&profile)).map_err(stale)?;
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
        let revision = RevisionReader::open(&profile.file, binding.scope.name())
            .map_err(|_| unknown(REVISION))?;
        let passwd_sha256: [u8; 32] = Sha256::digest(&ctx.account.bytes).into();
        let proof = Self {
            ctx,
            profile,
            choices,
            prompt,
            revision,
            passwd_sha256,
            scope: binding.scope,
        };
        proof.check(check_metadata)?;
        Ok(Opened::Ready(proof))
    }

    fn check(&self, check_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        check_metadata().map_err(|_| stale(ROOT))?;
        self.ctx.metadata().map_err(stale)?;
        self.ctx.profile_link(Some(&self.profile)).map_err(stale)?;
        confirm_lock(
            &self.profile,
            self.ctx.account.user,
            ObservedChoices::NAME,
            Some(&self.choices),
            CHOICES,
        )?;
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
        self.ctx.profile_link(Some(&self.profile)).map_err(stale)?;
        check_metadata().map_err(|_| stale(ROOT))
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
    fn sample(&self, check_metadata: &impl Fn() -> Result<()>) -> Step<Observation> {
        self.check(check_metadata)?;
        let markers = self.markers()?;
        let revision = self
            .revision
            .observe(&self.profile.file)
            .map_err(|_| unknown(REVISION))?;
        if self.markers()? != markers {
            return Err(stale(STALE));
        }
        self.check(check_metadata)?;
        Ok(Observation { markers, revision })
    }
    fn confirm(&self, expected: Observation, check_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        if self.sample(check_metadata)? != expected {
            return Err(stale(STALE));
        }
        Ok(())
    }
    fn confirm_markers(
        &self,
        markers: RequiredMarkers,
        check_metadata: &impl Fn() -> Result<()>,
    ) -> Step<()> {
        // The missing-only revision helper owns revision observation during
        // publication. Keep every other exact root/local witness fixed.
        self.check(check_metadata)?;
        if self.markers()? != markers {
            return Err(stale(STALE));
        }
        self.check(check_metadata)?;
        if self.markers()? != markers {
            return Err(stale(STALE));
        }
        Ok(())
    }
    fn unlock(&self) -> Step<()> {
        let prompt = self.prompt.as_ref().map(|p| p.lock.unlock()).transpose();
        let choice = self.choices.lock.unlock();
        let _ = prompt.map_err(|_| unknown(PROMPT))?;
        choice.map_err(|_| unknown(CHOICES))
    }
    fn relock_shared(&self, check_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        self.check(check_metadata)?;
        LockMode::Shared.acquire(&self.choices.lock, CHOICE_BUSY)?;
        if let Some(prompt) = &self.prompt {
            LockMode::Shared.acquire(&prompt.lock, PROMPT_BUSY)?;
        }
        self.check(check_metadata)
    }

    // Sync only the actual distinct already pinned bundle parent. The
    // canonical profile_link proof rejects an ancestor inode alias.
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
    fn sync_denial(
        &self,
        original: Observation,
        check_metadata: &impl Fn() -> Result<()>,
    ) -> Step<()> {
        if !original.eligible()? {
            return Err(stale(STALE));
        }
        let decided = original.markers.2.ok_or(blocked(DENIED))?;
        let name = component(format!("decided-{}", self.scope.name()).as_bytes())
            .map_err(|_| blocked(INVALID))?;
        let check = || self.confirm(original, check_metadata);
        check()?;
        let pin = pin_leaf(&self.profile.file, &name).map_err(|_| failed(MARKER))?;
        if FileStamp::read(&pin).map_err(|_| failed(MARKER))? != decided {
            return Err(stale(STALE));
        }
        // Only an already existing regular empty decided marker, reopened
        // read-only through its authenticated numeric FD. Never repair it.
        let file = reopen_regular(&pin, decided, libc::O_RDONLY).map_err(|_| failed(MARKER))?;
        check()?;
        file.sync_all().map_err(|_| failed(DURABLE))?;
        if FileStamp::read(&file).map_err(|_| failed(MARKER))? != decided {
            return Err(stale(STALE));
        }
        check()?;
        self.profile.file.sync_all().map_err(|_| failed(DURABLE))?;
        check()?;
        self.sync_parent(&check)?;
        if FileStamp::read(&file).map_err(|_| failed(MARKER))? != decided {
            return Err(stale(STALE));
        }
        check()
    }
}

fn token(
    binding: &CanonicalReaffirmBinding<'_>,
    proof: &Proof,
    observed: Observation,
) -> Step<[u8; 32]> {
    if !observed.eligible()? {
        return Err(stale(STALE));
    }
    let mut hash = Token::new();
    hash.field(b"bundle-system-required-reaffirm-denied/v1");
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
    hash.maybe_file(proof.prompt.as_ref().map(|p| p.stamp));
    hash.field(b"grant");
    hash.maybe_file(observed.markers.0);
    hash.field(b"retry");
    hash.maybe_file(observed.markers.1);
    hash.field(b"decided");
    hash.maybe_file(observed.markers.2);
    hash.field(b"selected-required-revision");
    hash.field(b"missing");
    Ok(hash.finish())
}

impl CanonicalReaffirmReview {
    fn failure(failure: Failure) -> Self {
        Self {
            status: failure.status,
            saved_decision: "unknown",
            profile_status: "unknown",
            choices_lock_status: "unknown",
            prompt_lock_status: "unknown",
            revision_status: "unknown",
            reaffirm_state_sha256: None,
            reason_code: Some(failure.reason),
        }
    }
    fn missing(profile: bool) -> Self {
        Self {
            status: "blocked",
            saved_decision: "unknown",
            profile_status: if profile { "absent" } else { "existing" },
            choices_lock_status: if profile { "not_checked" } else { "absent" },
            prompt_lock_status: "not_checked",
            revision_status: "not_checked",
            reaffirm_state_sha256: None,
            reason_code: Some(if profile {
                PROFILE_MISSING
            } else {
                CHOICES_MISSING
            }),
        }
    }
}

/// Read-only exact review. Existing shared choices and prompt locks are
/// acquired nonblocking, released for the full proof, then reacquired on
/// the identical descriptors. Absence never becomes provisioning.
pub fn review_required_reaffirm(
    binding: &CanonicalReaffirmBinding<'_>,
    check_root: impl Fn() -> Result<()>,
    check_metadata: impl Fn() -> Result<()>,
) -> CanonicalReaffirmReview {
    let result = (|| -> Step<CanonicalReaffirmReview> {
        let proof = match Proof::read(binding, LockMode::Shared, &check_root, &check_metadata)? {
            Opened::Ready(proof) => proof,
            Opened::MissingProfile => return Ok(CanonicalReaffirmReview::missing(true)),
            Opened::MissingChoices => return Ok(CanonicalReaffirmReview::missing(false)),
        };
        proof.ctx.full(&check_root).map_err(stale)?;
        let observed = proof.sample(&check_metadata)?;
        proof.confirm(observed, &check_metadata)?;
        proof.unlock()?;
        proof.ctx.full(&check_root).map_err(stale)?;
        proof.relock_shared(&check_metadata)?;
        proof.confirm(observed, &check_metadata)?;
        let decision = observed.decision()?;
        let eligible = observed.eligible()?;
        let sha = if eligible {
            Some(hex(&token(binding, &proof, observed)?))
        } else {
            None
        };
        proof.unlock()?;
        proof.ctx.full(&check_root).map_err(stale)?;
        proof.confirm(observed, &check_metadata)?;
        Ok(CanonicalReaffirmReview {
            status: if eligible { "observed" } else { "blocked" },
            saved_decision: state_name(decision),
            profile_status: "existing",
            choices_lock_status: "existing",
            prompt_lock_status: if proof.prompt.is_some() {
                "existing"
            } else {
                "absent"
            },
            revision_status: revision_name(observed.revision),
            reaffirm_state_sha256: sha,
            reason_code: if eligible {
                None
            } else if decision != ReviewedState::Denied {
                Some(DENIED)
            } else if matches!(observed.revision, RevisionObservation::Valid { .. }) {
                Some(REVISION_PRESENT)
            } else {
                Some(REVISION)
            },
        })
    })();
    result.unwrap_or_else(CanonicalReaffirmReview::failure)
}

fn apply(
    binding: &CanonicalReaffirmBinding<'_>,
    expected: &[u8; 32],
    receipt: &mut CanonicalReaffirmReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    let proof = match Proof::read(binding, LockMode::Exclusive, check_root, check_metadata)? {
        Opened::Ready(proof) => proof,
        Opened::MissingProfile => return Err(stale(PROFILE_MISSING)),
        Opened::MissingChoices => return Err(stale(CHOICES_MISSING)),
    };
    proof.ctx.full(check_root).map_err(stale)?;
    let original = proof.sample(check_metadata)?;
    proof.confirm(original, check_metadata)?;
    receipt.before = Some(state_name(original.decision()?));
    receipt.revision_before = Some(revision_name(original.revision));
    if token(binding, &proof, original)? != *expected {
        return Err(stale(STALE));
    }
    // Synchronize only the existing exact denial, profile and distinct
    // parent. These read-only fsyncs are not permission marker mutations.
    proof.sync_denial(original, check_metadata)?;
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(original, check_metadata)?;
    if token(binding, &proof, original)? != *expected {
        return Err(stale(STALE));
    }

    // Only one Missing -> Valid initialization. The helper verifies true
    // absence, exclusive own staging and one NOREPLACE publication, without
    // invalidation or cleanup after ambiguity. No marker/lock operations.
    receipt.revision_initialization = "unconfirmed";
    let confirm_markers = || proof.confirm_markers(original.markers, check_metadata);
    let published = required_revision::initialize_expected_missing(
        &proof.profile.file,
        &proof.choices.lock,
        proof.scope.name(),
        || confirm_markers().map_err(|error| error.reason.into()),
        || {
            proof
                .sync_parent(&confirm_markers)
                .map_err(|error| error.reason.into())
        },
    )
    .map_err(|_| failed(REVISION))?;
    if !matches!(published, RevisionObservation::Valid { .. }) {
        return Err(failed(REVISION));
    }
    receipt.revision_initialization = "initialized";
    let final_state = Observation {
        revision: published,
        ..original
    };
    // Never adopt a different successor. The selected markers (including
    // the exact old decided inode and both absences) must remain identical.
    proof.confirm(final_state, check_metadata)?;
    proof.unlock()?;
    proof.ctx.full(check_root).map_err(stale)?;
    proof.relock_shared(check_metadata)?;
    proof.confirm(final_state, check_metadata)?;
    if final_state.decision()? != ReviewedState::Denied {
        return Err(failed(MARKER));
    }
    proof.unlock()?;
    proof.ctx.full(check_root).map_err(stale)?;
    proof.confirm(final_state, check_metadata)?;
    receipt.after = Some("denied");
    receipt.revision_after = Some("valid");
    Ok(())
}

/// Conditional reaffirmation performs no permission marker writes or
/// removals and never grants or arms a retry. External actors may still
/// change the state. Only a confirmed result records the exact final
/// observed denial and the initialized revision.
pub fn reaffirm_denied_revision(
    binding: &CanonicalReaffirmBinding<'_>,
    expected: &[u8; 32],
    check_root: impl Fn() -> Result<()>,
    check_metadata: impl Fn() -> Result<()>,
) -> CanonicalReaffirmReceipt {
    let mut receipt = CanonicalReaffirmReceipt {
        status: "error",
        before: None,
        revision_before: None,
        after: None,
        revision_after: None,
        revision_initialization: "not_attempted",
        permission_marker_mutation_attempted: false,
        reason_code: None,
    };
    match apply(
        binding,
        expected,
        &mut receipt,
        &check_root,
        &check_metadata,
    ) {
        Ok(()) => receipt.status = "confirmed",
        Err(error) => {
            receipt.status = if receipt.revision_initialization != "not_attempted" {
                "unconfirmed"
            } else if error.status == "unknown" {
                "error"
            } else {
                error.status
            };
            receipt.after = None;
            receipt.revision_after = None;
            receipt.reason_code = Some(error.reason);
        }
    }
    receipt
}

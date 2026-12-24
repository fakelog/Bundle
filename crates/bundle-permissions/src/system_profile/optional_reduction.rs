//! Exact trust-independent reduction of one declared non-portal optional
//! builtin for a canonical system profile. Observe only its saved grant and
//! active-request marker. Never create/repair a profile or lock, acquire
//! publisher/prompt authority, or modify a required decision or revision.
use super::{
    DirPin, DirStamp, FileStamp, ObservedChoices, User, checked_lock_stamp, component, open_at,
    reduction::{Context, Token, open_profile_mode},
    reopen_regular,
    required_revision::pin_leaf,
};
use bundle_core::{Permission, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
};

const INVALID: &str = "canonical_optional_reduction_input_invalid";
const ROOT: &str = "canonical_optional_reduction_root_unverified";
const PROFILE: &str = "canonical_optional_reduction_profile_unverified";
const CHOICES: &str = "canonical_optional_reduction_choices_unverified";
const CHOICES_MISSING: &str = "canonical_optional_reduction_choices_missing";
const BUSY: &str = "canonical_choices_busy";
const STALE: &str = "canonical_optional_reduction_state_changed";
const MARKER: &str = "canonical_optional_reduction_marker_unverified";
const REQUEST: &str = "canonical_optional_reduction_request_unconfirmed";
const GRANT: &str = "canonical_optional_reduction_grant_unconfirmed";
const DURABLE: &str = "canonical_optional_reduction_durability_unconfirmed";

/// Root caller supplies the exact verified declaration, root signer and
/// protected root-policy witness. Local publisher trust is neither observed
/// nor required for reducing existing optional rights.
pub struct CanonicalOptionalReductionBinding<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
    pub root_witness: &'a [u8; 32],
}

#[derive(Serialize)]
pub struct CanonicalOptionalReductionReview {
    pub status: &'static str,
    pub profile_status: &'static str,
    pub choices_lock_status: &'static str,
    pub saved_decision: &'static str,
    pub request_marker_status: &'static str,
    pub revocable: Option<bool>,
    pub optional_state_sha256: Option<String>,
    pub reason_code: Option<&'static str>,
}

#[derive(Serialize)]
pub struct CanonicalOptionalReductionReceipt {
    pub status: &'static str,
    pub before: Option<&'static str>,
    pub request_marker_before: Option<&'static str>,
    pub after: Option<&'static str>,
    pub request_marker_after: Option<&'static str>,
    pub request_cancellation_attempted: bool,
    pub grant_removal_attempted: bool,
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

fn allowed(binding: &CanonicalOptionalReductionBinding<'_>) -> bool {
    bundle_core::validate_id(binding.id).is_ok()
        && matches!(
            binding.scope,
            Permission::Network
                | Permission::Wayland
                | Permission::X11
                | Permission::Cups
                | Permission::Pcsc
                | Permission::DeviceDri
                | Permission::Audio
                | Permission::Notifications
                | Permission::DesktopSettings
                | Permission::RegionalSettings
                | Permission::UserFonts
        )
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
    fn acquire(self, file: &File) -> Step<()> {
        match self {
            Self::Shared => file.try_lock_shared(),
            Self::Exclusive => file.try_lock(),
        }
        .map_err(|_| blocked(BUSY))
    }
}

// An existing exact private empty choices lock only. The name is
// preclassified and O_PATH pinned before an authenticated regular reopen.
fn read_choices(profile: &DirPin, user: User, mode: LockMode) -> Step<Option<ObservedChoices>> {
    let Some(stamp) =
        FileStamp::at(&profile.file, ObservedChoices::NAME).map_err(|_| unknown(CHOICES))?
    else {
        confirm_choices(profile, user, None)?;
        return Ok(None);
    };
    stamp
        .private(user.uid, profile.stamp.id.mount)
        .map_err(|_| unknown(CHOICES))?;
    if stamp.mode & 0o7777 != 0o600 || stamp.bytes != 0 {
        return Err(unknown(CHOICES));
    }
    let pin = pin_leaf(&profile.file, ObservedChoices::NAME).map_err(|_| unknown(CHOICES))?;
    if checked_lock_stamp(&pin, user.uid, profile.stamp.id.mount).map_err(|_| unknown(CHOICES))?
        != stamp
    {
        return Err(stale(STALE));
    }
    let lock = reopen_regular(&pin, stamp, mode.flags()).map_err(|_| unknown(CHOICES))?;
    let choices = ObservedChoices { lock, stamp };
    confirm_choices(profile, user, Some(&choices))?;
    Ok(Some(choices))
}
fn confirm_choices(profile: &DirPin, user: User, choices: Option<&ObservedChoices>) -> Step<()> {
    let expected = choices.map(|value| value.stamp);
    if FileStamp::at(&profile.file, ObservedChoices::NAME).map_err(|_| unknown(CHOICES))?
        != expected
    {
        return Err(stale(STALE));
    }
    if let Some(choices) = choices
        && checked_lock_stamp(&choices.lock, user.uid, profile.stamp.id.mount)
            .map_err(|_| unknown(CHOICES))?
            != choices.stamp
    {
        return Err(stale(STALE));
    }
    if FileStamp::at(&profile.file, ObservedChoices::NAME).map_err(|_| unknown(CHOICES))?
        != expected
    {
        return Err(stale(STALE));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    Request,
    Grant,
}
impl Kind {
    fn name(self, scope: Permission) -> Result<CString> {
        match self {
            Self::Request => component(format!("optional-request-{}", scope.name()).as_bytes()),
            Self::Grant => component(scope.name().as_bytes()),
        }
    }
    fn reason(self) -> &'static str {
        match self {
            Self::Request => REQUEST,
            Self::Grant => GRANT,
        }
    }
    fn mark_attempt(self, receipt: &mut CanonicalOptionalReductionReceipt) {
        match self {
            Self::Request => receipt.request_cancellation_attempted = true,
            Self::Grant => receipt.grant_removal_attempted = true,
        }
    }
}

// Keep each originally existing O_PATH pin alive, even after a successful
// unlink. A removed marker's exact now-unlinked inode remains part of the
// proof through durability and final observation; never adopt a replacement.
enum MarkerState {
    Absent,
    Present { pin: File, stamp: FileStamp },
    Removed { pin: File, stamp: FileStamp },
}
struct Marker {
    name: CString,
    state: MarkerState,
}
impl Marker {
    fn read(profile: &DirPin, user: User, name: CString) -> Step<Self> {
        let state = if let Some(stamp) =
            FileStamp::at(&profile.file, &name).map_err(|_| unknown(MARKER))?
        {
            stamp
                .private(user.uid, profile.stamp.id.mount)
                .map_err(|_| unknown(MARKER))?;
            if stamp.bytes != 0 {
                return Err(unknown(MARKER));
            }
            let pin = pin_leaf(&profile.file, &name).map_err(|_| unknown(MARKER))?;
            if FileStamp::read(&pin).map_err(|_| unknown(MARKER))? != stamp {
                return Err(stale(STALE));
            }
            MarkerState::Present { pin, stamp }
        } else {
            MarkerState::Absent
        };
        let marker = Self { name, state };
        marker.confirm(profile)?;
        Ok(marker)
    }
    fn named_stamp(&self) -> Option<FileStamp> {
        match &self.state {
            MarkerState::Present { stamp, .. } => Some(*stamp),
            MarkerState::Absent | MarkerState::Removed { .. } => None,
        }
    }
    fn held_stamp(&self) -> Option<FileStamp> {
        match &self.state {
            MarkerState::Present { stamp, .. } | MarkerState::Removed { stamp, .. } => Some(*stamp),
            MarkerState::Absent => None,
        }
    }
    fn confirm(&self, profile: &DirPin) -> Step<()> {
        let expected = self.named_stamp();
        if FileStamp::at(&profile.file, &self.name).map_err(|_| unknown(MARKER))? != expected {
            return Err(stale(STALE));
        }
        match &self.state {
            MarkerState::Present { pin, stamp } | MarkerState::Removed { pin, stamp } => {
                if FileStamp::read(pin).map_err(|_| unknown(MARKER))? != *stamp {
                    return Err(stale(STALE));
                }
            }
            MarkerState::Absent => {}
        }
        if FileStamp::at(&profile.file, &self.name).map_err(|_| unknown(MARKER))? != expected {
            return Err(stale(STALE));
        }
        Ok(())
    }
    // Called once after the single successful syscall, never on a failed or
    // ambiguous removal. The exact original regular inode must have lost
    // its sole link. Its ctime can legitimately change; nothing else may.
    fn confirm_removed(&mut self, profile: &DirPin, reason: &'static str) -> Step<()> {
        let MarkerState::Present {
            pin,
            stamp: original,
        } = &self.state
        else {
            return Err(failed(reason));
        };
        let current = FileStamp::read(pin).map_err(|_| failed(reason))?;
        if current.links != 0
            || current.id != original.id
            || current.uid != original.uid
            || current.gid != original.gid
            || current.mode != original.mode
            || current.bytes != original.bytes
            || current.modified != original.modified
            || FileStamp::at(&profile.file, &self.name)
                .map_err(|_| failed(reason))?
                .is_some()
            || FileStamp::read(pin).map_err(|_| failed(reason))? != current
            || FileStamp::at(&profile.file, &self.name)
                .map_err(|_| failed(reason))?
                .is_some()
        {
            return Err(stale(STALE));
        }
        let MarkerState::Present { pin, .. } =
            std::mem::replace(&mut self.state, MarkerState::Absent)
        else {
            return Err(failed(reason));
        };
        self.state = MarkerState::Removed {
            pin,
            stamp: current,
        };
        self.confirm(profile)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct State {
    grant: Option<FileStamp>,
    request: Option<FileStamp>,
}
impl State {
    fn saved_decision(self) -> &'static str {
        if self.grant.is_some() {
            "granted"
        } else {
            "disabled"
        }
    }
    fn request_marker(self) -> &'static str {
        if self.request.is_some() {
            "present"
        } else {
            "absent"
        }
    }
    fn revocable(self) -> bool {
        self.grant.is_some() || self.request.is_some()
    }
}

struct Proof {
    ctx: Context,
    profile: DirPin,
    choices: ObservedChoices,
    grant: Marker,
    request: Marker,
    passwd_sha256: [u8; 32],
}
#[allow(clippy::large_enum_variant)] // Keep the complete owned proof inline; no heap allocation for this short-lived result.
enum Opened {
    Ready(Proof),
    MissingProfile,
    MissingChoices,
}
impl Proof {
    fn read(
        binding: &CanonicalOptionalReductionBinding<'_>,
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
            // Exact canonical parent + repeated actual missing digest only.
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
        let profile = open_profile_mode(&ctx, stamp, matches!(mode, LockMode::Exclusive))
            .map_err(|_| unknown(PROFILE))?;
        let Some(choices) = read_choices(&profile, ctx.account.user, mode)? else {
            ctx.profile_link(Some(&profile)).map_err(stale)?;
            ctx.full(check_root).map_err(stale)?;
            check_metadata().map_err(|_| stale(ROOT))?;
            ctx.metadata().map_err(stale)?;
            ctx.profile_link(Some(&profile)).map_err(stale)?;
            confirm_choices(&profile, ctx.account.user, None)?;
            ctx.metadata().map_err(stale)?;
            ctx.profile_link(Some(&profile)).map_err(stale)?;
            confirm_choices(&profile, ctx.account.user, None)?;
            check_metadata().map_err(|_| stale(ROOT))?;
            return Ok(Opened::MissingChoices);
        };
        ctx.full(check_root).map_err(stale)?;
        check_metadata().map_err(|_| stale(ROOT))?;
        ctx.profile_link(Some(&profile)).map_err(stale)?;
        mode.acquire(&choices.lock)?;
        confirm_choices(&profile, ctx.account.user, Some(&choices))?;
        // No decided/retry/nonce, prompt or local publisher path is looked
        // up. Exactly these two named per-scope regular marker pins only.
        let grant = Marker::read(
            &profile,
            ctx.account.user,
            Kind::Grant
                .name(binding.scope)
                .map_err(|_| blocked(INVALID))?,
        )?;
        let request = Marker::read(
            &profile,
            ctx.account.user,
            Kind::Request
                .name(binding.scope)
                .map_err(|_| blocked(INVALID))?,
        )?;
        let passwd_sha256: [u8; 32] = Sha256::digest(&ctx.account.bytes).into();
        let proof = Self {
            ctx,
            profile,
            choices,
            grant,
            request,
            passwd_sha256,
        };
        proof.check(check_metadata)?;
        Ok(Opened::Ready(proof))
    }
    fn state(&self) -> State {
        State {
            grant: self.grant.named_stamp(),
            request: self.request.named_stamp(),
        }
    }
    fn check(&self, check_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        check_metadata().map_err(|_| stale(ROOT))?;
        self.ctx.metadata().map_err(stale)?;
        self.ctx.profile_link(Some(&self.profile)).map_err(stale)?;
        confirm_choices(&self.profile, self.ctx.account.user, Some(&self.choices))?;
        let grant = self.grant.held_stamp();
        let request = self.request.held_stamp();
        if grant.is_some_and(|stamp| stamp.id == self.choices.stamp.id)
            || request.is_some_and(|stamp| stamp.id == self.choices.stamp.id)
            || matches!((grant, request), (Some(a), Some(b)) if a.id == b.id)
        {
            return Err(stale(STALE));
        }
        self.grant.confirm(&self.profile)?;
        self.request.confirm(&self.profile)?;
        self.ctx.profile_link(Some(&self.profile)).map_err(stale)?;
        confirm_choices(&self.profile, self.ctx.account.user, Some(&self.choices))?;
        self.grant.confirm(&self.profile)?;
        self.request.confirm(&self.profile)?;
        self.ctx.metadata().map_err(stale)?;
        check_metadata().map_err(|_| stale(ROOT))
    }
    fn full(
        &self,
        check_root: &impl Fn() -> Result<()>,
        check_metadata: &impl Fn() -> Result<()>,
    ) -> Step<()> {
        self.ctx.full(check_root).map_err(stale)?;
        self.check(check_metadata)
    }
    fn marker(&self, kind: Kind) -> &Marker {
        match kind {
            Kind::Request => &self.request,
            Kind::Grant => &self.grant,
        }
    }
    fn unlock(&self) -> Step<()> {
        self.choices.lock.unlock().map_err(|_| unknown(CHOICES))
    }
    fn relock_shared(&self, check_metadata: &impl Fn() -> Result<()>) -> Step<()> {
        self.check(check_metadata)?;
        LockMode::Shared.acquire(&self.choices.lock)?;
        self.check(check_metadata)
    }
    fn sync(
        &self,
        check_root: &impl Fn() -> Result<()>,
        check_metadata: &impl Fn() -> Result<()>,
    ) -> Step<()> {
        self.full(check_root, check_metadata)?;
        self.profile.file.sync_all().map_err(|_| failed(DURABLE))?;
        self.check(check_metadata)?;
        let parent = self.ctx.bundle();
        // The exact profile_link already checks all ancestor inode aliases.
        if parent.stamp.id == self.profile.stamp.id {
            return Err(stale(STALE));
        }
        let file = open_at(
            parent.file.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
        .map_err(|_| failed(DURABLE))?;
        if DirStamp::read(&file).map_err(|_| failed(DURABLE))? != parent.stamp {
            return Err(stale(STALE));
        }
        self.check(check_metadata)?;
        file.sync_all().map_err(|_| failed(DURABLE))?;
        if DirStamp::read(&file).map_err(|_| failed(DURABLE))? != parent.stamp {
            return Err(stale(STALE));
        }
        self.full(check_root, check_metadata)
    }
}

fn token(binding: &CanonicalOptionalReductionBinding<'_>, proof: &Proof, state: State) -> [u8; 32] {
    let mut hash = Token::new();
    hash.field(b"bundle-system-optional-reduction/v1");
    hash.field(binding.root_witness);
    hash.field(binding.id.as_bytes());
    hash.field(binding.digest);
    hash.field(binding.publisher);
    hash.field(binding.policy_sha256);
    hash.field(binding.scope.name().as_bytes());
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
    hash.field(b"grant");
    hash.maybe_file(state.grant);
    hash.field(b"optional-request");
    hash.maybe_file(state.request);
    hash.finish()
}

impl CanonicalOptionalReductionReview {
    fn failure(error: Failure) -> Self {
        Self {
            status: error.status,
            profile_status: "unknown",
            choices_lock_status: "unknown",
            saved_decision: "unknown",
            request_marker_status: "unknown",
            revocable: None,
            optional_state_sha256: None,
            reason_code: Some(error.reason),
        }
    }
    fn missing_profile() -> Self {
        Self {
            status: "observed",
            profile_status: "absent",
            choices_lock_status: "not_checked",
            saved_decision: "disabled",
            request_marker_status: "absent",
            revocable: Some(false),
            optional_state_sha256: None,
            reason_code: None,
        }
    }
    fn missing_choices() -> Self {
        Self {
            status: "blocked",
            profile_status: "existing",
            choices_lock_status: "absent",
            saved_decision: "unknown",
            request_marker_status: "unknown",
            revocable: None,
            optional_state_sha256: None,
            reason_code: Some(CHOICES_MISSING),
        }
    }
}

/// Passive exact local review, including an active request even where a
/// saved grant is absent. The two original marker pins and existing choice
/// must survive the full root/account check and a second shared try lock.
pub fn review_optional_reduction(
    binding: &CanonicalOptionalReductionBinding<'_>,
    check_root: impl Fn() -> Result<()>,
    check_metadata: impl Fn() -> Result<()>,
) -> CanonicalOptionalReductionReview {
    let result = (|| -> Step<CanonicalOptionalReductionReview> {
        let proof = match Proof::read(binding, LockMode::Shared, &check_root, &check_metadata)? {
            Opened::Ready(proof) => proof,
            Opened::MissingProfile => {
                return Ok(CanonicalOptionalReductionReview::missing_profile());
            }
            Opened::MissingChoices => {
                return Ok(CanonicalOptionalReductionReview::missing_choices());
            }
        };
        proof.full(&check_root, &check_metadata)?;
        let state = proof.state();
        proof.check(&check_metadata)?;
        proof.unlock()?;
        proof.full(&check_root, &check_metadata)?;
        proof.relock_shared(&check_metadata)?;
        proof.check(&check_metadata)?;
        let sha = state
            .revocable()
            .then(|| hex(&token(binding, &proof, state)));
        proof.unlock()?;
        proof.full(&check_root, &check_metadata)?;
        Ok(CanonicalOptionalReductionReview {
            status: "observed",
            profile_status: "existing",
            choices_lock_status: "existing",
            saved_decision: state.saved_decision(),
            request_marker_status: state.request_marker(),
            revocable: Some(state.revocable()),
            optional_state_sha256: sha,
            reason_code: None,
        })
    })();
    result.unwrap_or_else(CanonicalOptionalReductionReview::failure)
}

enum Removal {
    Absent,
    Removed,
    FailedUnchanged(Failure),
}
fn remove_one(
    proof: &mut Proof,
    kind: Kind,
    receipt: &mut CanonicalOptionalReductionReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_metadata: &impl Fn() -> Result<()>,
) -> Step<Removal> {
    // Full exact root/account/scratch and both original/current marker pins
    // immediately before the only unlink of this selected known name.
    proof.full(check_root, check_metadata)?;
    let marker = proof.marker(kind);
    if marker.named_stamp().is_none() {
        return Ok(Removal::Absent);
    }
    kind.mark_attempt(receipt);
    // SAFETY: one validated component beneath the held exact private digest
    // and current exclusive choices. No following links, no repeated unlink.
    if unsafe { libc::unlinkat(proof.profile.file.as_raw_fd(), marker.name.as_ptr(), 0) } != 0 {
        // Only if the exact complete PRE-attempt witness is still current
        // may the caller try the other independent reduction. No adoption,
        // retry, rollback or guessed absence on a missing acknowledgement.
        proof.full(check_root, check_metadata)?;
        return Ok(Removal::FailedUnchanged(failed(kind.reason())));
    }
    match kind {
        Kind::Request => proof
            .request
            .confirm_removed(&proof.profile, kind.reason())?,
        Kind::Grant => proof.grant.confirm_removed(&proof.profile, kind.reason())?,
    }
    // The other marker and all parent/choice/root witnesses must remain
    // exact; uncertainty stops subsequent removal rather than broadening it.
    proof.check(check_metadata)?;
    Ok(Removal::Removed)
}

fn apply(
    binding: &CanonicalOptionalReductionBinding<'_>,
    expected: &[u8; 32],
    receipt: &mut CanonicalOptionalReductionReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    let mut proof = match Proof::read(binding, LockMode::Exclusive, check_root, check_metadata)? {
        Opened::Ready(proof) => proof,
        Opened::MissingProfile => return Err(stale(STALE)),
        Opened::MissingChoices => return Err(blocked(CHOICES_MISSING)),
    };
    proof.full(check_root, check_metadata)?;
    let before = proof.state();
    receipt.before = Some(before.saved_decision());
    receipt.request_marker_before = Some(before.request_marker());
    if !before.revocable() || token(binding, &proof, before) != *expected {
        return Err(stale(STALE));
    }
    let mut failure = None;
    let mut removed = false;
    // Request first: a confirmed cancellation prevents the waiting optional
    // consent from using that reviewed request. Independently remove the
    // known saved grant only while the complete pinned witness stays exact.
    for kind in [Kind::Request, Kind::Grant] {
        match remove_one(&mut proof, kind, receipt, check_root, check_metadata)? {
            Removal::Absent => {}
            Removal::Removed => removed = true,
            Removal::FailedUnchanged(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    // Confirm durability even for proven partial reductions after a failed
    // other unlink, but such an operation can never report a confirmed result.
    if removed {
        proof.sync(check_root, check_metadata)?;
    }
    proof.check(check_metadata)?;
    proof.unlock()?;
    proof.full(check_root, check_metadata)?;
    proof.relock_shared(check_metadata)?;
    proof.check(check_metadata)?;
    proof.unlock()?;
    proof.full(check_root, check_metadata)?;
    if let Some(error) = failure {
        return Err(error);
    }
    if !removed || proof.state().revocable() {
        return Err(failed(MARKER));
    }
    receipt.after = Some("disabled");
    receipt.request_marker_after = Some("absent");
    Ok(())
}

/// Conditional reduction of only the reviewed optional grant and/or active
/// request. Confirmation means both names were observed absent after exact
/// durable removal; failure/uncertainty preserves attempted flags and no
/// current after claim. Already running instances/handles are not stopped.
pub fn revoke_optional_reduction(
    binding: &CanonicalOptionalReductionBinding<'_>,
    expected: &[u8; 32],
    check_root: impl Fn() -> Result<()>,
    check_metadata: impl Fn() -> Result<()>,
) -> CanonicalOptionalReductionReceipt {
    let mut receipt = CanonicalOptionalReductionReceipt {
        status: "error",
        before: None,
        request_marker_before: None,
        after: None,
        request_marker_after: None,
        request_cancellation_attempted: false,
        grant_removal_attempted: false,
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
            receipt.status =
                if receipt.request_cancellation_attempted || receipt.grant_removal_attempted {
                    "unconfirmed"
                } else if error.status == "unknown" {
                    "error"
                } else {
                    error.status
                };
            receipt.after = None;
            receipt.request_marker_after = None;
            receipt.reason_code = Some(error.reason);
        }
    }
    receipt
}

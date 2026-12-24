//! Trust-independent, exact reviewed reduction of one canonical REQUIRED
//! decision. This is a management-only path. It never obtains publisher or
//! launch authority, never creates state ancestors, and never grants access.
use super::required_revision::{self, RevisionObservation};
use super::{
    ACCOUNT_UNVERIFIED, Account, CHOICES_UNVERIFIED, Chain, DirPin, DirStamp, FileStamp, Identity,
    OBS_CHANGED, ObservationResult, ObservedChoices, ObservedProfile, PROFILE_UNVERIFIED, Proc,
    RequiredMarkers, ReviewedState, STATE_UNVERIFIED, User, checked_lock_stamp, component, open_at,
    reopen_regular, state_chain,
};
use bundle_core::{Permission, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::{File, Permissions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::PermissionsExt,
    },
    path::PathBuf,
};

const INVALID: &str = "canonical_reduction_input_invalid";
const ROOT: &str = "canonical_reduction_root_unverified";
const STALE: &str = "canonical_reduction_state_changed";
const BUSY: &str = "canonical_choices_busy";
const PROVISION: &str = "canonical_reduction_provisioning_unconfirmed";
const MARKER: &str = "canonical_reduction_marker_unconfirmed";
const DURABLE: &str = "canonical_reduction_durability_unconfirmed";
const REVISION: &str = "canonical_reduction_revision_unconfirmed";

/// Exact tuple already verified by the root-artifact/policy caller. These
/// borrowed bytes are not a trust assertion or a permission receipt.
pub struct CanonicalReductionBinding<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
    pub preapproved: bool,
}

#[derive(Serialize)]
pub struct CanonicalReductionReview {
    pub status: &'static str,
    pub preapproved_by_rule: bool,
    pub saved_decision: &'static str,
    pub profile_status: &'static str,
    pub effect: &'static str,
    pub state_sha256: Option<String>,
    pub reason_code: Option<&'static str>,
}
impl CanonicalReductionReview {
    fn unavailable(
        binding: &CanonicalReductionBinding<'_>,
        status: &'static str,
        code: &'static str,
    ) -> Self {
        Self {
            status,
            preapproved_by_rule: binding.preapproved,
            saved_decision: "unknown",
            profile_status: "unknown",
            effect: "unknown",
            state_sha256: None,
            reason_code: Some(code),
        }
    }
}

#[derive(Serialize)]
pub struct CanonicalReductionReceipt {
    pub status: &'static str,
    pub before: Option<&'static str>,
    pub after: Option<&'static str>,
    // Marker creation/unlink attempts only. Provisioning is separate;
    // syncing an already existing tombstone is not a permission mutation.
    pub mutation_attempted: bool,
    pub profile_provisioning: &'static str,
    pub choices_provisioning: &'static str,
    pub reason_code: Option<&'static str>,
}
impl CanonicalReductionReceipt {
    fn new() -> Self {
        Self {
            status: "error",
            before: None,
            after: None,
            mutation_attempted: false,
            profile_provisioning: "not_attempted",
            choices_provisioning: "not_attempted",
            reason_code: None,
        }
    }
}

fn allowed(binding: &CanonicalReductionBinding<'_>) -> bool {
    bundle_core::validate_id(binding.id).is_ok()
        && (crate::batch_scope_allowed(binding.scope.name())
            || matches!(
                binding.scope,
                Permission::X11 | Permission::Cups | Permission::Pcsc
            ))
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
fn effect(state: ReviewedState, listed: bool) -> &'static str {
    match state {
        ReviewedState::Granted => "saved",
        ReviewedState::Denied => "blocked",
        ReviewedState::Undecided if listed => "candidate_only",
        ReviewedState::Undecided | ReviewedState::RetryPending => "ordinary_consent",
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) struct Context {
    pub(super) account: Account,
    pub(super) state: Chain,
    proc: Proc,
    pub(super) digest_name: CString,
    pub(super) base: PathBuf,
}
impl Context {
    fn read(binding: &CanonicalReductionBinding<'_>) -> ObservationResult<Self> {
        Self::read_digest(binding.digest)
    }
    pub(super) fn read_digest(digest: &[u8; 32]) -> ObservationResult<Self> {
        let account = Account::acquire().map_err(|_| ACCOUNT_UNVERIFIED)?;
        // Only an already existing exact native canonical bundle parent;
        // no call to SystemProfile::acquire, Policy::root, or publisher paths.
        let state = state_chain(&account).map_err(|_| STATE_UNVERIFIED)?;
        let proc = Proc::open().map_err(|_| ACCOUNT_UNVERIFIED)?;
        proc.full_maps().map_err(|_| ACCOUNT_UNVERIFIED)?;
        let digest = hex(digest);
        let digest_name = component(digest.as_bytes()).map_err(|_| INVALID)?;
        let base = account.home.join(".local/state/bundle").join(digest);
        let proof = Self {
            account,
            state,
            proc,
            digest_name,
            base,
        };
        proof.metadata()?;
        Ok(proof)
    }
    pub(super) fn bundle(&self) -> &DirPin {
        self.state.end()
    }
    pub(super) fn metadata(&self) -> ObservationResult<()> {
        self.account
            .revalidate_metadata()
            .map_err(|_| OBS_CHANGED)?;
        self.state.revalidate().map_err(|_| OBS_CHANGED)?;
        self.proc.revalidate_proc().map_err(|_| OBS_CHANGED)
    }
    pub(super) fn full(&self, check_root: &impl Fn() -> Result<()>) -> ObservationResult<()> {
        check_root().map_err(|_| ROOT)?;
        self.metadata()?;
        self.account.revalidate().map_err(|_| OBS_CHANGED)?;
        self.proc.full_maps().map_err(|_| OBS_CHANGED)?;
        self.metadata()?;
        check_root().map_err(|_| ROOT)
    }
    pub(super) fn profile_link(&self, profile: Option<&DirPin>) -> ObservationResult<()> {
        if let Some(profile) = profile {
            let root = self.bundle();
            // A distinct digest directory, even if a bind alias presents
            // the same underlying inode with different mount identity.
            if self
                .state
                .dirs
                .iter()
                .any(|p| same_inode(p.stamp.id, profile.stamp.id))
            {
                return Err(PROFILE_UNVERIFIED);
            }
            super::recheck_dir(&root.file, &self.digest_name, profile).map_err(|_| OBS_CHANGED)?;
            self.proc
                .verify_profile_link(&profile.file, profile.stamp, &self.base)
                .map_err(|_| OBS_CHANGED)?;
        } else if DirStamp::at(&self.bundle().file, &self.digest_name)
            .map_err(|_| PROFILE_UNVERIFIED)?
            .is_some()
        {
            return Err(OBS_CHANGED);
        }
        Ok(())
    }
    fn confirm(&self, observed: &ObservedProfile, scope: Permission) -> ObservationResult<()> {
        self.metadata()?;
        self.profile_link(observed.profile.as_ref())?;
        observed.confirm(
            self.bundle(),
            &self.digest_name,
            self.account.user,
            &[scope],
        )?;
        self.profile_link(observed.profile.as_ref())
    }

    // Re-read the selected version between the original marker, lock and
    // profile witnesses. Unknown is an explicit reduction-only observation,
    // not evidence of an absent version or a basis to add authority.
    fn confirm_selected(
        &self,
        observed: &ObservedProfile,
        scope: Permission,
        revision: Option<RevisionObservation>,
    ) -> ObservationResult<()> {
        self.confirm(observed, scope)?;
        if let Some(expected) = revision {
            if selected_revision(observed, scope) != expected {
                return Err(OBS_CHANGED);
            }
            self.confirm(observed, scope)?;
        }
        Ok(())
    }

    // After releasing the original guard and completing full root/account
    // reads, detect an intervening busy choices writer using the same held
    // exact lock FD. No new lock file or digest directory FD is acquired.
    fn confirm_shared(
        &self,
        observed: &ObservedProfile,
        scope: Permission,
        revision: Option<RevisionObservation>,
    ) -> ObservationResult<()> {
        self.confirm_selected(observed, scope, revision)?;
        if let Some(choice) = &observed.choices {
            choice.lock.try_lock_shared().map_err(|_| BUSY)?;
            let confirmed = self.confirm_selected(observed, scope, revision);
            let unlocked = observed.unlock();
            confirmed?;
            unlocked?;
        }
        self.confirm_selected(observed, scope, revision)
    }
}
fn same_inode(a: Identity, b: Identity) -> bool {
    a.dev == b.dev && a.inode == b.inode
}

fn selected_revision(observed: &ObservedProfile, scope: Permission) -> RevisionObservation {
    required_revision::observe(observed.profile.as_ref().map(|p| &p.file), scope.name())
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Observation {
    profile: Option<DirStamp>,
    choices: Option<FileStamp>,
    markers: RequiredMarkers,
    revision: RevisionObservation,
}
impl Observation {
    fn read(observed: &ObservedProfile, scope: Permission) -> ObservationResult<Self> {
        let markers = *observed.markers.get(scope.name()).ok_or(INVALID)?;
        markers
            .decision()
            .map_err(|_| "canonical_marker_contradiction")?;
        Ok(Self {
            profile: observed.profile.as_ref().map(|p| p.stamp),
            choices: observed.choices.as_ref().map(|c| c.stamp),
            markers,
            revision: selected_revision(observed, scope),
        })
    }
    fn decision(self) -> ObservationResult<ReviewedState> {
        self.markers
            .decision()
            .map_err(|_| "canonical_marker_contradiction")
    }
}

// Explicit length frames over the canonical binding and observed metadata.
// Do not serialize paths/inodes or reuse a process-dependent FD/PID as a
// token (review and revoke are intentionally separate invocations).
pub(super) struct Token(Sha256);
impl Token {
    pub(super) fn new() -> Self {
        Self(Sha256::new())
    }
    pub(super) fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
    pub(super) fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }
    pub(super) fn u32(&mut self, n: u32) {
        self.field(&n.to_be_bytes());
    }
    fn u64(&mut self, n: u64) {
        self.field(&n.to_be_bytes());
    }
    fn i64(&mut self, n: i64) {
        self.field(&n.to_be_bytes());
    }
    pub(super) fn present(&mut self, present: bool) {
        self.field(&[u8::from(present)]);
    }
    fn identity(&mut self, id: Identity) {
        self.u64(id.mount);
        self.u32(id.dev.0);
        self.u32(id.dev.1);
        self.u64(id.inode);
        self.u32(id.kind);
    }
    pub(super) fn dir(&mut self, dir: DirStamp) {
        self.identity(dir.id);
        self.u32(dir.uid);
        self.u32(dir.gid);
        self.u32(dir.mode);
    }
    pub(super) fn file(&mut self, file: FileStamp) {
        self.identity(file.id);
        self.u32(file.uid);
        self.u32(file.gid);
        self.u32(file.mode);
        self.u32(file.links);
        self.u64(file.bytes);
        self.i64(file.modified.0);
        self.u32(file.modified.1);
        self.i64(file.changed.0);
        self.u32(file.changed.1);
    }
    fn maybe_dir(&mut self, dir: Option<DirStamp>) {
        self.present(dir.is_some());
        if let Some(dir) = dir {
            self.dir(dir);
        }
    }
    pub(super) fn maybe_file(&mut self, file: Option<FileStamp>) {
        self.present(file.is_some());
        if let Some(file) = file {
            self.file(file);
        }
    }
    pub(super) fn chain(&mut self, role: &[u8], chain: &Chain) {
        self.field(role);
        self.u64(chain.dirs.len() as u64);
        for (i, pin) in chain.dirs.iter().enumerate() {
            if i == 0 {
                self.field(b"/");
            } else {
                self.field(chain.names[i - 1].to_bytes());
            }
            self.dir(pin.stamp);
        }
    }
}
fn token(binding: &CanonicalReductionBinding<'_>, ctx: &Context, state: Observation) -> [u8; 32] {
    let mut hash = Token(Sha256::new());
    hash.field(b"bundle-system-required-reduction/v2");
    hash.field(binding.id.as_bytes());
    hash.field(binding.digest);
    hash.field(binding.publisher);
    hash.field(binding.policy_sha256);
    hash.field(binding.scope.name().as_bytes());
    hash.present(binding.preapproved);
    hash.u32(ctx.account.user.uid);
    hash.u32(ctx.account.user.gid);
    hash.chain(b"account", &ctx.account.chain);
    hash.field(&Sha256::digest(&ctx.account.bytes));
    hash.file(ctx.account.stamp);
    hash.chain(b"state", &ctx.state);
    hash.field(b"profile");
    hash.maybe_dir(state.profile);
    hash.field(b"choices");
    hash.maybe_file(state.choices);
    hash.field(b"grant");
    hash.maybe_file(state.markers.0);
    hash.field(b"retry");
    hash.maybe_file(state.markers.1);
    hash.field(b"decided");
    hash.maybe_file(state.markers.2);
    hash.field(b"selected-required-revision");
    match state.revision {
        RevisionObservation::Missing => hash.field(b"missing-legacy"),
        RevisionObservation::Valid { stamp, nonce } => {
            hash.field(b"valid");
            hash.file(stamp);
            hash.field(&nonce);
        }
        RevisionObservation::Unknown => hash.field(b"unknown-reduction-only"),
    }
    hash.0.finalize().into()
}

/// Read-only review. An existing choices lock is acquired shared and
/// nonblocking by ObservedProfile; an absent profile/lock is repeatedly
/// observed as absent, never initialized to build this report.
pub fn review_required_reduction(
    binding: &CanonicalReductionBinding<'_>,
    check_root: impl Fn() -> Result<()>,
) -> CanonicalReductionReview {
    if !allowed(binding) {
        return CanonicalReductionReview::unavailable(binding, "blocked", INVALID);
    }
    if User::read().is_err() {
        return CanonicalReductionReview::unavailable(
            binding,
            "blocked",
            "canonical_user_identity_required",
        );
    }
    let reviewed = (|| -> ObservationResult<(Observation, [u8; 32])> {
        check_root().map_err(|_| ROOT)?;
        let ctx = Context::read(binding)?;
        ctx.full(&check_root)?;
        let observed = ObservedProfile::read(
            ctx.bundle(),
            &ctx.digest_name,
            ctx.account.user,
            &[binding.scope],
        )?;
        ctx.confirm(&observed, binding.scope)?;
        let state = Observation::read(&observed, binding.scope)?;
        ctx.confirm_selected(&observed, binding.scope, Some(state.revision))?;
        observed.unlock()?;
        // Full account/passwd and exact root/scratch proof only after
        // release; then independently confirm the original local witnesses.
        ctx.full(&check_root)?;
        ctx.confirm_shared(&observed, binding.scope, Some(state.revision))?;
        Ok((state, token(binding, &ctx, state)))
    })();
    match reviewed {
        Ok((state, sha)) => {
            let Ok(decision) = state.decision() else {
                return CanonicalReductionReview::unavailable(binding, "unknown", MARKER);
            };
            CanonicalReductionReview {
                status: "observed",
                preapproved_by_rule: binding.preapproved,
                saved_decision: state_name(decision),
                profile_status: if state.profile.is_some() {
                    "existing"
                } else {
                    "absent"
                },
                effect: effect(decision, binding.preapproved),
                state_sha256: (decision != ReviewedState::Denied).then(|| hex(&sha)),
                reason_code: None,
            }
        }
        Err(code) => CanonicalReductionReview::unavailable(binding, "unknown", code),
    }
}

#[derive(Clone, Copy)]
pub(super) struct Failure {
    status: &'static str,
    reason: &'static str,
}
pub(super) type Step<T> = std::result::Result<T, Failure>;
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
fn failed(reason: &'static str) -> Failure {
    Failure {
        status: "error",
        reason,
    }
}

// Mutation owns exactly one usable IO directory FD to its digest. First
// classify the name with statx, then perform a constrained directory-only
// open, rejecting all nested mounts/symlinks. No second digest open/close,
// no path-based operation on its contents.
fn open_profile(ctx: &Context, expected: DirStamp) -> Step<DirPin> {
    open_profile_mode(ctx, expected, true)
}

pub(super) fn open_profile_mode(ctx: &Context, expected: DirStamp, io_open: bool) -> Step<DirPin> {
    let root = ctx.bundle();
    expected
        .require(ctx.account.user.uid, true, Some(root.stamp.id.mount))
        .map_err(|_| blocked(PROFILE_UNVERIFIED))?;
    if ctx
        .state
        .dirs
        .iter()
        .any(|p| same_inode(p.stamp.id, expected.id))
        || DirStamp::at(&root.file, &ctx.digest_name).map_err(|_| blocked(PROFILE_UNVERIFIED))?
            != Some(expected)
    {
        return Err(stale(STALE));
    }
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    let access = if io_open {
        libc::O_RDONLY
    } else {
        libc::O_PATH
    };
    how.flags = (access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_XDEV
        | libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: fixed digest component, live canonical parent, initialized
    // Linux open_how. No fallback, and the kernel opens a directory only.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.file.as_raw_fd(),
            ctx.digest_name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(blocked(PROFILE_UNVERIFIED));
    }
    let file = unsafe { File::from_raw_fd(fd as RawFd) };
    let stamp = DirStamp::read(&file).map_err(|_| blocked(PROFILE_UNVERIFIED))?;
    if stamp != expected {
        return Err(stale(STALE));
    }
    let profile = DirPin { file, stamp };
    ctx.profile_link(Some(&profile)).map_err(stale)?;
    Ok(profile)
}

// Strict preclassification, numeric authenticated reopen, no lock creation
// or regular-file I/O open by a mutable name for an existing choice.
fn open_existing_choice(
    profile: &DirPin,
    user: User,
    expected: FileStamp,
) -> Step<ObservedChoices> {
    expected
        .private(user.uid, profile.stamp.id.mount)
        .map_err(|_| blocked(CHOICES_UNVERIFIED))?;
    if expected.mode & 0o7777 != 0o600 || expected.bytes != 0 {
        return Err(blocked(CHOICES_UNVERIFIED));
    }
    let pin = open_at(
        profile.file.as_raw_fd(),
        ObservedChoices::NAME,
        libc::O_PATH | libc::O_NOFOLLOW,
    )
    .map_err(|_| blocked(CHOICES_UNVERIFIED))?;
    if checked_lock_stamp(&pin, user.uid, profile.stamp.id.mount)
        .map_err(|_| blocked(CHOICES_UNVERIFIED))?
        != expected
    {
        return Err(stale(STALE));
    }
    let lock =
        reopen_regular(&pin, expected, libc::O_RDWR).map_err(|_| blocked(CHOICES_UNVERIFIED))?;
    let observed = ObservedChoices {
        lock,
        stamp: expected,
    };
    ObservedChoices::confirm(Some(&observed), profile, user).map_err(stale)?;
    Ok(observed)
}
fn exclusive(
    ctx: &Context,
    profile: &DirPin,
    choice: &ObservedChoices,
    check_root: &impl Fn() -> Result<()>,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    // Full account/passwd/root/scratch check immediately before any
    // exclusive lock, including after a newly provisioned choice.
    ctx.full(check_root).map_err(blocked)?;
    ctx.profile_link(Some(profile)).map_err(stale)?;
    ObservedChoices::confirm(Some(choice), profile, ctx.account.user).map_err(stale)?;
    check_root_metadata().map_err(|_| stale(ROOT))?;
    choice.lock.try_lock().map_err(|_| blocked(BUSY))?;
    ObservedChoices::confirm(Some(choice), profile, ctx.account.user).map_err(stale)?;
    ctx.profile_link(Some(profile)).map_err(stale)
}

fn confirm_mutation(
    ctx: &Context,
    observed: &ObservedProfile,
    scope: Permission,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    check_root_metadata().map_err(|_| stale(ROOT))?;
    ctx.confirm(observed, scope).map_err(stale)
}

fn confirm_selected_mutation(
    ctx: &Context,
    observed: &ObservedProfile,
    scope: Permission,
    revision: RevisionObservation,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    check_root_metadata().map_err(|_| stale(ROOT))?;
    ctx.confirm_selected(observed, scope, Some(revision))
        .map_err(stale)
}

fn compare_token(
    binding: &CanonicalReductionBinding<'_>,
    ctx: &Context,
    state: Observation,
    expected: &[u8; 32],
) -> Step<()> {
    if state.decision().map_err(blocked)? == ReviewedState::Denied
        || token(binding, ctx, state) != *expected
    {
        return Err(stale(STALE));
    }
    Ok(())
}

// Metadata-only directory enumeration of a *newly, exclusively created*
// profile. No existing profile is scanned. The same held digest directory
// FD is used; only an empty directory or its one owned lock can be normalized
// back to the reviewed absence.
fn own_entries(profile: &DirPin, expect_choice: bool) -> Step<()> {
    let before = FileStamp::read(&profile.file).map_err(|_| failed(PROVISION))?;
    if DirStamp::read(&profile.file).map_err(|_| failed(PROVISION))? != profile.stamp
        || before.id != profile.stamp.id
    {
        return Err(stale(STALE));
    }
    // SAFETY: rewind the held new directory's own enumeration offset, not
    // a source-file offset or another copy of the digest FD.
    if unsafe { libc::lseek(profile.file.as_raw_fd(), 0, libc::SEEK_SET) } != 0 {
        return Err(failed(PROVISION));
    }
    let mut buf = [0u8; 4096];
    let mut dot = false;
    let mut dotdot = false;
    let mut lock = false;
    loop {
        // SAFETY: live exact new directory and bounded initialized buffer.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                profile.file.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 || n as usize > buf.len() {
            return Err(failed(PROVISION));
        }
        if n == 0 {
            break;
        }
        let mut offset = 0usize;
        while offset < n as usize {
            let rem = &buf[offset..n as usize];
            if rem.len() < 20 {
                return Err(failed(PROVISION));
            }
            let len = u16::from_ne_bytes([rem[16], rem[17]]) as usize;
            if len < 20 || !len.is_multiple_of(8) || len > rem.len() {
                return Err(failed(PROVISION));
            }
            let name = &rem[19..len];
            let end = name
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(failed(PROVISION))?;
            match &name[..end] {
                b"." if !dot => dot = true,
                b".." if !dotdot => dotdot = true,
                b"permission-choices.lock" if expect_choice && !lock => lock = true,
                // Never inspect/read or adopt an unexpected entry.
                _ => return Err(stale(STALE)),
            }
            offset += len;
        }
    }
    if lock != expect_choice
        || FileStamp::read(&profile.file).map_err(|_| failed(PROVISION))? != before
        || DirStamp::read(&profile.file).map_err(|_| failed(PROVISION))? != profile.stamp
    {
        return Err(stale(STALE));
    }
    Ok(())
}

fn create_profile(
    ctx: &Context,
    observed: &mut ObservedProfile,
    binding: &CanonicalReductionBinding<'_>,
    expected: &[u8; 32],
    review: &mut CanonicalReductionReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    // Compare original absence, exact selected markers and token BEFORE any
    // provisioning, and never adopt an EEXIST result as our own directory.
    ctx.full(check_root).map_err(blocked)?;
    confirm_mutation(ctx, observed, binding.scope, check_root_metadata)?;
    let state = Observation::read(observed, binding.scope).map_err(stale)?;
    confirm_selected_mutation(
        ctx,
        observed,
        binding.scope,
        state.revision,
        check_root_metadata,
    )?;
    compare_token(binding, ctx, state, expected)?;
    if observed.profile.is_some()
        || observed.choices.is_some()
        || state.revision != RevisionObservation::Missing
    {
        return Err(stale(STALE));
    }
    review.profile_provisioning = "unconfirmed";
    // SAFETY: exclusive mkdir of a single digest below the pinned existing
    // canonical parent. No ancestor creation, replacement or chmod of it.
    if unsafe {
        libc::mkdirat(
            ctx.bundle().file.as_raw_fd(),
            ctx.digest_name.as_ptr(),
            0o700,
        )
    } != 0
    {
        return Err(
            if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
                stale(STALE)
            } else {
                failed(PROVISION)
            },
        );
    }
    let stamp = DirStamp::at(&ctx.bundle().file, &ctx.digest_name)
        .map_err(|_| failed(PROVISION))?
        .ok_or(failed(PROVISION))?;
    observed.profile = Some(open_profile(ctx, stamp)?);
    confirm_selected_mutation(
        ctx,
        observed,
        binding.scope,
        state.revision,
        check_root_metadata,
    )?;
    own_entries(observed.profile.as_ref().ok_or(failed(PROVISION))?, false)?;
    review.profile_provisioning = "created";
    Ok(())
}

fn created_file_stamp(
    file: &File,
    profile: &DirPin,
    name: &CStr,
    user: User,
    reason: &'static str,
) -> Step<FileStamp> {
    let stamp = FileStamp::read(file)
        .map_err(|_| failed(reason))?
        .private(user.uid, profile.stamp.id.mount)
        .map_err(|_| failed(reason))?;
    if stamp.bytes != 0
        || FileStamp::at(&profile.file, name).map_err(|_| failed(reason))? != Some(stamp)
    {
        return Err(stale(STALE));
    }
    Ok(stamp)
}
#[allow(clippy::too_many_arguments)] // Keep each held authority, scope and validation callback explicit.
fn create_choice(
    ctx: &Context,
    observed: &mut ObservedProfile,
    binding: &CanonicalReductionBinding<'_>,
    original: Observation,
    expected: &[u8; 32],
    review: &mut CanonicalReductionReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    ctx.full(check_root).map_err(blocked)?;
    confirm_mutation(ctx, observed, binding.scope, check_root_metadata)?;
    let now = Observation::read(observed, binding.scope).map_err(stale)?;
    confirm_selected_mutation(
        ctx,
        observed,
        binding.scope,
        now.revision,
        check_root_metadata,
    )?;
    if now.choices.is_some()
        || observed.choices.is_some()
        || original.choices.is_some()
        || now.markers != original.markers
        || now.revision != original.revision
    {
        return Err(stale(STALE));
    }
    let own = review.profile_provisioning == "created";
    let profile = observed.profile.as_ref().ok_or(failed(PROVISION))?;
    if own {
        if original.profile.is_some() {
            return Err(stale(STALE));
        }
        own_entries(profile, false)?;
    } else if now.profile != original.profile {
        return Err(stale(STALE));
    }
    let normalized = Observation {
        profile: original.profile,
        choices: None,
        ..now
    };
    compare_token(binding, ctx, normalized, expected)?;
    confirm_selected_mutation(
        ctx,
        observed,
        binding.scope,
        original.revision,
        check_root_metadata,
    )?;
    review.choices_provisioning = "unconfirmed";
    // Exclusive creation, never adopt an EEXIST lock. open_at uses 0600.
    let file = open_at(
        profile.file.as_raw_fd(),
        ObservedChoices::NAME,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            stale(STALE)
        } else {
            failed(PROVISION)
        }
    })?;
    let mut stamp = created_file_stamp(
        &file,
        profile,
        ObservedChoices::NAME,
        ctx.account.user,
        PROVISION,
    )?;
    if stamp.mode & 0o7777 != 0o600 {
        // A restrictive umask can remove bits. Only the exact new, private
        // owner/single-link inode can be chmod'd; never repair an existing lock.
        check_root_metadata().map_err(|_| stale(ROOT))?;
        ctx.metadata().map_err(stale)?;
        ctx.profile_link(Some(profile)).map_err(stale)?;
        if created_file_stamp(
            &file,
            profile,
            ObservedChoices::NAME,
            ctx.account.user,
            PROVISION,
        )? != stamp
            || ObservedProfile::capture(Some(profile), ctx.account.user, &[binding.scope])
                .map_err(stale)?
                != observed.markers
            || selected_revision(observed, binding.scope) != original.revision
        {
            return Err(stale(STALE));
        }
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| failed(PROVISION))?;
        stamp = created_file_stamp(
            &file,
            profile,
            ObservedChoices::NAME,
            ctx.account.user,
            PROVISION,
        )?;
    }
    if checked_lock_stamp(&file, ctx.account.user.uid, profile.stamp.id.mount)
        .map_err(|_| failed(PROVISION))?
        != stamp
    {
        return Err(failed(PROVISION));
    }
    let choices = ObservedChoices { lock: file, stamp };
    ObservedChoices::confirm(Some(&choices), profile, ctx.account.user).map_err(stale)?;
    review.choices_provisioning = "created";
    exclusive(ctx, profile, &choices, check_root, check_root_metadata)?;
    observed.choices = Some(choices);
    confirm_selected_mutation(
        ctx,
        observed,
        binding.scope,
        original.revision,
        check_root_metadata,
    )?;
    if own {
        own_entries(observed.profile.as_ref().ok_or(failed(PROVISION))?, true)?;
    }
    Ok(())
}

fn set_markers(observed: &mut ObservedProfile, scope: Permission, markers: RequiredMarkers) {
    observed.markers.insert(scope.name().to_owned(), markers);
}
fn markers(observed: &ObservedProfile, scope: Permission) -> Step<RequiredMarkers> {
    observed
        .markers
        .get(scope.name())
        .copied()
        .ok_or(failed(INVALID))
}

fn tombstone(
    ctx: &Context,
    observed: &mut ObservedProfile,
    scope: Permission,
    receipt: &mut CanonicalReductionReceipt,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<File> {
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    let before = markers(observed, scope)?;
    let name =
        component(format!("decided-{}", scope.name()).as_bytes()).map_err(|_| blocked(INVALID))?;
    let profile = observed
        .profile
        .as_ref()
        .ok_or(blocked(PROFILE_UNVERIFIED))?;
    let user = ctx.account.user;
    if let Some(stamp) = before.2 {
        // Existing private empty canonical tombstone: verify only, never
        // truncate or repair its permissions/content.
        let pin = open_at(
            profile.file.as_raw_fd(),
            &name,
            libc::O_PATH | libc::O_NOFOLLOW,
        )
        .map_err(|_| blocked(MARKER))?;
        if FileStamp::read(&pin).map_err(|_| blocked(MARKER))? != stamp {
            return Err(stale(STALE));
        }
        let file = reopen_regular(&pin, stamp, libc::O_RDONLY).map_err(|_| blocked(MARKER))?;
        confirm_mutation(ctx, observed, scope, check_root_metadata)?;
        return Ok(file);
    }
    // The first actual permission mutation: exclusive empty tombstone
    // creation. A missing acknowledgement (including EEXIST) is not
    // permission to adopt a concurrently created marker.
    receipt.mutation_attempted = true;
    let file = open_at(
        profile.file.as_raw_fd(),
        &name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )
    .map_err(|_| failed(MARKER))?;
    let mut stamp = created_file_stamp(&file, profile, &name, user, MARKER)?;
    set_markers(
        observed,
        scope,
        RequiredMarkers(before.0, before.1, Some(stamp)),
    );
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    if stamp.mode & 0o7777 != 0o600 {
        // Only the exact exclusively created empty inode, not an existing
        // decision, can be normalized to its requested private mode.
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| failed(MARKER))?;
        let profile = observed
            .profile
            .as_ref()
            .ok_or(blocked(PROFILE_UNVERIFIED))?;
        stamp = created_file_stamp(&file, profile, &name, user, MARKER)?;
        if stamp.mode & 0o7777 != 0o600 {
            return Err(failed(MARKER));
        }
        set_markers(
            observed,
            scope,
            RequiredMarkers(before.0, before.1, Some(stamp)),
        );
        confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    }
    Ok(file)
}

fn durable_tombstone(
    ctx: &Context,
    observed: &ObservedProfile,
    scope: Permission,
    tomb: &File,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    let stamp = markers(observed, scope)?.2.ok_or(failed(MARKER))?;
    let profile = observed
        .profile
        .as_ref()
        .ok_or(blocked(PROFILE_UNVERIFIED))?;
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    if FileStamp::read(tomb).map_err(|_| failed(MARKER))? != stamp {
        return Err(stale(STALE));
    }
    tomb.sync_all().map_err(|_| failed(DURABLE))?;
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    profile.file.sync_all().map_err(|_| failed(DURABLE))?;
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;

    sync_bundle_parent(ctx, observed, scope, check_root_metadata)?;
    if FileStamp::read(tomb).map_err(|_| failed(MARKER))? != stamp {
        return Err(stale(STALE));
    }
    confirm_mutation(ctx, observed, scope, check_root_metadata)
}

fn sync_bundle_parent(
    ctx: &Context,
    observed: &ObservedProfile,
    scope: Permission,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    // The existing pinned bundle parent is distinct; open only "." for
    // directory I/O on that parent, never the digest inode again.
    let profile = observed
        .profile
        .as_ref()
        .ok_or(blocked(PROFILE_UNVERIFIED))?;
    let bundle = ctx.bundle();
    if same_inode(bundle.stamp.id, profile.stamp.id) {
        return Err(stale(STALE));
    }
    let parent = open_at(
        bundle.file.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
    .map_err(|_| failed(DURABLE))?;
    if DirStamp::read(&parent).map_err(|_| failed(DURABLE))? != bundle.stamp {
        return Err(stale(STALE));
    }
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    parent.sync_all().map_err(|_| failed(DURABLE))?;
    if DirStamp::read(&parent).map_err(|_| failed(DURABLE))? != bundle.stamp {
        return Err(stale(STALE));
    }
    confirm_mutation(ctx, observed, scope, check_root_metadata)
}

fn remove_selected(
    ctx: &Context,
    observed: &mut ObservedProfile,
    scope: Permission,
    grant: bool,
    receipt: &mut CanonicalReductionReceipt,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    let before = markers(observed, scope)?;
    let expected = if grant { before.0 } else { before.1 };
    let Some(stamp) = expected else {
        return Ok(());
    };
    if before.2.is_none() {
        return Err(failed(MARKER));
    }
    let key = if grant {
        scope.name().to_owned()
    } else {
        format!("retry-{}", scope.name())
    };
    let name = component(key.as_bytes()).map_err(|_| blocked(INVALID))?;
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    let profile = observed
        .profile
        .as_ref()
        .ok_or(blocked(PROFILE_UNVERIFIED))?;
    if FileStamp::at(&profile.file, &name).map_err(|_| failed(MARKER))? != Some(stamp) {
        return Err(stale(STALE));
    }
    receipt.mutation_attempted = true;
    // SAFETY: exact previously observed empty marker under the original
    // pinned private digest directory and exclusive current choices lock.
    // Never follow a link, delete the tombstone or remove another scope.
    if unsafe { libc::unlinkat(profile.file.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(failed(MARKER));
    }
    let after = if grant {
        RequiredMarkers(None, before.1, before.2)
    } else {
        RequiredMarkers(before.0, None, before.2)
    };
    set_markers(observed, scope, after);
    confirm_mutation(ctx, observed, scope, check_root_metadata)
}

fn commit(
    ctx: &Context,
    observed: &mut ObservedProfile,
    scope: Permission,
    receipt: &mut CanonicalReductionReceipt,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    // Do not remove any effective grant/retry before a linked tombstone has
    // survived all three required durability confirmations.
    let tomb = tombstone(ctx, observed, scope, receipt, check_root_metadata)?;
    durable_tombstone(ctx, observed, scope, &tomb, check_root_metadata)?;
    // Valid canonical inputs cannot have both grant and retry present.
    // Independently try the other safe exact reduction even if one failed;
    // every attempt is still gated by the unchanged complete witness.
    let mut error = None;
    for grant in [true, false] {
        if let Err(failure) =
            remove_selected(ctx, observed, scope, grant, receipt, check_root_metadata)
        {
            error.get_or_insert(failure);
        }
    }
    if let Some(error) = error {
        return Err(error);
    }
    if markers(observed, scope)?
        .decision()
        .map_err(|_| failed(MARKER))?
        != ReviewedState::Denied
    {
        return Err(failed(MARKER));
    }
    confirm_mutation(ctx, observed, scope, check_root_metadata)?;
    observed
        .profile
        .as_ref()
        .ok_or(blocked(PROFILE_UNVERIFIED))?
        .file
        .sync_all()
        .map_err(|_| failed(DURABLE))?;
    confirm_mutation(ctx, observed, scope, check_root_metadata)
}

fn reduce(
    binding: &CanonicalReductionBinding<'_>,
    expected: &[u8; 32],
    receipt: &mut CanonicalReductionReceipt,
    check_root: &impl Fn() -> Result<()>,
    check_root_metadata: &impl Fn() -> Result<()>,
) -> Step<()> {
    if !allowed(binding) {
        return Err(blocked(INVALID));
    }
    if User::read().is_err() {
        return Err(blocked("canonical_user_identity_required"));
    }
    check_root().map_err(|_| blocked(ROOT))?;
    let ctx = Context::read(binding).map_err(blocked)?;
    let profile = DirStamp::at(&ctx.bundle().file, &ctx.digest_name)
        .map_err(|_| blocked(PROFILE_UNVERIFIED))?
        .map(|stamp| open_profile(&ctx, stamp))
        .transpose()?;
    let mut choices = if let Some(profile) = &profile {
        match FileStamp::at(&profile.file, ObservedChoices::NAME)
            .map_err(|_| blocked(CHOICES_UNVERIFIED))?
        {
            Some(stamp) => {
                let choices = open_existing_choice(profile, ctx.account.user, stamp)?;
                exclusive(&ctx, profile, &choices, check_root, check_root_metadata)?;
                Some(choices)
            }
            None => None,
        }
    } else {
        None
    };
    let marker_map = ObservedProfile::capture(profile.as_ref(), ctx.account.user, &[binding.scope])
        .map_err(blocked)?;
    let mut observed = ObservedProfile {
        profile,
        choices: choices.take(),
        markers: marker_map,
    };
    confirm_mutation(&ctx, &observed, binding.scope, check_root_metadata)?;
    let original = Observation::read(&observed, binding.scope).map_err(blocked)?;
    confirm_selected_mutation(
        &ctx,
        &observed,
        binding.scope,
        original.revision,
        check_root_metadata,
    )?;
    receipt.before = Some(state_name(original.decision().map_err(blocked)?));
    compare_token(binding, &ctx, original, expected)?;

    if observed.profile.is_none() {
        create_profile(
            &ctx,
            &mut observed,
            binding,
            expected,
            receipt,
            check_root,
            check_root_metadata,
        )?;
    }
    if observed.choices.is_none() {
        create_choice(
            &ctx,
            &mut observed,
            binding,
            original,
            expected,
            receipt,
            check_root,
            check_root_metadata,
        )?;
    }
    // All following work holds the exact exclusive choice lock. Normalize
    // only our verified newly created profile/choice nodes; never substitute
    // a new marker expectation or adopt another process's provisioning.
    let mut new_revision = None;
    let applied = (|| -> Step<()> {
        confirm_mutation(&ctx, &observed, binding.scope, check_root_metadata)?;
        let mut actual = Observation::read(&observed, binding.scope).map_err(stale)?;
        confirm_selected_mutation(
            &ctx,
            &observed,
            binding.scope,
            actual.revision,
            check_root_metadata,
        )?;
        if receipt.profile_provisioning == "created" {
            if original.profile.is_some() {
                return Err(stale(STALE));
            }
            own_entries(observed.profile.as_ref().ok_or(failed(PROVISION))?, true)?;
            actual.profile = None;
        }
        if receipt.choices_provisioning == "created" {
            if original.choices.is_some() {
                return Err(stale(STALE));
            }
            actual.choices = None;
        }
        if actual != original {
            return Err(stale(STALE));
        }
        compare_token(binding, &ctx, actual, expected)?;
        if receipt.choices_provisioning == "created" {
            confirm_selected_mutation(
                &ctx,
                &observed,
                binding.scope,
                original.revision,
                check_root_metadata,
            )?;
            observed
                .choices
                .as_ref()
                .ok_or(failed(PROVISION))?
                .lock
                .sync_all()
                .map_err(|_| failed(DURABLE))?;
        }
        confirm_selected_mutation(
            &ctx,
            &observed,
            binding.scope,
            original.revision,
            check_root_metadata,
        )?;
        // Advance the per-scope version only after the original token has
        // matched, under the same exclusive choices lock and held profile.
        // The publication helper independently checks the exact old version;
        // callbacks revalidate the unchanged marker/binding witnesses, not
        // the revision leaf which the helper is itself replacing.
        let profile = observed.profile.as_ref().ok_or(failed(PROVISION))?;
        let choices = observed.choices.as_ref().ok_or(failed(PROVISION))?;
        let advanced = required_revision::bump_expected(
            &profile.file,
            &choices.lock,
            binding.scope.name(),
            original.revision,
            || {
                confirm_mutation(&ctx, &observed, binding.scope, check_root_metadata)
                    .map_err(|failure| failure.reason.into())
            },
            || {
                sync_bundle_parent(&ctx, &observed, binding.scope, check_root_metadata)
                    .map_err(|failure| failure.reason.into())
            },
        );
        // A damaged or uncertain version must not suppress an explicit safe
        // withdrawal. Do not silently repair it or claim success: keep the
        // old tombstone-first durable marker flow and report uncertainty.
        // The version may already have advanced even if a later step fails.
        if let Ok(published) = advanced
            && matches!(published, RevisionObservation::Valid { .. })
            && published != original.revision
            && selected_revision(&observed, binding.scope) == published
        {
            new_revision = Some(published);
        }
        commit(
            &ctx,
            &mut observed,
            binding.scope,
            receipt,
            check_root_metadata,
        )
    })();
    // Release before full account/root/scratch checks even on a failed
    // marker attempt. No rollback, re-enable, retry, or new path lookup.
    let unlocked = observed.unlock().map_err(|_| failed(CHOICES_UNVERIFIED));
    let post_full = ctx.full(check_root).map_err(stale);
    applied?;
    unlocked?;
    post_full?;
    check_root_metadata().map_err(|_| stale(ROOT))?;
    ctx.confirm_shared(&observed, binding.scope, new_revision)
        .map_err(stale)?;
    confirm_mutation(&ctx, &observed, binding.scope, check_root_metadata)?;
    let final_state = Observation::read(&observed, binding.scope).map_err(stale)?;
    if final_state.decision().map_err(stale)? != ReviewedState::Denied {
        return Err(failed(MARKER));
    }
    // A failed/ambiguous version publication may still have removed access.
    // Only acknowledge the operation after both the durable denial and the
    // newly published exact version have survived independent confirmation.
    let revision = new_revision.ok_or(failed(REVISION))?;
    if final_state.revision != revision {
        return Err(failed(REVISION));
    }
    confirm_selected_mutation(
        &ctx,
        &observed,
        binding.scope,
        revision,
        check_root_metadata,
    )?;
    receipt.after = Some("denied");
    Ok(())
}

pub fn revoke_required_reduction(
    binding: &CanonicalReductionBinding<'_>,
    expected: &[u8; 32],
    check_root: impl Fn() -> Result<()>,
    check_root_metadata: impl Fn() -> Result<()>,
) -> CanonicalReductionReceipt {
    let mut receipt = CanonicalReductionReceipt::new();
    match reduce(
        binding,
        expected,
        &mut receipt,
        &check_root,
        &check_root_metadata,
    ) {
        Ok(()) if receipt.mutation_attempted && receipt.after == Some("denied") => {
            receipt.status = "confirmed";
        }
        Ok(()) => {
            receipt.status = "error";
            receipt.after = None;
            receipt.reason_code = Some(MARKER);
        }
        Err(error) => {
            receipt.status = if receipt.mutation_attempted {
                "unconfirmed"
            } else {
                error.status
            };
            receipt.after = None;
            receipt.reason_code = Some(error.reason);
        }
    }
    receipt
}

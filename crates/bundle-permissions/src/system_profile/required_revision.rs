//! Independent, non-authority revision for one canonical required builtin.
//! A revision never grants permission or changes the meaning of markers.
//! Positive decision writers must fail closed on a failed bump; reduction
//! writers may still reduce access, but must report the auxiliary failure.
//! All writes borrow the original held digest FD and the caller's existing
//! exclusive choices lock. Never open another FD for the digest directory.
use super::{
    DirStamp, FileStamp, Proc, User, checked_lock_stamp, component, open_at, read_link,
    reopen_regular,
};
use bundle_core::Result;
use std::{
    ffi::{CStr, CString, OsString},
    fs::{File, Permissions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStringExt,
            fs::{FileExt, PermissionsExt},
        },
    },
    path::PathBuf,
};

mod managed;
pub use managed::{
    ManagedRequiredReason, ManagedRequiredReview, ManagedRequiredReviewStatus,
    ManagedRequiredRevoke, ManagedRequiredRevokeStatus, ManagedRequiredState, ManagedRequiredStep,
    managed_required_review, managed_required_revoke,
};

const INVALID: &str = "invalid, unsafe or unavailable required revision";
const CHANGED: &str = "required revision or its held authority changed";
const FAILED: &str =
    "required decision revision durability not confirmed; inspect current permissions";
const CHOICES: &CStr = c"permission-choices.lock";
const LEN: usize = 32;

pub(crate) fn eligible(key: &str) -> bool {
    crate::batch_scope_allowed(key) || matches!(key, "x11" | "cups" | "pcsc")
}

/// A complete observation, not authority. Missing is only returned for
/// caller-proven absent profile or repeated genuine ENOENT of this name.
/// A malformed/unreadable/changing nonce is Unknown, never legacy absence.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum RevisionObservation {
    Missing,
    Valid { stamp: FileStamp, nonce: [u8; LEN] },
    Unknown,
}

fn name(key: &str) -> Result<CString> {
    if !eligible(key) {
        return Err(INVALID.into());
    }
    component(format!("required-revision-{key}").as_bytes())
}

fn check_nonce_stamp(stamp: FileStamp, uid: u32, mount: u64) -> Result<FileStamp> {
    let stamp = stamp.private(uid, mount)?;
    if stamp.mode & 0o7777 != 0o600 || stamp.bytes != LEN as u64 {
        return Err(INVALID.into());
    }
    Ok(stamp)
}

// Inspect only the genuine numeric procfd route of the held digest. The
// caller establishes its selected ordinary/canonical state authority; this
// witness ensures we never reopen or lose that particular directory FD.
struct ProfileWitness {
    proc: Proc,
    user: User,
    stamp: DirStamp,
    path: PathBuf,
}
impl ProfileWitness {
    fn read(profile: &File) -> Result<Self> {
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let stamp = DirStamp::read(profile)?.require(user.uid, true, None)?;
        let fds = proc.fd_dir()?;
        let fd_name = CString::new(profile.as_raw_fd().to_string())?;
        let link = proc.link(&fds, &fd_name)?;
        let raw = read_link(&link)?;
        if !raw.starts_with(b"/") || raw.contains(&0) || raw.ends_with(b" (deleted)") {
            return Err(INVALID.into());
        }
        let path = PathBuf::from(OsString::from_vec(raw));
        let witness = Self {
            proc,
            user,
            stamp,
            path,
        };
        witness.full(profile)?;
        Ok(witness)
    }

    fn current(&self, profile: &File) -> Result<()> {
        self.proc.revalidate_proc()?;
        if User::read()? != self.user || DirStamp::read(profile)? != self.stamp {
            return Err(CHANGED.into());
        }
        // The existing helper follows only authenticated numeric procfd
        // metadata with statx and compares the name; no directory open.
        self.proc
            .verify_profile_link(profile, self.stamp, &self.path)?;
        self.proc.revalidate_proc()?;
        Ok(())
    }

    fn full(&self, profile: &File) -> Result<()> {
        self.current(profile)?;
        self.proc.full_maps()?;
        self.current(profile)
    }
}

// A classified single leaf only. O_PATH cannot open special-file data.
// NO_XDEV also prevents a raced bind alias of the leased digest inode from
// producing another descriptor whose close could drop that process lease.
pub(super) fn pin_leaf(profile: &File, name: &CStr) -> Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_XDEV
        | libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: live pinned directory, terminated single name, initialized
    // Linux open_how record. No fallback to a textual path.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            profile.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

fn verify_named(profile: &File, name: &CStr, file: &File, stamp: FileStamp) -> Result<()> {
    if FileStamp::read(file)? != stamp || FileStamp::at(profile, name)? != Some(stamp) {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn one(profile: &File, name: &CStr, witness: &ProfileWitness) -> Result<RevisionObservation> {
    witness.current(profile)?;
    let Some(expected) = FileStamp::at(profile, name)? else {
        // Genuine nofollow ENOENT, not absence guessed from a failed open.
        witness.current(profile)?;
        if FileStamp::at(profile, name)?.is_some() {
            return Err(CHANGED.into());
        }
        return Ok(RevisionObservation::Missing);
    };
    let expected = check_nonce_stamp(expected, witness.user.uid, witness.stamp.id.mount)?;
    let pin = pin_leaf(profile, name)?;
    verify_named(profile, name, &pin, expected)?;
    // No content I/O until the exact regular pin has been classified.
    let reader = reopen_regular(&pin, expected, libc::O_RDONLY)?;
    verify_named(profile, name, &reader, expected)?;
    let mut nonce = [0u8; LEN];
    reader.read_exact_at(&mut nonce, 0)?;
    if FileStamp::read(&pin)? != expected {
        return Err(CHANGED.into());
    }
    verify_named(profile, name, &reader, expected)?;
    witness.current(profile)?;
    Ok(RevisionObservation::Valid {
        stamp: expected,
        nonce,
    })
}

fn observe_exact(
    profile: &File,
    name: &CStr,
    witness: &ProfileWitness,
) -> Result<RevisionObservation> {
    let first = one(profile, name, witness)?;
    let second = one(profile, name, witness)?;
    if first != second {
        return Err(CHANGED.into());
    }
    witness.current(profile)?;
    match second {
        RevisionObservation::Missing if FileStamp::at(profile, name)?.is_none() => Ok(second),
        RevisionObservation::Valid { stamp, .. }
            if FileStamp::at(profile, name)? == Some(stamp) =>
        {
            Ok(second)
        }
        _ => Err(CHANGED.into()),
    }
}

pub(crate) fn observe(profile: Option<&File>, key: &str) -> RevisionObservation {
    let observed = || -> Result<RevisionObservation> {
        let name = name(key)?;
        let Some(profile) = profile else {
            // Absence of the enclosing profile must have been established
            // by the canonical caller, not discovered by this helper.
            return Ok(RevisionObservation::Missing);
        };
        let witness = ProfileWitness::read(profile)?;
        let first = observe_exact(profile, &name, &witness)?;
        witness.full(profile)?;
        if observe_exact(profile, &name, &witness)? != first {
            return Err(CHANGED.into());
        }
        Ok(first)
    };
    observed().unwrap_or(RevisionObservation::Unknown)
}

// A retry holds a canonical context which performs full identity/account
// checks outside the short publisher guard. Preserve the same procfd proof
// for the bounded local revision observations under that guard.
pub(super) struct RevisionReader {
    witness: ProfileWitness,
    name: CString,
}
impl RevisionReader {
    pub(super) fn open(profile: &File, key: &str) -> Result<Self> {
        Ok(Self {
            witness: ProfileWitness::read(profile)?,
            name: name(key)?,
        })
    }
    pub(super) fn observe(&self, profile: &File) -> Result<RevisionObservation> {
        observe_exact(profile, &self.name, &self.witness)
    }
}

struct Authority<'a> {
    profile: &'a File,
    choices: &'a File,
    witness: ProfileWitness,
    choice_stamp: FileStamp,
}
impl<'a> Authority<'a> {
    fn read(profile: &'a File, choices: &'a File) -> Result<Self> {
        let witness = ProfileWitness::read(profile)?;
        let profile_flags = unsafe { libc::fcntl(profile.as_raw_fd(), libc::F_GETFL) };
        // Bump requires the already held IO-capable directory, not an O_PATH
        // directory which would fail fsync after publishing the nonce.
        if profile_flags < 0 || profile_flags & libc::O_PATH != 0 {
            return Err(INVALID.into());
        }
        let choice_stamp = checked_lock_stamp(choices, witness.user.uid, witness.stamp.id.mount)?;
        let authority = Self {
            profile,
            choices,
            witness,
            choice_stamp,
        };
        authority.current()?;
        Ok(authority)
    }

    fn current(&self) -> Result<()> {
        self.witness.current(self.profile)?;
        let stamp = checked_lock_stamp(
            self.choices,
            self.witness.user.uid,
            self.witness.stamp.id.mount,
        )?;
        if stamp != self.choice_stamp
            || FileStamp::at(self.profile, CHOICES)? != Some(self.choice_stamp)
        {
            return Err(CHANGED.into());
        }
        // The caller owns the exclusive lock throughout; do not acquire,
        // release or create a lock here. Reject an O_PATH impostor which
        // cannot carry the caller's real flock.
        let flags = unsafe { libc::fcntl(self.choices.as_raw_fd(), libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(self.choices.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || flags & libc::O_PATH != 0
            || flags & libc::O_ACCMODE == libc::O_WRONLY
            || fd_flags < 0
            || fd_flags & libc::FD_CLOEXEC == 0
        {
            return Err(INVALID.into());
        }
        Ok(())
    }

    fn check(&self, caller: &impl Fn() -> Result<()>) -> Result<()> {
        caller()?;
        self.current()
    }

    fn expect(&self, name: &CStr, expected: RevisionObservation) -> Result<()> {
        if observe_exact(self.profile, name, &self.witness)? != expected {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn sync(
        &self,
        caller: &impl Fn() -> Result<()>,
        sync_parent: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        self.check(caller)?;
        self.profile.sync_all()?;
        self.check(caller)?;
        // Provided by the caller using its distinct actual held parent.
        // Never derive or reopen the digest from a path to perform fsync.
        sync_parent()?;
        self.check(caller)
    }
}

fn staged_name() -> Result<CString> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| INVALID)?;
    component(
        format!(
            ".bundle-required-revision-{:032x}",
            u128::from_be_bytes(random)
        )
        .as_bytes(),
    )
}

fn check_staged(
    authority: &Authority<'_>,
    staged: &CStr,
    file: &File,
    nonce: &[u8; LEN],
) -> Result<FileStamp> {
    let stamp = check_nonce_stamp(
        FileStamp::read(file)?,
        authority.witness.user.uid,
        authority.witness.stamp.id.mount,
    )?;
    verify_named(authority.profile, staged, file, stamp)?;
    let mut observed = [0u8; LEN];
    file.read_exact_at(&mut observed, 0)?;
    if &observed != nonce {
        return Err(CHANGED.into());
    }
    verify_named(authority.profile, staged, file, stamp)?;
    Ok(stamp)
}

fn publish(
    authority: &Authority<'_>,
    name: &CStr,
    old: RevisionObservation,
    caller: &impl Fn() -> Result<()>,
    sync_parent: &impl Fn() -> Result<()>,
) -> Result<RevisionObservation> {
    let mut nonce = [0u8; LEN];
    getrandom::fill(&mut nonce).map_err(|_| INVALID)?;
    if matches!(old, RevisionObservation::Valid { nonce: prior, .. } if prior == nonce)
        || old == RevisionObservation::Unknown
    {
        return Err(INVALID.into());
    }
    let staged = staged_name()?;
    authority.check(caller)?;
    authority.expect(name, old)?;
    authority.current()?;
    // One independently random, exclusively created private sibling. Never
    // adopt an existing name, overwrite a temporary, or install an unlinking
    // destructor (the rename outcome may later be uncertain).
    let file = open_at(
        authority.profile.as_raw_fd(),
        &staged,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    let mut initial = FileStamp::read(&file)?
        .private(authority.witness.user.uid, authority.witness.stamp.id.mount)?;
    if initial.bytes != 0 {
        return Err(CHANGED.into());
    }
    verify_named(authority.profile, &staged, &file, initial)?;
    if initial.mode & 0o7777 != 0o600 {
        // A restrictive umask may remove owner bits. Only this confirmed
        // newly-created, linked, zero-byte private inode may be chmod'd.
        authority.check(caller)?;
        verify_named(authority.profile, &staged, &file, initial)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        let after = FileStamp::read(&file)?
            .private(authority.witness.user.uid, authority.witness.stamp.id.mount)?;
        if after.id != initial.id || after.bytes != 0 || after.mode & 0o7777 != 0o600 {
            return Err(CHANGED.into());
        }
        verify_named(authority.profile, &staged, &file, after)?;
        initial = after;
    }
    authority.check(caller)?;
    authority.expect(name, old)?;
    verify_named(authority.profile, &staged, &file, initial)?;
    file.write_all_at(&nonce, 0)?;
    let written = check_staged(authority, &staged, &file, &nonce)?;
    if written.id != initial.id {
        return Err(CHANGED.into());
    }
    authority.check(caller)?;
    verify_named(authority.profile, &staged, &file, written)?;
    file.sync_all()?;
    if check_staged(authority, &staged, &file, &nonce)? != written {
        return Err(CHANGED.into());
    }

    // Exact old bytes, identity and named stamp (or genuine absence), the
    // same held profile/choice and exact own durable sibling, immediately
    // before the single atomic publication. The caller's choices lock
    // serializes cooperative writers; this isn't a kernel inode CAS.
    authority.check(caller)?;
    authority.expect(name, old)?;
    if check_staged(authority, &staged, &file, &nonce)? != written {
        return Err(CHANGED.into());
    }
    authority.current()?;
    let expected_name = match old {
        RevisionObservation::Missing => None,
        RevisionObservation::Valid { stamp, .. } => Some(stamp),
        RevisionObservation::Unknown => return Err(INVALID.into()),
    };
    if FileStamp::at(authority.profile, name)? != expected_name {
        return Err(CHANGED.into());
    }
    verify_named(authority.profile, &staged, &file, written)?;
    let flags = match old {
        RevisionObservation::Missing => libc::RENAME_NOREPLACE,
        RevisionObservation::Valid { .. } => 0,
        RevisionObservation::Unknown => return Err(INVALID.into()),
    };
    // SAFETY: same held exact directory, two NUL-terminated single names.
    // One syscall only. No overwrite fallback and no temp cleanup if an
    // error, timeout or lost postcondition makes its outcome uncertain.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            authority.profile.as_raw_fd(),
            staged.as_ptr(),
            authority.profile.as_raw_fd(),
            name.as_ptr(),
            flags,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }

    let new = observe_exact(authority.profile, name, &authority.witness)?;
    let RevisionObservation::Valid {
        stamp,
        nonce: actual,
    } = new
    else {
        return Err(CHANGED.into());
    };
    // rename may legitimately advance the new inode's ctime; compare its
    // current full stamp and original staged inode identity.
    if stamp.id != written.id
        || stamp != FileStamp::read(&file)?
        || actual != nonce
        || FileStamp::at(authority.profile, &staged)?.is_some()
    {
        return Err(CHANGED.into());
    }
    authority.sync(caller, sync_parent)?;
    authority.expect(name, new)?;
    if FileStamp::read(&file)? != stamp || FileStamp::at(authority.profile, &staged)?.is_some() {
        return Err(CHANGED.into());
    }
    authority.witness.full(authority.profile)?;
    authority.check(caller)?;
    authority.expect(name, new)?;
    if FileStamp::at(authority.profile, &staged)?.is_some() {
        return Err(CHANGED.into());
    }
    // Return the exact already-confirmed published nonce/stamp, not a new
    // observation the caller would have to accept as an arbitrary successor.
    Ok(new)
}

// A reduction may still change the actual marker even after a failed bump.
// In that case do not leave a previously reviewed exact valid nonce behind
// if it can safely be invalidated. Never touch Unknown, Missing, a different
// nonce, a published replacement or the ambiguous staged name.
fn invalidate_old(
    authority: &Authority<'_>,
    name: &CStr,
    old: RevisionObservation,
    caller: &impl Fn() -> Result<()>,
    sync_parent: &impl Fn() -> Result<()>,
) -> Result<()> {
    let RevisionObservation::Valid { stamp, .. } = old else {
        return Ok(());
    };
    authority.check(caller)?;
    authority.expect(name, old)?;
    authority.current()?;
    if FileStamp::at(authority.profile, name)? != Some(stamp) {
        return Err(CHANGED.into());
    }
    // SAFETY: unlink only the exact re-observed old private nonce in the
    // same held directory under the caller's unchanged exclusive choice.
    // A replacement/unknown cannot be adopted and no failure is retried.
    if unsafe { libc::unlinkat(authority.profile.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    authority.expect(name, RevisionObservation::Missing)?;
    authority.sync(caller, sync_parent)?;
    authority.expect(name, RevisionObservation::Missing)?;
    authority.witness.full(authority.profile)?;
    authority.check(caller)?;
    authority.expect(name, RevisionObservation::Missing)
}

fn bump_inner(
    profile: &File,
    choices: &File,
    key: &str,
    expected: Option<RevisionObservation>,
    invalidate_on_failure: bool,
    check: impl Fn() -> Result<()>,
    sync_parent: impl Fn() -> Result<()>,
) -> Result<RevisionObservation> {
    let operation = || -> Result<RevisionObservation> {
        let name = name(key)?;
        if expected == Some(RevisionObservation::Unknown) {
            return Err(INVALID.into());
        }
        check()?;
        let authority = Authority::read(profile, choices)?;
        authority.check(&check)?;
        let old = observe_exact(profile, &name, &authority.witness)?;
        // The reviewed reduction must never adopt a new valid nonce as its
        // preimage. Compare before any stage creation or invalidation of
        // another writer's revision, even though the choices lock is held.
        if expected.is_some_and(|expected| expected != old) {
            return Err(CHANGED.into());
        }
        match publish(&authority, &name, old, &check, &sync_parent) {
            Ok(new) => Ok(new),
            Err(error) => {
                // Best effort, only after proving the exact still-valid old
                // nonce and caller authority again. Even a successful
                // invalidation is not a confirmed new revision: return the
                // publication failure and let the caller handle it honestly.
                if invalidate_on_failure {
                    let _ = invalidate_old(&authority, &name, old, &check, &sync_parent);
                }
                Err(error)
            }
        }
    };
    operation().map_err(|_| FAILED.into())
}

/// Explicit ordinary writer advances the revision from its fresh observation.
pub(crate) fn bump(
    profile: &File,
    choices: &File,
    key: &str,
    check: impl Fn() -> Result<()>,
    sync_parent: impl Fn() -> Result<()>,
) -> Result<()> {
    bump_inner(profile, choices, key, None, true, check, sync_parent).map(|_| ())
}

/// Conditional canonical reduction keeps the exact review's old revision
/// and receives the exact newly published durable observation. No independent
/// post-publication re-read may adopt another caller's revision as its own.
pub(crate) fn bump_expected(
    profile: &File,
    choices: &File,
    key: &str,
    expected: RevisionObservation,
    check: impl Fn() -> Result<()>,
    sync_parent: impl Fn() -> Result<()>,
) -> Result<RevisionObservation> {
    bump_inner(
        profile,
        choices,
        key,
        Some(expected),
        true,
        check,
        sync_parent,
    )
}

/// Positive, conditional retry requires the exact existing valid predecessor.
/// A failed publication never invalidates or removes the old revision; the
/// caller must withhold the retry marker and report uncertainty instead.
pub(super) fn bump_expected_retry(
    profile: &File,
    choices: &File,
    key: &str,
    expected: RevisionObservation,
    check: impl Fn() -> Result<()>,
    sync_parent: impl Fn() -> Result<()>,
) -> Result<RevisionObservation> {
    if !matches!(expected, RevisionObservation::Valid { .. }) {
        return Err(INVALID.into());
    }
    bump_inner(
        profile,
        choices,
        key,
        Some(expected),
        false,
        check,
        sync_parent,
    )
}

/// Reaffirm only a genuinely absent non-authority revision. The existing
/// denial is proved by the caller throughout; a Valid or Unknown revision
/// is never replaced, repaired or invalidated by this route.
pub(super) fn initialize_expected_missing(
    profile: &File,
    choices: &File,
    key: &str,
    check: impl Fn() -> Result<()>,
    sync_parent: impl Fn() -> Result<()>,
) -> Result<RevisionObservation> {
    bump_inner(
        profile,
        choices,
        key,
        Some(RevisionObservation::Missing),
        false,
        check,
        sync_parent,
    )
}

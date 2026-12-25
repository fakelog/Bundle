//! Exact reviewed reduction of one ordinary, grouped required builtin.
//! Unlike revoke-all, this operation never resamples a replacement marker,
//! repairs malformed state, provisions a lock/profile or invalidates a failed
//! auxiliary revision. No publisher trust or positive authority is needed.
use super::{
    CHANGED, CHOICES, DirStamp, FileStamp, LEN, User, check_nonce_stamp, checked_lock_stamp,
    eligible, name as revision_name, pin_leaf, staged_name, verify_named,
};
use crate::withdraw::NativeDocumentChain;
use bundle_core::{Manifest, Permission, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{File, Permissions, TryLockError},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, PermissionsExt},
        },
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRequiredReviewStatus {
    Reviewed,
    NotRevocable,
    Blocked,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRequiredRevokeStatus {
    Complete,
    Stale,
    Blocked,
    Partial,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRequiredState {
    Granted,
    Denied,
    RetryPending,
    Undecided,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRequiredStep {
    Confirmed,
    Unconfirmed,
    NotAttempted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRequiredReason {
    UnsupportedScope,
    ProfileMissing,
    ChoicesUnavailable,
    ChoicesBusy,
    StateNotGranted,
    StateUnavailable,
    AuthorityChanged,
    ActiveChanged,
    TokenMismatch,
    RevisionUnconfirmed,
    TombstoneUnconfirmed,
    GrantUnconfirmed,
    DurabilityUnconfirmed,
}
use ManagedRequiredReason as Reason;
use ManagedRequiredState as State;
use ManagedRequiredStep as Step;

pub struct ManagedRequiredReview {
    pub status: ManagedRequiredReviewStatus,
    pub saved_state: State,
    pub token: Option<[u8; 32]>,
    pub reason_code: Option<Reason>,
}

pub struct ManagedRequiredRevoke {
    pub status: ManagedRequiredRevokeStatus,
    pub before: Option<State>,
    pub after: Option<State>,
    pub mutation_attempted: bool,
    pub revision: Step,
    pub denial: Step,
    pub retry_removal: Step,
    pub grant_removal: Step,
    pub reason_code: Option<Reason>,
}

type Checked<T> = std::result::Result<T, Reason>;

fn declared(manifest: &Manifest, key: &str) -> Checked<()> {
    manifest.validate().map_err(|_| Reason::UnsupportedScope)?;
    let permission = Permission::parse(key).map_err(|_| Reason::UnsupportedScope)?;
    if manifest.permission.is_none()
        || permission.name() != key
        || !eligible(key)
        || !manifest.required(permission)
    {
        return Err(Reason::UnsupportedScope);
    }
    Ok(())
}

/// One original ordinary native profile and immutable choices inode. Never
/// use the provision-on-write host guard here: even apply is existing-only.
struct Profile {
    host: NativeDocumentChain,
    user: User,
    root: DirStamp,
    profile: DirStamp,
    choices: File,
    choices_stamp: FileStamp,
}
impl Profile {
    fn open(digest: &[u8; 32], write: bool) -> Checked<Self> {
        let host = NativeDocumentChain::passive(digest).map_err(|_| Reason::StateUnavailable)?;
        host.held_current().map_err(|_| Reason::AuthorityChanged)?;
        let dir = host.profile_fd().ok_or(Reason::ProfileMissing)?;
        let user = User::read().map_err(|_| Reason::StateUnavailable)?;
        let root =
            DirStamp::read_profile_route(host.root_fd().map_err(|_| Reason::StateUnavailable)?)
                .and_then(|m| m.launch_private(user.uid, None))
                .map_err(|_| Reason::StateUnavailable)?;
        let profile = DirStamp::read_profile_route(dir)
            .and_then(|m| m.launch_private(user.uid, Some(root.id.mount)))
            .map_err(|_| Reason::StateUnavailable)?;
        let open_choices = || -> Result<(File, FileStamp)> {
            host.held_current()?;
            let stamp = FileStamp::at(dir, CHOICES)?.ok_or(CHANGED)?;
            stamp.launch_empty_marker(user.uid, profile.id.mount, true)?;
            let pin = pin_leaf(dir, CHOICES)?;
            verify_named(dir, CHOICES, &pin, stamp)?;
            let file = host.proof().reopen_choice(
                &pin,
                stamp,
                if write { libc::O_RDWR } else { libc::O_RDONLY },
            )?;
            verify_named(dir, CHOICES, &file, stamp)?;
            if checked_lock_stamp(&file, user.uid, profile.id.mount)? != stamp {
                return Err(CHANGED.into());
            }
            host.held_current()?;
            Ok((file, stamp))
        };
        let (choices, choices_stamp) = open_choices().map_err(|_| Reason::ChoicesUnavailable)?;
        let this = Self {
            host,
            user,
            root,
            profile,
            choices,
            choices_stamp,
        };
        this.current().map_err(|_| Reason::AuthorityChanged)?;
        let locked = if write {
            this.choices.try_lock()
        } else {
            this.choices.try_lock_shared()
        };
        locked.map_err(|err| match err {
            TryLockError::WouldBlock => Reason::ChoicesBusy,
            _ => Reason::ChoicesUnavailable,
        })?;
        this.current().map_err(|_| Reason::AuthorityChanged)?;
        Ok(this)
    }

    fn dir(&self) -> Result<&File> {
        self.host.profile_fd().ok_or_else(|| CHANGED.into())
    }

    fn current(&self) -> Result<()> {
        self.host.held_current()?;
        let dir = self.dir()?;
        if User::read()? != self.user
            || DirStamp::read_profile_route(self.host.root_fd()?)? != self.root
            || DirStamp::read_profile_route(dir)? != self.profile
            || checked_lock_stamp(&self.choices, self.user.uid, self.profile.id.mount)?
                != self.choices_stamp
            || FileStamp::at(dir, CHOICES)? != Some(self.choices_stamp)
        {
            return Err(CHANGED.into());
        }
        self.host.held_current()
    }
}

/// Strict original held regular FD and exact named stamp, or repeated
/// genuine absence. A revision has exactly 32 saved bytes, not an mtime
/// surrogate. All positive marker leaves are empty and strictly private.
struct Leaf {
    name: CString,
    value: Option<Present>,
}
struct Present {
    file: File,
    stamp: FileStamp,
    nonce: Option<[u8; LEN]>,
}
impl Leaf {
    fn observe(profile: &Profile, name: CString, revision: bool) -> Result<Self> {
        profile.current()?;
        let dir = profile.dir()?;
        let value = if let Some(stamp) = FileStamp::at(dir, &name)? {
            if revision {
                check_nonce_stamp(stamp, profile.user.uid, profile.profile.id.mount)?;
            } else {
                stamp.launch_empty_marker(profile.user.uid, profile.profile.id.mount, true)?;
            }
            let pin = pin_leaf(dir, &name)?;
            verify_named(dir, &name, &pin, stamp)?;
            let file = profile
                .host
                .proof()
                .reopen_choice(&pin, stamp, libc::O_RDONLY)?;
            verify_named(dir, &name, &file, stamp)?;
            let nonce = if revision {
                let mut bytes = [0; LEN];
                file.read_exact_at(&mut bytes, 0)?;
                if file.read_at(&mut [0], LEN as u64)? != 0 {
                    return Err(CHANGED.into());
                }
                Some(bytes)
            } else {
                None
            };
            Some(Present { file, stamp, nonce })
        } else {
            None
        };
        let this = Self { name, value };
        this.current(dir)?;
        profile.current()?;
        Ok(this)
    }

    fn stamp(&self) -> Option<FileStamp> {
        self.value.as_ref().map(|value| value.stamp)
    }

    fn current(&self, dir: &File) -> Result<()> {
        let Some(value) = &self.value else {
            if FileStamp::at(dir, &self.name)?.is_some() {
                return Err(CHANGED.into());
            }
            return Ok(());
        };
        verify_named(dir, &self.name, &value.file, value.stamp)?;
        if let Some(nonce) = &value.nonce {
            let mut bytes = [0; LEN];
            value.file.read_exact_at(&mut bytes, 0)?;
            if &bytes != nonce || value.file.read_at(&mut [0], LEN as u64)? != 0 {
                return Err(CHANGED.into());
            }
        }
        verify_named(dir, &self.name, &value.file, value.stamp)
    }

    fn original_removed(&self, dir: &File) -> Result<()> {
        // The original grant must be the inode actually made unlinked.
        // A valid substitute name, or a surviving renamed/hard-linked
        // original, isn't confirmation of the reviewed reduction.
        let value = self.value.as_ref().ok_or(CHANGED)?;
        if FileStamp::at(dir, &self.name)?.is_some() || value.stamp.bytes != 0 {
            return Err(CHANGED.into());
        }
        value.unlinked()?;
        if FileStamp::at(dir, &self.name)?.is_some() {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

struct Markers {
    grant: Leaf,
    decided: Leaf,
    retry: Leaf,
}
impl Markers {
    fn open(profile: &Profile, key: &str) -> Result<Self> {
        let this = Self {
            grant: Leaf::observe(profile, CString::new(key)?, false)?,
            decided: Leaf::observe(profile, CString::new(format!("decided-{key}"))?, false)?,
            retry: Leaf::observe(profile, CString::new(format!("retry-{key}"))?, false)?,
        };
        this.current(profile.dir()?, false)?;
        profile.current()?;
        Ok(this)
    }

    fn state(&self) -> State {
        match (
            self.grant.value.is_some(),
            self.decided.value.is_some(),
            self.retry.value.is_some(),
        ) {
            (true, true, false) => State::Granted,
            (false, true, false) => State::Denied,
            (false, true, true) => State::RetryPending,
            (false, false, false) => State::Undecided,
            // A grant without a decision or coexistence with retry is not
            // the exact settled granted row this operation can review.
            _ => State::Unknown,
        }
    }

    fn current(&self, dir: &File, removed: bool) -> Result<()> {
        if removed {
            self.grant.original_removed(dir)?;
        } else {
            self.grant.current(dir)?;
        }
        self.decided.current(dir)?;
        self.retry.current(dir)?;
        Ok(())
    }
}

struct Row {
    profile: Profile,
    markers: Markers,
    revision: Leaf,
}
impl Row {
    fn open(profile: Profile, markers: Markers, key: &str) -> Checked<Self> {
        if markers.state() != State::Granted {
            return Err(if markers.state() == State::Unknown {
                Reason::StateUnavailable
            } else {
                Reason::StateNotGranted
            });
        }
        let revision = Leaf::observe(
            &profile,
            revision_name(key).map_err(|_| Reason::UnsupportedScope)?,
            true,
        )
        .map_err(|_| Reason::StateUnavailable)?;
        let this = Self {
            profile,
            markers,
            revision,
        };
        this.check(&this.revision, false, &|| Ok(()))?;
        Ok(this)
    }

    fn check(
        &self,
        revision: &Leaf,
        removed: bool,
        current: &impl Fn() -> Result<()>,
    ) -> Checked<()> {
        current().map_err(|_| Reason::ActiveChanged)?;
        let local = || -> Result<()> {
            self.profile.current()?;
            let dir = self.profile.dir()?;
            self.markers.current(dir, removed)?;
            revision.current(dir)?;
            self.profile.current()
        };
        local().map_err(|_| Reason::AuthorityChanged)?;
        current().map_err(|_| Reason::ActiveChanged)
    }
}

/// Strictly length-framed, private witness. No exposed pathname or
/// authorization/generation claim; any changed component invalidates the
/// reviewed state. All metadata is from the retained native authority.
struct Token(Sha256);
impl Token {
    fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }
    fn u64(&mut self, n: u64) {
        self.field(&n.to_be_bytes());
    }
    fn id(&mut self, id: crate::system_profile::Identity) {
        let (dev, ino) = id.inode_pair();
        self.u64(dev);
        self.u64(ino);
        self.u64(id.mount);
        self.u64(u64::from(id.kind));
    }
    fn dir(&mut self, stamp: DirStamp) {
        self.id(stamp.id);
        self.u64(u64::from(stamp.uid));
        self.u64(u64::from(stamp.gid));
        self.u64(u64::from(stamp.mode));
    }
    fn file(&mut self, stamp: FileStamp) {
        self.id(stamp.id);
        self.u64(u64::from(stamp.uid));
        self.u64(u64::from(stamp.gid));
        self.u64(u64::from(stamp.mode));
        self.u64(u64::from(stamp.links));
        self.u64(stamp.bytes);
        self.field(&stamp.modified.0.to_be_bytes());
        self.u64(u64::from(stamp.modified.1));
        self.field(&stamp.changed.0.to_be_bytes());
        self.u64(u64::from(stamp.changed.1));
    }
    fn leaf(&mut self, leaf: &Leaf) {
        self.field(leaf.name.as_bytes());
        if let Some(value) = &leaf.value {
            self.field(b"present");
            self.file(value.stamp);
            if let Some(nonce) = value.nonce {
                self.field(b"nonce");
                self.field(&nonce);
            } else {
                self.field(b"marker");
            }
        } else {
            self.field(b"absent");
        }
    }
}

fn token(
    row: &Row,
    manifest: &Manifest,
    digest: &[u8; 32],
    publisher: Option<&[u8; 32]>,
    key: &str,
    context: &[u8; 32],
) -> Checked<[u8; 32]> {
    let mut hash = Token(Sha256::new());
    hash.field(b"managed-required-reduction/v1");
    hash.u64(1);
    hash.u64(u64::from(row.profile.user.uid));
    hash.u64(u64::from(row.profile.user.gid));
    hash.field(manifest.id.as_bytes());
    hash.field(digest);
    match publisher {
        Some(key) => {
            hash.field(b"signed");
            hash.field(key);
        }
        None => hash.field(b"unsigned"),
    }
    hash.field(key.as_bytes());
    hash.field(b"grouped-required");
    let contract = manifest.profile_contract();
    hash.field(if contract.documents_disabled() {
        b"native-v1"
    } else if contract.uses_scoped_documents() {
        b"profile-v2"
    } else {
        b"legacy"
    });
    hash.field(context);
    let proof = row.profile.host.proof();
    hash.field(
        proof
            .configured_state()
            .map_err(|_| Reason::AuthorityChanged)?
            .as_os_str()
            .as_bytes(),
    );
    let (_, logical_root) = proof
        .identity(digest)
        .map_err(|_| Reason::AuthorityChanged)?;
    hash.field(logical_root);
    hash.dir(row.profile.root);
    hash.dir(row.profile.profile);
    hash.file(row.profile.choices_stamp);
    hash.leaf(&row.markers.grant);
    hash.leaf(&row.markers.decided);
    hash.leaf(&row.markers.retry);
    hash.leaf(&row.revision);
    Ok(hash.0.finalize().into())
}

fn review_failure(reason: Reason) -> ManagedRequiredReview {
    use ManagedRequiredReviewStatus as Status;
    let (status, saved_state) = match reason {
        Reason::ProfileMissing => (Status::NotRevocable, State::Undecided),
        Reason::UnsupportedScope | Reason::ChoicesUnavailable | Reason::ChoicesBusy => {
            (Status::Blocked, State::Unknown)
        }
        _ => (Status::Unknown, State::Unknown),
    };
    ManagedRequiredReview {
        status,
        saved_state,
        token: None,
        reason_code: Some(reason),
    }
}

pub fn managed_required_review(
    manifest: &Manifest,
    digest: &[u8; 32],
    publisher: Option<&[u8; 32]>,
    key: &str,
    context: &[u8; 32],
) -> ManagedRequiredReview {
    let run = || -> Checked<ManagedRequiredReview> {
        declared(manifest, key)?;
        let profile = Profile::open(digest, false)?;
        let markers = Markers::open(&profile, key).map_err(|_| Reason::StateUnavailable)?;
        let state = markers.state();
        if state == State::Unknown {
            return Err(Reason::StateUnavailable);
        }
        if state != State::Granted {
            markers
                .current(profile.dir().map_err(|_| Reason::AuthorityChanged)?, false)
                .map_err(|_| Reason::AuthorityChanged)?;
            profile.current().map_err(|_| Reason::AuthorityChanged)?;
            return Ok(ManagedRequiredReview {
                status: ManagedRequiredReviewStatus::NotRevocable,
                saved_state: state,
                token: None,
                reason_code: Some(Reason::StateNotGranted),
            });
        }
        let row = Row::open(profile, markers, key)?;
        let witness = token(&row, manifest, digest, publisher, key, context)?;
        row.check(&row.revision, false, &|| Ok(()))?;
        Ok(ManagedRequiredReview {
            status: ManagedRequiredReviewStatus::Reviewed,
            saved_state: State::Granted,
            token: Some(witness),
            reason_code: None,
        })
    };
    run().unwrap_or_else(review_failure)
}

fn step<T>(value: Result<T>, reason: Reason) -> Checked<T> {
    value.map_err(|_| reason)
}

impl Row {
    fn sync_directories(
        &self,
        revision: &Leaf,
        removed: bool,
        current: &impl Fn() -> Result<()>,
    ) -> Checked<()> {
        self.check(revision, removed, current)?;
        self.profile
            .dir()
            .map_err(|_| Reason::AuthorityChanged)?
            .sync_all()
            .map_err(|_| Reason::DurabilityUnconfirmed)?;
        self.check(revision, removed, current)?;
        self.profile
            .host
            .root_fd()
            .map_err(|_| Reason::AuthorityChanged)?
            .sync_all()
            .map_err(|_| Reason::DurabilityUnconfirmed)?;
        self.check(revision, removed, current)
    }

    fn publish_revision(
        &self,
        receipt: &mut ManagedRequiredRevoke,
        current: &impl Fn() -> Result<()>,
    ) -> Checked<Leaf> {
        let dir = self.profile.dir().map_err(|_| Reason::AuthorityChanged)?;
        let mut nonce = [0; LEN];
        getrandom::fill(&mut nonce).map_err(|_| Reason::StateUnavailable)?;
        if self.revision.value.as_ref().and_then(|value| value.nonce) == Some(nonce) {
            return Err(Reason::StateUnavailable);
        }
        let stage = step(staged_name(), Reason::StateUnavailable)?;
        self.check(&self.revision, false, current)?;
        if FileStamp::at(dir, &stage)
            .map_err(|_| Reason::StateUnavailable)?
            .is_some()
        {
            return Err(Reason::StateUnavailable);
        }
        // First irreversible attempt: one exclusive random private
        // sibling. Even an error or uncertain result cannot authorize a
        // second attempt, cleanup, old nonce invalidation or further step.
        receipt.mutation_attempted = true;
        receipt.revision = Step::Unconfirmed;
        let file = super::open_at(
            dir.as_raw_fd(),
            &stage,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
        .map_err(|_| Reason::RevisionUnconfirmed)?;
        let initial = || -> Result<FileStamp> {
            let stamp = FileStamp::read(&file)?
                .private(self.profile.user.uid, self.profile.profile.id.mount)?;
            if stamp.bytes != 0 {
                return Err(CHANGED.into());
            }
            verify_named(dir, &stage, &file, stamp)?;
            Ok(stamp)
        };
        let mut empty = step(initial(), Reason::RevisionUnconfirmed)?;
        if empty.mode & 0o7777 != 0o600 {
            // Restrictive umask: chmod only our original, exact linked,
            // owner-private, empty sibling, never an adopted replacement.
            self.check(&self.revision, false, current)?;
            step(
                verify_named(dir, &stage, &file, empty),
                Reason::RevisionUnconfirmed,
            )?;
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(|_| Reason::RevisionUnconfirmed)?;
            let next = step(initial(), Reason::RevisionUnconfirmed)?;
            if next.id != empty.id || next.mode & 0o7777 != 0o600 {
                return Err(Reason::RevisionUnconfirmed);
            }
            empty = next;
        }
        self.check(&self.revision, false, current)?;
        step(
            verify_named(dir, &stage, &file, empty),
            Reason::RevisionUnconfirmed,
        )?;
        file.write_all_at(&nonce, 0)
            .map_err(|_| Reason::RevisionUnconfirmed)?;
        let staged_stamp = || -> Result<FileStamp> {
            let stamp = check_nonce_stamp(
                FileStamp::read(&file)?,
                self.profile.user.uid,
                self.profile.profile.id.mount,
            )?;
            if stamp.id != empty.id {
                return Err(CHANGED.into());
            }
            verify_named(dir, &stage, &file, stamp)?;
            let mut bytes = [0; LEN];
            file.read_exact_at(&mut bytes, 0)?;
            if bytes != nonce || file.read_at(&mut [0], LEN as u64)? != 0 {
                return Err(CHANGED.into());
            }
            verify_named(dir, &stage, &file, stamp)?;
            Ok(stamp)
        };
        let written = step(staged_stamp(), Reason::RevisionUnconfirmed)?;
        self.check(&self.revision, false, current)?;
        step(
            verify_named(dir, &stage, &file, written),
            Reason::RevisionUnconfirmed,
        )?;
        file.sync_all().map_err(|_| Reason::RevisionUnconfirmed)?;
        if step(staged_stamp(), Reason::RevisionUnconfirmed)? != written {
            return Err(Reason::RevisionUnconfirmed);
        }
        self.check(&self.revision, false, current)?;
        if step(staged_stamp(), Reason::RevisionUnconfirmed)? != written
            || FileStamp::at(dir, &self.revision.name).map_err(|_| Reason::RevisionUnconfirmed)?
                != self.revision.stamp()
        {
            return Err(Reason::AuthorityChanged);
        }
        // Existing leaf replacement is one atomic name operation under
        // the original cooperative choices flock, not an inode-CAS claim.
        // The genuine Missing case alone uses NOREPLACE. Never fall back.
        let flags = if self.revision.value.is_none() {
            libc::RENAME_NOREPLACE
        } else {
            0
        };
        // SAFETY: two checked single relative names beneath the same held directory.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                stage.as_ptr(),
                dir.as_raw_fd(),
                self.revision.name.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(Reason::RevisionUnconfirmed);
        }
        let published = step(
            check_nonce_stamp(
                step(FileStamp::read(&file), Reason::RevisionUnconfirmed)?,
                self.profile.user.uid,
                self.profile.profile.id.mount,
            ),
            Reason::RevisionUnconfirmed,
        )?;
        if published.id != written.id
            || published.uid != written.uid
            || published.gid != written.gid
            || published.mode != written.mode
            || published.bytes != written.bytes
            || published.modified != written.modified
            || FileStamp::at(dir, &stage)
                .map_err(|_| Reason::RevisionUnconfirmed)?
                .is_some()
        {
            return Err(Reason::RevisionUnconfirmed);
        }
        if let Some(old) = &self.revision.value {
            step(old.unlinked(), Reason::RevisionUnconfirmed)?;
        }
        let successor = Leaf {
            name: self.revision.name.clone(),
            value: Some(Present {
                file,
                stamp: published,
                nonce: Some(nonce),
            }),
        };
        // Accept only the actual staged FD and its verified new stamp.
        // No fresh observation can substitute a different valid revision.
        self.check(&successor, false, current)?;
        successor
            .value
            .as_ref()
            .ok_or(Reason::RevisionUnconfirmed)?
            .file
            .sync_all()
            .map_err(|_| Reason::RevisionUnconfirmed)?;
        self.sync_directories(&successor, false, current)?;
        if FileStamp::at(dir, &stage)
            .map_err(|_| Reason::RevisionUnconfirmed)?
            .is_some()
        {
            return Err(Reason::RevisionUnconfirmed);
        }
        self.check(&successor, false, current)?;
        receipt.revision = Step::Confirmed;
        Ok(successor)
    }

    fn confirm_decision(
        &self,
        successor: &Leaf,
        receipt: &mut ManagedRequiredRevoke,
        current: &impl Fn() -> Result<()>,
    ) -> Checked<()> {
        // No creation/adoption: sync the exact existing reviewed tombstone
        // and its parent before removing the grant that it will outlive.
        self.check(successor, false, current)?;
        let decided = self
            .markers
            .decided
            .value
            .as_ref()
            .ok_or(Reason::AuthorityChanged)?;
        receipt.denial = Step::Unconfirmed;
        decided
            .file
            .sync_all()
            .map_err(|_| Reason::TombstoneUnconfirmed)?;
        self.sync_directories(successor, false, current)?;
        receipt.denial = Step::Confirmed;
        Ok(())
    }

    fn remove_grant(
        &self,
        successor: &Leaf,
        receipt: &mut ManagedRequiredRevoke,
        current: &impl Fn() -> Result<()>,
    ) -> Checked<()> {
        self.check(successor, false, current)?;
        let dir = self.profile.dir().map_err(|_| Reason::AuthorityChanged)?;
        receipt.grant_removal = Step::Unconfirmed;
        // Only the exact original marker; the retry name is and must remain
        // genuinely absent. Never unlink the decided tombstone or any other
        // scope. No second attempt on an ambiguous unlink.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), self.markers.grant.name.as_ptr(), 0) } != 0 {
            return Err(Reason::GrantUnconfirmed);
        }
        step(
            self.markers.grant.original_removed(dir),
            Reason::GrantUnconfirmed,
        )?;
        self.sync_directories(successor, true, current)?;
        // Exact known durable denial: original grant gone, original decided
        // present, genuine retry absence, own nonce, same authority/store.
        receipt.grant_removal = Step::Confirmed;
        Ok(())
    }
}

impl Present {
    fn unlinked(&self) -> Result<()> {
        let new = FileStamp::read(&self.file)?;
        let old = self.stamp;
        if new.id != old.id
            || new.uid != old.uid
            || new.gid != old.gid
            || new.mode != old.mode
            || new.bytes != old.bytes
            || new.links != 0
            || new.modified != old.modified
        {
            return Err(CHANGED.into());
        }
        if let Some(nonce) = self.nonce {
            let mut bytes = [0; LEN];
            self.file.read_exact_at(&mut bytes, 0)?;
            if bytes != nonce || self.file.read_at(&mut [0], LEN as u64)? != 0 {
                return Err(CHANGED.into());
            }
        }
        if FileStamp::read(&self.file)? != new {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

pub fn managed_required_revoke(
    manifest: &Manifest,
    digest: &[u8; 32],
    publisher: Option<&[u8; 32]>,
    key: &str,
    context: &[u8; 32],
    expected: &[u8; 32],
    current: impl Fn() -> Result<()>,
) -> ManagedRequiredRevoke {
    use ManagedRequiredRevokeStatus as Status;
    let mut receipt = ManagedRequiredRevoke {
        status: Status::Unknown,
        before: None,
        after: None,
        mutation_attempted: false,
        revision: Step::NotAttempted,
        denial: Step::NotAttempted,
        retry_removal: Step::NotAttempted,
        grant_removal: Step::NotAttempted,
        reason_code: None,
    };
    let mut run = || -> Checked<()> {
        declared(manifest, key)?;
        current().map_err(|_| Reason::ActiveChanged)?;
        let profile = Profile::open(digest, true)?;
        let markers = Markers::open(&profile, key).map_err(|_| Reason::StateUnavailable)?;
        let row = Row::open(profile, markers, key)?;
        row.check(&row.revision, false, &current)?;
        if token(&row, manifest, digest, publisher, key, context)? != *expected {
            return Err(Reason::TokenMismatch);
        }
        row.check(&row.revision, false, &current)?;
        receipt.before = Some(State::Granted);
        let successor = row.publish_revision(&mut receipt, &current)?;
        row.confirm_decision(&successor, &mut receipt, &current)?;
        row.remove_grant(&successor, &mut receipt, &current)?;
        Ok(())
    };
    match run() {
        Ok(()) => {
            receipt.status = Status::Complete;
            receipt.after = Some(State::Denied);
        }
        Err(reason) => {
            receipt.reason_code = Some(reason);
            if !receipt.mutation_attempted {
                receipt.before = None;
                receipt.status = match reason {
                    Reason::UnsupportedScope | Reason::ChoicesUnavailable | Reason::ChoicesBusy => {
                        Status::Blocked
                    }
                    Reason::ProfileMissing
                    | Reason::StateNotGranted
                    | Reason::AuthorityChanged
                    | Reason::ActiveChanged
                    | Reason::TokenMismatch => Status::Stale,
                    _ => Status::Unknown,
                };
            } else {
                receipt.status = if [receipt.revision, receipt.denial, receipt.grant_removal]
                    .contains(&Step::Confirmed)
                {
                    Status::Partial
                } else {
                    Status::Unknown
                };
            }
        }
    }
    receipt
}

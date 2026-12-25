//! Opt-in profile-v2 typed serial host transactions. Never enter the legacy
//! Roots/PolicyContext lane or a launcher owning a POSIX snapshot lease.
use super::{
    CHANGED, CHOICES, DirMark, FileMark, Hash, INVALID, NONCE_BYTES, PIN, RECORD_MAX,
    SerialObservation, TRUST, down, names, repair_mode_bytes, scope, typed_mode_bytes, valid_token,
};
use crate::{
    Policy,
    audit::{AuditError, NativePublisherPin},
    device_grants::DeviceGrantMode,
    document_root::DocumentRootProof,
    system_profile::{DirStamp, FileStamp, User, open_at},
    withdraw::NativeDocumentChain,
};
use bundle_core::{Manifest, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{File, Permissions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, PermissionsExt},
    },
};

fn declaration<'m>(manifest: &'m Manifest, key: &str) -> Result<&'m bundle_core::Device> {
    manifest.validate()?;
    scope(key)?;
    if !manifest.profile_contract().requires_native_local() {
        return Err(INVALID.into());
    }
    manifest
        .devices()
        .find_map(|(name, selector, required)| {
            (format!("device={name}") == key && selector.is_serial() && !required)
                .then_some(selector)
        })
        .ok_or_else(|| INVALID.into())
}

#[derive(Clone, Copy)]
enum Authority<'a> {
    Chain(&'a NativeDocumentChain),
    Policy(&'a Policy),
}
impl<'a> Authority<'a> {
    fn current(self) -> Result<()> {
        match self {
            Self::Chain(chain) => chain.held_current(),
            Self::Policy(policy) => {
                if !policy.host_administration
                    || policy.document_runtime
                    || policy.system.is_some()
                    || !policy.profile_contract.requires_native_local()
                {
                    return Err(INVALID.into());
                }
                policy.validate_document_root()
            }
        }
    }
    fn checked(self) -> std::result::Result<(), AuditError> {
        self.current().map_err(|_| AuditError::Changed)
    }
    fn root(self) -> Result<&'a File> {
        match self {
            Self::Chain(chain) => chain.root_fd(),
            Self::Policy(p) => p.profile_parent.as_deref().ok_or_else(|| INVALID.into()),
        }
    }
    fn profile(self) -> Option<&'a File> {
        match self {
            Self::Chain(chain) => chain.profile_fd(),
            Self::Policy(p) => p.profile.as_deref(),
        }
    }
    fn proof(self) -> Result<&'a DocumentRootProof> {
        match self {
            Self::Chain(chain) => Ok(chain.proof()),
            Self::Policy(p) => p.document_root.as_ref().ok_or_else(|| INVALID.into()),
        }
    }
    fn dir(self) -> Result<&'a File> {
        self.profile().ok_or_else(|| INVALID.into())
    }
    fn sync(self) -> Result<()> {
        self.current()?;
        self.dir()?.sync_all()?;
        self.root()?.sync_all()?;
        self.current()
    }
}

struct HostSerialProfile<'p> {
    policy: &'p Policy,
}
impl<'p> HostSerialProfile<'p> {
    fn new(policy: &'p Policy, manifest: &Manifest, digest: &[u8; 32], key: &str) -> Result<Self> {
        declaration(manifest, key)?;
        if &policy.digest != digest
            || policy.app_id != manifest.id
            || !policy.serial_devices.contains(key)
            || policy.required.iter().any(|k| k == key)
        {
            return Err(INVALID.into());
        }
        Authority::Policy(policy).current()?;
        Ok(Self { policy })
    }
    fn authority(&self) -> Authority<'p> {
        Authority::Policy(self.policy)
    }

    fn choices(&self) -> Result<File> {
        let lock = self.policy.private_lock_file("permission-choices.lock")?;
        lock.try_lock()
            .map_err(|_| "native serial permission choices busy")?;
        self.current_choices(&lock)?;
        Ok(lock)
    }
    fn current_choices(&self, file: &File) -> Result<()> {
        self.authority().current()?;
        self.policy.validate_lock("permission-choices.lock", file)
    }
}

/// All data readers are opened outside the publisher guard. A sample under
/// the guard uses only metadata and bounded pread from these original FDs.
struct Leaf {
    file: File,
    mark: FileMark,
    stamp: FileStamp,
}
#[derive(PartialEq, Eq)]
struct Sample {
    mark: FileMark,
    bytes: Vec<u8>,
}
impl Leaf {
    fn prepare(authority: Authority<'_>, name: &CStr, limit: usize) -> Result<Option<Self>> {
        authority.current()?;
        let Some(dir) = authority.profile() else {
            authority.current()?;
            return Ok(None);
        };
        let parent = DirStamp::read_profile_route(dir)?;
        let uid = User::read()?.uid;
        let (mark, stamp) = match (FileMark::at(dir, name)?, FileStamp::at(dir, name)?) {
            (Some(mark), Some(stamp)) => (mark, stamp),
            (None, None) => {
                absence(authority, name)?;
                return Ok(None);
            }
            _ => return Err(CHANGED.into()),
        };
        mark.regular(uid, parent.id.mount, limit)?;
        stamp.launch_regular(uid, parent.id.mount, mark.bytes)?;
        let pin = down(dir, name, PIN, false)?;
        if FileMark::read(&pin)? != mark
            || FileStamp::read(&pin)? != stamp
            || FileMark::at(dir, name)? != Some(mark)
            || FileStamp::at(dir, name)? != Some(stamp)
        {
            return Err(CHANGED.into());
        }
        let file = authority
            .proof()?
            .reopen_choice(&pin, stamp, libc::O_RDONLY)?;
        let this = Self { file, mark, stamp };
        this.current(authority, name)?;
        Ok(Some(this))
    }
    fn current(&self, authority: Authority<'_>, name: &CStr) -> Result<()> {
        authority.current()?;
        let dir = authority.dir()?;
        if FileMark::read(&self.file)? != self.mark
            || FileStamp::read(&self.file)? != self.stamp
            || FileMark::at(dir, name)? != Some(self.mark)
            || FileStamp::at(dir, name)? != Some(self.stamp)
        {
            return Err(CHANGED.into());
        }
        authority.current()
    }
    fn sample(&self, authority: Authority<'_>, name: &CStr) -> Result<Sample> {
        self.current(authority, name)?;
        let mut bytes = vec![0; self.mark.bytes as usize];
        self.file.read_exact_at(&mut bytes, 0)?;
        let mut tail = [0u8; 1];
        if self.file.read_at(&mut tail, self.mark.bytes)? != 0 {
            return Err(CHANGED.into());
        }
        self.current(authority, name)?;
        Ok(Sample {
            mark: self.mark,
            bytes,
        })
    }
}
fn absence(authority: Authority<'_>, name: &CStr) -> Result<()> {
    authority.current()?;
    if let Some(dir) = authority.profile()
        && (FileMark::at(dir, name)?.is_some() || FileStamp::at(dir, name)?.is_some())
    {
        return Err(CHANGED.into());
    }
    authority.current()
}

struct Records {
    names: [CString; 4],
    entries: [Option<Leaf>; 4],
    access_only: bool,
}
type Samples = [Option<Sample>; 4];
impl Records {
    fn prepare(authority: Authority<'_>, key: &str, access_only: bool) -> Result<Self> {
        let names = names(key)?;
        let mut entries: [Option<Leaf>; 4] = std::array::from_fn(|_| None);
        for (i, leaf) in names.iter().enumerate() {
            if access_only && i == 3 {
                break;
            }
            entries[i] = Leaf::prepare(authority, leaf, [RECORD_MAX, 0, 0, NONCE_BYTES][i])?;
        }
        authority.current()?;
        Ok(Self {
            names,
            entries,
            access_only,
        })
    }
    fn sample(&self, authority: Authority<'_>) -> Result<Samples> {
        let mut seen: Samples = std::array::from_fn(|_| None);
        for (i, (name, entry)) in self.names.iter().zip(&self.entries).enumerate() {
            if self.access_only && i == 3 {
                break;
            }
            seen[i] = match entry {
                Some(entry) => Some(entry.sample(authority, name)?),
                None => {
                    absence(authority, name)?;
                    None
                }
            };
        }
        authority.current()?;
        Ok(seen)
    }
    fn stable(&self, authority: Authority<'_>, check: &dyn Fn() -> Result<()>) -> Result<Samples> {
        check()?;
        let first = self.sample(authority)?;
        check()?;
        let second = self.sample(authority)?;
        check()?;
        if first != second {
            return Err(CHANGED.into());
        }
        Ok(second)
    }
}
fn mode(samples: &Samples, repair: bool) -> Result<DeviceGrantMode> {
    let bytes = samples
        .each_ref()
        .map(|entry| entry.as_ref().map(|s| s.bytes.as_slice()));
    if repair {
        repair_mode_bytes(bytes)
    } else {
        typed_mode_bytes(bytes)
    }
}

struct Publisher {
    pin: NativePublisherPin,
    key: [u8; 32],
}
impl Publisher {
    fn prepare(authority: Authority<'_>, app: &str, key: &[u8; 32]) -> Result<Self> {
        let pin =
            NativePublisherPin::prepare_on(authority.root()?, authority.profile(), app, &|| {
                authority.checked()
            })?;
        let (dir, file) = pin.files().ok_or(TRUST)?;
        let mark =
            FileMark::read(file)?.regular(User::read()?.uid, DirMark::read(dir)?.mount, 32)?;
        if mark.bytes != 32 {
            return Err(TRUST.into());
        }
        let this = Self { pin, key: *key };
        this.current(authority)?;
        Ok(this)
    }
    fn current(&self, authority: Authority<'_>) -> Result<()> {
        if self
            .pin
            .sample_on(authority.root()?, &|| authority.checked())?
            .as_deref()
            != Some(self.key.as_slice())
        {
            return Err(TRUST.into());
        }
        Ok(())
    }
    // Call outside any global lock. All fields inside the guard are held
    // file descriptors and native metadata; no source/route/Proc walks.
    fn prepare_lock(&self, authority: Authority<'_>) -> Result<File> {
        Ok(self
            .pin
            .prepare_lock(authority.root()?, &|| authority.checked())?)
    }
    fn check_lock(&self, authority: Authority<'_>, lock: &File) -> Result<()> {
        self.pin
            .validate_lock(lock, authority.root()?, &|| authority.checked())?;
        self.current(authority)
    }
    fn lock(&self, authority: Authority<'_>, file: File) -> Result<File> {
        file.try_lock_shared()
            .map_err(|_| "native serial publisher busy")?;
        self.check_lock(authority, &file)?;
        Ok(file)
    }

    fn mutate<T>(
        &self,
        authority: Authority<'_>,
        check_choices: &dyn Fn() -> Result<()>,
        action: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let prepared = self.prepare_lock(authority)?;
        let guard = self.lock(authority, prepared)?;
        check_choices()?;
        self.check_lock(authority, &guard)?;
        let result = action();
        check_choices()?;
        self.check_lock(authority, &guard)?;
        result
    }
}

#[allow(clippy::too_many_arguments)]
fn token(
    authority: Authority<'_>,
    publisher: &Publisher,
    app: &str,
    digest: &[u8; 32],
    key: &str,
    selector: &bundle_core::Device,
    samples: &Samples,
    mode: &DeviceGrantMode,
    choice: Option<FileMark>,
) -> Result<String> {
    authority.current()?;
    let user = User::read()?;
    let (uid, logical) = authority.proof()?.identity(digest)?;
    if uid != user.uid {
        return Err(CHANGED.into());
    }
    let (publisher_dir, pin) = publisher.pin.files().ok_or(TRUST)?;
    let mut h = Hash(Sha256::new());
    h.field(b"BUNDLE-SERIAL-CAS-profile-v2");
    h.field(logical);
    h.u64(u64::from(uid));
    h.u64(u64::from(user.gid));
    h.dir(DirMark::read(authority.root()?)?);
    h.field(app.as_bytes());
    h.field(digest);
    h.field(key.as_bytes());
    h.field(&serde_json::to_vec(selector)?);
    h.field(&publisher.key);
    h.dir(DirMark::read(publisher_dir)?);
    h.file(FileMark::read(pin)?);
    if samples.iter().all(Option::is_none) {
        // Only the completely absent four-record state is normalized
        // across optional digest/lock provisioning. Root/publisher never are.
        h.field(b"semantic-empty");
    } else {
        h.field(b"populated");
        h.dir(DirMark::read(authority.dir()?)?);
        h.file(choice.ok_or(INVALID)?);
    }
    h.field(mode.as_str().as_bytes());
    for record in samples {
        match record {
            None => h.field(b"absent"),
            Some(sample) => {
                h.field(b"present");
                h.file(sample.mark);
                h.field(&sample.bytes);
            }
        }
    }
    authority.current()?;
    Ok(h.finish())
}

/// Read-only sample using the exact existing root, original publisher
/// directory/key, existing or absent choices lock, and four prepared records.
/// All host route and data opens precede the short publisher guard.
fn passive_sample(
    chain: &NativeDocumentChain,
    publisher: &Publisher,
    manifest: &Manifest,
    digest: &[u8; 32],
    key: &str,
    selector: &bundle_core::Device,
    repair: bool,
) -> Result<SerialObservation> {
    let authority = Authority::Chain(chain);
    let choice = chain
        .prepare_read_guard("permission-choices.lock")
        .map_err(|_| INVALID)?;
    let records = Records::prepare(authority, key, false)?;
    let pub_fd = publisher.prepare_lock(authority)?;
    // Match the native grant's choices -> short publisher order. Both
    // acquisitions are nonblocking; the prepared readers precede both.
    let choice = choice
        .lock(chain)
        .map_err(|_| "serial permission choices busy")?;
    let pub_guard = publisher.lock(authority, pub_fd)?;
    let check = || -> Result<()> {
        choice.current(chain).map_err(|_| CHANGED)?;
        publisher.check_lock(authority, &pub_guard)
    };
    let samples = records.stable(authority, &check)?;
    let seen = mode(&samples, repair)?;
    let choice_mark = authority
        .profile()
        .map(|dir| FileMark::at(dir, CHOICES))
        .transpose()?
        .flatten();
    if !samples.iter().all(Option::is_none) && choice_mark.is_none() {
        return Err(INVALID.into());
    }
    let token = token(
        authority,
        publisher,
        &manifest.id,
        digest,
        key,
        selector,
        &samples,
        &seen,
        choice_mark,
    )?;
    check()?;
    Ok(SerialObservation { mode: seen, token })
}

/// Verified-manifest v2 inventory. Unknown records produce no token, never
/// a fabricated empty grant; trust must remain the same exact original pin.
pub fn observe(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: &[u8; 32],
    key: &str,
) -> Result<Option<SerialObservation>> {
    observe_with(digest, manifest, publisher, key, || ()).map(|(state, ())| state)
}

/// Keep the same native publisher/root across caller-owned hardware
/// enumeration without holding either global or choices lock during it.
/// Any changed local serial snapshot produces no CAS token, rather than
/// describing a newly discovered selection using an older local decision.
pub fn observe_with<T>(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: &[u8; 32],
    key: &str,
    discover: impl FnOnce() -> T,
) -> Result<(Option<SerialObservation>, T)> {
    let selector = declaration(manifest, key)?;
    let chain = NativeDocumentChain::passive(digest)?;
    let authority = Authority::Chain(&chain);
    let publisher = Publisher::prepare(authority, &manifest.id, publisher)?;
    let first = passive_sample(&chain, &publisher, manifest, digest, key, selector, false).ok();
    let check_trust = || -> Result<()> {
        let lock = publisher.prepare_lock(authority)?;
        let lock = publisher.lock(authority, lock)?;
        publisher.check_lock(authority, &lock)
    };
    // Even when the choices or record state was unknown, require the same
    // actual publisher witness before any host hardware discovery.
    check_trust()?;
    let candidates = discover();
    check_trust()?;
    let second = passive_sample(&chain, &publisher, manifest, digest, key, selector, false).ok();
    check_trust()?;
    let state = match (first, second) {
        (Some(first), Some(second)) if first.token == second.token && first.mode == second.mode => {
            Some(second)
        }
        _ => None,
    };
    Ok((state, candidates))
}

/// Stage a private exact native file. No pathname-based tempfile/persist
/// call and no ambiguous cleanup. No effective grant exists at this name.
/// An acknowledged one-name cutover. If an old record existed, EXCHANGE
/// preserves it at the private staging leaf. Never delete a raced or
/// uncertain displacement; clean only the proven previous inode, after
/// the publisher guard has ended and the replacement is durable.
struct Displaced<'old> {
    name: CString,
    mark: FileMark,
    stamp: FileStamp,
    old: &'old Leaf,
    bytes: Vec<u8>,
}
impl Displaced<'_> {
    fn current(&self, authority: Authority<'_>) -> Result<()> {
        authority.current()?;
        let dir = authority.dir()?;
        if FileMark::read(&self.old.file)? != self.mark
            || FileStamp::read(&self.old.file)? != self.stamp
            || FileMark::at(dir, &self.name)? != Some(self.mark)
            || FileStamp::at(dir, &self.name)? != Some(self.stamp)
        {
            return Err(CHANGED.into());
        }
        authority.current()
    }

    fn confirm(&self, authority: Authority<'_>) -> Result<()> {
        self.current(authority)?;
        let mut read = vec![0; self.bytes.len()];
        self.old.file.read_exact_at(&mut read, 0)?;
        let mut tail = [0u8; 1];
        if read != self.bytes || self.old.file.read_at(&mut tail, read.len() as u64)? != 0 {
            return Err("native serial displaced record bytes changed; inspect permissions".into());
        }
        self.current(authority)
    }
}

struct Published<'old> {
    leaf: Leaf,
    displaced: Option<Displaced<'old>>,
}
impl std::ops::Deref for Published<'_> {
    type Target = Leaf;
    fn deref(&self) -> &Leaf {
        &self.leaf
    }
}
impl Published<'_> {
    fn durable(
        &self,
        authority: Authority<'_>,
        target: &CStr,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        check()?;
        self.leaf.current(authority, target)?;
        self.leaf.file.sync_all()?;
        authority.sync()?;
        check()?;
        self.leaf.current(authority, target)?;
        if let Some(displaced) = &self.displaced {
            // Slow sync has completed. Revalidate the original choices FD
            // and the displaced *held* old bytes as well as its name and
            // post-exchange stamp. A same-size mtime restoration cannot
            // substitute other bytes without leaving this stage untouched.
            check()?;
            displaced.confirm(authority)?;
            check()?;
            displaced.current(authority)?;
            unlink(authority, &displaced.name, Some(displaced.mark))?;
            check()?;
            authority.sync()?;
            check()?;
        }
        self.leaf.current(authority, target)?;
        check()
    }
}
struct Stage {
    name: CString,
    leaf: Leaf,
}
impl Stage {
    fn prepare(authority: Authority<'_>, bytes: &[u8]) -> Result<Self> {
        authority.current()?;
        let dir = authority.dir()?;
        let parent = DirStamp::read_profile_route(dir)?;
        let user = User::read()?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        let name = CString::new(format!(
            ".serial-stage-{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ))?;
        // One exclusive creation on the retained native directory.
        let mut file = open_at(
            dir.as_raw_fd(),
            &name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )?;
        let raw = FileMark::read(&file)?;
        if raw.id.kind() != libc::S_IFREG
            || raw.id.uid != user.uid
            || raw.id.mount != parent.id.mount
            || raw.links != 1
            || raw.bytes != 0
            || raw.id.mode & 0o7777 & !0o600 != 0
            || FileMark::at(dir, &name)? != Some(raw)
        {
            return Err(CHANGED.into());
        }
        authority.current()?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        let mode = FileMark::read(&file)?.regular(user.uid, parent.id.mount, 0)?;
        if !mode.id.same_inode(raw.id) || FileMark::at(dir, &name)? != Some(mode) {
            return Err(CHANGED.into());
        }
        file.write_all(bytes)?;
        let mark = FileMark::read(&file)?.regular(user.uid, parent.id.mount, bytes.len())?;
        let stamp = FileStamp::read(&file)?;
        stamp.launch_regular(user.uid, parent.id.mount, bytes.len() as u64)?;
        let this = Self {
            name,
            leaf: Leaf { file, mark, stamp },
        };
        if this.leaf.sample(authority, &this.name)?.bytes != bytes {
            return Err(CHANGED.into());
        }
        this.leaf.file.sync_all()?;
        dir.sync_all()?;
        this.leaf.current(authority, &this.name)?;
        Ok(this)
    }
    /// Attempt exactly one atomic publication. An uncertain result is not
    /// retried or rolled back. Never treat a replaced staged/target name as
    /// definitely ours. Caller owns the exact exclusive choices guard.
    fn publish<'old>(
        self,
        authority: Authority<'_>,
        name: &CStr,
        expected: Option<(&'old Leaf, &Sample)>,
    ) -> Result<Published<'old>> {
        let dir = authority.dir()?;
        self.leaf.current(authority, &self.name)?;
        if let Some((old, expected)) = expected {
            if old.sample(authority, name)? != *expected {
                return Err(CHANGED.into());
            }
        } else {
            absence(authority, name)?;
        }
        let flags = if expected.is_none() {
            libc::RENAME_NOREPLACE
        } else {
            libc::RENAME_EXCHANGE
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                self.name.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                flags,
            )
        };
        if rc != 0 {
            return Err("native serial publication not confirmed; inspect permissions".into());
        }
        let mark = FileMark::read(&self.leaf.file)?;
        if mark.id != self.leaf.mark.id
            || mark.bytes != self.leaf.mark.bytes
            || mark.links != self.leaf.mark.links
            || mark.mtime != self.leaf.mark.mtime
        {
            return Err(CHANGED.into());
        }
        let stamp = FileStamp::read(&self.leaf.file)?;
        let leaf = Leaf {
            file: self.leaf.file,
            mark,
            stamp,
        };
        leaf.current(authority, name)?;
        let displaced = if let Some((old, expected)) = expected {
            let actual = FileMark::at(dir, &self.name)?.ok_or(CHANGED)?;
            let stamp = FileStamp::at(dir, &self.name)?.ok_or(CHANGED)?;
            // The rename may change ctime, but not inode, mode, owner,
            // mount, link count, length or contents' modification time.
            if actual.id != expected.mark.id
                || actual.links != expected.mark.links
                || actual.bytes != expected.mark.bytes
                || actual.mtime != expected.mark.mtime
                || FileMark::read(&old.file)? != actual
                || FileStamp::read(&old.file)? != stamp
            {
                return Err(
                    "native serial publication displacement uncertain; inspect permissions".into(),
                );
            }
            let displaced = Displaced {
                name: self.name,
                mark: actual,
                stamp,
                old,
                bytes: expected.bytes.clone(),
            };
            // This is a bounded pread of the already held old regular FD,
            // not a reopened stage name. Repeat outside the lock immediately
            // before an exact cleanup after durability.
            displaced.confirm(authority)?;
            Some(displaced)
        } else {
            absence(authority, &self.name)?;
            None
        };
        authority.current()?;
        Ok(Published { leaf, displaced })
    }
    // Before a publication attempt, cleanup is permitted only by an actual
    // current named/held inode proof. A failed check leaves the private stage.
    fn cleanup(self, authority: Authority<'_>, check: &dyn Fn() -> Result<()>) {
        if check().is_ok() && self.leaf.current(authority, &self.name).is_ok() && check().is_ok() {
            if let Ok(dir) = authority.dir() {
                // SAFETY: proof above identified the exact private staging leaf.
                if unsafe { libc::unlinkat(dir.as_raw_fd(), self.name.as_ptr(), 0) } == 0 {
                    if check().is_ok() {
                        let _ = dir.sync_all();
                    }
                }
            }
        }
    }
}

fn unlink(authority: Authority<'_>, name: &CStr, expected: Option<FileMark>) -> Result<bool> {
    authority.current()?;
    let dir = authority.dir()?;
    if FileMark::at(dir, name)? != expected {
        return Err(CHANGED.into());
    }
    if expected.is_none() {
        return Ok(false);
    }
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    absence(authority, name)?;
    Ok(true)
}
fn random_revision(previous: Option<&[u8]>) -> Result<[u8; NONCE_BYTES]> {
    // Never publish the previous nonce even under a random-source collision.
    // Bound retries and fail closed rather than reporting an unchanged CAS.
    for _ in 0..4 {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        if previous != Some(nonce.as_slice()) {
            return Ok(nonce);
        }
    }
    Err("could not prepare a distinct serial revision; inspect saved permissions".into())
}
fn prior<'old, 'sample>(
    records: &'old Records,
    samples: &'sample Samples,
    i: usize,
) -> Result<Option<(&'old Leaf, &'sample Sample)>> {
    match (&records.entries[i], &samples[i]) {
        (Some(old), Some(sample)) if old.mark == sample.mark => Ok(Some((old, sample))),
        (None, None) => Ok(None),
        _ => Err(CHANGED.into()),
    }
}
fn check_selection(paths: &BTreeSet<String>) -> Result<Vec<u8>> {
    if !crate::device_grants::valid_serial_paths(paths) {
        return Err(INVALID.into());
    }
    let mut bytes = super::HEADER.as_bytes().to_vec();
    for path in paths {
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(b'\n');
    }
    Ok(bytes)
}

/// Opaque trusted preflight. Keeps the original observed native root,
/// publisher directory/key and exact state token until the host action ends.
/// It is not reusable for another package, selector or publisher.
pub struct NativeSerialGrant {
    chain: NativeDocumentChain,
    publisher: Publisher,
    digest: [u8; 32],
    app_id: String,
    key: String,
    selector: Vec<u8>,
    manifest: Vec<u8>,
    original: SerialObservation,
    repair: bool,
}

pub fn prepare_grant(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: &[u8; 32],
    key: &str,
    expected: Option<&str>,
) -> Result<NativeSerialGrant> {
    let selector = declaration(manifest, key)?;
    if expected.is_some_and(|token| !valid_token(token)) {
        return Err(INVALID.into());
    }
    let chain = NativeDocumentChain::passive(digest)?;
    let publisher = Publisher::prepare(Authority::Chain(&chain), &manifest.id, publisher)?;
    let repair = expected.is_none();
    let original = passive_sample(&chain, &publisher, manifest, digest, key, selector, repair)?;
    if expected.is_some_and(|token| token != original.token.as_str()) {
        return Err(CHANGED.into());
    }
    Ok(NativeSerialGrant {
        chain,
        publisher,
        digest: *digest,
        app_id: manifest.id.clone(),
        key: key.to_owned(),
        selector: serde_json::to_vec(selector)?,
        manifest: serde_json::to_vec(manifest)?,
        original,
        repair,
    })
}

impl NativeSerialGrant {
    /// Called only with the separately preflighted complete physical selection.
    /// The slow hardware proof runs before any profile write, while the short
    /// final metadata check stays next to the single selected-record rename.
    pub fn apply(
        self,
        manifest: &Manifest,
        paths: &BTreeSet<String>,
        recheck: impl FnOnce() -> Result<()>,
        recheck_metadata: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let selector = declaration(manifest, &self.key)?;
        if manifest.id != self.app_id
            || serde_json::to_vec(selector)? != self.selector
            || serde_json::to_vec(manifest)? != self.manifest
        {
            return Err(CHANGED.into());
        }
        let bytes = check_selection(paths)?;
        recheck()?;
        let Self {
            chain,
            publisher,
            digest,
            app_id,
            key,
            selector: _,
            manifest: _,
            original,
            repair,
        } = self;
        {
            let authority = Authority::Chain(&chain);
            let lock = publisher.prepare_lock(authority)?;
            let lock = publisher.lock(authority, lock)?;
            publisher.check_lock(authority, &lock)?;
        }
        // Actual preflight chain, not Policy::open from current HOME/XDG.
        let policy = chain.into_host_policy(&digest, manifest)?;
        let host = HostSerialProfile::new(&policy, manifest, &digest, &key)?;
        let authority = host.authority();
        // Exclusive choices before any global publisher guard. Repeated
        // acquisitions of the publisher use the original directory/key only.
        let choices = host.choices()?;
        let check_choices = || host.current_choices(&choices);
        let records = Records::prepare(authority, &key, false)?;
        let initial = {
            let fd = publisher.prepare_lock(authority)?;
            let guard = publisher.lock(authority, fd)?;
            let check = || -> Result<()> {
                check_choices()?;
                publisher.check_lock(authority, &guard)
            };
            let seen = records.stable(authority, &check)?;
            let mode = mode(&seen, repair)?;
            let choice = FileMark::read(&choices)?;
            let current = token(
                authority,
                &publisher,
                &app_id,
                &digest,
                &key,
                selector,
                &seen,
                &mode,
                Some(choice),
            )?;
            check()?;
            if current != original.token || mode != original.mode {
                return Err(CHANGED.into());
            }
            seen
        };
        let nonce = random_revision(initial[3].as_ref().map(|r| r.bytes.as_slice()))?;
        let mut selected = Some(Stage::prepare(authority, &bytes)?);
        let mut revision = None;
        let mut tombstone = None;
        let result = (|| -> Result<()> {
            // Prepare the native staging records and sync outside all global
            // guards. The old effective serial grant remains untouched.
            revision = Some(Stage::prepare(authority, &nonce)?);
            if initial[1].is_none() {
                tombstone = Some(Stage::prepare(authority, &[])?);
            }
            if records.stable(authority, &check_choices)? != initial {
                return Err(CHANGED.into());
            }
            let names = names(&key)?;
            // Reacquire the SAME original publisher witness for each
            // auxiliary decision mutation. Untrust after the initial CAS
            // must prevent a stale decision/tombstone/retry change. The
            // global guard ends before each slow fsync and exact cleanup.
            let rev = publisher.mutate(authority, &check_choices, || {
                revision.take().ok_or(CHANGED)?.publish(
                    authority,
                    &names[3],
                    prior(&records, &initial, 3)?,
                )
            })?;
            rev.durable(authority, &names[3], &check_choices)?;
            let decided = if tombstone.is_some() {
                let decided = publisher.mutate(authority, &check_choices, || {
                    tombstone
                        .take()
                        .ok_or(CHANGED)?
                        .publish(authority, &names[1], None)
                })?;
                decided.durable(authority, &names[1], &check_choices)?;
                Some(decided)
            } else {
                if let Some(old) = &records.entries[1] {
                    check_choices()?;
                    old.current(authority, &names[1])?;
                    old.file.sync_all()?;
                    old.current(authority, &names[1])?;
                    check_choices()?;
                }
                None
            };
            if let Some((old, expected)) = prior(&records, &initial, 2)? {
                publisher.mutate(authority, &check_choices, || {
                    if old.sample(authority, &names[2])? != *expected {
                        return Err(CHANGED.into());
                    }
                    unlink(authority, &names[2], Some(expected.mark)).map(|_| ())
                })?;
            } else {
                check_choices()?;
                absence(authority, &names[2])?;
            }
            // No publisher lock across this persistence checkpoint.
            check_choices()?;
            authority.sync()?;
            check_choices()?;
            let mut post_expected = initial;
            post_expected[3] = Some(rev.sample(authority, &names[3])?);
            if post_expected[3]
                .as_ref()
                .is_none_or(|r| r.bytes.as_slice() != nonce.as_slice())
            {
                return Err(CHANGED.into());
            }
            if let Some(decided) = &decided {
                post_expected[1] = Some(decided.sample(authority, &names[1])?);
            }
            post_expected[2] = None;
            let post = Records::prepare(authority, &key, false)?;
            if post.stable(authority, &check_choices)? != post_expected {
                return Err(CHANGED.into());
            }
            let final_grant = {
                let fd = publisher.prepare_lock(authority)?;
                let guard = publisher.lock(authority, fd)?;
                let check = || -> Result<()> {
                    check_choices()?;
                    publisher.check_lock(authority, &guard)
                };
                if post.stable(authority, &check)? != post_expected {
                    return Err(CHANGED.into());
                }
                recheck_metadata()?;
                check()?;
                // Exactly one effective selected-path publication, to the
                // same held profile and previously compared grant leaf.
                let leaf = selected.take().ok_or(CHANGED)?.publish(
                    authority,
                    &names[0],
                    prior(&post, &post_expected, 0)?,
                )?;
                check()?;
                leaf
            };
            // Publisher guard is already dropped; no global lock across
            // durability, cleanup, or another data/source walk.
            check_choices()?;
            final_grant.durable(authority, &names[0], &check_choices)?;
            check_choices()?;
            post_expected[0] = Some(final_grant.sample(authority, &names[0])?);
            let final_records = Records::prepare(authority, &key, false)?;
            let final_seen = final_records.stable(authority, &check_choices)?;
            if final_seen != post_expected
                || mode(&final_seen, false)? != DeviceGrantMode::SelectedPaths(paths.clone())
                || final_seen[0].as_ref().is_none_or(|r| r.bytes != bytes)
            {
                return Err(CHANGED.into());
            }
            let fd = publisher.prepare_lock(authority)?;
            let guard = publisher.lock(authority, fd)?;
            let check = || -> Result<()> {
                check_choices()?;
                publisher.check_lock(authority, &guard)
            };
            if final_records.stable(authority, &check)? != final_seen {
                return Err(CHANGED.into());
            }
            check()
        })();
        // These are only stages never submitted for publication. A stage
        // moved into publish (even error) cannot be guessed at or deleted.
        for stage in [selected, revision, tombstone].into_iter().flatten() {
            stage.cleanup(authority, &check_choices);
        }
        result.map_err(|e| {
            format!("native serial grant not fully confirmed ({e}); reload current inventory")
                .into()
        })
    }
}

fn actual_access(authority: Authority<'_>, key: &str) -> Result<(DeviceGrantMode, bool)> {
    let records = Records::prepare(authority, key, true)?;
    let samples = records.stable(authority, &|| authority.current())?;
    Ok((mode(&samples, false)?, samples[1].is_some()))
}

pub(crate) fn observe_host_access(
    host: &NativeDocumentChain,
    key: &str,
) -> Result<(DeviceGrantMode, bool)> {
    actual_access(Authority::Chain(host), key)
}

/// Native reduction uses no publisher authority and does not require valid
/// grant bytes or valid revision. An auxiliary failure does not justify
/// retaining an otherwise safely removable grant. Each mutation requires the
/// same actual native profile/choices guard; errors report uncertainty.
fn reduce(
    authority: Authority<'_>,
    key: &str,
    check: &dyn Fn() -> Result<()>,
    touched: &mut bool,
) -> Result<()> {
    let names = names(key)?;
    check()?;
    let revision = (|| -> Result<()> {
        let previous = Leaf::prepare(authority, &names[3], NONCE_BYTES)?;
        if let Some(old) = &previous
            && old.mark.bytes != NONCE_BYTES as u64
        {
            return Err(INVALID.into());
        }
        check()?;
        let previous_sample = previous
            .as_ref()
            .map(|old| old.sample(authority, &names[3]))
            .transpose()?;
        let nonce = random_revision(previous_sample.as_ref().map(|r| r.bytes.as_slice()))?;
        *touched = true; // exclusive staging/publication may have occurred
        let stage = Stage::prepare(authority, &nonce)?;
        check()?;
        let new = stage.publish(
            authority,
            &names[3],
            previous.as_ref().zip(previous_sample.as_ref()),
        )?;
        new.durable(authority, &names[3], check)?;
        if new.sample(authority, &names[3])?.bytes.as_slice() != nonce.as_slice() {
            return Err(CHANGED.into());
        }
        check()
    })();
    let tombstone = (|| -> Result<()> {
        check()?;
        if let Some(existing) = Leaf::prepare(authority, &names[1], 0)? {
            existing.file.sync_all()?;
            authority.sync()?;
            existing.current(authority, &names[1])?;
        } else {
            *touched = true;
            let stage = Stage::prepare(authority, &[])?;
            check()?;
            let leaf = stage.publish(authority, &names[1], None)?;
            leaf.durable(authority, &names[1], check)?;
        }
        check()
    })();
    let mut remove = |name: &CStr| -> Result<()> {
        check()?;
        let seen = FileMark::at(authority.dir()?, name)?;
        if seen.is_some() {
            *touched = true;
        }
        unlink(authority, name, seen)?;
        check()
    };
    let retry = remove(&names[2]);
    let grant = remove(&names[0]);
    let durable = authority.sync();
    let observed = (|| -> Result<()> {
        check()?;
        let (access, decided) = actual_access(authority, key)?;
        if access != DeviceGrantMode::None || !decided {
            return Err(CHANGED.into());
        }
        check()
    })();
    // Evaluate all safe reductions above before returning the first error.
    // Never claim successful revision/durability when any step failed.
    revision?;
    tombstone?;
    retry?;
    grant?;
    durable?;
    observed
}

pub(crate) fn withdraw_host(
    host: &NativeDocumentChain,
    key: &str,
    check: &dyn Fn() -> Result<()>,
    touched: &mut bool,
) -> Result<()> {
    reduce(Authority::Chain(host), key, check, touched).map_err(|_| {
        "native serial withdrawal not fully confirmed; inspect saved permissions".into()
    })
}

pub(crate) fn revoke_policy(policy: &Policy, key: &str) -> Result<()> {
    scope(key)?;
    if !policy.serial_devices.contains(key) || policy.required.iter().any(|k| k == key) {
        return Err(INVALID.into());
    }
    let host = HostSerialProfile { policy };
    let choices = host.choices()?;
    reduce(
        host.authority(),
        key,
        &|| host.current_choices(&choices),
        &mut false,
    )
    .map_err(|_| "native serial withdrawal not fully confirmed; inspect saved permissions".into())
}
pub fn revoke(digest: &[u8; 32], manifest: &Manifest, key: &str) -> Result<()> {
    declaration(manifest, key)?;
    let policy =
        NativeDocumentChain::provision_reduction(digest)?.into_host_policy(digest, manifest)?;
    revoke_policy(&policy, key)
}

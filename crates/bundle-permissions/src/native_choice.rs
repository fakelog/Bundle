//! Native non-document decisions at the already-held profile. The runtime
//! may own a process-wide snapshot lease on this exact directory: no raw
//! HOME/XDG reopens or duplicate digest descriptor are permitted.
use crate::system_profile::{DirStamp, FileStamp, Identity};
use crate::{MarkerDurabilityUnknown, Policy};
use bundle_core::Result;
use std::{
    ffi::{CStr, CString},
    fs::{File, Permissions},
    io::{ErrorKind, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt, PermissionsExt},
    },
};
const CHANGED: &str = "native permission choice changed; inspect saved permissions";

fn leaf(name: &str) -> Result<CString> {
    if name.is_empty() || name.len() > 255 || name == "." || name == ".." || name.contains('/') {
        return Err("invalid permission choice leaf".into());
    }
    Ok(CString::new(name)?)
}
fn policy_allowed(policy: &Policy, name: &str) -> Result<()> {
    let ordinary = |key: &str| {
        policy.requested.iter().any(|p| {
            p.name() == key
                && !matches!(
                    p,
                    bundle_core::Permission::Documents
                        | bundle_core::Permission::DocumentFolders
                        | bundle_core::Permission::DocumentFoldersWrite
                        | bundle_core::Permission::DocumentsWrite
                )
        }) || policy.devices.iter().any(|d| d == key)
    };
    let decisions = |key: &str| {
        policy.required.iter().any(|d| d == key) || policy.devices.iter().any(|d| d == key)
    };
    let valid = ordinary(name)
        || ["decided-", "retry-"]
            .iter()
            .any(|prefix| name.strip_prefix(*prefix).is_some_and(decisions))
        || name
            .strip_prefix("optional-request-")
            .is_some_and(|key| ordinary(key) && crate::prompt::optional_request_key(key))
        || name.strip_prefix("required-revision-").is_some_and(|key| {
            policy.required.iter().any(|d| d == key)
                && crate::system_profile::required_revision::eligible(key)
        });
    if !valid {
        return Err("undeclared native permission choice".into());
    }
    Ok(())
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn open(dir: &File, parent: DirStamp, name: &CStr, flags: i32, mode: u32) -> Result<File> {
    // Never follow a mount/symlink or open an unclassified data leaf. Even a
    // raced O_PATH descriptor must be proven distinct from the lease before
    // dropping it. Retain only an ambiguous descriptor to process exit.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let file = unsafe { File::from_raw_fd(fd as _) };
    match Identity::read(&file) {
        Ok(id) if !id.same_inode(parent.id) => Ok(file),
        _ => {
            std::mem::forget(file);
            Err(CHANGED.into())
        }
    }
}
fn policy_profile(policy: &Policy) -> Result<(&File, DirStamp)> {
    if !policy.profile_contract.requires_native_local() {
        return Err(CHANGED.into());
    }
    let dir = policy.profile.as_deref().ok_or(CHANGED)?;
    policy.validate_held_profile(dir)?;
    Ok((
        dir,
        DirStamp::read_profile_route(dir)?.launch_private(uid(), None)?,
    ))
}
mod host;
pub(super) use host::{observe_row, withdraw_row};

/// Private sealed boundary: a Policy or one validated, nonserial withdrawal
/// row, always using the ORIGINAL profile descriptor. No capability here
/// accepts a path or opens/duplicates the digest directory.
pub(super) trait ScopeIo {
    fn permits(&self, name: &str) -> Result<()>;
    fn directory(&self) -> Result<(&File, DirStamp)>;
    fn validate_held_profile(&self, dir: &File) -> Result<()>;
    fn reopen_native_choice(&self, fd: &File, mark: FileStamp, flags: i32) -> Result<File>;
    fn sync_required_directory(&self, dir: &File) -> Result<()>;
    fn required_key(&self, key: &str) -> bool;
    fn confirm_denied(&self, key: &str) -> Result<()>;
    fn note_mutation(&self) {}
    fn note_step(&self, _step: &'static str, _confirmed: bool) {}
}
impl ScopeIo for Policy {
    fn permits(&self, name: &str) -> Result<()> {
        policy_allowed(self, name)
    }
    fn directory(&self) -> Result<(&File, DirStamp)> {
        policy_profile(self)
    }
    fn validate_held_profile(&self, dir: &File) -> Result<()> {
        Policy::validate_held_profile(self, dir)
    }
    fn reopen_native_choice(&self, fd: &File, mark: FileStamp, flags: i32) -> Result<File> {
        Policy::reopen_native_choice(self, fd, mark, flags)
    }
    fn sync_required_directory(&self, dir: &File) -> Result<()> {
        Policy::sync_required_directory(self, dir)
    }
    fn required_key(&self, key: &str) -> bool {
        self.required.iter().any(|k| k == key)
    }
    fn confirm_denied(&self, key: &str) -> Result<()> {
        if self.required_key(key)
            && self.current_required_decision(key)? != crate::RequiredDecision::Denied
        {
            return Err(MarkerDurabilityUnknown(CHANGED.into()).into());
        }
        Ok(())
    }
}
fn allowed(policy: &impl ScopeIo, name: &str) -> Result<()> {
    policy.permits(name)
}
fn profile(policy: &impl ScopeIo) -> Result<(&File, DirStamp)> {
    policy.directory()
}
fn named(dir: &File, name: &CStr, file: &File, mark: FileStamp) -> Result<()> {
    if FileStamp::read(file)? != mark || FileStamp::at(dir, name)? != Some(mark) {
        return Err(CHANGED.into());
    }
    Ok(())
}
pub(super) fn marker_at(dir: &File, name: &str) -> Result<bool> {
    let leaf = leaf(name)?;
    let parent = DirStamp::read_profile_route(dir)?;
    let seen = FileStamp::at(dir, &leaf)?;
    if let Some(mark) = seen {
        mark.launch_empty_marker(uid(), parent.id.mount, true)?;
    }
    if FileStamp::at(dir, &leaf)? != seen {
        return Err(CHANGED.into());
    }
    Ok(seen.is_some())
}
pub(super) fn marker(policy: &Policy, name: &str) -> Result<bool> {
    allowed(policy, name)?;
    let (dir, _) = profile(policy)?;
    let result = marker_at(dir, name)?;
    policy.validate_held_profile(dir)?;
    Ok(result)
}
// Metadata-only marker pin for the exact optional-request rendezvous.
pub(super) fn pin_marker(policy: &impl ScopeIo, name: &str) -> Result<Option<File>> {
    allowed(policy, name)?;
    let (dir, parent) = profile(policy)?;
    let name = leaf(name)?;
    let seen = FileStamp::at(dir, &name)?;
    let result = match seen {
        Some(mark) => {
            mark.launch_empty_marker(uid(), parent.id.mount, true)?;
            let pin = open(dir, parent, &name, libc::O_PATH, 0)?;
            named(dir, &name, &pin, mark)?;
            Some(pin)
        }
        None => None,
    };
    if FileStamp::at(dir, &name)? != seen {
        return Err(CHANGED.into());
    }
    policy.validate_held_profile(dir)?;
    Ok(result)
}
fn exclusive(policy: &impl ScopeIo, dir: &File, parent: DirStamp, name: &CStr) -> Result<File> {
    policy.validate_held_profile(dir)?;
    if FileStamp::at(dir, name)?.is_some() {
        return Err(CHANGED.into());
    }
    let f = open(
        dir,
        parent,
        name,
        libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NONBLOCK,
        0o600,
    )?;
    policy.note_mutation();
    let raw = FileStamp::read(&f)?;
    let meta = f.metadata()?;
    if raw.id.kind != libc::S_IFREG
        || raw.id.mount != parent.id.mount
        || raw.uid != uid()
        || raw.links != 1
        || meta.mode() & 0o7777 & !0o600 != 0
        || meta.len() != 0
    {
        return Err(CHANGED.into());
    }
    policy.validate_held_profile(dir)?;
    named(dir, name, &f, raw)?;
    f.set_permissions(Permissions::from_mode(0o600))?;
    let strict = FileStamp::read(&f)?;
    if strict.id != raw.id {
        return Err(CHANGED.into());
    }
    strict.launch_empty_marker(uid(), parent.id.mount, true)?;
    named(dir, name, &f, strict)?;
    policy.validate_held_profile(dir)?;
    Ok(f)
}
pub(super) fn create_marker(policy: &Policy, name: &str) -> Result<File> {
    allowed(policy, name)?;
    let (dir, parent) = profile(policy)?;
    let name = leaf(name)?;
    let result = (|| -> Result<File> {
        let f = exclusive(policy, dir, parent, &name)?;
        let mark = FileStamp::read(&f)?;
        f.sync_all()?;
        policy.sync_required_directory(dir)?;
        named(dir, &name, &f, mark)?;
        policy.validate_held_profile(dir)?;
        Ok(f)
    })();
    result.map_err(|e| MarkerDurabilityUnknown(e.to_string()).into())
}
/// An already-readable regular leaf, or an exact absence witness. This
/// does not own/duplicate the profile FD: callers supply their original
/// held directory for every sample, including while they hold a lease.
pub(super) struct PreparedRecord {
    dir: DirStamp,
    name: CString,
    value: Option<(File, FileStamp, usize)>,
}

impl PreparedRecord {
    pub(super) fn sample(&self, dir: &File, name: &str) -> Result<Option<(FileStamp, Vec<u8>)>> {
        if DirStamp::read_profile_route(dir)? != self.dir || name.as_bytes() != self.name.as_bytes()
        {
            return Err(CHANGED.into());
        }
        let Some((held, stamp, len)) = &self.value else {
            if FileStamp::at(dir, &self.name)?.is_some() {
                return Err(CHANGED.into());
            }
            return Ok(None);
        };
        named(dir, &self.name, held, *stamp)?;
        let mut bytes = vec![0; *len];
        held.read_exact_at(&mut bytes, 0)?;
        if held.read_at(&mut [0], *len as u64)? != 0 {
            return Err(CHANGED.into());
        }
        named(dir, &self.name, held, *stamp)?;
        Ok(Some((*stamp, bytes)))
    }
}

pub(super) fn prepare_record_with(
    dir: &File,
    name: &str,
    limit: usize,
    reopen: impl FnOnce(&File, FileStamp, i32, Identity) -> Result<File>,
) -> Result<PreparedRecord> {
    let parent = DirStamp::read_profile_route(dir)?;
    let name = leaf(name)?;
    let value = if let Some(mark) = FileStamp::at(dir, &name)? {
        if mark.id.kind != libc::S_IFREG
            || mark.id.mount != parent.id.mount
            || mark.uid != uid()
            || mark.links != 1
        {
            return Err(CHANGED.into());
        }
        let pin = open(dir, parent, &name, libc::O_PATH, 0)?;
        named(dir, &name, &pin, mark)?;
        let m = pin.metadata()?;
        if m.mode() & 0o7777 != 0o600 || m.len() > limit as u64 {
            return Err("invalid native permission record".into());
        }
        mark.launch_regular(uid(), parent.id.mount, m.len())?;
        let f = reopen(&pin, mark, libc::O_RDONLY, parent.id)?;
        named(dir, &name, &f, mark)?;
        Some((f, mark, usize::try_from(m.len())?))
    } else {
        if FileStamp::at(dir, &name)?.is_some() {
            return Err(CHANGED.into());
        }
        None
    };
    Ok(PreparedRecord {
        dir: parent,
        name,
        value,
    })
}

pub(super) fn read_record_with(
    dir: &File,
    name: &str,
    limit: usize,
    reopen: impl FnOnce(&File, FileStamp, i32, Identity) -> Result<File>,
) -> Result<Option<(FileStamp, Vec<u8>)>> {
    prepare_record_with(dir, name, limit, reopen)?.sample(dir, name)
}
pub(super) fn read_record(
    policy: &impl ScopeIo,
    name: &str,
    limit: usize,
) -> Result<Option<(FileStamp, Vec<u8>)>> {
    allowed(policy, name)?;
    let (dir, _) = profile(policy)?;
    let result = read_record_with(dir, name, limit, |fd, mark, flags, _| {
        policy.reopen_native_choice(fd, mark, flags)
    })?;
    policy.validate_held_profile(dir)?;
    Ok(result)
}
pub(super) fn remove(policy: &Policy, name: &str) -> Result<bool> {
    allowed(policy, name)?;
    let (dir, _) = profile(policy)?;
    let name = leaf(name)?;
    // Reduction never follows a malformed leaf, never deletes a directory.
    let removed = if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        true
    } else {
        let e = std::io::Error::last_os_error();
        if e.kind() != ErrorKind::NotFound {
            return Err(e.into());
        }
        false
    };
    policy
        .sync_required_directory(dir)
        .map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
    if FileStamp::at(dir, &name)?.is_some() {
        return Err(MarkerDurabilityUnknown(CHANGED.into()).into());
    }
    policy.validate_held_profile(dir)?;
    Ok(removed)
}
pub(super) fn change_marker(policy: &Policy, name: &str, grant: bool) -> Result<()> {
    allowed(policy, name)?;
    if !grant {
        return remove(policy, name).map(|_| ());
    }
    let (dir, _) = profile(policy)?;
    if let Some(pin) = pin_marker(policy, name)? {
        let mark = FileStamp::read(&pin)?;
        let file = policy.reopen_native_choice(&pin, mark, libc::O_RDONLY)?;
        named(dir, &leaf(name)?, &file, mark)?;
        file.sync_all()
            .map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
        policy
            .sync_required_directory(dir)
            .map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
        named(dir, &leaf(name)?, &file, mark)?;
        policy.validate_held_profile(dir)
    } else {
        create_marker(policy, name).map(|_| ())
    }
}
/// Exact inode+version confirmed at publication (or first observation).
/// Keep the leaf FD, not merely its name, across later cutovers.
pub(super) struct SavedLeaf {
    pub(super) file: File,
    stamp: FileStamp,
}
impl SavedLeaf {
    pub(super) fn from_pin(policy: &Policy, name: &str, file: File) -> Result<Self> {
        let stamp = FileStamp::read(&file)?;
        let (dir, parent) = profile(policy)?;
        stamp.launch_empty_marker(uid(), parent.id.mount, true)?;
        named(dir, &leaf(name)?, &file, stamp)?;
        Ok(Self { file, stamp })
    }
    pub(super) fn original(&self) -> FileStamp {
        self.stamp
    }

    pub(super) fn current(&self, policy: &impl ScopeIo, name: &str) -> Result<()> {
        let (dir, _) = profile(policy)?;
        named(dir, &leaf(name)?, &self.file, self.stamp)
    }
}
/// Durable ancillary marker transition for a positive non-document decision.
/// The caller retains choices throughout and supplies the *same* publisher
/// witness for each nonblocking cutover. No opening or syncing under it.
pub(super) fn durable_marker<T>(
    policy: &impl ScopeIo,
    name: &str,
    present: bool,
    guard: impl Fn() -> Result<T>,
) -> Result<Option<SavedLeaf>> {
    let observed = pin_marker(policy, name)?;
    if present && observed.is_none() {
        return replace_record(policy, name, None, &[], || Ok(()), guard).map(Some);
    }
    let (dir, parent) = profile(policy)?;
    let name = leaf(name)?;
    let pinned = observed
        .map(|pin| -> Result<_> {
            let mark = FileStamp::read(&pin)?;
            let file = policy.reopen_native_choice(&pin, mark, libc::O_RDONLY)?;
            mark.launch_empty_marker(uid(), parent.id.mount, true)?;
            named(dir, &name, &file, mark)?;
            Ok((file, mark))
        })
        .transpose()?;
    let expected = pinned.as_ref().map(|(_, mark)| *mark);
    {
        let _guard = guard()?;
        policy.validate_held_profile(dir)?;
        if FileStamp::at(dir, &name)? != expected {
            return Err(CHANGED.into());
        }
        if let Some((file, mark)) = &pinned {
            named(dir, &name, file, *mark)?;
            if !present && unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                return Err(
                    MarkerDurabilityUnknown(std::io::Error::last_os_error().to_string()).into(),
                );
            }
        }
    }
    let finish = || -> Result<()> {
        if present && let Some((file, _)) = &pinned {
            file.sync_all()?;
        }
        policy.sync_required_directory(dir)?;
        let _guard = guard()?;
        policy.validate_held_profile(dir)?;
        if present {
            let (file, mark) = pinned.as_ref().ok_or(CHANGED)?;
            named(dir, &name, file, *mark)?;
        } else if FileStamp::at(dir, &name)?.is_some() {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    finish().map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
    Ok(pinned.and_then(|(file, stamp)| present.then_some(SavedLeaf { file, stamp })))
}

/// The caller holds the exact choices lock. Stage and sync an inode before
/// taking the publisher guard. Only the CAS and rename are serialized with
/// publisher changes. After the attempt, never retry or roll back a name.
pub(super) fn replace_record<T>(
    policy: &impl ScopeIo,
    name: &str,
    expected: Option<FileStamp>,
    bytes: &[u8],
    before_publish: impl FnOnce() -> Result<()>,
    guard: impl Fn() -> Result<T>,
) -> Result<SavedLeaf> {
    allowed(policy, name)?;
    let (dir, parent) = profile(policy)?;
    let name = leaf(name)?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let suffix = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let stage = CString::new(format!(".choice-stage-{suffix}"))?;
    let mut file = exclusive(policy, dir, parent, &stage)?;
    file.write_all(bytes)?;
    let mark = FileStamp::read(&file)?;
    mark.launch_regular(uid(), parent.id.mount, bytes.len() as u64)?;
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(CHANGED.into());
    }
    named(dir, &stage, &file, mark)?;
    file.sync_all()?;
    dir.sync_all()?;
    policy.validate_held_profile(dir)?;
    let mut attempted = false;
    let publish = (|| -> Result<FileStamp> {
        before_publish()?;
        let _guard = guard()?;
        policy.validate_held_profile(dir)?;
        named(dir, &stage, &file, mark)?;
        if FileStamp::at(dir, &name)? != expected {
            return Err(CHANGED.into());
        }
        let flags = if expected.is_none() {
            libc::RENAME_NOREPLACE
        } else {
            0
        };
        attempted = true;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                stage.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                flags,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let new = FileStamp::read(&file)?;
        if new.id != mark.id {
            return Err(CHANGED.into());
        }
        new.launch_regular(uid(), parent.id.mount, bytes.len() as u64)?;
        if file.metadata()?.mode() & 0o7777 != 0o600 {
            return Err(CHANGED.into());
        }
        named(dir, &name, &file, new)?;
        Ok(new)
    })();
    let new = match publish {
        Ok(new) => new,
        Err(e) if attempted => return Err(MarkerDurabilityUnknown(e.to_string()).into()),
        Err(e) => {
            // No publication was attempted. Remove only our still-named
            // staging inode; no cleanup is allowed after an ambiguous rename.
            if policy.validate_held_profile(dir).is_ok()
                && named(dir, &stage, &file, mark).is_ok()
                && unsafe { libc::unlinkat(dir.as_raw_fd(), stage.as_ptr(), 0) } == 0
            {
                let _ = dir.sync_all();
            }
            return Err(e);
        }
    };
    let confirmed = (|| -> Result<()> {
        file.sync_all()?;
        policy.sync_required_directory(dir)?;
        let mut confirmed = vec![0; bytes.len()];
        let _guard = guard()?;
        policy.validate_held_profile(dir)?;
        named(dir, &name, &file, new)?;
        file.read_exact_at(&mut confirmed, 0)?;
        if confirmed != bytes || FileStamp::at(dir, &stage)?.is_some() {
            return Err(CHANGED.into());
        }
        named(dir, &name, &file, new)?;
        policy.validate_held_profile(dir)
    })();
    confirmed.map_err(|e| MarkerDurabilityUnknown(e.to_string()))?;
    Ok(SavedLeaf { file, stamp: new })
}

struct Revision {
    name: String,
    nonce: [u8; 32],
    leaf: SavedLeaf,
}
impl Revision {
    fn current(&self, policy: &impl ScopeIo) -> Result<()> {
        self.leaf.current(policy, &self.name)?;
        let mut bytes = [0; 32];
        self.leaf.file.read_exact_at(&mut bytes, 0)?;
        if bytes != self.nonce {
            return Err(crate::RequiredRevisionUnknown.into());
        }
        self.leaf.current(policy, &self.name)
    }
}

// Revision is auxiliary and never a permission. A new positive decision
// requires the exact nonce to be durable before publishing a grant.
fn revision<T>(
    policy: &impl ScopeIo,
    key: &str,
    guard: &impl Fn() -> Result<T>,
) -> Result<Option<Revision>> {
    if !crate::system_profile::required_revision::eligible(key) || !policy.required_key(key) {
        return Ok(None);
    }
    let name = format!("required-revision-{key}");
    let old = read_record(policy, &name, 32)?;
    if old.as_ref().is_some_and(|(_, data)| data.len() != 32) {
        return Err(crate::RequiredRevisionUnknown.into());
    }
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    if old
        .as_ref()
        .is_some_and(|(_, prior)| prior.as_slice() == nonce.as_slice())
    {
        return Err(crate::RequiredRevisionUnknown.into());
    }
    let leaf = replace_record(
        policy,
        &name,
        old.map(|(mark, _)| mark),
        &nonce,
        || Ok(()),
        guard,
    )?;
    Ok(Some(Revision { name, nonce, leaf }))
}

/// Caller owns the validated choices lock and one captured publisher
/// witness. The closure reacquires both identities without opening leaves.
pub(super) fn grant<T>(policy: &Policy, key: &str, guard: impl Fn() -> Result<T>) -> Result<()> {
    allowed(policy, key)?;
    if policy.serial_devices.contains(key) {
        return Err("expected ordinary permission".into());
    }
    if !policy.required.iter().any(|k| k == key) {
        let active = format!("optional-request-{key}");
        if crate::prompt::optional_request_key(key) {
            durable_marker(policy, &active, false, &guard)?;
        }
        durable_marker(policy, key, true, || {
            let held = guard()?;
            if crate::prompt::optional_request_key(key) && marker(policy, &active)? {
                return Err(CHANGED.into());
            }
            Ok(held)
        })?;
        return Ok(());
    }

    policy.current_required_decision(key)?;
    if crate::device_grants::named(key)
        && matches!(
            policy.device_mode(key)?,
            crate::DeviceGrantMode::SelectedPaths(_)
        )
    {
        return Err("explicit all-matching grant required to widen device access".into());
    }
    let revision = revision(policy, key, &guard)?;
    let check_revision = || -> Result<T> {
        let held = guard()?;
        if let Some(r) = &revision {
            r.current(policy)?;
        }
        Ok(held)
    };
    let decided = format!("decided-{key}");
    let retry = format!("retry-{key}");
    let tombstone = durable_marker(policy, &decided, true, &check_revision)?.ok_or(CHANGED)?;
    durable_marker(policy, &retry, false, &check_revision)?;
    durable_marker(policy, key, true, || {
        let held = check_revision()?;
        tombstone.current(policy, &decided)?;
        if marker(policy, &retry)? {
            return Err(CHANGED.into());
        }
        Ok(held)
    })?;
    Ok(())
}

pub(super) fn retry<T>(policy: &Policy, key: &str, guard: impl Fn() -> Result<T>) -> Result<()> {
    match policy.current_required_decision(key)? {
        crate::RequiredDecision::Granted => {
            Err("permission already granted; revoke it first".into())
        }
        crate::RequiredDecision::Pending => {
            let revision = revision(policy, key, &guard)?;
            let _held = guard()?;
            if let Some(r) = revision {
                r.current(policy)?;
            }
            Ok(())
        }
        crate::RequiredDecision::Denied => {
            let prompt = policy.private_lock_file("permission-prompt.lock")?;
            prompt
                .try_lock()
                .map_err(|_| "finish the active permission prompt before re-arming")?;
            let decided = format!("decided-{key}");
            let tombstone = pin_marker(policy, &decided)?.ok_or(CHANGED)?;
            let mark = FileStamp::read(&tombstone)?;
            let check = || -> Result<T> {
                let held = guard()?;
                policy.validate_lock("permission-prompt.lock", &prompt)?;
                let (dir, _) = profile(policy)?;
                named(dir, &leaf(&decided)?, &tombstone, mark)?;
                if marker(policy, key)? {
                    return Err(CHANGED.into());
                }
                Ok(held)
            };
            let revision = revision(policy, key, &check)?;
            durable_marker(policy, &format!("retry-{key}"), true, || {
                let held = check()?;
                if let Some(r) = &revision {
                    r.current(policy)?;
                }
                Ok(held)
            })?;
            Ok(())
        }
    }
}

/// Reduction never follows a potentially malformed effective/auxiliary leaf.
/// Compare its exact name under the supplied choices/publisher authority;
/// never run sync under the publisher guard or blindly retry after unlink.
fn reduce<T>(policy: &impl ScopeIo, name: &str, guard: &impl Fn() -> Result<T>) -> Result<()> {
    allowed(policy, name)?;
    let (dir, _) = profile(policy)?;
    let name = leaf(name)?;
    let seen = FileStamp::at(dir, &name)?;
    {
        let _held = guard()?;
        policy.validate_held_profile(dir)?;
        if FileStamp::at(dir, &name)? != seen {
            return Err(CHANGED.into());
        }
        // An attempted unlink has an ambiguous outcome until confirmed.
        if seen.is_some() {
            policy.note_mutation();
        }
        if seen.is_some() && unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(
                MarkerDurabilityUnknown(std::io::Error::last_os_error().to_string()).into(),
            );
        }
    }
    let confirm = || -> Result<()> {
        policy.sync_required_directory(dir)?;
        let _held = guard()?;
        policy.validate_held_profile(dir)?;
        if FileStamp::at(dir, &name)?.is_some() {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    confirm().map_err(|e| MarkerDurabilityUnknown(e.to_string()).into())
}

pub(super) fn deny<T>(
    policy: &impl ScopeIo,
    key: &str,
    guard: impl Fn() -> Result<T>,
) -> Result<()> {
    let decided = format!("decided-{key}");
    let retry_name = format!("retry-{key}");
    let revision = revision(policy, key, &guard);
    let tombstone = durable_marker(policy, &decided, true, &guard)
        .and_then(|value| value.ok_or_else(|| CHANGED.into()));
    let retry = reduce(policy, &retry_name, &guard);
    let effective = reduce(policy, key, &guard);
    let outcomes = [
        ("revision", revision.as_ref().err()),
        ("denial", tombstone.as_ref().err()),
        ("retry removal", retry.as_ref().err()),
        ("grant removal", effective.as_ref().err()),
    ];
    if policy.required_key(key) && crate::system_profile::required_revision::eligible(key) {
        policy.note_step("revision", revision.is_ok());
    }
    policy.note_step("denial", tombstone.is_ok());
    policy.note_step("retry_removal", retry.is_ok());
    policy.note_step("grant_removal", effective.is_ok());
    if outcomes.iter().any(|(_, error)| error.is_some()) {
        let details = outcomes
            .into_iter()
            .map(|(name, error)| match error {
                None => format!("{name} confirmed"),
                Some(e) => format!("{name} unconfirmed ({e})"),
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!(
            "required withdrawal not fully confirmed: {details}; inspect current permissions"
        )
        .into());
    }
    // Required state also consults the canonical system observation. Do
    // its complete check (including any record opens) outside publisher;
    // then confirm the exact fixed leaves under the same cutover witness.
    policy.confirm_denied(key)?;
    let confirm = || -> Result<()> {
        let _held = guard()?;
        if let Some(revision) = revision? {
            revision.current(policy)?;
        }
        tombstone?.current(policy, &decided)?;
        let (dir, _) = profile(policy)?;
        if FileStamp::at(dir, &leaf(&retry_name)?)?.is_some()
            || FileStamp::at(dir, &leaf(key)?)?.is_some()
        {
            return Err(CHANGED.into());
        }
        policy.validate_held_profile(dir)
    };
    confirm().map_err(|e| MarkerDurabilityUnknown(e.to_string()).into())
}

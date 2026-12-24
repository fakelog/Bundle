//! Read-only inspection for host-side audit. Never call this inside a launcher
//! holding a POSIX snapshot lease: closing a profile fd in that same process
//! would release its process-owned lease.
use crate::{
    DocumentBinding, Policy, ReviewedState, batch, check_private, checked_marker, device_grants,
    digest_key,
};
use bundle_core::Manifest;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata, TryLockError},
    io::{ErrorKind, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

/// Intentionally neither Serialize nor Debug: selected device paths are private.
#[derive(PartialEq, Eq)]
pub struct PersistentAuditRow {
    pub name: String,
    pub kind: &'static str,
    pub state: &'static str,
    pub device: Option<device_grants::DeviceGrantMode>,
}

pub struct PersistentAuditSnapshot {
    pub trust: &'static str,
    pub rows: Vec<PersistentAuditRow>,
}

#[derive(Debug, Clone, Copy)]
pub enum AuditError {
    Busy,
    Changed,
    InvalidState,
    Unavailable,
}

impl AuditError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Busy => "audit_state_busy",
            Self::Changed => "audit_state_changed",
            Self::InvalidState => "audit_state_invalid",
            Self::Unavailable => "audit_state_unavailable",
        }
    }
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for AuditError {}

type Result<T> = std::result::Result<T, AuditError>;
const CHOICES: &str = "permission-choices.lock";

fn at(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

// The optional path only denotes an absent parent, not an unreadable one.
fn directory(path: Option<&Path>) -> Result<Option<File>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let fd = match File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(AuditError::Unavailable),
    };
    check_private(path, fd.metadata().map_err(|_| AuditError::Unavailable)?)
        .map_err(|_| AuditError::InvalidState)?;
    Ok(Some(fd))
}

fn child(dir: Option<&File>, name: &str) -> Option<PathBuf> {
    dir.map(|f| at(f).join(name))
}

fn equal_files(before: Option<&File>, after: Option<&File>) -> Result<bool> {
    match (before, after) {
        (None, None) => Ok(true),
        (Some(a), Some(b)) => {
            let a = a.metadata().map_err(|_| AuditError::Unavailable)?;
            let b = b.metadata().map_err(|_| AuditError::Unavailable)?;
            Ok(same(&a, &b))
        }
        _ => Ok(false),
    }
}

fn confirm_dir(before: Option<&File>, path: Option<&Path>) -> Result<()> {
    let after = directory(path)?;
    if !equal_files(before, after.as_ref())? {
        return Err(AuditError::Changed);
    }
    Ok(())
}

// Before opening for I/O, pin and classify the file. This avoids opening a
// substituted FIFO/device and does not follow a symlink at the chosen leaf.
fn regular(path: Option<&Path>) -> Result<Option<File>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let pinned = match File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(AuditError::Unavailable),
    };
    let meta = pinned.metadata().map_err(|_| AuditError::Unavailable)?;
    let valid = |m: &Metadata| {
        // SAFETY: geteuid has no preconditions.
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.nlink() == 1
            && m.mode() & 0o077 == 0
    };
    if !valid(&meta) {
        return Err(AuditError::InvalidState);
    }
    let readable = File::options()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(at(&pinned))
        .map_err(|_| AuditError::Unavailable)?;
    let now = readable.metadata().map_err(|_| AuditError::Unavailable)?;
    if !valid(&now) || !same(&meta, &now) {
        return Err(AuditError::Changed);
    }
    Ok(Some(readable))
}

fn try_shared(file: Option<&File>) -> Result<()> {
    if let Some(file) = file {
        file.try_lock_shared().map_err(|e| match e {
            TryLockError::WouldBlock => AuditError::Busy,
            _ => AuditError::Unavailable,
        })?;
    }
    Ok(())
}

type Pin = Option<(File, Vec<u8>)>;

fn publisher_pin(path: Option<&Path>) -> Result<Pin> {
    let Some(file) = regular(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    (&file)
        .take(33)
        .read_to_end(&mut bytes)
        .map_err(|_| AuditError::Unavailable)?;
    if !matches!(bytes.len(), 0 | 32) {
        return Err(AuditError::InvalidState);
    }
    Ok(Some((file, bytes)))
}

fn required_state(state: ReviewedState) -> &'static str {
    match state {
        ReviewedState::Granted => "granted",
        ReviewedState::Undecided => "undecided",
        ReviewedState::Denied => "denied",
        ReviewedState::RetryPending => "retry_pending",
    }
}

pub(super) fn declarations(m: &Manifest) -> BTreeMap<String, &'static str> {
    let mut out = BTreeMap::new();
    for p in m.builtins() {
        let kind = if m.permission.is_none() {
            "legacy"
        } else if m.required(p) {
            "required"
        } else {
            "optional"
        };
        out.insert(p.name().to_owned(), kind);
    }
    for (name, _, required) in m.devices() {
        let kind = if required { "required" } else { "optional" };
        out.insert(format!("device={name}"), kind);
    }
    out
}

fn capture(
    base: Option<&Path>,
    scopes: &BTreeMap<String, &'static str>,
    serial_keys: &BTreeSet<String>,
    binding: &DocumentBinding,
) -> Result<Vec<PersistentAuditRow>> {
    let optional = |on| if on { "granted" } else { "not_granted" };
    let mut rows = Vec::with_capacity(scopes.len());
    for (key, &kind) in scopes {
        let (state, device) = if device_grants::named(key) {
            let seen = if serial_keys.contains(key) {
                device_grants::observe_serial(base, key)
            } else {
                device_grants::observe(base, key)
            }
            .map_err(|_| AuditError::InvalidState)?;
            let state = if kind == "required" {
                required_state(batch::device_state(&seen))
            } else {
                optional(seen.mode.granted())
            };
            (state, Some(seen.mode))
        } else if kind == "required" {
            let state = batch::inspect(base, key).map_err(|_| AuditError::InvalidState)?;
            (required_state(state), None)
        } else {
            let granted = match base {
                Some(base) => checked_marker(base, binding.marker_name(key))
                    .map_err(|_| AuditError::InvalidState)?,
                None => false,
            };
            (optional(granted), None)
        };
        rows.push(PersistentAuditRow {
            name: key.clone(),
            kind,
            state,
            device,
        });
    }
    Ok(rows)
}

// Keep the shared choices guard live through the final directory identity
// checks. Optional and legacy writers need not take it, so compare full rows
// (including private selected paths) twice even in the locked case.
fn profile_rows(
    profile: Option<&File>,
    scopes: &BTreeMap<String, &'static str>,
    serial_keys: &BTreeSet<String>,
    binding: &DocumentBinding,
) -> Result<(Vec<PersistentAuditRow>, Option<File>)> {
    let base = profile.map(at);
    let path = child(profile, CHOICES);
    let mut lock = regular(path.as_deref())?;
    for attempt in 0..2 {
        try_shared(lock.as_ref())?;
        let first = capture(base.as_deref(), scopes, serial_keys, binding);
        let second = capture(base.as_deref(), scopes, serial_keys, binding);
        let again = regular(path.as_deref())?;
        if lock.is_none() && again.is_some() && attempt == 0 {
            // Keep the just-appeared inode pinned throughout recapture.
            lock = again;
            continue;
        }
        if !equal_files(lock.as_ref(), again.as_ref())? {
            return Err(AuditError::Changed);
        }
        let (first, second) = (first?, second?);
        if first != second {
            return Err(AuditError::Changed);
        }
        return Ok((second, lock));
    }
    Err(AuditError::Changed)
}

/// Observe the one existing local publisher pin for an offline policy draft.
/// Do not create a state/profile/lock file or wait for a publisher writer.
/// The caller must verify all artifacts first and compare them to this exact
/// signer, not use a different saved policy row as trust.
pub fn check_candidate_publisher(id: &str, publisher: &[u8; 32]) -> bundle_core::Result<()> {
    bundle_core::validate_id(id).map_err(|_| AuditError::InvalidState)?;
    let root_path = Policy::state_home()
        .map_err(|_| AuditError::Unavailable)?
        .join("bundle");
    let root = directory(Some(&root_path))?;
    let publishers_path = child(root.as_ref(), "publishers");
    let publishers = directory(publishers_path.as_deref())?;
    if publishers.is_none() {
        return Err("existing local publisher pin required".into());
    }
    try_shared(publishers.as_ref())?;
    let pin_path = child(publishers.as_ref(), id);
    let before = publisher_pin(pin_path.as_deref())?;
    let after = publisher_pin(pin_path.as_deref())?;
    if !equal_files(
        before.as_ref().map(|(f, _)| f),
        after.as_ref().map(|(f, _)| f),
    )? || before.as_ref().map(|(_, b)| b) != after.as_ref().map(|(_, b)| b)
    {
        return Err(AuditError::Changed.into());
    }
    confirm_dir(publishers.as_ref(), publishers_path.as_deref())?;
    confirm_dir(root.as_ref(), Some(&root_path))?;
    if before.as_ref().map(|(_, b)| b.as_slice()) != Some(publisher.as_slice()) {
        return Err("existing exact local publisher pin required".into());
    }
    // Guard drops before any candidate output (a pipe can block).
    Ok(())
}

/// Observe one verified, bounded manifest. Never verify image bytes while
/// holding policy locks. Reads only marker metadata, device selection records
/// and the exact app's publisher pin. No portal/resource discovery or writes.
pub fn persistent_permission_snapshot(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: Option<&[u8; 32]>,
) -> Result<PersistentAuditSnapshot> {
    // This public API also accepts callers from outside the runtime. Validate
    // names before using them anywhere below the state directory.
    manifest.validate().map_err(|_| AuditError::InvalidState)?;
    let scopes = declarations(manifest);
    let serial_keys = device_grants::serial_keys(manifest);
    let root_path = Policy::state_home()
        .map_err(|_| AuditError::Unavailable)?
        .join("bundle");
    let binding = DocumentBinding::legacy(digest);
    let digest = digest_key(digest);
    let root = directory(Some(&root_path))?;
    let publishers_path = child(root.as_ref(), "publishers");
    let publishers = directory(publishers_path.as_deref())?;
    try_shared(publishers.as_ref())?;
    let pin_path = child(publishers.as_ref(), &manifest.id);
    let before = publisher_pin(pin_path.as_deref())?;
    let profile_path = child(root.as_ref(), &digest);
    let profile = directory(profile_path.as_deref())?;
    let (rows, _choices_guard) = profile_rows(profile.as_ref(), &scopes, &serial_keys, &binding)?;
    let after = publisher_pin(pin_path.as_deref())?;
    if !equal_files(
        before.as_ref().map(|(f, _)| f),
        after.as_ref().map(|(f, _)| f),
    )? || before.as_ref().map(|(_, b)| b) != after.as_ref().map(|(_, b)| b)
    {
        return Err(AuditError::Changed);
    }
    confirm_dir(profile.as_ref(), profile_path.as_deref())?;
    confirm_dir(publishers.as_ref(), publishers_path.as_deref())?;
    confirm_dir(root.as_ref(), Some(&root_path))?;
    Ok(PersistentAuditSnapshot {
        trust: super::pin_status(before.as_ref().map(|(_, b)| b.as_slice()), publisher),
        rows,
    })
}

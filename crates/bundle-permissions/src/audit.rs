//! Read-only inspection for host-side audit. Never call this inside a launcher
//! holding a POSIX snapshot lease: closing a profile fd in that same process
//! would release its process-owned lease.
use crate::{
    DocumentBinding, Policy, ReviewedState, batch, check_private, checked_marker, device_grants,
    digest_key,
    system_profile::{DirStamp, FileStamp, open_at, reopen_regular, route_directory_at},
};
use bundle_core::Manifest;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{File, Metadata, TryLockError},
    io::{ErrorKind, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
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

type PreparedDevices = BTreeMap<String, Option<crate::native_choice::PreparedRecord>>;

fn capture(
    base: Option<&Path>,
    profile: Option<&File>,
    scopes: &BTreeMap<String, &'static str>,
    serial_keys: &BTreeSet<String>,
    binding: &DocumentBinding,
    records: Option<&PreparedDevices>,
) -> Result<Vec<PersistentAuditRow>> {
    let optional = |on| if on { "granted" } else { "not_granted" };
    let mut rows = Vec::with_capacity(scopes.len());
    for (key, &kind) in scopes {
        let (state, device) = if device_grants::named(key) {
            let seen = if let Some(records) = records {
                let record = records.get(key).ok_or(AuditError::Changed)?;
                let seen = device_grants::observe_prepared(profile, key, record.as_ref());
                if serial_keys.contains(key) {
                    seen.and_then(device_grants::validate_serial_observation)
                } else {
                    seen
                }
            } else if serial_keys.contains(key) {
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
            let state = if records.is_some() {
                let marker = |name: &str| {
                    profile
                        .map(|dir| crate::native_choice::marker_at(dir, name))
                        .transpose()
                        .map(|v| v.unwrap_or(false))
                };
                (|| -> bundle_core::Result<ReviewedState> {
                    batch::from_markers(
                        marker(key)?,
                        marker(&format!("retry-{key}"))?,
                        marker(&format!("decided-{key}"))?,
                    )
                })()
            } else {
                batch::inspect(base, key)
            }
            .map_err(|_| AuditError::InvalidState)?;
            (required_state(state), None)
        } else {
            let name = binding
                .marker_name(key)
                .map_err(|_| AuditError::InvalidState)?;
            let doc_leaf = binding.contains_marker(name);
            let granted = match (base, profile) {
                (_, Some(dir)) if binding.is_profile_v2() && doc_leaf => {
                    crate::document_markers::observe_at(dir, name)
                        .map_err(|_| AuditError::InvalidState)?
                }
                (_, Some(dir)) if records.is_some() && (binding.is_profile_v2() || !doc_leaf) => {
                    crate::native_choice::marker_at(dir, name)
                        .map_err(|_| AuditError::InvalidState)?
                }
                (Some(base), _) => {
                    checked_marker(base, name).map_err(|_| AuditError::InvalidState)?
                }
                (None, _) => false,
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
enum AuditGuards {
    Legacy(Option<File>),
    Native(Vec<crate::withdraw::HostReadGuard>),
}
fn host_error(status: &'static str) -> AuditError {
    match status {
        "busy" => AuditError::Busy,
        "changed" => AuditError::Changed,
        _ => AuditError::InvalidState,
    }
}
fn profile_rows(
    profile: Option<&File>,
    scopes: &BTreeMap<String, &'static str>,
    serial_keys: &BTreeSet<String>,
    binding: &DocumentBinding,
    native: Option<(&crate::withdraw::NativeDocumentChain, &PreparedDevices)>,
    guards: Vec<crate::withdraw::HostReadGuard>,
) -> Result<(Vec<PersistentAuditRow>, AuditGuards)> {
    let base = profile.map(at);
    let path = child(profile, CHOICES);
    if let Some((host, records)) = native {
        let current = || -> Result<()> {
            for guard in &guards {
                guard.current(host).map_err(host_error)?;
            }
            Ok(())
        };
        current()?;
        let first = capture(
            base.as_deref(),
            profile,
            scopes,
            serial_keys,
            binding,
            Some(records),
        )?;
        current()?;
        let second = capture(
            base.as_deref(),
            profile,
            scopes,
            serial_keys,
            binding,
            Some(records),
        )?;
        current()?;
        if first != second {
            return Err(AuditError::Changed);
        }
        // Return guards through the caller’s final trust/profile checks.
        return Ok((second, AuditGuards::Native(guards)));
    }
    let mut lock = regular(path.as_deref())?;
    for attempt in 0..2 {
        try_shared(lock.as_ref())?;
        let first = capture(base.as_deref(), profile, scopes, serial_keys, binding, None);
        let second = capture(base.as_deref(), profile, scopes, serial_keys, binding, None);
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
        return Ok((second, AuditGuards::Legacy(lock)));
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

/// A noncreating witness for the exact native publishers directory and this
/// app's pin. All openings/classification happen before the publisher lock.
/// Absence is a named-leaf observation under the same held authority.
pub(super) struct NativePublisherPin {
    directory: Option<(File, DirStamp)>,
    leaf: CString,
    pin: Option<(File, FileStamp, usize)>,
}
impl NativePublisherPin {
    fn prepare(host: &crate::withdraw::NativeDocumentChain, app_id: &str) -> Result<Self> {
        let root = host.root_fd().map_err(|_| AuditError::Unavailable)?;
        Self::prepare_on(root, host.profile_fd(), app_id, &|| {
            host.held_current().map_err(|_| AuditError::Changed)
        })
    }

    pub(super) fn prepare_on(
        root: &File,
        profile: Option<&File>,
        app_id: &str,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        current()?;
        let root_stamp =
            DirStamp::read_profile_route(root).map_err(|_| AuditError::InvalidState)?;
        let uid = unsafe { libc::geteuid() };
        let seen = DirStamp::at(root, c"publishers").map_err(|_| AuditError::InvalidState)?;
        let directory = if let Some(stamp) = seen {
            stamp
                .launch_private(uid, Some(root_stamp.id.mount))
                .map_err(|_| AuditError::InvalidState)?;
            if stamp.id.same_inode(root_stamp.id)
                || profile.is_some_and(|file| {
                    DirStamp::read_profile_route(file).map_or(true, |m| stamp.id.same_inode(m.id))
                })
            {
                return Err(AuditError::InvalidState);
            }
            let pin = route_directory_at(root.as_raw_fd(), c"publishers", None)
                .map_err(|_| AuditError::Unavailable)?;
            if DirStamp::read_profile_route(&pin).map_err(|_| AuditError::Changed)? != stamp {
                return Err(AuditError::Changed);
            }
            let readable = open_at(
                pin.as_raw_fd(),
                c".",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
            .map_err(|_| AuditError::Unavailable)?;
            if DirStamp::read_profile_route(&readable).map_err(|_| AuditError::Changed)? != stamp {
                return Err(AuditError::Changed);
            }
            Some((readable, stamp))
        } else {
            None
        };
        let leaf = CString::new(app_id).map_err(|_| AuditError::InvalidState)?;
        let pin = if let Some((directory, stamp)) = &directory {
            if let Some(mark) =
                FileStamp::at(directory, &leaf).map_err(|_| AuditError::InvalidState)?
            {
                let bytes = if mark.launch_regular(uid, stamp.id.mount, 0).is_ok() {
                    0
                } else {
                    mark.launch_regular(uid, stamp.id.mount, 32)
                        .map_err(|_| AuditError::InvalidState)?;
                    32
                };
                let pinned = open_at(
                    directory.as_raw_fd(),
                    &leaf,
                    libc::O_PATH | libc::O_NOFOLLOW,
                )
                .map_err(|_| AuditError::Unavailable)?;
                if FileStamp::read(&pinned).map_err(|_| AuditError::Changed)? != mark {
                    return Err(AuditError::Changed);
                }
                let readable = reopen_regular(&pinned, mark, libc::O_RDONLY)
                    .map_err(|_| AuditError::Unavailable)?;
                Some((readable, mark, bytes))
            } else {
                None
            }
        } else {
            None
        };
        let this = Self {
            directory,
            leaf,
            pin,
        };
        this.current_on(root, current)?;
        Ok(this)
    }

    fn current(&self, host: &crate::withdraw::NativeDocumentChain) -> Result<()> {
        self.current_on(
            host.root_fd().map_err(|_| AuditError::Unavailable)?,
            &|| host.held_current().map_err(|_| AuditError::Changed),
        )
    }

    pub(super) fn current_on(&self, root: &File, current: &dyn Fn() -> Result<()>) -> Result<()> {
        current()?;
        let expected = self.directory.as_ref().map(|(_, stamp)| *stamp);
        if DirStamp::at(root, c"publishers").map_err(|_| AuditError::Changed)? != expected {
            return Err(AuditError::Changed);
        }
        if let Some((directory, stamp)) = &self.directory {
            if DirStamp::read_profile_route(directory).map_err(|_| AuditError::Changed)? != *stamp {
                return Err(AuditError::Changed);
            }
            let expected = self.pin.as_ref().map(|(_, mark, _)| *mark);
            if FileStamp::at(directory, &self.leaf).map_err(|_| AuditError::Changed)? != expected {
                return Err(AuditError::Changed);
            }
            if let Some((pin, mark, _)) = &self.pin
                && FileStamp::read(pin).map_err(|_| AuditError::Changed)? != *mark
            {
                return Err(AuditError::Changed);
            }
        } else if self.pin.is_some() {
            return Err(AuditError::Changed);
        }
        current()
    }

    fn sample(&self, host: &crate::withdraw::NativeDocumentChain) -> Result<Option<Vec<u8>>> {
        self.sample_on(
            host.root_fd().map_err(|_| AuditError::Unavailable)?,
            &|| host.held_current().map_err(|_| AuditError::Changed),
        )
    }

    pub(super) fn sample_on(
        &self,
        root: &File,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        self.current_on(root, current)?;
        let Some((pin, _, size)) = &self.pin else {
            return Ok(None);
        };
        let mut bytes = vec![0; *size];
        pin.read_exact_at(&mut bytes, 0)
            .map_err(|_| AuditError::Changed)?;
        let mut tail = [0];
        if pin
            .read_at(&mut tail, *size as u64)
            .map_err(|_| AuditError::Unavailable)?
            != 0
        {
            return Err(AuditError::Changed);
        }
        self.current_on(root, current)?;
        Ok(Some(bytes))
    }
    pub(super) fn files(&self) -> Option<(&File, &File)> {
        Some((&self.directory.as_ref()?.0, &self.pin.as_ref()?.0))
    }

    /// A fresh open description for a short flock on the SAME original
    /// publisher directory, not another routing of the root.
    pub(super) fn prepare_lock(
        &self,
        root: &File,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<File> {
        self.current_on(root, current)?;
        let (dir, stamp) = self.directory.as_ref().ok_or(AuditError::Unavailable)?;
        let guard = open_at(
            dir.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
        .map_err(|_| AuditError::Unavailable)?;
        if DirStamp::read_profile_route(&guard).map_err(|_| AuditError::Changed)? != *stamp {
            return Err(AuditError::Changed);
        }
        self.current_on(root, current)?;
        Ok(guard)
    }

    pub(super) fn validate_lock(
        &self,
        guard: &File,
        root: &File,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        self.current_on(root, current)?;
        let (_, expected) = self.directory.as_ref().ok_or(AuditError::Unavailable)?;
        if DirStamp::read_profile_route(guard).map_err(|_| AuditError::Changed)? != *expected {
            return Err(AuditError::Changed);
        }
        self.current_on(root, current)
    }
}

/// Passive host-only inspection of one ordinary named device. Use the same
/// held profile, record and publisher witnesses on both sides of discovery;
/// discovery itself never runs under the publisher or choices lock. No
/// settings, grant or lock are created, including for an unsigned package.
#[doc(hidden)]
pub fn inspect_native_device<T>(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: Option<&[u8; 32]>,
    name: &str,
    discover: impl FnOnce() -> T,
) -> bundle_core::Result<(device_grants::DeviceGrantMode, T)> {
    manifest.validate()?;
    if !manifest.profile_contract().requires_native_local()
        || !manifest
            .devices()
            .any(|(n, d, _)| n == name && !d.is_serial())
    {
        return Err("expected declared native ordinary device".into());
    }
    let key = format!("device={name}");
    let host = crate::withdraw::NativeDocumentChain::passive(digest)?;
    let pin = NativePublisherPin::prepare(&host, &manifest.id)?;
    let record = device_grants::prepare_observation(host.profile_fd(), &key, host.proof())?;
    let sample = || -> bundle_core::Result<_> {
        let choices = host
            .read_guard(CHOICES)
            .map_err(|_| "native choices unavailable")?;
        let directory = pin.directory.as_ref().map(|(dir, _)| dir);
        try_shared(directory)?;
        let result = (|| -> bundle_core::Result<_> {
            let before = pin.sample(&host)?;
            match super::pin_status(before.as_deref(), publisher) {
                "trusted" | "unsigned_allowed" => {}
                "revoked" => return Err("publisher trust revoked".into()),
                _ => return Err("untrusted publisher for this application".into()),
            }
            choices
                .current(&host)
                .map_err(|_| "native choices changed")?;
            let seen = device_grants::observe_prepared(host.profile_fd(), &key, record.as_ref())?;
            choices
                .current(&host)
                .map_err(|_| "native choices changed")?;
            if before != pin.sample(&host)? {
                return Err(AuditError::Changed.into());
            }
            Ok((seen.mode, seen.decided, seen.retry))
        })();
        if let Some(dir) = directory {
            dir.unlock()?;
        }
        result
    };
    let initial = sample()?;
    let value = discover();
    if sample()? != initial {
        return Err(AuditError::Changed.into());
    }
    Ok((initial.0, value))
}

fn native_snapshot(
    digest: &[u8; 32],
    manifest: &Manifest,
    publisher: Option<&[u8; 32]>,
    scopes: &BTreeMap<String, &'static str>,
    serial_keys: &BTreeSet<String>,
) -> Result<PersistentAuditSnapshot> {
    let host = crate::withdraw::NativeDocumentChain::passive(digest)
        .map_err(|_| AuditError::Unavailable)?;
    let binding = if manifest.profile_contract().uses_scoped_documents() {
        DocumentBinding::profile_v2(host.proof(), digest).map_err(|_| AuditError::Unavailable)?
    } else {
        DocumentBinding::legacy(digest)
    };
    let publisher_pin = NativePublisherPin::prepare(&host, &manifest.id)?;
    // Prepare all exact lock descriptors outside the global publisher guard.
    let mut prepared = vec![
        host.prepare_read_guard(CHOICES)
            .map_err(|_| AuditError::InvalidState)?,
    ];
    for scope in crate::DocumentScope::ALL {
        if binding.is_profile_v2() && scopes.contains_key(scope.permission().name()) {
            prepared.push(
                host.prepare_read_guard(scope.lock())
                    .map_err(|_| AuditError::InvalidState)?,
            );
        }
    }
    let devices = scopes
        .keys()
        .filter(|key| device_grants::named(key))
        .map(|key| {
            let record = device_grants::prepare_observation(host.profile_fd(), key, host.proof())
                .map_err(|_| AuditError::InvalidState)?;
            Ok((key.clone(), record))
        })
        .collect::<Result<PreparedDevices>>()?;
    // A passive audit must never acquire a choices/document lock while
    // holding up trust revocation. All acquisitions are nonblocking.
    let guards = prepared
        .into_iter()
        .map(|row| row.lock(&host).map_err(host_error))
        .collect::<Result<Vec<_>>>()?;
    try_shared(publisher_pin.directory.as_ref().map(|(file, _)| file))?;
    let before = publisher_pin.sample(&host)?;
    let (rows, guards) = profile_rows(
        host.profile_fd(),
        scopes,
        serial_keys,
        &binding,
        Some((&host, &devices)),
        guards,
    )?;
    if before != publisher_pin.sample(&host)? {
        return Err(AuditError::Changed);
    }
    let AuditGuards::Native(guards) = guards else {
        return Err(AuditError::Changed);
    };
    for guard in &guards {
        guard.current(&host).map_err(|_| AuditError::Changed)?;
    }
    publisher_pin.current(&host)?;
    Ok(PersistentAuditSnapshot {
        trust: super::pin_status(before.as_deref(), publisher),
        rows,
    })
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
    let contract = manifest.profile_contract();
    if contract.requires_native_local() {
        return native_snapshot(digest, manifest, publisher, &scopes, &serial_keys);
    }
    if contract.uses_scoped_documents() {
        return Err(AuditError::Unavailable);
    }
    let binding = DocumentBinding::legacy(digest);
    let root_path = Policy::state_home()
        .map_err(|_| AuditError::Unavailable)?
        .join("bundle");
    let root = directory(Some(&root_path))?;
    let publishers_path = child(root.as_ref(), "publishers");
    let publishers = directory(publishers_path.as_deref())?;
    try_shared(publishers.as_ref())?;
    let pin_path = child(publishers.as_ref(), &manifest.id);
    let before = publisher_pin(pin_path.as_deref())?;
    let digest = digest_key(digest);
    let profile_path = child(root.as_ref(), &digest);
    let profile = directory(profile_path.as_deref())?;
    let (rows, _choices_guard) = profile_rows(
        profile.as_ref(),
        &scopes,
        &serial_keys,
        &binding,
        None,
        Vec::new(),
    )?;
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
    if let AuditGuards::Legacy(held) = &_choices_guard {
        let _ = held;
    } else {
        return Err(AuditError::Changed);
    }
    Ok(PersistentAuditSnapshot {
        trust: super::pin_status(before.as_ref().map(|(_, b)| b.as_slice()), publisher),
        rows,
    })
}

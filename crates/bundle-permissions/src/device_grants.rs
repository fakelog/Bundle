//! Named-device decisions deliberately share the historical marker pathname.
//! Earlier runtimes cannot interpret a nonempty marker as a grant, and their
//! revoke operation still removes this exact directory entry.
use super::{Policy, RequiredDecision, checked_marker, serial_state};
use bundle_core::{Manifest, Result, serial_node};
use std::{
    collections::BTreeSet,
    fs,
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const HEADER: &str = "BUNDLE-DEVICE-PATHS-v1\n";
const LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceGrantMode {
    None,
    AllMatching,
    SelectedPaths(BTreeSet<String>),
}

impl DeviceGrantMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AllMatching => "all_matching",
            Self::SelectedPaths(_) => "selected_paths",
        }
    }

    pub fn granted(&self) -> bool {
        !matches!(self, Self::None)
    }
}

pub(super) fn named(key: &str) -> bool {
    key.starts_with("device=") && key != "device=dri"
}

pub(super) fn serial_keys(manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .devices()
        .filter(|(_, selector, _)| selector.is_serial())
        .map(|(name, _, _)| format!("device={name}"))
        .collect()
}

pub(super) fn valid_serial_paths(paths: &BTreeSet<String>) -> bool {
    (1..=16).contains(&paths.len()) && paths.iter().all(|path| serial_node(path).is_some())
}

/// Canonical exact path syntax used by storage and host selection. This is not
/// a device whitelist; the sandbox must additionally revalidate the selector.
pub fn valid_device_path(path: &str) -> bool {
    path.strip_prefix("/dev/").is_some_and(|rest| {
        rest.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
    })
}

fn encode(paths: &BTreeSet<String>) -> Result<Vec<u8>> {
    if !(1..=256).contains(&paths.len()) || !paths.iter().all(|path| valid_device_path(path)) {
        return Err("invalid selected device paths".into());
    }
    let mut body = HEADER.as_bytes().to_vec();
    for path in paths {
        if body.len().saturating_add(path.len()).saturating_add(1) > LIMIT {
            return Err("selected device paths exceed storage limit".into());
        }
        body.extend_from_slice(path.as_bytes());
        body.push(b'\n');
    }
    Ok(body)
}

pub(super) fn decode(bytes: &[u8]) -> Result<DeviceGrantMode> {
    if bytes.is_empty() {
        return Ok(DeviceGrantMode::AllMatching);
    }
    let body = std::str::from_utf8(bytes)?
        .strip_prefix(HEADER)
        .and_then(|body| body.strip_suffix('\n'))
        .ok_or("invalid selected device grant record")?;
    let paths = body.split('\n').map(str::to_owned).collect::<BTreeSet<_>>();
    if encode(&paths)?.as_slice() != bytes {
        return Err("noncanonical selected device grant record".into());
    }
    Ok(DeviceGrantMode::SelectedPaths(paths))
}

fn private_regular(meta: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    meta.is_file()
        && meta.uid() == unsafe { libc::geteuid() }
        && meta.mode() & 0o7777 == 0o600
        && meta.nlink() == 1
}

// Pin a pathname without opening a device or FIFO, then obtain a readable
// descriptor only for the checked regular file. O_PATH|O_NOFOLLOW opens a
// symlink itself, which fails the regular-file check.
fn open_record(path: &Path) -> Result<Option<fs::File>> {
    let pinned = match fs::File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let initial = pinned.metadata()?;
    if !private_regular(&initial) || initial.len() > LIMIT as u64 {
        return Err("invalid named device grant record".into());
    }
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    let meta = file.metadata()?;
    if !private_regular(&meta)
        || meta.len() > LIMIT as u64
        || meta.dev() != initial.dev()
        || meta.ino() != initial.ino()
    {
        return Err("invalid or changed named device grant record".into());
    }
    Ok(Some(file))
}

// Shared by management operations that persist or confirm a denial. Unlike
// a legacy grant, this marker is relied upon to suppress future defaults.
pub(super) fn decision_marker(base: &Path, key: &str) -> Result<Option<fs::File>> {
    let marker = open_record(&base.join(format!("decided-{key}")))?;
    if let Some(file) = &marker
        && file.metadata()?.len() != 0
    {
        return Err("invalid permission decision marker".into());
    }
    Ok(marker)
}

fn read_mode(base: &Path, key: &str) -> Result<DeviceGrantMode> {
    let Some(file) = open_record(&base.join(key))? else {
        return Ok(DeviceGrantMode::None);
    };
    let meta = file.metadata()?;
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT || bytes.len() as u64 != meta.len() {
        return Err("invalid or changed named device grant record".into());
    }
    decode(&bytes)
}

#[derive(Clone, Debug)]
pub(super) struct Observation {
    pub mode: DeviceGrantMode,
    pub decided: bool,
    pub retry: bool,
}

impl Observation {
    pub fn decision(&self) -> RequiredDecision {
        if self.mode.granted() {
            RequiredDecision::Granted
        } else if self.decided && !self.retry {
            RequiredDecision::Denied
        } else {
            RequiredDecision::Pending
        }
    }
}

/// Caller holds choices while interpreting a launch or changing a grant.
pub(super) fn observe(base: Option<&Path>, key: &str) -> Result<Observation> {
    let Some(base) = base else {
        return Ok(Observation {
            mode: DeviceGrantMode::None,
            decided: false,
            retry: false,
        });
    };
    let mode = read_mode(base, key)?;
    let retry = checked_marker(base, &format!("retry-{key}"))?;
    let decided = checked_marker(base, &format!("decided-{key}"))?;
    if retry && !decided {
        return Err("invalid permission profile: retry without prior decision".into());
    }
    if matches!(mode, DeviceGrantMode::SelectedPaths(_))
        && (retry
            || !decided
            || !private_regular(&base.join(format!("decided-{key}")).symlink_metadata()?))
    {
        return Err("invalid selected device decision state".into());
    }
    Ok(Observation {
        mode,
        decided,
        retry,
    })
}

/// A typed manifest can never make a legacy broad marker or an invalid
/// selected record effective. Keep malformed state distinct from absence.
pub(super) fn observe_serial(base: Option<&Path>, key: &str) -> Result<Observation> {
    let observed = observe(base, key)?;
    let valid = match &observed.mode {
        DeviceGrantMode::None => true,
        DeviceGrantMode::SelectedPaths(paths) => valid_serial_paths(paths),
        DeviceGrantMode::AllMatching => false,
    };
    if !valid || observed.retry {
        return Err("invalid typed serial state; select exact paths or revoke".into());
    }
    Ok(observed)
}

/// Exact typed withdrawal from a verified manifest and digest, independent
/// of publisher trust. Provision only through the strict native authority;
/// the older canonical-profile route is existing-state reduction only.
pub fn revoke_serial_paths(digest: &[u8; 32], manifest: &Manifest, key: &str) -> Result<()> {
    manifest.validate()?;
    if !serial_keys(manifest).contains(key) {
        return Err("expected a declared typed serial scope".into());
    }
    if manifest.profile_contract().requires_native_local() {
        return serial_state::native_profile::revoke(digest, manifest, key);
    }
    let (policy, legacy) = serial_state::open_reduction_policy(digest, manifest)?;
    policy.revoke_serial_device(key, legacy)
}

/// Native host observation on the actual profile held by PermissionView
/// or audit, never a raw environment-selected path.
pub(super) fn observe_at(
    dir: Option<&fs::File>,
    key: &str,
    proof: &crate::document_root::DocumentRootProof,
) -> Result<Observation> {
    let record = prepare_observation(dir, key, proof)?;
    observe_prepared(dir, key, record.as_ref())
}
pub(super) fn prepare_observation(
    dir: Option<&fs::File>,
    key: &str,
    proof: &crate::document_root::DocumentRootProof,
) -> Result<Option<super::native_choice::PreparedRecord>> {
    dir.map(|dir| {
        super::native_choice::prepare_record_with(dir, key, LIMIT, |file, mark, flags, _| {
            proof.reopen_choice(file, mark, flags)
        })
    })
    .transpose()
}
pub(super) fn observe_prepared(
    dir: Option<&fs::File>,
    key: &str,
    record: Option<&super::native_choice::PreparedRecord>,
) -> Result<Observation> {
    let Some(dir) = dir else {
        if record.is_some() {
            return Err("native device profile changed".into());
        }
        return Ok(Observation {
            mode: DeviceGrantMode::None,
            decided: false,
            retry: false,
        });
    };
    let mode = record
        .ok_or("native device record not prepared")?
        .sample(dir, key)?
        .map(|(_, bytes)| decode(&bytes))
        .transpose()?
        .unwrap_or(DeviceGrantMode::None);
    let retry = super::native_choice::marker_at(dir, &format!("retry-{key}"))?;
    let decided = super::native_choice::marker_at(dir, &format!("decided-{key}"))?;
    native_observation(mode, decided, retry)
}
pub(super) fn validate_serial_observation(seen: Observation) -> Result<Observation> {
    let valid = match &seen.mode {
        DeviceGrantMode::None => true,
        DeviceGrantMode::SelectedPaths(paths) => valid_serial_paths(paths),
        DeviceGrantMode::AllMatching => false,
    };
    if !valid || seen.retry {
        return Err("invalid typed serial state; select exact paths or revoke".into());
    }
    Ok(seen)
}
fn native_observation(mode: DeviceGrantMode, decided: bool, retry: bool) -> Result<Observation> {
    if retry && !decided || matches!(mode, DeviceGrantMode::SelectedPaths(_)) && (retry || !decided)
    {
        return Err("invalid native named device decision".into());
    }
    Ok(Observation {
        mode,
        decided,
        retry,
    })
}

impl Policy {
    pub(super) fn observe_device_choice(&self, key: &str) -> Result<Observation> {
        if !self.profile_contract.requires_native_local() {
            return if self.serial_devices.contains(key) {
                observe_serial(Some(&self.base), key)
            } else {
                observe(Some(&self.base), key)
            };
        }
        self.validate_document_root()?;
        let mode = super::native_choice::read_record(self, key, LIMIT)?
            .map(|(_, bytes)| decode(&bytes))
            .transpose()?
            .unwrap_or(DeviceGrantMode::None);
        let retry = self.checked_local_marker(&format!("retry-{key}"))?;
        let decided = self.checked_local_marker(&format!("decided-{key}"))?;
        let result = native_observation(mode, decided, retry)?;
        if self.serial_devices.contains(key)
            && (result.retry
                || match &result.mode {
                    DeviceGrantMode::None => false,
                    DeviceGrantMode::AllMatching => true,
                    DeviceGrantMode::SelectedPaths(paths) => !valid_serial_paths(paths),
                })
        {
            return Err("invalid typed serial choice".into());
        }
        self.validate_document_root()?;
        Ok(result)
    }

    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        if !self.devices.iter().any(|d| d == key) {
            return Err("device not requested".into());
        }
        let observed = self.observe_device_choice(key)?;
        Ok(observed.mode)
    }

    /// Explicit narrow grant only. Caller holds the verified publisher lock
    /// and supplies selector validation to repeat under the choices lock.
    pub fn grant_device_paths(
        &self,
        key: &str,
        paths: &BTreeSet<String>,
        validate: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            return Err("profile-v2 requires exact verified publisher for device grants".into());
        }
        if !self.devices.iter().any(|d| d == key) {
            return Err("device not requested".into());
        }
        if self.serial_devices.contains(key) {
            return Err("typed serial requires signed exact path selection".into());
        }
        let bytes = encode(paths)?;
        let _choices = self.choices_lock()?;
        self.replace_device_grant(key, &bytes, validate)
    }

    #[doc(hidden)]
    pub fn grant_device_paths_verified(
        &self,
        key: &str,
        paths: &BTreeSet<String>,
        publisher: Option<&[u8; 32]>,
        validate: impl Fn() -> Result<()>,
    ) -> Result<()> {
        if !self.profile_contract.requires_native_local() {
            return Err("expected native profile-v2 grant".into());
        }
        if !self.devices.iter().any(|d| d == key) || self.serial_devices.contains(key) {
            return Err("expected declared ordinary named device".into());
        }
        let bytes = encode(paths)?;
        self.replace_native_device(key, &bytes, publisher, validate)
    }

    pub(super) fn change_native_device_verified(
        &self,
        key: &str,
        publisher: Option<&[u8; 32]>,
    ) -> Result<()> {
        if !self.devices.iter().any(|d| d == key) || self.serial_devices.contains(key) {
            return Err("expected declared ordinary named device".into());
        }
        self.replace_native_device(key, &[], publisher, || Ok(()))
    }

    fn replace_native_device(
        &self,
        key: &str,
        bytes: &[u8],
        publisher: Option<&[u8; 32]>,
        validate: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let choices = self.choices_lock()?;
        self.validate_lock("permission-choices.lock", &choices)?;
        let stamp = self.with_captured_publisher(publisher, Ok)?;
        let guard = || -> Result<fs::File> {
            let held = stamp.guard(self, publisher, true)?;
            self.validate_lock("permission-choices.lock", &choices)?;
            Ok(held)
        };
        self.observe_device_choice(key)?;
        let previous = super::native_choice::read_record(self, key, LIMIT)?;
        let decided = format!("decided-{key}");
        let retry = format!("retry-{key}");
        // Publish only after the durable decision tombstone and removal of the
        // retry marker. If the signer changes mid-transaction, the old grant is
        // never widened under its stale witness. This is not an all-or-nothing
        // operation: never try to undo/replay an ambiguous metadata change.
        let result = (|| -> Result<()> {
            // Do not leave a new denial/tombstone from stale hardware approval.
            // Repeat again after staging, immediately before final grant cutover.
            validate()?;
            let tombstone = super::native_choice::durable_marker(self, &decided, true, &guard)?
                .ok_or("missing native device tombstone")?;
            super::native_choice::durable_marker(self, &retry, false, &guard)?;
            let commit_guard = || -> Result<fs::File> {
                let held = guard()?;
                tombstone.current(self, &decided)?;
                if super::native_choice::marker(self, &retry)? {
                    return Err("native device decision changed".into());
                }
                Ok(held)
            };
            super::native_choice::replace_record(
                self,
                key,
                previous.map(|(mark, _)| mark),
                bytes,
                validate,
                commit_guard,
            )?;
            Ok(())
        })();
        result.map_err(|e| format!(
            "device grant not confirmed ({e}); decision metadata may have changed; inspect current permissions before another operation"
        ).into())
    }
    /// Explicit typed serial replacement (the existing direct CLI contract).
    pub fn grant_serial_paths(
        &self,
        key: &str,
        paths: &BTreeSet<String>,
        publisher: &[u8; 32],
        recheck: impl FnOnce() -> Result<()>,
        recheck_metadata: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.grant_serial_paths_conditional(key, paths, publisher, None, recheck, recheck_metadata)
    }

    /// Conditional typed Serial replacement. The token is only a local
    /// compare-and-swap precondition, never consent or publisher authority.
    /// CLI callers must compare the read-only snapshot before provisioning an
    /// empty profile, then this transaction checks it again under the actual
    /// choices and exact publisher guards before touching the decision.
    pub fn grant_serial_paths_conditional(
        &self,
        key: &str,
        paths: &BTreeSet<String>,
        publisher: &[u8; 32],
        expected_state: Option<&str>,
        recheck: impl FnOnce() -> Result<()>,
        recheck_metadata: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            return Err(
                "native typed serial requires the retained verified preflight transaction".into(),
            );
        }
        // SAFETY: credential queries take no arguments.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0
            || uid != euid
            || self.system.is_some()
            || !self.serial_devices.contains(key)
            || self.required.iter().any(|name| name == key)
            || !valid_serial_paths(paths)
        {
            return Err(
                "expected a non-root, optional typed serial selection of 1..16 exact nodes".into(),
            );
        }
        if expected_state.is_some_and(|token| {
            token.len() != 64
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err("invalid typed serial state token".into());
        }
        let bytes = encode(paths)?;
        // Use the one held ordinary profile; do not open and close another
        // digest-directory descriptor to take a choice lock or sync it.
        let dir = self
            .profile
            .as_deref()
            .ok_or("missing held serial profile")?;
        let choices = serial_state::lock_choices(self)?;
        recheck()?;
        // Choices -> try-only publisher, matching existing launch ordering.
        let publisher_guard = serial_state::lock_trusted_publisher(self, key, publisher, &choices)?;
        let compare = || -> Result<()> {
            if let Some(token) = expected_state {
                serial_state::compare_locked(
                    self,
                    key,
                    publisher,
                    token,
                    &publisher_guard,
                    &choices,
                )
                .map_err(
                    |_| "typed serial state changed or unavailable; reload current inventory",
                )?;
            } else {
                // Direct explicit CLI replacement may repair a legacy broad
                // record, never from a conditional/GUI stale observation.
                serial_state::validate_locked_publisher(
                    self,
                    key,
                    publisher,
                    &publisher_guard,
                    &choices,
                )?;
            }
            Ok(())
        };
        compare()?;
        // The comparison authenticated this held directory and its procfd
        // link. All actual replacements now target that same directory,
        // not a fresh lookup of the user-configured profile pathname.
        let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let result = (|| -> Result<()> {
            // Same native anchored marker proof even for the direct repair
            // of a legacy broad record. Conditional comparison above never
            // accepts that broad state. Do not parse data through legacy
            // path readers here, including mounted/replaced marker leaves.
            serial_state::validate_repair_state(dir, key, expected_state.is_none())?;
            let retry = format!("retry-{key}");
            let mut tmp = tempfile::NamedTempFile::new_in(&base)?;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
            tmp.write_all(&bytes)?;
            tmp.as_file().sync_all()?;
            recheck_metadata()?;
            compare()?;
            serial_state::validate_repair_state(dir, key, expected_state.is_none())?;
            // Make a newly provisioned profile durable before publishing
            // the independent revision. A failed revision cannot grant.
            self.profile_parent
                .as_ref()
                .ok_or("missing held serial profile parent")?
                .sync_all()?;
            serial_state::bump_revision(dir, key)?;
            // Revision publication is a separate durable operation. Check
            // that this is still the same linked authority before granting.
            serial_state::validate_locked_publisher(
                self,
                key,
                publisher,
                &publisher_guard,
                &choices,
            )?;
            serial_state::persist_serial_tombstone(dir, key)?;
            match fs::remove_file(base.join(retry)) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            dir.sync_all()?;
            tmp.persist(base.join(key))?;
            dir.sync_all()?;
            serial_state::validate_locked_publisher(
                self,
                key,
                publisher,
                &publisher_guard,
                &choices,
            )?;
            serial_state::confirm_selected(dir, key, paths)?;
            Ok(())
        })();
        result.map_err(|error| {
            format!("typed serial grant not confirmed ({error}); reload current inventory").into()
        })
    }

    /// Explicit all-matching grant or revocation. Prompt/default writes use
    /// the existing pending-only marker transition instead of replacement.
    pub(super) fn change_device(&self, key: &str, grant: bool) -> Result<()> {
        let serial = self.serial_devices.contains(key);
        if self.profile_contract.requires_native_local() && !serial {
            if grant {
                return Err(
                    "profile-v2 requires exact verified publisher for device grants".into(),
                );
            }
            let choices = self.choices_lock()?;
            self.validate_lock("permission-choices.lock", &choices)?;
            // Trust is never a prerequisite for reducing existing access.
            // Each independent leaf is attempted even when auxiliary metadata is malformed.
            super::native_choice::deny(self, key, || {
                self.validate_lock("permission-choices.lock", &choices)
            })?;
            let observed = self.observe_device_choice(key)?;
            if observed.mode.granted() || !observed.decided || observed.retry {
                return Err("native device withdrawal not confirmed".into());
            }
            return Ok(());
        }
        if grant && serial {
            return Err(
                "typed serial does not permit all-matching grants; select 1..16 exact paths".into(),
            );
        }
        if serial {
            return self.revoke_serial_device(key, false);
        }
        let _choices = self.choices_lock()?;
        if grant {
            self.replace_device_grant(key, &[], || Ok(()))
        } else {
            let result = self.explicit_device_dir().and_then(|dir| {
                let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
                super::withdraw_local::withdraw_in_dir(
                    &dir,
                    &base,
                    key,
                    self.required.iter().any(|declared| declared == key),
                    &mut false,
                )
            });
            result.map_err(|error| {
                format!("device revocation not confirmed ({error}); inspect current permissions")
                    .into()
            })
        }
    }

    /// Host-only exact reduction. A separately preflighted legacy canonical
    /// profile may use only its already existing authentic choices lock;
    /// such a route is never authority for grant or conditional mutation.
    fn revoke_serial_device(&self, key: &str, legacy: bool) -> Result<()> {
        if self.profile_contract.requires_native_local() {
            return serial_state::native_profile::revoke_policy(self, key);
        }
        if self.system.is_some() || !self.serial_devices.contains(key) {
            return Err("expected an ordinary typed serial scope".into());
        }
        let choices = if legacy {
            serial_state::lock_reduction_choices(self)?
        } else {
            serial_state::lock_choices(self)?
        };
        let dir = self
            .profile
            .as_deref()
            .ok_or("missing held serial profile")?;
        if legacy {
            serial_state::authenticate_reduction_fd(dir)?;
        } else {
            serial_state::authenticate_profile_fd(dir)?;
        }
        let parent = self
            .profile_parent
            .as_deref()
            .ok_or("missing held serial profile parent")?
            .sync_all();
        let revision = if legacy {
            // This older canonical profile route is only for reducing rights.
            // Never issue a token or claim auxiliary CAS invalidation here.
            Err("serial picker revision unavailable in legacy profile route".into())
        } else {
            serial_state::bump_revision(dir, key)
        };
        // This is an exact fd-relative removal. Even malformed legacy broad
        // data or uncertain revision/tombstone must not be read as authority
        // or keep an otherwise safely removable effective grant alive.
        let withdrawal = serial_state::withdraw_serial(dir, key);
        let linked = serial_state::validate_reduction_locked(self, &choices, legacy);
        withdrawal.map_err(|_| "serial withdrawal not confirmed; inspect current permissions")?;
        if parent.is_err() || revision.is_err() || linked.is_err() {
            return Err("serial access withdrawal attempted; picker revision, durability or current state not confirmed; inspect current permissions".into());
        }
        Ok(())
    }

    // Only explicit host management enters here. Prompt/default/launch must
    // never call this method: closing the directory descriptor in a runtime
    // would drop that process's POSIX snapshot lease on the inode.
    fn explicit_device_dir(&self) -> Result<fs::File> {
        let dir = fs::File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.base)?;
        super::check_private(&self.base, dir.metadata()?)?;
        Ok(dir)
    }

    fn persist_device_tombstone(&self, key: &str, dir: &fs::File) -> Result<()> {
        let decided = format!("decided-{key}");
        self.write_marker(&decided, true)?;
        let marker =
            open_record(&self.base.join(decided))?.ok_or("missing named device decision marker")?;
        if marker.metadata()?.len() != 0 {
            return Err("invalid named device decision marker".into());
        }
        marker.sync_all()?;
        dir.sync_all()?;
        Ok(())
    }

    fn replace_device_grant(
        &self,
        key: &str,
        bytes: &[u8],
        validate: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let result: Result<()> = (|| {
            observe(Some(&self.base), key)?;
            let dir = self.explicit_device_dir()?;
            let retry = format!("retry-{key}");
            // Fully prepare the replacement before touching the prior choice.
            let mut temp = tempfile::NamedTempFile::new_in(&self.base)?;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
            temp.write_all(bytes)?;
            temp.as_file().sync_all()?;
            // Recheck host eligibility after both locks were acquired and
            // the replacement was prepared. A failed recheck leaves the
            // existing decision untouched. Device hotplug is not locked.
            validate()?;
            // Write the legacy tombstone first: neither an absent grant nor
            // a nonempty grant may be revived by an earlier embedded default.
            self.persist_device_tombstone(key, &dir)?;
            self.write_marker(&retry, false)?;
            dir.sync_all()?;
            // Atomic one-path transition: a failed rename cannot claim to
            // have narrowed an existing broad grant. No separate grant file.
            temp.persist(self.base.join(key))?;
            dir.sync_all()?;
            let expected = decode(bytes)?;
            if observe(Some(&self.base), key)?.mode != expected {
                return Err("device grant changed before confirmation".into());
            }
            Ok(())
        })();
        result.map_err(|error| {
            format!("device grant not confirmed ({error}); inspect current permissions").into()
        })
    }
}

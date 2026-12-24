//! Named-device decisions deliberately share the historical marker pathname.
//! Earlier runtimes cannot interpret a nonempty marker as a grant, and their
//! revoke operation still removes this exact directory entry.
use super::{Policy, RequiredDecision, checked_marker};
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
    manifest.devices().filter(|(_, selector, _)| selector.is_serial())
        .map(|(name, _, _)| format!("device={name}")).collect()
}

fn valid_serial_paths(paths: &BTreeSet<String>) -> bool {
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

fn decode(bytes: &[u8]) -> Result<DeviceGrantMode> {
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

impl Policy {
    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        if !self.devices.iter().any(|d| d == key) {
            return Err("device not requested".into());
        }
        let observed = if self.serial_devices.contains(key) {
            observe_serial(Some(&self.base), key)?
        } else {
            observe(Some(&self.base), key)?
        };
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

    /// Explicit typed serial replacement. The caller has verified the exact
    /// package and prepared pinned host metadata. Recheck all sysfs data
    /// outside the publisher guard; only a short pin check and the durable
    /// marker transaction run under the existing nonblocking trust guard.
    pub fn grant_serial_paths(
        &self,
        key: &str,
        paths: &BTreeSet<String>,
        publisher: &[u8; 32],
        recheck: impl FnOnce() -> Result<()>,
        recheck_metadata: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // SAFETY: credential queries take no arguments.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || !self.serial_devices.contains(key)
            || self.required.iter().any(|name| name == key)
            || !valid_serial_paths(paths)
        {
            return Err("expected a non-root, optional typed serial selection of 1..16 exact nodes".into());
        }
        let bytes = encode(paths)?;
        let choices = self.choices_lock()?;
        recheck()?;
        self.with_launch_publisher(Some(publisher), true, || {
            self.validate_lock("permission-choices.lock", &choices)?;
            // Generic observe in the exact replacement transaction accepts
            // a legacy zero-byte broad record ONLY for this explicit repair;
            // the typed reader never authorizes that record for a launch.
            self.replace_device_grant(key, &bytes, recheck_metadata)?;
            if observe_serial(Some(&self.base), key)?.mode != DeviceGrantMode::SelectedPaths(paths.clone()) {
                return Err("typed serial replacement not confirmed".into());
            }
            Ok(())
        })
    }

    /// Explicit all-matching grant or revocation. Prompt/default writes use
    /// the existing pending-only marker transition instead of replacement.
    pub(super) fn change_device(&self, key: &str, grant: bool) -> Result<()> {
        if grant && self.serial_devices.contains(key) {
            return Err("typed serial does not permit all-matching grants; select 1..16 exact paths".into());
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

//! Each single-threaded launcher advertises its own live snapshot fd via a
//! POSIX read lock at byte fd of the private per-digest directory. Linux flock
//! is independent of these record locks and serializes lookup and publication.
//! Neither mechanism leaves stale records after SIGKILL.
use super::{snapshot, verify};
use bundle_core::{Permission, Result};
use bundle_format::Package;
use bundle_permissions::{OrdinaryProfile, Policy, SystemProfile};
use std::{
    fs::{File, OpenOptions},
    io::{self, Seek},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    sync::Arc,
};

pub(super) struct Shared {
    // Closing this fd releases our record before the image fd can be reused.
    pub profile: Arc<File>,
    pub ordinary: Option<OrdinaryProfile>,
    pub profile_v2_policy: Option<Policy>,
    pub system: Option<Arc<SystemProfile>>,
    pub preapproved: Vec<Permission>,
    pub image: File,
    pub package: Package,
}

fn record(
    profile: &File,
    command: i32,
    kind: i32,
    start: i64,
    len: i64,
) -> io::Result<libc::flock> {
    let mut lock = libc::flock {
        l_type: kind as _,
        l_whence: libc::SEEK_SET as _,
        l_start: start,
        l_len: len,
        l_pid: 0,
    };
    // SAFETY: both F_GETLK and F_SETLK take a pointer to a live flock.
    if unsafe { libc::fcntl(profile.as_raw_fd(), command, &mut lock) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}

/// While holding the directory flock, find *any* live launcher's snapshot lease.
pub(super) fn has_live_reader(profile: &File) -> io::Result<bool> {
    Ok(i32::from(record(profile, libc::F_GETLK, libc::F_WRLCK, 0, 0)?.l_type) != libc::F_UNLCK)
}

fn existing(profile: &File, len: u64) -> Result<Option<File>> {
    let lock = record(profile, libc::F_GETLK, libc::F_WRLCK, 0, 0)?;
    if i32::from(lock.l_type) != libc::F_RDLCK || lock.l_pid <= 0 || lock.l_len != 1 {
        return Ok(None);
    }
    // Pin the inode before opening for I/O. An exiting peer or PID reuse must
    // never cause us to open a device, block on a FIFO, or trust stale data.
    let Ok(pin) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(format!("/proc/{}/fd/{}", lock.l_pid, lock.l_start))
    else {
        return Ok(None);
    };
    validated_snapshot(&pin, Some(len))
}

/// Reopen only a pinned, anonymous snapshot with the same immutable-image
/// checks used for shared launches. The caller still verifies its digest.
pub(super) fn validated_snapshot(pin: &File, expected_len: Option<u64>) -> Result<Option<File>> {
    let meta = pin.metadata()?;
    let len = meta.len();
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.nlink() != 0
        || meta.uid() != uid
        || len < 64
        || expected_len.is_some_and(|expected| expected != len)
    {
        return Ok(None);
    }
    let image = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    if len <= snapshot::MEMFD_THRESHOLD {
        // SAFETY: F_GET_SEALS only queries a live descriptor.
        let seals = unsafe { libc::fcntl(image.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 || seals & snapshot::SEALS != snapshot::SEALS {
            return Ok(None);
        }
    } else if meta.mode() & 0o777 != 0o400 {
        return Ok(None);
    }
    Ok(Some(image))
}

pub(super) fn acquire(
    source: &mut File,
    check: impl Fn(&File, &Package) -> Result<Vec<Permission>>,
    use_preapproval: bool,
) -> Result<Shared> {
    let meta = source.metadata()?;
    if !meta.is_file() {
        return Err("expected regular bundle".into());
    }
    // Never select a running image by an unverified footer or pathname.
    let (digest, signer, preapproved, system, mut ordinary) = {
        let observed = verify(source)?;
        let preapproved = check(source, &observed)?;
        let system = if use_preapproval && !preapproved.is_empty() {
            let publisher = observed
                .publisher
                .as_ref()
                .ok_or("system application must be signed")?;
            // Validate canonical account and existing publisher pin before
            // creating only this actual launch's digest directory.
            Some(Arc::new(SystemProfile::acquire(
                &observed.manifest.id,
                &observed.digest,
                publisher,
            )?))
        } else {
            None
        };
        let ordinary = if system.is_none() {
            Some(Policy::acquire_ordinary(
                &observed.digest,
                &observed.manifest,
            )?)
        } else {
            None
        };
        (
            observed.digest,
            observed.publisher,
            preapproved,
            system,
            ordinary,
        )
    };
    // Arc clones share the *same* descriptor; no dup/open/close of this
    // directory after publishing its POSIX snapshot lease.
    let profile = match (&system, &ordinary) {
        (Some(proof), None) => Arc::clone(proof.profile()),
        (None, Some(acquired)) => Arc::clone(acquired.profile()),
        _ => return Err("missing or inconsistent profile acquisition".into()),
    };
    profile.lock()?;
    let mut image = match existing(&profile, meta.len())? {
        Some(image) => image,
        None => snapshot::snapshot(source)?,
    };
    // Parse permissions and entry only from the pinned, verified image.
    let package = verify(&mut image)?;
    if package.digest != digest || package.publisher != signer {
        return Err("bundle or publisher changed during snapshot".into());
    }
    if check(source, &package)? != preapproved {
        return Err("system application preapproval changed during snapshot".into());
    }
    if let Some(proof) = &system {
        proof.revalidate()?;
    }
    // Source and immutable image agree. Profile-v2 publisher trust is
    // selected from the actual acquired native profile, before the POSIX
    // lease; preserve the same witness rather than re-open HOME/XDG after
    // the lease or silently accept a replaced publisher directory.
    let profile_v2_policy = if package.manifest.document_recipient_profile_v2() {
        let mut policy = if let Some(proof) = &system {
            Policy::open_system(
                &package.digest,
                &package.manifest,
                package
                    .publisher
                    .as_ref()
                    .ok_or("system application must be signed")?,
                Arc::clone(proof),
            )?
        } else {
            Policy::open_acquired(
                &package.digest,
                &package.manifest,
                ordinary
                    .take()
                    .ok_or("missing ordinary profile acquisition")?,
            )?
        };
        policy.prepare_runtime_trust(package.publisher.as_ref())?;
        Some(policy)
    } else {
        None
    };
    image.rewind()?;
    record(
        &profile,
        libc::F_SETLK,
        libc::F_RDLCK,
        i64::from(image.as_raw_fd()),
        1,
    )?;
    profile.unlock()?;
    Ok(Shared {
        profile,
        ordinary,
        profile_v2_policy,
        system,
        preapproved,
        image,
        package,
    })
}

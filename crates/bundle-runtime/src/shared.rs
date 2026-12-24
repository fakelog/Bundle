//! Each single-threaded launcher advertises its own live snapshot fd via a
//! POSIX read lock at byte fd of the private per-digest directory. Linux flock
//! is independent of these record locks and serializes lookup and publication.
//! Neither mechanism leaves stale records after SIGKILL.
use super::{snapshot, verify};
use bundle_core::{Permission, Result};
use bundle_format::Package;
use bundle_permissions::{Policy, SystemProfile};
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
    pub profile_parent: Option<Arc<File>>,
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
    let (digest, signer, preapproved, system) = {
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
        (observed.digest, observed.publisher, preapproved, system)
    };
    // Arc clones share the *same* descriptor; no dup/open/close of this
    // directory after publishing its POSIX snapshot lease.
    let (profile, profile_parent) = match &system {
        Some(proof) => (Arc::clone(proof.profile()), None),
        None => {
            let (profile, root) = Policy::ordinary_profile_files(&digest)?;
            (profile, Some(root))
        }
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
        profile_parent,
        system,
        preapproved,
        image,
        package,
    })
}

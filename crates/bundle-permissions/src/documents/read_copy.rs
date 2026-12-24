//! One explicitly accepted file copied to a sealed anonymous snapshot.
//! Separate the host picker, metadata-only source preparation, and actual
//! read so the permission caller can revalidate consent/trust in between.
use super::{bus, filesystem, writable::selected::copy_source};
use bundle_core::Result;
use crate::system_profile::User;
use std::{path::PathBuf, time::{Duration, Instant}};

pub(crate) use copy_source::CopySnapshot;

const PICK: Duration = Duration::from_secs(300);
const PREPARE: Duration = Duration::from_secs(60);
const COPY: Duration = Duration::from_secs(60);

/// Accepted host chooser path, not source access. Keep all fields private.
pub(crate) struct PickedCopy {
    path: PathBuf,
    user: User,
    profile: (u64, u64),
}

/// O_PATH metadata pins only. The source can be read solely by consuming
/// this receipt in the separate seal phase.
pub(crate) struct PreparedCopy {
    source: copy_source::CopySource,
}

pub(crate) fn select(label: &str, profile_inode: (u64, u64)) -> Result<PickedCopy> {
    let (path, user) = bus::run(PICK, copy_source::pick_once(label, profile_inode))
        .map_err(|_| "file copy selection cancelled, unavailable or unsafe; no source opened")?;
    Ok(PickedCopy { path, user, profile: profile_inode })
}

pub(crate) fn prepare(picked: PickedCopy, state_root: PathBuf) -> Result<PreparedCopy> {
    let source = bus::run(PREPARE, filesystem(move || {
        copy_source::CopySource::prepare(picked.path, state_root, picked.profile, picked.user)
    })).map_err(|_| "file copy source is unavailable, unsafe, changed or exceeds 64 MiB; no source read")?;
    Ok(PreparedCopy { source })
}

pub(crate) fn seal(prepared: PreparedCopy) -> Result<CopySnapshot> {
    let deadline = Instant::now() + COPY;
    // The worker uses bounded cooperative chunks. A kernel-blocked read may
    // remain in flight after the async deadline; the launch fails and the
    // launcher exits. Never promise a hard syscall cancellation deadline.
    bus::run(COPY, filesystem(move || prepared.source.seal(deadline)))
        .map_err(|_| "file copy could not be verified and sealed; launch refused".into())
}

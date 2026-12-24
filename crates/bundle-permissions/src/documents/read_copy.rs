//! One explicitly accepted file copied to a sealed anonymous snapshot.
//! Separate the host picker, metadata-only source preparation, and actual
//! read so the permission caller can revalidate consent/trust in between.
use super::{
    bus, filesystem,
    writable::selected::{
        copy_source::{
            self,
            media::{MediaCopySource, validate_media_path},
        },
        validate_path,
    },
};
use crate::system_profile::User;
use bundle_core::Result;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) use copy_source::CopySnapshot;

const PICK: Duration = Duration::from_secs(300);
const PREPARE: Duration = Duration::from_secs(60);
const COPY: Duration = Duration::from_secs(60);

/// Accepted host chooser path, not source access. Keep all fields private.
pub(crate) struct PickedCopy {
    path: PathBuf,
    user: User,
    profile: (u64, u64),
    ctx: bus::Context,
}

/// One accepted ordered chooser response. Paths remain private and no
/// source metadata/content has been opened at this point.
pub(crate) struct PickedCopies {
    paths: Vec<PathBuf>,
    user: User,
    profile: (u64, u64),
    ctx: bus::Context,
}

/// Complete metadata-only batch proof; all original O_PATH source and
/// ancestor pins remain held. No member can be extracted or sealed alone.
pub(crate) struct PreparedCopies {
    sources: Vec<copy_source::CopySource>,
}

/// One exact proposed source pinned before any chooser. This is not an
/// accepted copy, and has no sealing/read API or public source getter. Only
/// confirm_proposed can turn it into the existing PreparedCopy capability.
pub(crate) struct ProposedCopy {
    source: copy_source::CopySource,
}

/// Lexical validation only: preserve the exact raw path, without resolving,
/// opening, reading, choosing or granting access to anything.
pub(crate) fn validate_exact_copy_path(path: &Path) -> Result<()> {
    validate_path(path)
        .map_err(|_| "expected a normalized absolute path to one visible file".into())
}

/// O_PATH metadata pins only. The source can be read solely by consuming
/// this receipt in the separate seal phase.
pub(crate) struct PreparedCopy {
    source: copy_source::CopySource,
}

pub(crate) fn select(
    label: &str,
    profile_inode: (u64, u64),
    ctx: bus::Context,
) -> Result<PickedCopy> {
    let (path, user) = bus::run(PICK, copy_source::pick_once(label, profile_inode, ctx))
        .map_err(|_| "file copy selection cancelled, unavailable or unsafe; no source opened")?;
    Ok(PickedCopy {
        path,
        user,
        profile: profile_inode,
        ctx,
    })
}

pub(crate) fn prepare(picked: PickedCopy, state_root: PathBuf) -> Result<PreparedCopy> {
    let source = bus::run(
        PREPARE,
        filesystem(move || {
            copy_source::CopySource::prepare(
                picked.path,
                state_root,
                picked.profile,
                picked.user,
                picked.ctx,
            )
        }),
    )
    .map_err(
        |_| "file copy source is unavailable, unsafe, changed or exceeds 64 MiB; no source read",
    )?;
    Ok(PreparedCopy { source })
}

/// Called only after the caller's verified build/trust/required checks.
/// Acquire metadata-only O_PATH pins for the original proposal, never file
/// content and never a PreparedCopy before the independent chooser consent.
pub(crate) fn prepare_proposed(
    path: &Path,
    state_root: PathBuf,
    profile_inode: (u64, u64),
    ctx: bus::Context,
) -> Result<ProposedCopy> {
    validate_exact_copy_path(path)?;
    let path = path.to_owned();
    let source = bus::run(PREPARE, filesystem(move || {
        let user = User::read()?;
        copy_source::CopySource::prepare(path, state_root, profile_inode, user,ctx)
    })).map_err(|_| "proposed copy source is unavailable, unsafe, changed or exceeds 64 MiB; no source read")?;
    Ok(ProposedCopy { source })
}

/// Preserve the exact originally held proof across a fresh chooser. The
/// picker parent/response are not authority to reopen a different file.
/// A second bounded metadata worker only rechecks the original proof.
pub(crate) fn confirm_proposed(
    label: &str,
    proposed: ProposedCopy,
    ctx: bus::Context,
) -> Result<PreparedCopy> {
    let accepted = bus::run(PICK, proposed.source.confirm(label, ctx))
        .map_err(|_| "file copy confirmation cancelled, unavailable or did not match the proposal; no source read")?;
    let source = bus::run(PREPARE, filesystem(move || accepted.recheck_proposed()))
        .map_err(|_| "proposed copy source changed after confirmation; no source read")?;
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

// Separate typed media receipts: no HOME source fallback or mixed batch
// route. The only returned launch authority is the same sealed CopySnapshot.
pub(crate) struct PickedMediaCopy {
    path: PathBuf,
    user: User,
    profile: (u64, u64),
    ctx: bus::Context,
}
pub(crate) struct ProposedMediaCopy {
    source: MediaCopySource,
}
pub(crate) struct PreparedMediaCopy {
    source: MediaCopySource,
}

/// Lexical preflight only. The actual protected account and native mounted
/// path are verified later by the metadata-only media source worker.
pub(crate) fn validate_exact_media_copy_path(path: &Path) -> Result<()> {
    validate_media_path(path).map_err(|_| {
        "expected one normalized visible file under /run/media/<local-account>/<volume>".into()
    })
}

pub(crate) fn select_media(
    label: &str,
    profile_inode: (u64, u64),
    ctx: bus::Context,
) -> Result<PickedMediaCopy> {
    let (path, user) = bus::run(
        PICK,
        copy_source::pick_media_once(label, profile_inode, ctx),
    )
    .map_err(|_| "media copy selection cancelled, unavailable or unsafe; no source opened")?;
    validate_exact_media_copy_path(&path)?;
    Ok(PickedMediaCopy {
        path,
        user,
        profile: profile_inode,
        ctx,
    })
}

pub(crate) fn prepare_media(
    picked: PickedMediaCopy,
    state_root: PathBuf,
) -> Result<PreparedMediaCopy> {
    let source = bus::run(
        PREPARE,
        filesystem(move || {
            MediaCopySource::prepare(
                picked.path,
                state_root,
                picked.profile,
                picked.user,
                picked.ctx,
            )
        }),
    )
    .map_err(
        |_| "media file source is unavailable, unsafe, changed or exceeds 64 MiB; no source read",
    )?;
    Ok(PreparedMediaCopy { source })
}

pub(crate) fn prepare_proposed_media(
    path: &Path,
    state_root: PathBuf,
    profile_inode: (u64, u64),
    ctx: bus::Context,
) -> Result<ProposedMediaCopy> {
    validate_exact_media_copy_path(path)?;
    let path = path.to_owned();
    let source = bus::run(PREPARE, filesystem(move || {
        let user = User::read()?;
        MediaCopySource::prepare(path, state_root, profile_inode, user,ctx)
    })).map_err(|_| "proposed media source is unavailable, unsafe, changed or exceeds 64 MiB; no source read")?;
    Ok(ProposedMediaCopy { source })
}

pub(crate) fn confirm_proposed_media(
    label: &str,
    proposed: ProposedMediaCopy,
    ctx: bus::Context,
) -> Result<PreparedMediaCopy> {
    // The exact proposed proof survives the chooser. The backend matches
    // the accepted raw path and user before any alternate source lookup.
    let accepted = bus::run(PICK, proposed.source.confirm(label, ctx))
        .map_err(|_| "media copy confirmation cancelled, unavailable or did not match the proposal; no source read")?;
    // A different blocking worker is possible. The media proof authenticates
    // the current worker and original pinned namespace/topology, not a TID
    // belonging to a prior worker.
    let source = bus::run(PREPARE, filesystem(move || accepted.recheck_proposed()))
        .map_err(|_| "proposed media source changed after confirmation; no source read")?;
    Ok(PreparedMediaCopy { source })
}

pub(crate) fn seal_media(prepared: PreparedMediaCopy) -> Result<CopySnapshot> {
    // Both bounded passes and all final source proofs use the same
    // cooperative deadline; no cancellation guarantee for blocked kernel I/O.
    let deadline = Instant::now() + COPY;
    bus::run(COPY, filesystem(move || prepared.source.seal(deadline)))
        .map_err(|_| "media file copy could not be verified and sealed; launch refused".into())
}

/// One independent host chooser with multiple selection, not a sequence of
/// per-file approvals or an existing Documents Portal recipient.
pub(crate) fn select_many(
    label: &str,
    profile_inode: (u64, u64),
    ctx: bus::Context,
) -> Result<PickedCopies> {
    let (paths, user) = bus::run(PICK, copy_source::pick_many(label, profile_inode, ctx))
        .map_err(|_| "file copy selection cancelled, unavailable or unsafe; no sources opened")?;
    Ok(PickedCopies {
        paths,
        user,
        profile: profile_inode,
        ctx,
    })
}

/// One bounded metadata-only worker for the entire ordered selection.
pub(crate) fn prepare_many(picked: PickedCopies, state_root: PathBuf) -> Result<PreparedCopies> {
    let deadline = Instant::now() + PREPARE;
    let sources = bus::run(PREPARE, filesystem(move || {
        copy_source::prepare_many(picked.paths, state_root, picked.profile, picked.user, deadline,picked.ctx)
    })).map_err(|_| "file copy selection unavailable, unsafe, changed, duplicated or exceeds the batch limits; no source read")?;
    Ok(PreparedCopies { sources })
}

/// Consume the whole prepared batch after the caller's final consent/trust
/// check. A single bounded worker reads sequentially and returns only the
/// complete sealed vector, never a prefix. All source authority is dropped.
pub(crate) fn seal_many(prepared: PreparedCopies) -> Result<Vec<CopySnapshot>> {
    let deadline = Instant::now() + COPY;
    bus::run(
        COPY,
        filesystem(move || copy_source::seal_many(prepared.sources, deadline)),
    )
    .map_err(|_| "file copies could not all be verified and sealed; launch refused".into())
}

/// Short metadata-only launch receipt verification. No original source,
/// account name lookup, portal call, byte read or seek reset.
pub(crate) fn validate_snapshots(snapshots: &[CopySnapshot]) -> Result<()> {
    copy_source::validate_snapshots(snapshots)
}

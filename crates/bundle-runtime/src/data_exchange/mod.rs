//! Offline, opt-in copying of a single named item. Source and destination
//! are in distinct namespaces: one account-home selection, one build's data.
//! This grants no lasting access to the host and does not open the registry.
mod copy;
mod paths;
mod stage;

use crate::{
    profile_lock::{Profile, directory, linked, nonroot},
    profile_transfer::pin_child,
    require_trust,
};
use bundle_core::Result;
use bundle_format::Package;
use bundle_permissions::try_with_publisher_policy;
use paths::Endpoint;
use stage::Stage;
use std::{
    ffi::{CStr, CString, OsStr},
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

enum Direction {
    Import,
    Export,
}

/// Import a selected account-home item into an *existing* verified build's
/// data tree; the new name is relative to /home/app/data.
///
/// The caller must supply a Package verified from an immutable snapshot. The
/// CLI uses verify_snapshot and independently requires the exact digest.
pub fn import(
    p: &Package,
    expected: &str,
    host: &Path,
    relative: &Path,
    allow_unsigned: bool,
) -> Result<()> {
    exchange(
        Direction::Import,
        p,
        expected,
        host,
        relative,
        allow_unsigned,
    )
}

/// Export one item of an existing build's data tree to a new account-home
/// name. The caller must supply a Package verified from an immutable
/// snapshot, as the CLI does via verify_snapshot.
pub fn export(
    p: &Package,
    expected: &str,
    relative: &Path,
    host: &Path,
    allow_unsigned: bool,
) -> Result<()> {
    exchange(
        Direction::Export,
        p,
        expected,
        host,
        relative,
        allow_unsigned,
    )
}

fn absent(endpoint: &Endpoint) -> Result<()> {
    match pin_child(&endpoint.parent, &endpoint.name) {
        Ok(_) => Err("destination already exists; choose a new name".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn publish(stage: &Stage, endpoint: &Endpoint, name: &CStr) -> io::Result<()> {
    // SAFETY: both directory descriptors and the two component names remain
    // live across renameat2. There is deliberately no replacing fallback.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            stage.file.as_raw_fd(),
            c"payload".as_ptr(),
            endpoint.parent.as_raw_fd(),
            name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum NameState {
    Payload,
    Absent,
    Other,
}

fn name_state(expected: &File, parent: &File, name: &OsStr) -> Result<NameState> {
    let bound = match pin_child(parent, name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(NameState::Absent),
        Err(e) => return Err(e.into()),
    };
    let seen = bound.metadata()?;
    let was = expected.metadata()?;
    // The original payload descriptor remains live, excluding inode reuse.
    // The rename may legitimately change ctime. Compare the two descriptors,
    // not a stale pre-rename timestamp.
    Ok(
        if seen.dev() == was.dev()
            && seen.ino() == was.ino()
            && seen.mode() == was.mode()
            && seen.uid() == was.uid()
            && seen.gid() == was.gid()
            && seen.nlink() == was.nlink()
        {
            NameState::Payload
        } else {
            NameState::Other
        },
    )
}

fn published_is(expected: &File, endpoint: &Endpoint) -> Result<()> {
    if name_state(expected, &endpoint.parent, &endpoint.name)? != NameState::Payload {
        return Err("published name no longer refers to the pinned payload".into());
    }
    Ok(())
}

enum Switch {
    Published(File),
    // A syscall error is not always proof of nonpublication (e.g. lost I/O
    // acknowledgement). Hold the payload pin even on this path.
    Unacknowledged(File, io::Error),
}

fn exchange(
    dir: Direction,
    p: &Package,
    expected: &str,
    host: &Path,
    relative: &Path,
    allow_unsigned: bool,
) -> Result<()> {
    nonroot()?;
    if p.key() != expected {
        return Err("verified build does not match required digest".into());
    }
    if p.publisher.is_none() && !allow_unsigned {
        return Err("unsigned build; this operation requires --allow-unsigned".into());
    }
    require_trust(p)?;
    let profile = Profile::lock(p)?.ok_or("build profile does not exist")?;
    let data = directory(&profile.file, "data")?.ok_or("build data directory does not exist")?;
    let profiles_path = profile.profiles_path();
    let host_end = Endpoint::host(host, &profiles_path)?;
    let data_end = Endpoint::inside(&data, relative)?;
    let (source, dest, stage_parent, stage_dir, dest_label) = match dir {
        Direction::Import => (
            &host_end,
            &data_end,
            &profile.file,
            profiles_path.join(expected),
            Path::new("/home/app/data").join(relative),
        ),
        Direction::Export => (
            &data_end,
            &host_end,
            &host_end.parent,
            host.parent()
                .ok_or("host destination has no parent")?
                .to_owned(),
            host.to_owned(),
        ),
    };
    let anchors = || -> Result<()> {
        profile.ready()?;
        linked(&profile.file, "data", &data)?;
        source.current()?;
        dest.current()
    };
    anchors()?;
    absent(dest)?;
    let stage = Stage::new(stage_parent)?;
    let stage_label = stage_dir.join(&stage.name);

    // Keep a descriptor for the complete prepared inode through the rename,
    // so name replacement or inode-number reuse cannot fake post-commit checks.
    let prepare_and_publish = || -> Result<Switch> {
        let receipt = copy::copy(&source.parent, &source.name, &stage)?;
        receipt.unchanged(&source.parent, &source.name)?;
        stage.validate_payload()?;
        stage.file.sync_all()?;
        anchors()?;
        let payload = pin_child(&stage.file, OsStr::new("payload"))?;
        let new_name = CString::new(dest.name.as_bytes())?;
        // Only bounded pathname checks and the irreversible name switch are
        // serialized with trust changes. Do not wait for the global publisher
        // lock while a profile lock is held, and never authorize the whole copy.
        try_with_publisher_policy(&p.manifest.id, p.publisher.as_ref(), || {
            profile.ready()?;
            linked(&profile.file, "data", &data)?;
            source.relinked()?;
            dest.relinked()?;
            receipt.root_unchanged(&source.parent, &source.name)?;
            stage.linked()?;
            stage.root_unchanged()?;
            if name_state(&payload, &stage.file, OsStr::new("payload"))? != NameState::Payload {
                return Err("staged payload no longer matches the pinned inode".into());
            }
            absent(dest)?;
            // No operation after this syscall can turn a completed switch into
            // a prepublication error. The error is data, not the callback's Err.
            Ok(match publish(&stage, dest, &new_name) {
                Ok(()) => Switch::Published(payload),
                Err(e) => Switch::Unacknowledged(payload, e),
            })
        })
    };
    let not_published = |e: &dyn std::fmt::Display| -> bundle_core::Result<()> {
        // No deletion guard owns a renamed payload. Never inspect a new
        // tree for recursive deletion: cleanup only knows this wrapper's
        // pinned, explicitly recorded creations.
        match anchors().and_then(|()| stage.clean()) {
            Ok(()) => Err(format!("exchange not published to {dest_label:?} for digest {expected}: {e}").into()),
            Err(clean) => Err(format!("exchange not published to {dest_label:?} for digest {expected}: {e}; staging cleanup incomplete at {stage_label:?}: {clean}; inspect manually").into()),
        }
    };
    let payload = match prepare_and_publish() {
        Ok(Switch::Published(payload)) => payload,
        Err(e) => return not_published(&e),
        Ok(Switch::Unacknowledged(payload, error)) => {
            // Inspect both names against precisely the same still-live pin.
            // Even when a rename failed, name observations can themselves fail
            // or disagree. Do not retry or clean anything on uncertain results.
            let inspect_target = || -> Result<NameState> {
                profile.ready()?;
                linked(&profile.file, "data", &data)?;
                dest.current()?;
                name_state(&payload, &dest.parent, &dest.name)
            };
            let target = inspect_target();
            let staged = anchors()
                .and_then(|()| stage.linked())
                .and_then(|()| name_state(&payload, &stage.file, OsStr::new("payload")));
            // Always inspect target even if the stage is missing or damaged.
            // Observing the pinned inode at its destination is sufficient to
            // warn against another publication; no post-error cleanup follows.
            match (staged, target) {
                (_, Ok(NameState::Payload)) => return Err(format!(
                    "published {dest_label:?} for digest {expected}, but rename returned an error and durability is unknown: {error}; inspect destination and staging location {stage_label:?}; do not retry automatically"
                ).into()),
                (Ok(NameState::Payload), Ok(NameState::Absent)) => return not_published(&error),
                (Err(inspect), _) | (_, Err(inspect)) => return Err(format!(
                    "publication state unknown for {dest_label:?}, digest {expected}: rename returned {error}, state inspection failed: {inspect}; preserved staging at {stage_label:?}; inspect both locations; do not retry automatically"
                ).into()),
                _ => return Err(format!(
                    "publication state unknown for {dest_label:?}, digest {expected}: rename returned {error}; preserved staging at {stage_label:?}; inspect both locations; do not retry automatically"
                ).into()),
            }
        }
    };
    // Both parents of renameat2 must reach stable storage. Make both attempts,
    // including when the first fsync returns an error. Never retry publication.
    let sync_dst = dest.parent.sync_all();
    let sync_stage = stage.file.sync_all();
    let finish = || -> Result<()> {
        sync_dst?;
        sync_stage?;
        anchors()?;
        published_is(&payload, dest)?;
        stage.clean_empty()
    };
    finish().map_err(|e| format!(
        "published {dest_label:?} for digest {expected}, but final state or durability is uncertain: {e}; inspect the destination and staging location {stage_label:?}; do not retry automatically"
    ).into())
}

//! Explicit recovery of verified revisions. A backup is a private
//! local directory, not a signed package and not an archive to extract.
use crate::{
    profile_transfer::{copy_payload, fd_path, pin_child, publish, same_publisher},
    require_trust,
    shared::has_live_reader,
};
use bundle_core::Result;
use bundle_format::Package;
use bundle_permissions::{Policy, with_publisher_policy};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions, Permissions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::{Builder, TempDir};

const MAX_METADATA: u64 = 8192;
const SCHEMA: u32 = 1;
const METADATA_FILE: &str = "backup.json";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    schema: u32,
    id: String,
    digest: String,
    publisher: Option<String>,
}
impl Identity {
    fn of(p: &Package) -> Self {
        Self {
            schema: SCHEMA,
            id: p.manifest.id.clone(),
            digest: p.key(),
            publisher: p
                .publisher
                .as_ref()
                .map(|key| key.iter().map(|b| format!("{b:02x}")).collect()),
        }
    }
}

fn allowed(p: &Package, unsigned: bool) -> Result<()> {
    if p.publisher.is_none() && !unsigned {
        return Err("unsigned revision; this operation requires --allow-unsigned".into());
    }
    require_trust(p)
}

fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let m = file.metadata()?;
    // SAFETY: geteuid has no arguments or preconditions.
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err("source must be a private directory owned by the current user".into());
    }
    Ok(file)
}

fn new_target(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let name = path
        .file_name()
        .ok_or("backup path needs a directory name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let dest = parent.join(name);
    absent(&dest)?;
    Ok((parent, dest))
}

fn absent(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => Err("destination already exists; nothing was overwritten".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn stage_at(parent: &Path) -> Result<TempDir> {
    let stage = Builder::new().prefix(".bundle-data-").tempdir_in(parent)?;
    fs::set_permissions(stage.path(), Permissions::from_mode(0o700))?;
    Ok(stage)
}

fn commit(p: &Package, stage: TempDir, dest: &Path, parent: &Path) -> Result<()> {
    File::open(stage.path())?.sync_all()?;
    with_publisher_policy(&p.manifest.id, p.publisher.as_ref(), || {
        publish(stage.path(), dest)?;
        Ok(())
    })?;
    let _ = stage.keep();
    File::open(parent)?.sync_all().map_err(|e| {
        format!(
            "destination published, but persistence after power loss could not be confirmed: {e}"
        )
    })?;
    Ok(())
}

fn write_identity(out: &Path, identity: &Identity) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out.join(METADATA_FILE))?;
    serde_json::to_writer_pretty(&mut f, identity)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(())
}

fn read_identity(source: &File) -> Result<Identity> {
    // Unknown top-level content is not accepted. In particular this format
    // never carries grants, cache, the publisher database or portal state.
    for entry in fs::read_dir(fd_path(source))? {
        let name = entry?.file_name();
        if ![METADATA_FILE, "data", "config"]
            .iter()
            .any(|known| name == *known)
        {
            return Err("unsupported entry in backup directory".into());
        }
    }
    let pin = pin_child(source, OsStr::new(METADATA_FILE))?;
    let meta = pin.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_METADATA {
        return Err("invalid backup.json file".into());
    }
    let mut bytes = vec![];
    File::open(fd_path(&pin))?
        .take(MAX_METADATA + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_METADATA {
        return Err("backup metadata exceeds size limit".into());
    }
    let identity: Identity = serde_json::from_slice(&bytes)?;
    if identity.schema != SCHEMA {
        return Err("unsupported backup schema".into());
    }
    Ok(identity)
}

/// Export data/config of a verified build to a nonexisting directory.
/// Registry locking is only needed for managed active/previous selection.
pub fn backup_profile(p: &Package, path: &Path, unsigned: bool) -> Result<()> {
    allowed(p, unsigned)?;
    let profile = Policy::existing_profile(&p.digest)?.ok_or("source profile does not exist")?;
    let profiles = profile
        .parent()
        .ok_or("missing profile parent")?
        .canonicalize()?;
    let (parent, dest) = new_target(path)?;
    if parent.starts_with(&profiles) {
        return Err("choose a backup destination outside Bundle profiles".into());
    }

    let source = open_private(&profile)?;
    source
        .try_lock_shared()
        .map_err(|e| format!("source profile busy: {e}"))?;
    if has_live_reader(&source)? {
        return Err("source application is running; close it before backup".into());
    }
    let stage = stage_at(&parent)?;
    copy_payload(&source, stage.path())?;
    write_identity(stage.path(), &Identity::of(p))?;
    commit(p, stage, &dest, &parent)
}

/// Restore a backup to a nonexisting profile for exactly this verified
/// revision. Never merges or imports trust or permission markers.
pub fn restore_profile(p: &Package, path: &Path, unsigned: bool) -> Result<()> {
    allowed(p, unsigned)?;
    restore_from(p, p, path)
}

/// Restore an offline backup identified by a verified old build into the
/// fresh profile of another verified build of the same trusted publisher.
/// The backup is not an authenticated data archive; its source must be trusted.
pub fn restore_profile_to(old: &Package, new: &Package, path: &Path) -> Result<()> {
    same_publisher(old, new)?;
    require_trust(old)?;
    require_trust(new)?;
    restore_from(old, new, path)
}

fn restore_from(source_build: &Package, target_build: &Package, path: &Path) -> Result<()> {
    let expected = Identity::of(source_build);
    // Rebuild the final component without a trailing slash: the direct
    // backup input must not follow a final directory symlink.
    let name = path
        .file_name()
        .ok_or("backup path needs a directory name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let source = open_private(&parent.join(name))?;
    source
        .try_lock_shared()
        .map_err(|e| format!("backup directory busy: {e}"))?;
    if read_identity(&source)? != expected {
        return Err(
            "backup does not match the verified source application ID, revision and publisher"
                .into(),
        );
    }

    let parent = Policy::profiles_root()?;
    let dest = parent.join(target_build.key());
    absent(&dest)?;
    let stage = stage_at(&parent)?;
    copy_payload(&source, stage.path())?;
    if read_identity(&source)? != expected {
        return Err("backup metadata changed during restore; nothing was published".into());
    }
    commit(target_build, stage, &dest, &parent)
}

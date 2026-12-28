//! Host management only. The caller supplies keys from a validated manifest,
//! pins the current private profile, and owns its exclusive choices lock.
//! Never enter these helpers from an application holding a POSIX snapshot lease.
use super::{DeviceGrantMode, check_private, checked_marker, device_grants};
use bundle_core::{Permission, Result};
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

// Keep the filesystem boundary independent of CLI parsing and future call sites.
pub(super) fn check_scope(scope: &str) -> Result<()> {
    if let Some(device) = scope.strip_prefix("device=") {
        if (1..=64).contains(&device.len())
            && device
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Ok(());
        }
    } else if let Ok(p) = Permission::parse(scope)
        && p.name() == scope
        && !matches!(
            p,
            Permission::Documents
                | Permission::DocumentFolders
                | Permission::DocumentFoldersWrite
                | Permission::DocumentsWrite
        )
    {
        return Ok(());
    }
    Err("invalid local withdrawal scope".into())
}

pub(super) fn observe(base: Option<&Path>, scope: &str, required: bool) -> Result<&'static str> {
    check_scope(scope)?;
    let named = device_grants::named(scope);
    let Some(base) = base else {
        return Ok(if required {
            "undecided"
        } else if named {
            "not_granted"
        } else {
            "disabled"
        });
    };
    if !named && !required {
        return Ok(if checked_marker(base, scope)? {
            "granted"
        } else {
            "disabled"
        });
    }
    let decided = device_grants::decision_marker(base, scope)?.is_some();
    let retry = checked_marker(base, &format!("retry-{scope}"))?;
    if retry && !decided {
        return Err("retry without a valid decision".into());
    }
    if named {
        let seen = device_grants::observe(Some(base), scope)?;
        if decided != seen.decided || retry != seen.retry {
            return Err("device choice changed".into());
        }
        match seen.mode {
            DeviceGrantMode::SelectedPaths(_) => return Ok("selected_paths"),
            DeviceGrantMode::AllMatching => {
                return Ok(if retry {
                    "all_matching_retry_pending"
                } else {
                    "all_matching"
                });
            }
            DeviceGrantMode::None => {}
        }
    } else if checked_marker(base, scope)? {
        return Ok(if retry {
            "granted_retry_pending"
        } else {
            "granted"
        });
    }
    Ok(match (retry, decided, required) {
        (true, _, _) => "retry_pending",
        (false, true, true) => "denied",
        (false, true, false) => "disabled",
        (false, false, true) => "undecided",
        (false, false, false) => "not_granted",
    })
}

fn unlink(base: &Path, key: &str, touched: &mut bool) -> Result<()> {
    match fs::remove_file(base.join(key)) {
        Ok(()) => {
            *touched = true;
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn persist_tombstone(dir: &File, base: &Path, scope: &str, touched: &mut bool) -> Result<()> {
    let name = format!("decided-{scope}");
    match File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(base.join(name))
    {
        Ok(file) => {
            *touched = true;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    // Existing entries are never repaired, followed, or truncated. A
    // malformed tombstone must not be used to justify removing the grant.
    let file = device_grants::decision_marker(base, scope)?.ok_or("missing decision marker")?;
    file.sync_all()?;
    dir.sync_all()?;
    let current = device_grants::decision_marker(base, scope)?.ok_or("lost decision marker")?;
    let (a, b) = (file.metadata()?, current.metadata()?);
    if a.dev() != b.dev() || a.ino() != b.ino() {
        return Err("decision marker changed".into());
    }
    Ok(())
}

/// Both the historical explicit device revoke and full-build withdrawal take
/// this path, under the choices lock. Broad and narrow grants share one key.
pub(super) fn withdraw_in_dir(
    dir: &File,
    base: &Path,
    scope: &str,
    required: bool,
    touched: &mut bool,
) -> Result<()> {
    check_scope(scope)?;
    let needs_tombstone = required || device_grants::named(scope);
    let retry = if needs_tombstone {
        persist_tombstone(dir, base, scope, touched)?;
        unlink(base, &format!("retry-{scope}"), touched)
    } else {
        Ok(())
    };
    // A current explicit optional request may be waiting even when the
    // effective marker is absent. Cancel it before withdrawing access.
    let cancel = if !required {
        crate::prompt::cancel_optional_request(base, scope).map(|removed| {
            *touched |= removed;
        })
    } else {
        Ok(())
    };
    // Even if retry cleanup failed, reduce access now. Return uncertainty
    // rather than claiming denial under a possibly live retry.
    let grant = unlink(base, scope, touched);
    let durable = dir.sync_all();
    retry?;
    cancel?;
    grant?;
    durable?;
    let expected = if required { "denied" } else { "disabled" };
    if observe(Some(base), scope, required)? != expected {
        return Err("local withdrawal not confirmed".into());
    }
    Ok(())
}

fn pinned_dir(base: &Path) -> Result<(File, PathBuf)> {
    // 'base' is a pinned /proc/self/fd/N directory reference. Use a literal
    // final directory component instead of opening the procfs symlink itself
    // with O_NOFOLLOW. Keep the descriptor through sync and confirmation.
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(base.join("."))?;
    check_private(base, dir.metadata()?)?;
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    Ok((dir, anchored))
}

pub(super) fn withdraw(base: &Path, scope: &str, required: bool, touched: &mut bool) -> Result<()> {
    let (dir, anchored) = pinned_dir(base)?;
    withdraw_in_dir(&dir, &anchored, scope, required, touched)
}

fn check_portal_marker(key: &str) -> Result<()> {
    if crate::document_recipient::valid_marker(key) {
        Ok(())
    } else {
        Err("invalid portal marker".into())
    }
}

/// The portal scope lock, not choices, protects these four exact names.
pub(super) fn marker_present(base: &Path, key: &str) -> Result<bool> {
    check_portal_marker(key)?;
    match base.join(key).symlink_metadata() {
        Ok(m)
            if m.is_file()
                && m.len() == 0
                && m.nlink() == 1
                // SAFETY: geteuid has no preconditions.
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o7777 == 0o600 =>
        {
            Ok(true)
        }
        Ok(_) => Err("invalid portal marker".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn disable_marker(base: &Path, key: &str, touched: &mut bool) -> Result<()> {
    check_portal_marker(key)?;
    let (dir, anchored) = pinned_dir(base)?;
    // Even a malformed legacy marker is safe to unlink by this exact name;
    // unlink never follows the leaf and never removes a directory or target.
    unlink(&anchored, key, touched)?;
    dir.sync_all()?;
    if marker_present(&anchored, key)? {
        return Err("portal marker withdrawal not confirmed".into());
    }
    Ok(())
}

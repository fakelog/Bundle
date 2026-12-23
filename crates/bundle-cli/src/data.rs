//! Explicit data/config recovery addressed by verified files, not by a registry.
use super::{expected_digest, text};
use bundle_core::Result;
use bundle_format::Package;
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

const HELP: &str = "Usage:
  bundle data backup [--sha256 DIGEST] FILE NEW_DIRECTORY [--allow-unsigned]
  bundle data restore [--sha256 DIGEST] FILE BACKUP_DIRECTORY [--allow-unsigned]
  bundle data migrate [--from-sha256 OLD_SHA --to-sha256 NEW_SHA] OLD.bundle NEW.bundle
  bundle data restore-to [--from-sha256 OLD_SHA --to-sha256 NEW_SHA] OLD.bundle BACKUP_DIRECTORY NEW.bundle

DIGEST is the verified Bundle digest, not the whole-file checksum. Use ./ for paths
beginning with '-'. Cross-build operations require distinct signed builds of the
same app and its current pinned publisher. Close writers before copying a profile.
Only data/config are copied. An existing destination is never merged or replaced.";

fn path(arg: &OsStr) -> Result<&Path> {
    if arg.is_empty() || arg.as_encoded_bytes().starts_with(b"-") {
        return Err(HELP.into());
    }
    Ok(Path::new(arg))
}

fn package(path: &Path, expected: Option<&str>) -> Result<Package> {
    // Pin the object without opening a device or blocking on a FIFO. A link to
    // a regular file is fine: verification reads the pinned inode, never the
    // original pathname again.
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)?;
    if !pin.metadata()?.is_file() {
        return Err("expected a regular Bundle file".into());
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    let pkg = bundle_runtime::verify_snapshot(&mut file)?;
    if expected.is_some_and(|digest| digest != pkg.key()) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    Ok(pkg)
}

pub fn command(args: &[OsString]) -> Result<()> {
    if args.is_empty() || matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err("run data operations as the target user, not root".into());
    }
    let (verb, args) = args.split_first().ok_or(HELP)?;
    if verb == "backup" || verb == "restore" {
        let (expected, args) = match args {
            [flag, value, rest @ ..] if flag == "--sha256" => {
                (Some(expected_digest(text(value)?)?), rest)
            }
            _ => (None, args),
        };
        let (file, dir, unsigned) = match args {
            [file, dir] => (path(file)?, path(dir)?, false),
            [file, dir, flag] if flag == "--allow-unsigned" => (path(file)?, path(dir)?, true),
            _ => return Err(HELP.into()),
        };
        let pkg = package(file, expected.as_deref())?;
        if verb == "backup" {
            bundle_runtime::backup_profile(&pkg, dir, unsigned)?;
            println!(
                "backed up {} profile bundle/{} to {dir:?} (data/config only)",
                pkg.manifest.id, pkg.key()
            );
        } else {
            bundle_runtime::restore_profile(&pkg, dir, unsigned)?;
            println!(
                "restored {} from {dir:?} to profile bundle/{} (data/config only; no grants or cache)",
                pkg.manifest.id, pkg.key()
            );
        }
        return Ok(());
    }
    if verb != "migrate" && verb != "restore-to" {
        return Err(HELP.into());
    }
    let (from, to, args) = match args {
        [a, old, b, new, rest @ ..] if a == "--from-sha256" && b == "--to-sha256" => (
            Some(expected_digest(text(old)?)?),
            Some(expected_digest(text(new)?)?),
            rest,
        ),
        _ => (None, None, args),
    };
    let (old, backup, new) = match args {
        [old, new] if verb == "migrate" => (path(old)?, None, path(new)?),
        [old, backup, new] if verb == "restore-to" => (path(old)?, Some(path(backup)?), path(new)?),
        _ => return Err(HELP.into()),
    };
    let old = package(old, from.as_deref())?;
    let new = package(new, to.as_deref())?;
    if let Some(dir) = backup {
        bundle_runtime::restore_profile_to(&old, &new, dir)?;
        println!(
            "restored {} {} from {dir:?} to profile bundle/{} (data/config only; no grants or cache)",
            old.manifest.id, old.key(), new.key()
        );
    } else {
        bundle_runtime::transfer_profile(&old, &new)?;
        println!(
            "copied {} profile bundle/{} to profile bundle/{} (data/config only; no grants or cache)",
            old.manifest.id, old.key(), new.key()
        );
    }
    Ok(())
}

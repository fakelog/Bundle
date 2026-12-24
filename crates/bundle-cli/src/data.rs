//! Profile recovery, scoped data exchange, usage and cache management for verified files.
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
  bundle data usage FILE [--json]
  bundle data import --sha256 DIGEST FILE HOST_SOURCE DATA_RELATIVE_NEW [--allow-unsigned]
  bundle data export --sha256 DIGEST FILE DATA_RELATIVE_SOURCE NEW_HOST_DEST [--allow-unsigned]
  bundle data cache reset [--sha256 DIGEST] FILE
  bundle data cache restore [--sha256 DIGEST] FILE HOLD_ID
  bundle data cache purge --sha256 DIGEST FILE HOLD_ID --confirm
  bundle data backup [--sha256 DIGEST] FILE NEW_DIRECTORY [--allow-unsigned]
  bundle data restore [--sha256 DIGEST] FILE BACKUP_DIRECTORY [--allow-unsigned]
  bundle data migrate [--from-sha256 OLD_SHA --to-sha256 NEW_SHA] OLD.bundle NEW.bundle
  bundle data restore-to [--from-sha256 OLD_SHA --to-sha256 NEW_SHA] OLD.bundle BACKUP_DIRECTORY NEW.bundle

DIGEST is the verified Bundle digest, not the whole-file checksum. Use ./ for package
paths beginning with '-'. Import/export copy one file or directory between an absolute,
non-hidden path under your account home and a relative name in this build's existing
/home/app/data. Hidden entries inside a selected directory are included. Close writers.
Backup, restore, migrate and restore-to copy data/config only. Cross-build operations
require distinct signed builds of the same app and its current pinned publisher.
An existing copy destination is never merged or replaced.
Cache reset keeps the old cache under a hold ID; it does not reclaim disk space.
Cache restore never merges directories. Cache purge permanently removes one hold.";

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

fn cache_command(args: &[OsString]) -> Result<()> {
    let (verb, args) = args.split_first().ok_or(HELP)?;
    let (expected, args) = match args {
        [flag, digest, rest @ ..] if flag == "--sha256" => {
            (Some(expected_digest(text(digest)?)?), rest)
        }
        _ => (None, args),
    };
    match args {
        [file] if verb == "reset" => {
            let pkg = package(path(file)?, expected.as_deref())?;
            match bundle_runtime::reset_cache(&pkg)? {
                Some(id) => println!(
                    "{} {}: cache reset; previous cache held as {id}",
                    pkg.manifest.id,
                    pkg.key()
                ),
                None => println!(
                    "{} {}: cache absent or empty; nothing changed",
                    pkg.manifest.id,
                    pkg.key()
                ),
            }
        }
        [file, id] if verb == "restore" => {
            let id = text(id)?;
            let pkg = package(path(file)?, expected.as_deref())?;
            bundle_runtime::restore_cache(&pkg, id)?;
            println!(
                "{} {}: restored cache from {id}",
                pkg.manifest.id,
                pkg.key()
            );
        }
        [file, id, confirm] if verb == "purge" && confirm == "--confirm" => {
            let digest = expected
                .as_deref()
                .ok_or("cache purge requires --sha256 DIGEST before FILE")?;
            let id = text(id)?;
            let pkg = package(path(file)?, Some(digest))?;
            let removed = bundle_runtime::purge_cache(&pkg, digest, id)?;
            println!(
                "{} {}: purged {id}; {removed} entries removed (including the hold directory)",
                pkg.manifest.id,
                pkg.key()
            );
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

fn exchange(verb: &OsStr, args: &[OsString]) -> Result<()> {
    let [flag, digest, file, source, target, options @ ..] = args else {
        return Err(HELP.into());
    };
    if flag != "--sha256" {
        return Err("data import/export require --sha256 DIGEST before FILE".into());
    }
    let allow_unsigned = match options {
        [] => false,
        [flag] if flag == "--allow-unsigned" => true,
        _ => return Err(HELP.into()),
    };
    let digest = expected_digest(text(digest)?)?;
    let pkg = package(path(file)?, Some(&digest))?;
    // Fixed positional operands; preserve native path bytes, including names
    // starting with '-'. The runtime checks the raw spelling before traversal.
    let source = Path::new(source);
    let target = Path::new(target);
    if verb == "import" {
        bundle_runtime::data_exchange::import(&pkg, &digest, source, target, allow_unsigned)?;
        let sandbox_target = Path::new("/home/app/data").join(target);
        println!(
            "{} {}: imported into {sandbox_target:?} (sandbox)",
            pkg.manifest.id,
            pkg.key()
        );
    } else {
        bundle_runtime::data_exchange::export(&pkg, &digest, source, target, allow_unsigned)?;
        println!(
            "{} {}: exported to {target:?} (host)",
            pkg.manifest.id,
            pkg.key()
        );
    }
    Ok(())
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
    if verb == "import" || verb == "export" {
        return exchange(verb, args);
    }
    if verb == "usage" {
        let (file, json) = match args {
            [file] => (path(file)?, false),
            [file, flag] if flag == "--json" => (path(file)?, true),
            _ => return Err(HELP.into()),
        };
        let usage = bundle_runtime::cache_usage(&package(file, None)?)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&usage)?);
        } else {
            println!("{usage}");
        }
        return Ok(());
    }
    if verb == "cache" {
        return cache_command(args);
    }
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
                pkg.manifest.id,
                pkg.key()
            );
        } else {
            bundle_runtime::restore_profile(&pkg, dir, unsigned)?;
            println!(
                "restored {} from {dir:?} to profile bundle/{} (data/config only; no grants or cache)",
                pkg.manifest.id,
                pkg.key()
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
            old.manifest.id,
            old.key(),
            new.key()
        );
    } else {
        bundle_runtime::transfer_profile(&old, &new)?;
        println!(
            "copied {} profile bundle/{} to profile bundle/{} (data/config only; no grants or cache)",
            old.manifest.id,
            old.key(),
            new.key()
        );
    }
    Ok(())
}

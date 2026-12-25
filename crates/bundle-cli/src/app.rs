//! User-owned, explicitly selected local revisions, separate from legacy
//! desktop integration. No network access or unknown publisher transitions.
pub(crate) mod store;

use bundle_core::Result;
use serde_json::{Value, json};
use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use store::{Entry, Revision, Store};

const HELP: &str = "bundle app install FILE
bundle app list [--json]
bundle app audit --json
bundle app info ID [--json]
bundle app permissions ID [--sha256 EXPECTED] [--json]
bundle app permission-review ID SCOPE --sha256 DIGEST --expected-publisher FINGERPRINT|unsigned [--json]
bundle app permission-revoke ID SCOPE --sha256 DIGEST --expected-publisher FINGERPRINT|unsigned --expected-state-sha256 TOKEN --confirm [--json]
bundle app path ID [--null]
bundle app launcher-path ID [--null]
bundle app update ID FILE [--allow-unsigned] [--from CURRENT_DIGEST]
bundle app rollback ID
bundle app rollback ID --from DIGEST --to DIGEST [--json]
bundle app rollback-review ID [--json]
bundle app repair ID FILE --slot active|previous --expected-digest DIGEST [--json]
bundle app migrate-data ID
bundle app backup-data ID NEW_DIRECTORY [--previous] [--allow-unsigned]
bundle app restore-data ID BACKUP_DIRECTORY [--allow-unsigned]
bundle app shortcut ID
bundle app shortcut-refresh ID
bundle app unshortcut ID
bundle app remove ID
bundle app gc
bundle app gc --dry-run --json
bundle app gc --apply-plan PLAN --expected-plan-sha256 SHA

Operations use the local per-user store. Updates select a file, not a version order.
Rollback switches revisions; each revision retains its separate data and grants.
Use 'bundle app shortcut ID' to create the app executable; launcher-path prints it.
Use 'bundle app path ID' to inspect the active package for permission commands.";

fn id(s: &OsStr) -> Result<&str> {
    let id = s.to_str().ok_or("app ID must be UTF-8")?;
    bundle_core::validate_id(id)?;
    Ok(id)
}
fn describe(r: &Revision) -> Value {
    let root = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        });
    // JSON only carries displayable paths; no lossy text is ever reopened.
    let path = root.map(|p| p.join("bundle").join(&r.digest));
    json!({"digest": r.digest, "publisher": r.publisher, "profile": path.as_ref().and_then(|p|p.to_str()),
           "profile_relative": format!("bundle/{}", r.digest)})
}
fn info(id: &str, e: &Entry) -> Value {
    json!({"id":id,"active":describe(&e.active),"previous":e.previous.as_ref().map(describe)})
}

// The launcher supplies registration scope and a fixed ID. The rest are
// application arguments, including a literal "--", not Bundle options.
pub(crate) fn open_entry(
    scope: &OsStr,
    name: &OsStr,
    args: &[OsString],
    input: bundle_runtime::ManagedInput,
) -> Result<i32> {
    let name = id(name)?;
    if Path::new(scope) != store::data_home()? {
        return Err("application launcher belongs to a different XDG data directory".into());
    }
    let (mut file, selected) = Store::with_read(|store| {
        let store = store.ok_or("no installed application registry")?;
        let active = &store.get(name)?.active;
        store.load(name, active)
    })?;
    // Selection is point-in-time. Neither consent nor execution holds the
    // registry lock, follows a newly active revision or executes embedded ELF.
    bundle_runtime::require_tree_execution(&selected)?;
    bundle_runtime::run_managed_pinned(&mut file, args, &selected, input)
}

// Passive queries observe the registry under the store's shared lock. Build
// the complete response first, then release that lock before writing to a
// potentially blocked pipe. A genuinely absent store is an empty registry,
// not a reason to initialize state or repair a missing object directory.
fn read_command(cmd: &str, args: &[OsString]) -> Result<()> {
    match (cmd, args) {
        ("list", []) => {
            let rows = Store::with_read(|store| {
                Ok(store
                    .map(|store| {
                        store
                            .entries()
                            .iter()
                            .map(|(id, e)| format!("{id}\t{}", e.active.digest))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default())
            })?;
            for row in rows {
                println!("{row}");
            }
        }
        ("list", [flag]) if flag == "--json" => {
            let rows = Store::with_read(|store| {
                Ok(store
                    .map(|store| {
                        store
                            .entries()
                            .iter()
                            .map(|(id, e)| info(id, e))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default())
            })?;
            println!("{}", serde_json::to_string(&rows)?);
        }
        ("info", [name, flags @ ..]) if flags.is_empty() || flags == [OsString::from("--json")] => {
            let name = id(name)?;
            let row = Store::with_read(|store| {
                let store = store.ok_or_else(|| format!("application is not installed: {name}"))?;
                Ok(info(name, store.get(name)?))
            })?;
            if flags.is_empty() {
                println!("{}", serde_json::to_string_pretty(&row)?);
            } else {
                println!("{}", serde_json::to_string(&row)?);
            }
        }
        ("path", [name, flags @ ..]) if flags.is_empty() || flags == [OsString::from("--null")] => {
            let name = id(name)?;
            let path = Store::with_read(|store| {
                let store = store.ok_or_else(|| format!("application is not installed: {name}"))?;
                Ok(store.path(&store.get(name)?.active))
            })?;
            let mut out = io::stdout().lock();
            out.write_all(path.as_os_str().as_bytes())?;
            out.write_all(if flags.is_empty() { b"\n" } else { b"\0" })?;
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

fn conditional_rollback(args: &[OsString]) -> Result<()> {
    const USAGE: &str = "bundle app rollback ID --from DIGEST --to DIGEST [--json]";
    let [name, flags @ ..] = args else {
        return Err(USAGE.into());
    };
    let name = id(name)?;
    let mut from = None;
    let mut to = None;
    let mut json = false;
    let mut flags = flags.iter();
    // Both digests and every flag are validated before opening the Store.
    while let Some(flag) = flags.next() {
        if flag == "--from" && from.is_none() {
            from = Some(
                flags
                    .next()
                    .and_then(|s| s.to_str())
                    .filter(|s| store::is_digest(s))
                    .ok_or(USAGE)?,
            );
        } else if flag == "--to" && to.is_none() {
            to = Some(
                flags
                    .next()
                    .and_then(|s| s.to_str())
                    .filter(|s| store::is_digest(s))
                    .ok_or(USAGE)?,
            );
        } else if flag == "--json" && !json {
            json = true;
        } else {
            return Err(USAGE.into());
        }
    }
    let from = from.ok_or(USAGE)?;
    let to = to.ok_or(USAGE)?;
    if from == to {
        return Err("conditional rollback requires distinct Bundle digests".into());
    }
    let (changed, entry) = {
        let mut store = Store::open_existing()?;
        store.rollback_conditional(name, from, to)?
    };
    // The exact committed or confirmed pair is now owned independently of
    // its Store. Never hold the exclusive flock while writing to stdout.
    let active = entry.active.digest;
    let previous = entry
        .previous
        .ok_or("missing confirmed rollback previous slot")?
        .digest;
    let status = if changed {
        "rolled_back"
    } else {
        "already_at_target"
    };
    if json {
        let value = serde_json::json!({
            "schema": 1,
            "status": status,
            "id": name,
            "from": from,
            "to": to,
            "active": active,
            "previous": previous,
            "registry_changed": changed,
            "durability": "synced",
        });
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, &value)?;
        writeln!(out)?;
        out.flush()?;
    } else {
        println!("{status} {name} active {active} previous {previous}; durability synced");
    }
    Ok(())
}

pub fn command(args: &[OsString]) -> Result<()> {
    let Some((cmd, args)) = args.split_first() else {
        println!("{HELP}");
        return Ok(());
    };
    if cmd == "-h" || cmd == "--help" {
        println!("{HELP}");
        return Ok(());
    }
    if cmd == "run" {
        return Err(
            "open the application itself; 'bundle app shortcut ID' creates its launcher".into(),
        );
    }
    if cmd == "launcher-path" {
        let [name, flags @ ..] = args else {
            return Err(HELP.into());
        };
        if !flags.is_empty() && flags != [OsString::from("--null")] {
            return Err(HELP.into());
        }
        let name = id(name)?;
        let path = Store::with_read(|store| {
            store
                .ok_or("no installed application registry")?
                .get(name)?;
            bundle_xdg::managed_executable(name)
        })?;
        let mut out = io::stdout().lock();
        out.write_all(path.as_os_str().as_bytes())?;
        out.write_all(if flags.is_empty() { b"\n" } else { b"\0" })?;
        return Ok(());
    }
    if cmd == "audit" {
        if args.len() != 1 || args[0] != "--json" {
            return Err(HELP.into());
        }
        println!("{}", serde_json::to_string(&store::audit()?)?);
        return Ok(());
    }
    if cmd == "shortcut-refresh" {
        let [name] = args else {
            return Err(HELP.into());
        };
        let name = id(name)?;
        return Store::with_read(|store| {
            let store = store.ok_or("no installed application registry")?;
            let entry = store.get(name)?;
            let (_, package) = store.load(name, &entry.active)?;
            bundle_runtime::require_tree_execution(&package)?;
            if bundle_xdg::managed_shortcut_refresh(name)? {
                println!("updated managed shortcut for {name} to this CLI");
            } else {
                println!("managed shortcut for {name} already points to this CLI");
            }
            Ok(())
        });
    }
    if cmd == "repair" {
        return store::repair::command(args);
    }
    if cmd == "rollback-review" {
        return store::rollback_review::command(args);
    }
    if cmd == "permissions" {
        return store::rollback_review::permissions_command(args);
    }
    if cmd == "permission-review" || cmd == "permission-revoke" {
        return store::rollback_review::required_command(args, cmd == "permission-revoke");
    }
    if cmd == "rollback" {
        if let [name] = args {
            // A valid plain ID keeps the legacy toggle/output. Even malformed
            // single-argument invocations must not reach Store open.
            id(name)?;
        } else {
            return conditional_rollback(args);
        }
    }
    if cmd == "gc" {
        if !args.is_empty() {
            return store::gc_plan::command(args);
        }
        let expected = Store::with_read(|store| store.map(Store::identity).transpose())?;
        let removed = match expected {
            Some(expected) => Store::open_expected(Some(&expected))?.gc()?,
            None => 0,
        };
        println!("removed {removed} unreferenced package files");
        return Ok(());
    }
    if let Some(cmd @ ("list" | "info" | "path")) = cmd.to_str() {
        return read_command(cmd, args);
    }
    let mut store = if cmd == "install" {
        Store::open()?
    } else {
        Store::open_existing()?
    };
    match (cmd.to_str(), args) {
        (Some("install"), [path]) => {
            let name = store.install(Path::new(path), None, false, None)?;
            println!("{name} {}", store.get(&name)?.active.digest);
        }
        (Some("update"), [name, path, flags @ ..]) => {
            let name = id(name)?;
            let mut unsigned = false;
            let mut from = None;
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--allow-unsigned" && !unsigned {
                    unsigned = true;
                } else if flag == "--from" && from.is_none() {
                    let s = flags
                        .next()
                        .and_then(|s| s.to_str())
                        .filter(|s| store::is_digest(s))
                        .ok_or("--from requires lowercase Bundle digest")?;
                    from = Some(s);
                } else {
                    return Err(HELP.into());
                }
            }
            store.install(Path::new(path), Some(name), unsigned, from)?;
            println!("{name} {}", store.get(name)?.active.digest);
            collect_after_commit(&store);
        }
        (Some(verb @ ("backup-data" | "restore-data")), [name, path, options @ ..]) => {
            let name = id(name)?;
            let mut previous = false;
            let mut unsigned = false;
            for flag in options {
                if flag == "--allow-unsigned" && !unsigned {
                    unsigned = true;
                } else if flag == "--previous" && verb == "backup-data" && !previous {
                    previous = true;
                } else {
                    return Err(HELP.into());
                }
            }
            let e = store.get(name)?;
            let target = if previous {
                e.previous
                    .as_ref()
                    .ok_or("no previous revision to back up")?
            } else {
                &e.active
            };
            let (_, package) = store.load(name, target)?;
            if verb == "backup-data" {
                bundle_runtime::backup_profile(&package, Path::new(path), unsigned)?;
                println!("backed up {name} {} (data/config only)", target.digest);
            } else {
                bundle_runtime::restore_profile(&package, Path::new(path), unsigned)?;
                println!(
                    "restored {name} {} (data/config only; grants not restored)",
                    target.digest
                );
            }
        }
        (Some("migrate-data"), [name]) => {
            let name = id(name)?;
            let entry = store.get(name)?;
            let old = entry
                .previous
                .as_ref()
                .ok_or("no previous revision to migrate from")?;
            let (_, previous) = store.load(name, old)?;
            let (_, active) = store.load(name, &entry.active)?;
            bundle_runtime::transfer_profile(&previous, &active)?;
            println!(
                "transferred data/config {} -> {}; grants not transferred",
                old.digest, entry.active.digest
            );
        }
        (Some("rollback"), [name]) => {
            let name = id(name)?;
            store.rollback(name)?;
            println!("{name} {}", store.get(name)?.active.digest);
        }
        (Some("shortcut"), [name]) => {
            let name = id(name)?;
            let entry = store.get(name)?;
            let (_, package) = store.load(name, &entry.active)?;
            bundle_runtime::require_tree_execution(&package)?;
            bundle_xdg::managed_shortcut(name, true)?;
        }
        (Some("unshortcut"), [name]) => {
            let name = id(name)?;
            bundle_xdg::managed_shortcut(name, false)?;
        }
        (Some("remove"), [name]) => {
            let name = id(name)?;
            store.get(name)?;
            bundle_xdg::managed_shortcut(name, false)?;
            store.remove(name)?;
            println!("removed {name}; runtime profiles preserved");
            collect_after_commit(&store);
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}
fn collect_after_commit(store: &Store) {
    if let Err(err) = store.gc() {
        eprintln!(
            "warning: activation already committed; run 'bundle app gc' to reclaim unused files: {err}"
        );
    }
}

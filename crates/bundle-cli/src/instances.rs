use bundle_core::Result;
use bundle_runtime::{InstanceTarget, instances, stop_instances};
use std::{ffi::OsString, fs::OpenOptions, os::unix::fs::OpenOptionsExt};

const HELP: &str = "bundle instances [--json] FILE
bundle instances [--json] --digest DIGEST
bundle stop [--sha256 DIGEST] FILE
bundle stop --digest DIGEST";

pub fn command(stop: bool, args: &[OsString]) -> Result<()> {
    let (json, args) = match args {
        [flag, tail @ ..] if !stop && flag == "--json" => (true, tail),
        _ => (false, args),
    };
    let target = match args {
        [flag, key] if flag == "--digest" => InstanceTarget::digest(super::text(key)?)?,
        [flag, key, path] if stop && flag == "--sha256" => {
            let key = super::expected_digest(super::text(key)?)?;
            file_target(path, Some(&key))?
        }
        [flag] if flag == "--help" => {
            println!("{HELP}");
            return Ok(());
        }
        [path] => file_target(path, None)?,
        _ => return Err(HELP.into()),
    };
    if stop {
        eprintln!("Warning: stopping this build can lose unsaved application data.");
        let report = stop_instances(&target)?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !report.complete {
            return Err("stop not fully confirmed; old, starting or new instances may remain; inspect again".into());
        }
    } else {
        let report = instances(&target)?;
        if json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!(
                "{}: {} verified supervisor(s), {} unknown record(s), {} stale record(s) ignored",
                report.sha256, report.verified, report.unknown, report.stale_ignored
            );
            println!(
                "Snapshot lease: {}. Count is a lower bound, not a process inventory.",
                report.snapshot_lease
            );
        }
    }
    Ok(())
}

fn file_target(path: &OsString, expected: Option<&str>) -> Result<InstanceTarget> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    InstanceTarget::file(&mut file, expected)
}

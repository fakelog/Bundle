use bundle_core::Result;
use std::{
    ffi::OsString,
    fs::File,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};

const USAGE: &str = "bundle permissions explain FILE [--json]";

pub(super) fn command(args: &[OsString]) -> Result<()> {
    let (path, json) = match args {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        [path] => (path, false),
        [path, flag] if flag == "--json" => (path, true),
        _ => return Err(USAGE.into()),
    };
    // Inspect the inode without opening FIFO or device input for I/O.
    // Reopen the same pinned regular inode, not the possibly replaced pathname.
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
        .map_err(|_| "cannot open bundle input")?;
    if !pin.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err("expected a regular bundle file".into());
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
        .map_err(|_| "cannot read bundle input")?;
    let report = bundle_runtime::explain_permissions(&mut file)?;
    if json {
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    println!(
        "{} · {} · {} · {}",
        report.id, report.sha256, report.filesystem, report.publisher_status
    );
    for (name, route) in [
        ("Direct / generic MIME", &report.entry_paths.direct),
        ("Pinned / named", &report.entry_paths.pinned),
    ] {
        println!("{name}: {}", route.status);
        for reason in route.blockers.iter().chain(&route.unknowns) {
            println!("  {reason}");
        }
        if let Some(reason) = route.consent {
            println!("  {reason} (delivery and response unchecked)");
        }
    }
    for row in &report.permissions {
        println!(
            "{} [{}]: {} ({}). {}",
            row.scope, row.decision, row.effect, row.reason_code, row.detail
        );
        if let Some(count) = row.candidate_count {
            println!("  Matching node candidates: {count}");
        }
    }
    println!("{}", report.limitations);
    Ok(())
}

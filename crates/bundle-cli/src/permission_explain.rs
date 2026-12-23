use bundle_core::Result;
use std::ffi::OsString;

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
    let mut file = super::open_regular_bundle(path.as_ref())?;
    let report = bundle_runtime::explain_permissions(&mut file)?;
    if json {
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    println!(
        "{} · {} · {} · {}",
        report.id, report.sha256, report.filesystem, report.publisher_status
    );
    println!(
        "Bubblewrap: metadata {}; version and options unchecked (use bundle doctor --for run)",
        report.host_candidates.bwrap_metadata_status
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
        if let Some(mode) = row.device_access {
            if let Some(count) = row.selected_path_count {
                println!("  Device access: {mode} ({count} stored)");
            } else {
                println!("  Device access: {mode}");
            }
        }
        if let Some(count) = row.candidate_count {
            println!("  Matching node candidates: {count}");
        }
    }
    println!("{}", report.limitations);
    Ok(())
}

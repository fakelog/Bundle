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
    let mut file = bundle_runtime::open_explain_input(path.as_ref())?;
    let mut scratch = None;
    let report = bundle_runtime::explain_permissions_with_scratch(&mut file, || {
        let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
        let file = guard.file().try_clone().ok()?;
        scratch = Some(guard);
        Some(file)
    })?;
    // The checked original scratch descriptor stays live throughout the
    // verification. Never report a successful snapshot from changed topology.
    if let Some(guard) = scratch {
        guard.check()?;
    }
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
        ("Pinned portable shortcut", &report.entry_paths.pinned),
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
    if let Some(system) = &report.system_app {
        println!(
            "System file observation: {} · execution origin {}",
            system.classification, system.execution_origin
        );
        println!(
            "  Slot: {} · policy: {} · local decisions: {} · trust: {}",
            system.slot_status,
            system.root_policy_match,
            system.local_decisions_status,
            system.local_trust
        );
        if let Some(hash) = &system.policy_sha256 {
            println!("  Policy SHA-256: {hash}");
        }
        if let Some(rule) = &system.selected_rule {
            println!(
                "  Matched build: {} · publisher {}",
                rule.digest, rule.publisher
            );
            println!(
                "  Allowed requests: {}",
                rule.allowed_requested_scopes.join(", ")
            );
            println!(
                "  Preapproved required: {}",
                rule.preapproved_required.join(", ")
            );
        }
        println!(
            "  Account: {} · profile: {}",
            system.account_status, system.profile_status
        );
        for reason in system.blockers.iter().chain(&system.unknowns) {
            println!("  {reason}");
        }
        for row in &system.required {
            println!(
                "  {} [{}]: {} ({})",
                row.scope, row.saved_decision, row.prospective_effect, row.reason_code
            );
        }
        println!("{}", system.limitations);
    }
    println!("{}", report.limitations);
    Ok(())
}

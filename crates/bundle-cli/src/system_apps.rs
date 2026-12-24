//! Read-only inventory and selected diagnosis of the canonical system slot.
//! Never take an arbitrary path, initialize a profile, or run a bundle.
use bundle_core::Result;
use serde::Serialize;
use std::{ffi::OsString, io::{self, Write}};

const HELP: &str = "bundle system-apps list --json\nbundle system-apps inspect ID --json";
const LIST_LIMIT: usize = 512 * 1024;
const INSPECT_LIMIT: usize = 256 * 1024;

fn output(report: &impl Serialize, limit: usize, ok: bool) -> Result<()> {
    let mut bytes = serde_json::to_vec(report)?;
    bytes.push(b'\n');
    if bytes.len() > limit {
        return Err("system application observation report exceeds its bounded size".into());
    }
    {
        let mut out = io::stdout().lock();
        out.write_all(&bytes)?;
        out.flush()?;
    }
    // Unknown/unavailable may provide a complete structured report, but is
    // not a successful empty inventory or an observed artifact.
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => { println!("{HELP}"); Ok(()) }
        [help] if help == "--help" || help == "-h" => { println!("{HELP}"); Ok(()) }
        [verb, json] if verb == "list" && json == "--json" => {
            let report = bundle_runtime::list_system_slots();
            let ok = matches!(report.status, "observed" | "absent");
            output(&report, LIST_LIMIT, ok)
        }
        [verb, id, json] if verb == "inspect" && json == "--json" => {
            let id = id.to_str().ok_or("expected canonical system application ID")?;
            // Invalid arguments are refused before any filesystem probe.
            bundle_runtime::validate_system_slot_id(id)?;
            let mut scratch = None;
            let mut report = bundle_runtime::inspect_system_slot_with_scratch(id, || {
                // An already valid >64 MiB selected slot may request exactly
                // the existing checked anonymous disk scratch path. Keep the
                // original witness alive until verification/diagnosis finish.
                let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
                guard.check().ok()?;
                let file = guard.file().try_clone().ok()?;
                scratch = Some(guard);
                Some(file)
            })?;
            if let Some(guard) = scratch {
                // Never present a successful earlier observation if the
                // scratch proof changed while doing this selected operation.
                if guard.check().is_err() {
                    report.invalidate_scratch();
                }
            }
            let ok = report.status == "observed";
            output(&report, INSPECT_LIMIT, ok)
        }
        _ => Err(HELP.into()),
    }
}

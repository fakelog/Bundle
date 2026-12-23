use bundle_core::Result;
use std::{
    ffi::OsString,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
};

const USAGE: &str = "bundle permissions revoke-all --plan FILE [--json]
bundle permissions revoke-all --sha256 DIGEST FILE --confirm [--json]";

pub(super) fn command(args: &[OsString]) -> Result<i32> {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let (args, json) = match args {
        [rest @ .., flag] if flag == "--json" => (rest, true),
        _ => (args, false),
    };
    let (path, expected) = match args {
        [flag, path] if flag == "--plan" => (path, None),
        [flag, digest, path, confirm] if flag == "--sha256" && confirm == "--confirm" => {
            (path, Some(super::expected_digest(super::text(digest)?)?))
        }
        _ => return Err(USAGE.into()),
    };
    // Do not interpret duplicated flags as a filename. Names beginning with
    // '-' can be supplied using './-name'; non-UTF-8 file names are accepted.
    if path.is_empty() || path.as_bytes().first() == Some(&b'-') {
        return Err(USAGE.into());
    }

    // Even verification can open filesystem scratch files. Keep both modes
    // (including a later digest mismatch) outside protected Bundle state.
    super::ops::check_package_verifier_scratch()
        .map_err(|_| "package verifier scratch location is unsafe or unavailable")?;
    let mut file = super::open_regular_bundle(Path::new(path))?;
    let report = bundle_runtime::withdraw_permissions(&mut file, expected.as_deref())?;
    let mut out = io::stdout().lock();
    if json {
        serde_json::to_writer(&mut out, &report)?;
        writeln!(out)?;
    } else {
        writeln!(out, "{} · {} · {}", report.id, report.sha256, report.status)?;
        for row in &report.scopes {
            writeln!(
                out,
                "{} [{}]: {} -> {} -> {}; local: {}",
                row.scope, row.kind, row.before, row.action, row.after, row.local_result
            )?;
            let count = |n: Option<usize>| n.map_or_else(|| "?".to_owned(), |n| n.to_string());
            if row.portal.status != "not_applicable" {
                writeln!(
                    out,
                    "  Portal: {} (listed {}, acknowledged {}, remaining {})",
                    row.portal.status,
                    count(row.portal.listed),
                    count(row.portal.acknowledged),
                    count(row.portal.remaining)
                )?;
            }
        }
        if expected.is_none() {
            writeln!(
                out,
                "Plan only: no decisions changed; the portal was not contacted."
            )?;
        } else {
            writeln!(
                out,
                "No instances stopped. Running applications and already-open handles are not withdrawn by this command."
            )?;
        }
    }
    out.flush()?;
    Ok(report.exit_code())
}

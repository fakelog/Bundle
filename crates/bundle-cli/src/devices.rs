//! Inspect or narrow a declared custom device, without executing the package.
use bundle_core::Result;
use std::{collections::BTreeSet, ffi::OsString};

const HELP: &str = "bundle devices list FILE NAME [--json]
bundle devices grant-paths [--sha256 DIGEST] FILE NAME -- /dev/node [...]
The grant is the entire replacement set. It never identifies a physical device.
For a typed serial selector (serial=true), select 1..16 unique exact eligible
/dev/ttyUSB<N> or /dev/ttyACM<N> paths from list, using a signed, locally trusted
build and mandatory --sha256 DIGEST from the reviewed list. This permits raw
serial data, termios/modem/break operations and hardware
control. No all-matching grant, automatic reselection or one-shot serial prompt.
Withdraw with bundle revoke FILE --device=NAME even when stored access is unknown.";

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{HELP}");
            Ok(())
        }
        [verb, file, name] if verb == "list" => list(file, name, false),
        [verb, file, name, flag] if verb == "list" && flag == "--json" => list(file, name, true),
        [verb, args @ ..] if verb == "grant-paths" => {
            let (expected, args) = match args {
                [flag, key, rest @ ..] if flag == "--sha256" => {
                    (Some(super::expected_digest(super::text(key)?)?), rest)
                }
                _ => (None, args),
            };
            let [file, name, delimiter, nodes @ ..] = args else {
                return Err(HELP.into());
            };
            if delimiter != "--" || !(1..=256).contains(&nodes.len()) {
                return Err(
                    "expected -- followed by 1..256 unique, currently eligible /dev paths".into(),
                );
            }
            let paths = nodes
                .iter()
                .map(|s| Ok(super::text(s)?.to_owned()))
                .collect::<Result<BTreeSet<_>>>()?;
            if paths.len() != nodes.len() {
                return Err("duplicate device path".into());
            }
            let name = super::text(name)?;
            bundle_runtime::grant_device_paths(
                &mut bundle_runtime::open_explain_input(file.as_ref())?,
                expected.as_deref(),
                name,
                &paths,
            )?;
            println!("device={name}: selected_paths ({})", paths.len());
            Ok(())
        }
        _ => Err(HELP.into()),
    }
}

fn list(file: &OsString, name: &OsString, json: bool) -> Result<()> {
    let report = bundle_runtime::device_inventory(
        &mut bundle_runtime::open_explain_input(file.as_ref())?,
        super::text(name)?,
    )?;
    if json {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "{} {} device={} ({}): {}",
            report.id,
            report.sha256,
            report.name,
            if report.required {
                "required"
            } else {
                "optional"
            },
            report.access_mode
        );
        println!("Selector: {}", report.selector);
        for node in &report.candidates {
            println!(
                "{}: {}",
                node.path,
                if node.selected {
                    "selected"
                } else {
                    "not selected"
                }
            );
        }
        for node in &report.stored_absent_paths {
            println!("{node}: selected, not currently eligible");
        }
        if report.candidates.is_empty() {
            println!("No eligible nodes found.");
        }
    }
    Ok(())
}

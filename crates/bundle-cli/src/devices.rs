//! Inspect or narrow a declared custom device, without executing the package.
use bundle_core::Result;
use std::{collections::BTreeSet, ffi::OsString};

const HELP: &str = "bundle devices list [--sha256 DIGEST] FILE NAME [--json]
bundle devices grant-paths [--sha256 DIGEST] FILE NAME -- /dev/node [...]
bundle devices grant-paths --sha256 DIGEST --if-state TOKEN FILE NAME -- /dev/node [...]
The grant is the entire replacement set. It never identifies a physical device.
For a typed serial selector (serial=true), select 1..16 unique exact eligible
/dev/ttyUSB<N> or /dev/ttyACM<N> paths from list, using a signed, locally trusted
build and mandatory --sha256 DIGEST from the reviewed list. For a conditional
replacement, pass the typed serial_state_sha256 token from a fresh exact-digest
JSON inventory with --if-state TOKEN. Unknown or changed state must be reloaded;
no automatic retry. The token is not authorization. This permits raw
serial data, termios/modem/break operations and hardware
control. No all-matching grant, automatic reselection or one-shot serial prompt.
Withdraw with bundle revoke FILE --device=NAME even when stored access is unknown.";

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{HELP}");
            Ok(())
        }
        [verb, args @ ..] if verb == "list" => {
            let (expected, args) = match args {
                [flag, key, rest @ ..] if flag == "--sha256" => {
                    (Some(super::expected_digest(super::text(key)?)?), rest)
                }
                _ => (None, args),
            };
            match args {
                [file, name] => list(file, name, expected.as_deref(), false),
                [file, name, flag] if flag == "--json" => {
                    list(file, name, expected.as_deref(), true)
                }
                _ => Err(HELP.into()),
            }
        }
        [verb, args @ ..] if verb == "grant-paths" => {
            let (expected, args) = match args {
                [flag, key, rest @ ..] if flag == "--sha256" => {
                    (Some(super::expected_digest(super::text(key)?)?), rest)
                }
                _ => (None, args),
            };
            let (if_state, args) = match args {
                [flag, token, rest @ ..] if flag == "--if-state" => {
                    let token = super::text(token)?;
                    if expected.is_none()
                        || token.len() != 64
                        || !token
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(
                            "expected --sha256 DIGEST and a canonical --if-state TOKEN".into()
                        );
                    }
                    (Some(token), rest)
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
            bundle_runtime::grant_device_paths_conditional(
                &mut bundle_runtime::open_explain_input(file.as_ref())?,
                expected.as_deref(),
                if_state,
                name,
                &paths,
            )?;
            println!("device={name}: selected_paths ({})", paths.len());
            Ok(())
        }
        _ => Err(HELP.into()),
    }
}

fn list(file: &OsString, name: &OsString, expected: Option<&str>, json: bool) -> Result<()> {
    let report = bundle_runtime::device_inventory_pinned(
        &mut bundle_runtime::open_explain_input(file.as_ref())?,
        expected,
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
        if let Some(publisher) = &report.publisher_sha256 {
            println!("Publisher SHA-256: {publisher}");
        }
        if let Some(token) = &report.serial_state_sha256 {
            println!("Serial state: {}", token.as_deref().unwrap_or("unknown"));
        }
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

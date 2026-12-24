//! Opt-in, local enterprise operations. Nothing makes policy global.
mod catalog;
mod deploy;
mod inventory;
mod kit;
mod permissions;
mod permissions_audit;
pub(crate) use permissions_audit::DiagnosticScratch;
pub(crate) mod policy;
mod retention;
mod system_policy;

use bundle_core::Result;

pub(crate) fn check_package_verifier_scratch() -> Result<()> {
    kit::check_verifier_scratch()
}
use serde::Serialize;
use std::{
    ffi::OsString,
    io::{self, Write},
    path::Path,
};

const HELP: &str = "bundle ops inventory --json [--verify]\n\
bundle ops policy check --policy POLICY [--verify] --json\n\
bundle ops permissions audit --policy POLICY [--expected-policy-sha256 SHA] [--expect FILE --expected-expect-sha256 SHA] --json -- FILE...\n\
bundle ops permissions baseline --policy POLICY --expected-policy-sha256 SHA --out NEW_EXPECTED.json --json -- FILE...\n\
bundle ops permissions plan FILE --policy POLICY --json\n\
bundle ops permissions grant FILE --policy POLICY --plan PLAN --expected-plan-sha256 SHA\n\
bundle ops system-policy candidate [--base-policy FILE --expected-base-sha256 SHA] [--preapprove DIGEST:SCOPE ...] --json -- FILE...\n\
bundle ops system-policy reduce --base-policy FILE --expected-base-sha256 SHA [--retire DIGEST ...] [--unapprove DIGEST:SCOPE ...] --json\n\
bundle ops system-policy review --base-policy BASE --expected-base-sha256 BASE_SHA --candidate-policy CAND --expected-candidate-sha256 CAND_SHA [--require-no-expansion] [--require-expanded-artifacts] --json [-- FILE...]\n\
bundle ops kit build OUT --policy POLICY -- FILE...\n\
bundle ops kit inspect KIT --policy POLICY --json\n\
bundle ops kit export-installed OUT --policy POLICY --selection SELECTION\n\
bundle ops catalog --help\n\
bundle ops deploy plan KIT --policy POLICY --json\n\
bundle ops deploy adopt KIT --policy POLICY --plan PLAN --expected-plan-sha256 SHA\n\
bundle ops deploy apply KIT --policy POLICY --plan PLAN [--expected-plan-sha256 SHA]\n\
bundle ops deploy rollback KIT --policy POLICY --plan PLAN [--expected-plan-sha256 SHA]";

fn output(value: &impl Serialize, code: i32) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    out.write_all(b"\n")?;
    out.flush()?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn options(args: &[OsString], policy_required: bool) -> Result<(bool, Option<&Path>)> {
    let (mut json, mut verify, mut policy) = (false, false, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" && !json {
            json = true;
        } else if arg == "--verify" && !verify {
            verify = true;
        } else if policy_required && arg == "--policy" && policy.is_none() {
            policy = Some(Path::new(args.next().ok_or(HELP)?));
        } else {
            return Err(HELP.into());
        }
    }
    if !json || policy_required != policy.is_some() {
        return Err(HELP.into());
    }
    Ok((verify, policy))
}

pub(crate) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{HELP}");
            Ok(())
        }
        [help] if help == "--help" || help == "-h" => {
            println!("{HELP}");
            Ok(())
        }
        [cmd, args @ ..] if cmd == "inventory" => {
            let (verify, _) = options(args, false)?;
            let (report, ok) = inventory::list(verify);
            output(&report, i32::from(!ok))
        }
        [cmd, verb, args @ ..] if cmd == "policy" && verb == "check" => {
            let (verify, policy) = options(args, true)?;
            let policy = policy.ok_or(HELP)?;
            match policy::Policy::load(policy) {
                Ok(policy) => {
                    let (report, code) = inventory::evaluate(&policy, verify);
                    output(&report, code)
                }
                Err(_) => output(&inventory::PolicyReport::input_error(), 1),
            }
        }
        [cmd, args @ ..] if cmd == "permissions" => permissions::command(args),
        [cmd, args @ ..] if cmd == "catalog" => catalog::command(args),
        [cmd, args @ ..] if cmd == "system-policy" => system_policy::command(args),
        [cmd, verb, args @ ..] if cmd == "kit" && verb == "export-installed" => {
            retention::command(args)
        }
        [cmd, args @ ..] if cmd == "kit" => kit::command(args),
        [cmd, args @ ..] if cmd == "deploy" => deploy::command(args),
        _ => Err(HELP.into()),
    }
}

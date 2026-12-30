//! User-scoped, explicit revision deployment. No process or system manager operations.
use bundle_core::Result;
use bundle_service::{Operation, PersonalStore, Plan};
use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

const HELP: &str = "Personal service deployment experiment (ordinary user; no execution)
  bundle service personal list [--json]
  bundle service personal info ID [--json]
  bundle service personal start-plan ID [--json]
  bundle service personal install-plan FILE [--json]
  bundle service personal install FILE --expected-plan-sha256 H --confirm [--json]
  bundle service personal update-plan FILE [--json]
  bundle service personal update FILE --expected-plan-sha256 H --confirm [--json]
  bundle service personal rollback-plan ID [--json]
  bundle service personal rollback ID --expected-plan-sha256 H --confirm [--json]
  bundle service personal remove-plan ID [--json]
  bundle service personal remove ID --expected-plan-sha256 H --confirm [--json]

Only signed service-v1 artifacts can be selected. The OS account's own private
store is separate from system service administration. Install/update/rollback
change the selected revision only, not service data; remove retains data and objects.
start-plan verifies the selected signed artifact without running it. This slice
has no start, stop, boot enrollment, or system-manager fallback.
";
fn text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "personal service identifier or token must be UTF-8".into())
}
fn hash(plan: &Plan, operation: Operation, expected: Option<&str>) -> Result<String> {
    if plan.operation != operation {
        return Err(
            "personal service plan operation differs; review the requested operation".into(),
        );
    }
    let actual = plan.hash()?;
    if let Some(expected) = expected
        && expected != actual
    {
        return Err("personal service plan changed; review again".into());
    }
    Ok(actual)
}
fn show(plan: Plan, operation: Operation, json: bool) -> Result<()> {
    let digest = hash(&plan, operation, None)?;
    super::output(
        &serde_json::json!({"plan_sha256":digest,"plan":plan}),
        json,
        0,
    )
}
fn operation(command: &OsStr) -> Operation {
    if command == "install" || command == "install-plan" {
        Operation::Install
    } else {
        Operation::Update
    }
}
pub(super) fn command(args: &[OsString]) -> Result<()> {
    let (args, json) = if let Some((last, prefix)) = args.split_last()
        && last == "--json"
    {
        (prefix, true)
    } else {
        (args, false)
    };
    match args {
        [] => print!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => print!("{HELP}"),
        [cmd] if cmd == "list" => super::output(&PersonalStore::open()?.list()?, json, 0)?,
        [cmd, id] if cmd == "info" => {
            super::output(&PersonalStore::open()?.info(text(id)?)?, json, 0)?
        }
        [cmd, id] if cmd == "start-plan" => {
            let plan = PersonalStore::open()?.plan_start(text(id)?)?;
            let digest = plan.hash()?;
            super::output(
                &serde_json::json!({"plan_sha256":digest,"plan":plan,"execution_attempted":false,"readiness_claimed":false}),
                json,
                0,
            )?;
        }
        [cmd, file] if cmd == "install-plan" || cmd == "update-plan" => {
            let snapshot = bundle_deploy::verify_service_candidate(Path::new(file))?;
            let plan = PersonalStore::open()?.plan_install(&snapshot)?;
            show(plan, operation(cmd), json)?;
        }
        [cmd, file, flag, reviewed, confirm]
            if (cmd == "install" || cmd == "update")
                && flag == "--expected-plan-sha256"
                && confirm == "--confirm" =>
        {
            let snapshot = bundle_deploy::verify_service_candidate(Path::new(file))?;
            let store = PersonalStore::open()?;
            let digest = hash(
                &store.plan_install(&snapshot)?,
                operation(cmd),
                Some(text(reviewed)?),
            )?;
            super::output(&store.apply_install(&snapshot, &digest)?, json, 0)?;
        }
        [cmd, id] if cmd == "rollback-plan" || cmd == "remove-plan" => {
            let store = PersonalStore::open()?;
            let id = text(id)?;
            if cmd == "rollback-plan" {
                show(store.plan_rollback(id)?, Operation::Rollback, json)?;
            } else {
                show(store.plan_remove(id)?, Operation::Remove, json)?;
            }
        }
        [cmd, id, flag, reviewed, confirm]
            if (cmd == "rollback" || cmd == "remove")
                && flag == "--expected-plan-sha256"
                && confirm == "--confirm" =>
        {
            let store = PersonalStore::open()?;
            let id = text(id)?;
            let reviewed = text(reviewed)?;
            let selection = if cmd == "rollback" {
                let digest = hash(
                    &store.plan_rollback(id)?,
                    Operation::Rollback,
                    Some(reviewed),
                )?;
                store.apply_rollback(id, &digest)?
            } else {
                let digest = hash(&store.plan_remove(id)?, Operation::Remove, Some(reviewed))?;
                store.apply_remove(id, &digest)?
            };
            super::output(&selection, json, 0)?;
        }
        _ => {
            return Err(
                "invalid personal service command (see bundle service personal --help)".into(),
            );
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mutation_has_exact_confirmed_grammar_and_no_execution_verb() {
        for args in [
            vec!["install", "file.bundle"],
            vec!["install", "file.bundle", "--expected-plan-sha256", "hash"],
            vec!["rollback", "org.example.x", "--confirm"],
            vec!["start", "org.example.x"],
            vec!["start-plan", "org.example.x", "--confirm"],
            vec!["stop", "org.example.x"],
            vec!["enable-boot", "org.example.x"],
        ] {
            let args: Vec<_> = args.into_iter().map(OsString::from).collect();
            assert!(command(&args).is_err());
        }
    }
}

//! Separate service authoring, exact root installation, disabled definition
//! and explicit fenced process lifecycle/standing boot configuration.
//! No desktop opener or trust enrollment.
mod activation_plan;
mod manager;
#[allow(dead_code)]
mod manager_jobs;
mod manager_transport;
mod personal;
mod store;
use bundle_core::{Result, service::Manifest};
use bundle_format::service::{self, IMAGE_OFFSET};
use bundle_fs_tree::ImageSection;
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::Path,
};

const HELP: &str =
    "Bundle service-v1 artifacts (tree-v1, static x86_64 ELF, non-executable package)
  bundle service pack ROOT --manifest JSON -o FILE
  bundle service sign FILE --key KEY -o FILE
  bundle service verify FILE [--json]
  bundle service plan FILE [--json]
  bundle service install FILE --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm [--json]
  bundle service activate-plan ID [--json]
  bundle service activate ID --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm [--json]
  bundle service start-plan ID [--json]
  bundle service start ID --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm [--json]
  bundle service restart-plan ID [--json]
  bundle service restart ID --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm [--json]
  bundle service status ID [--json]
  bundle service stop ID --expected-digest D --expected-publisher P --expected-activation-plan-sha256 A --confirm [--json]
  bundle service enable-boot-plan ID [--json]
  bundle service enable-boot ID --expected-digest D --expected-publisher P --expected-boot-plan-sha256 B --confirm [--json]
  bundle service disable-boot ID --expected-digest D --expected-publisher P --expected-activation-plan-sha256 A --expected-boot-plan-sha256 B --confirm [--json]
  bundle service deactivate-plan ID [--json]
  bundle service deactivate ID --expected-digest D --expected-publisher P --expected-deactivation-plan-sha256 R --confirm [--json]
  bundle service update-plan ID FILE [--json]
  bundle service rollback-plan ID [--json]
  bundle service remove-plan ID [--json]
  bundle service personal --help

Pack and sign are ordinary non-root authoring operations.
Verify supports root and ordinary users; verification is sealed in memory.
Unsigned verification is structural only. Plan and install require root, an
explicit signed-artifact policy and an exact reviewed install plan. Installation
materializes files only; it never creates units, reloads or starts services.
Activate-plan/activate are separate root-only disabled unit definition operations.
They do not start, enable at boot or establish payload readiness.
Start requires a fresh reviewed start plan and current positive authorization.
Restart additionally requires a fresh restart plan and the actual currently running
signed payload; a stopped unit is never started by restart.
Status and stop use exact historical ownership; stop requires its activation plan hash.
A successful start/restart means the actual signed payload was observed running, not ready.
Enable-boot-plan is a root-only read-only proposal for an exact qualified disabled offline-v2 unit.
Enable-boot requires exact fresh B and explicitly grants standing boot configuration, without starting.
Disable-boot reduces the exact historical A/D/P/B standing configuration without current policy trust.
Neither boot command loads, starts, stops or reloads a unit. No retry or automatic recovery.
Deactivate-plan observes exact historical disabled, unloaded and quiet ownership.
Deactivate requires fresh R and removes only the old generated unit and activation record.
It never implicitly stops/disables a service or removes installed code, data or config.
Update-plan, rollback-plan and remove-plan are root-only read-only revision proposals.
They require the selected definition to be completely absent, unloaded and quiet.
Update reviews a new signed target; rollback reviews the exact registered previous
revision with current admission. Remove reviews a logical tombstone without current
code/policy trust. They do not change revisions, materialize objects, or delete data.
No revision update, rollback or remove apply command is available in this slice.
See docs/service-v1.md for required administrator provisioning.";

fn regular(path: &Path) -> Result<std::fs::File> {
    // Explicit no-symlink regular O_PATH acquisition, native inode stamp,
    // authenticated procfd reopen and recheck. No opens of special input.
    bundle_deploy::native::open_service_candidate_input(path)
}

fn manifest(path: &Path) -> Result<Manifest> {
    let mut bytes = Vec::new();
    regular(path)?
        .take(u64::from(bundle_format::MAX_JSON) + 1)
        .read_to_end(&mut bytes)?;
    service::native_manifest(&bytes)
}

fn pack(root: &Path, manifest: &Manifest, output: &Path) -> Result<()> {
    manifest.validate()?;
    let expected_manifest = serde_json::to_vec(manifest)?;
    let author = bundle_fs_tree::prepare(root, output, &manifest.entrypoint)?;
    let mut image = author.pack_image()?;
    let mut stage = author.prepare_output()?;
    service::assemble(stage.file_mut(), &mut image, manifest)?;
    author.publish_data_output(stage, |file, plan, entry| {
        let checked = service::verify(file)?;
        let package = checked.package();
        if package.publisher().is_some()
            || package.offset() != IMAGE_OFFSET
            || package.size() != plan.image_size()
            || package.plan() != plan
            || package.manifest() != manifest
            || package.manifest().entrypoint != entry
            || package.manifest_bytes() != expected_manifest.as_slice()
        {
            return Err("assembled service differs from intended source tree or manifest".into());
        }
        Ok(ImageSection {
            offset: package.offset(),
            size: package.size(),
        })
    })
}

fn verify(path: &Path, json: bool) -> Result<()> {
    let checked = bundle_deploy::verify_service_candidate(path)?;
    let package = checked.package();
    let publisher = package.publisher().map(super::fingerprint);
    if json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "sha256": package.key(),
                "publisher_sha256": publisher,
                "signed": package.publisher().is_some(),
                "filesystem": bundle_fs::tree::NAME,
                "offset": package.offset(),
                "size": package.size(),
                "manifest": package.manifest(),
            }))?
        );
    } else {
        println!("service {} sha256={}", package.manifest().id, package.key());
        if let Some(publisher) = publisher {
            println!("OK (verified Ed25519 publisher {publisher}; not enrolled or installed)");
        } else {
            println!("OK (unsigned, SHA-256 and structure only; not installable)");
        }
    }
    Ok(())
}

fn output(report: &impl serde::Serialize, json: bool, code: i32) -> Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if json {
        serde_json::to_writer(&mut out, report)?;
    } else {
        serde_json::to_writer_pretty(&mut out, report)?;
    }
    out.write_all(b"\n")?;
    out.flush()?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn plan(path: &Path, json: bool) -> Result<()> {
    let admin = store::Administrator::acquire()?;
    let verified = bundle_deploy::verify_service_candidate(path)?;
    output(&store::plan(&admin, &verified)?, json, 0)
}

fn install(path: &Path, digest: &str, publisher: &str, plan_sha: &str, json: bool) -> Result<()> {
    // Validate the whole approval and authenticate the root caller before
    // opening the untrusted artifact or reading any store/policy state.
    store::validate_approval(digest, publisher, plan_sha, true)?;
    let attempt = || -> Result<store::InstallReceipt> {
        let admin = store::Administrator::acquire()?;
        let verified = bundle_deploy::verify_service_candidate(path)?;
        store::install(&admin, &verified, digest, publisher, plan_sha, true)
    };
    match attempt() {
        Ok(report) => output(&report, json, report.exit_code()),
        Err(error) => output(
            &serde_json::json!({
                "schema": 1, "operation": "service_install", "status": "blocked",
                "phase": "preflight", "expected_digest": digest,
                "expected_publisher": publisher, "expected_plan_sha256": plan_sha,
                "activation": false, "detail": error.to_string(),
            }),
            json,
            1,
        ),
    }
}

fn update_plan(id: &str, path: &Path, json: bool) -> Result<()> {
    // Explicit ID validation and the actual root gate precede any source
    // input acquisition. The signed manifest must match the requested ID.
    bundle_core::service::validate_id(id)?;
    let admin = store::Administrator::acquire()?;
    let verified = bundle_deploy::verify_service_candidate(path)?;
    output(&store::update_plan(&admin, id, &verified)?, json, 0)
}

fn activation_plan(id: &str, json: bool) -> Result<()> {
    output(&store::activation_plan(id)?, json, 0)
}
fn activate(id: &str, digest: &str, publisher: &str, plan_sha: &str, json: bool) -> Result<()> {
    let report = store::activate_definition(id, digest, publisher, plan_sha, true)?;
    output(&report, json, report.exit_code())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [cmd, rest @ ..] if cmd == "personal" => personal::command(rest)?,
        [cmd, root, mf, source, out, output]
            if cmd == "pack" && mf == "--manifest" && out == "-o" =>
        {
            service::require_author()?;
            pack(root.as_ref(), &manifest(source.as_ref())?, output.as_ref())?;
        }
        [cmd, path, key_flag, key, out, output]
            if cmd == "sign" && key_flag == "--key" && out == "-o" =>
        {
            service::require_author()?;
            service::sign(&mut regular(path.as_ref())?, key.as_ref(), output.as_ref())?;
        }
        [cmd, path] if cmd == "verify" => verify(path.as_ref(), false)?,
        [cmd, path, flag] if cmd == "verify" && flag == "--json" => verify(path.as_ref(), true)?,
        [cmd, path] if cmd == "plan" => plan(path.as_ref(), false)?,
        [cmd, path, flag] if cmd == "plan" && flag == "--json" => plan(path.as_ref(), true)?,
        [
            cmd,
            path,
            df,
            digest,
            pf,
            publisher,
            hf,
            plan_sha,
            confirm,
            tail @ ..,
        ] if cmd == "install"
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && hf == "--expected-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail, [flag] if flag == "--json")) =>
        {
            install(
                path.as_ref(),
                super::text(digest)?,
                super::text(publisher)?,
                super::text(plan_sha)?,
                !tail.is_empty(),
            )?;
        }
        [cmd, id] if cmd == "activate-plan" => activation_plan(super::text(id)?, false)?,
        [cmd, id, flag] if cmd == "activate-plan" && flag == "--json" => {
            activation_plan(super::text(id)?, true)?
        }
        [
            cmd,
            id,
            df,
            digest,
            pf,
            publisher,
            hf,
            plan_sha,
            confirm,
            tail @ ..,
        ] if cmd == "activate"
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && hf == "--expected-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail,[flag] if flag=="--json")) =>
        {
            activate(
                super::text(id)?,
                super::text(digest)?,
                super::text(publisher)?,
                super::text(plan_sha)?,
                !tail.is_empty(),
            )?;
        }
        [cmd, id] if cmd == "start-plan" => {
            output(&store::service_start_plan(super::text(id)?)?, false, 0)?;
        }
        [cmd, id, flag] if cmd == "start-plan" && flag == "--json" => {
            output(&store::service_start_plan(super::text(id)?)?, true, 0)?;
        }
        [cmd, id] if cmd == "restart-plan" => {
            output(&store::service_restart_plan(super::text(id)?)?, false, 0)?;
        }
        [cmd, id, flag] if cmd == "restart-plan" && flag == "--json" => {
            output(&store::service_restart_plan(super::text(id)?)?, true, 0)?;
        }
        [cmd, id] if cmd == "enable-boot-plan" => {
            output(&store::enable_boot_plan(super::text(id)?)?, false, 0)?;
        }
        [cmd, id, flag] if cmd == "enable-boot-plan" && flag == "--json" => {
            output(&store::enable_boot_plan(super::text(id)?)?, true, 0)?;
        }
        [
            cmd,
            id,
            df,
            digest,
            pf,
            publisher,
            bf,
            boot_sha,
            confirm,
            tail @ ..,
        ] if cmd == "enable-boot"
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && bf == "--expected-boot-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail,[flag] if flag=="--json")) =>
        {
            let report = store::enable_boot(
                super::text(id)?,
                super::text(digest)?,
                super::text(publisher)?,
                super::text(boot_sha)?,
                true,
            )?;
            output(&report, !tail.is_empty(), report.exit_code())?;
        }
        [
            cmd,
            id,
            df,
            digest,
            pf,
            publisher,
            af,
            activation_sha,
            bf,
            boot_sha,
            confirm,
            tail @ ..,
        ] if cmd == "disable-boot"
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && af == "--expected-activation-plan-sha256"
            && bf == "--expected-boot-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail,[flag] if flag=="--json")) =>
        {
            let report = store::disable_boot(
                super::text(id)?,
                super::text(digest)?,
                super::text(publisher)?,
                super::text(activation_sha)?,
                super::text(boot_sha)?,
                true,
            )?;
            output(&report, !tail.is_empty(), report.exit_code())?;
        }
        [cmd, id] if cmd == "deactivate-plan" => {
            output(&store::deactivate_plan(super::text(id)?)?, false, 0)?;
        }
        [cmd, id, flag] if cmd == "deactivate-plan" && flag == "--json" => {
            output(&store::deactivate_plan(super::text(id)?)?, true, 0)?;
        }
        [
            cmd,
            id,
            df,
            digest,
            pf,
            publisher,
            rf,
            removal_sha,
            confirm,
            tail @ ..,
        ] if cmd == "deactivate"
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && rf == "--expected-deactivation-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail,[flag] if flag=="--json")) =>
        {
            let report = store::deactivate(
                super::text(id)?,
                super::text(digest)?,
                super::text(publisher)?,
                super::text(removal_sha)?,
                true,
            )?;
            output(&report, !tail.is_empty(), report.exit_code())?;
        }
        [cmd, id, path] if cmd == "update-plan" && !path.as_encoded_bytes().starts_with(b"-") => {
            update_plan(super::text(id)?, path.as_ref(), false)?;
        }
        [cmd, id, path, flag]
            if cmd == "update-plan"
                && !path.as_encoded_bytes().starts_with(b"-")
                && flag == "--json" =>
        {
            update_plan(super::text(id)?, path.as_ref(), true)?;
        }
        [cmd, id] if cmd == "rollback-plan" => {
            output(&store::rollback_plan(super::text(id)?)?, false, 0)?;
        }
        [cmd, id, flag] if cmd == "rollback-plan" && flag == "--json" => {
            output(&store::rollback_plan(super::text(id)?)?, true, 0)?;
        }
        [cmd, id] if cmd == "remove-plan" => {
            output(&store::remove_plan(super::text(id)?)?, false, 0)?;
        }
        [cmd, id, flag] if cmd == "remove-plan" && flag == "--json" => {
            output(&store::remove_plan(super::text(id)?)?, true, 0)?;
        }
        [cmd, id] if cmd == "status" => {
            let report = store::service_status(super::text(id)?)?;
            output(&report, false, report.exit_code())?;
        }
        [cmd, id, flag] if cmd == "status" && flag == "--json" => {
            let report = store::service_status(super::text(id)?)?;
            output(&report, true, report.exit_code())?;
        }
        [
            cmd,
            id,
            df,
            digest,
            pf,
            publisher,
            hf,
            plan_sha,
            confirm,
            tail @ ..,
        ] if (cmd == "start" || cmd == "restart")
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && hf == "--expected-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail,[flag] if flag=="--json")) =>
        {
            let id = super::text(id)?;
            let digest = super::text(digest)?;
            let publisher = super::text(publisher)?;
            let plan_sha = super::text(plan_sha)?;
            let report = if cmd == "start" {
                store::start_service(id, digest, publisher, plan_sha, true)?
            } else {
                store::restart_service(id, digest, publisher, plan_sha, true)?
            };
            output(&report, !tail.is_empty(), report.exit_code())?;
        }
        [
            cmd,
            id,
            df,
            digest,
            pf,
            publisher,
            hf,
            activation_sha,
            confirm,
            tail @ ..,
        ] if cmd == "stop"
            && df == "--expected-digest"
            && pf == "--expected-publisher"
            && hf == "--expected-activation-plan-sha256"
            && confirm == "--confirm"
            && (tail.is_empty() || matches!(tail,[flag] if flag=="--json")) =>
        {
            let report = store::stop_service(
                super::text(id)?,
                super::text(digest)?,
                super::text(publisher)?,
                super::text(activation_sha)?,
                true,
            )?;
            output(&report, !tail.is_empty(), report.exit_code())?;
        }
        _ => return Err("invalid service command (see bundle service --help)".into()),
    }
    Ok(())
}

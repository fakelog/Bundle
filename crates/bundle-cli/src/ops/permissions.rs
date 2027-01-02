//! Explicit, hash-approved grants; never run as a side effect of other ops.
use super::{
    deploy::{hash, open_regular},
    output,
    policy::{Policy, Violation},
};
use crate::app::store::is_digest;
use bundle_core::Result;
use bundle_format::Package;
use bundle_runtime::{ReviewedState, ReviewedStates, batch_scope_allowed};
use serde::Serialize;
use std::{collections::BTreeSet, ffi::OsString, fs::File, io::Read, path::Path};

const LIMIT: u64 = 256 * 1024;
const USAGE: &str = "bundle ops permissions audit --policy POLICY [--expected-policy-sha256 SHA] [--expect FILE --expected-expect-sha256 SHA] --json -- FILE...\n\
bundle ops permissions baseline --policy POLICY --expected-policy-sha256 SHA --out NEW_EXPECTED.json --json -- FILE...\n\
bundle ops permissions plan FILE --policy POLICY --json\n\
bundle ops permissions grant FILE --policy POLICY --plan PLAN --expected-plan-sha256 APPROVED_SHA";

#[derive(Serialize)]
struct Row {
    name: String,
    state: ReviewedState,
    action: &'static str,
}
#[derive(Serialize)]
struct Plan {
    schema: u32,
    scope: &'static str,
    policy_sha256: String,
    id: String,
    digest: String,
    publisher_fingerprint: Option<String>,
    trust: &'static str,
    status: &'static str,
    policy_violations: Vec<Violation>,
    blockers: BTreeSet<&'static str>,
    required: Vec<Row>,
    optional_unchanged: BTreeSet<String>,
    legacy_unchanged: BTreeSet<String>,
}

fn manifest_pregrant_blocker(manifest: &bundle_core::Manifest) -> Option<&'static str> {
    manifest
        .live_file_chooser_shared_network_v1()
        .then_some("interactive_network_consent_required")
}

fn plan(file: &mut File, policy_path: &Path) -> Result<(Plan, Package, ReviewedStates)> {
    let (policy, bytes) = Policy::load_with_bytes(policy_path)?;
    let (package, view) = bundle_runtime::inspect_permissions(file)?;
    let trust = bundle_runtime::publisher_status(&package)?;
    let states = view.reviewed_required()?;
    let violations = policy.check(&package);
    let mut blockers = BTreeSet::new();
    if package.publisher.is_none() {
        blockers.insert("signed_build_required");
    }
    if trust != "trusted" {
        blockers.insert("pinned_publisher_required");
    }
    if !violations.is_empty() {
        blockers.insert("policy_violation");
    }
    // This compatibility mode requires the actual warned desktop network
    // decision, never a prospective reviewed bulk grant.
    if let Some(blocker) = manifest_pregrant_blocker(&package.manifest) {
        blockers.insert(blocker);
    }
    for (name, state) in &states {
        if !batch_scope_allowed(name) {
            blockers.insert("required_scope_not_supported");
        }
        if *state == ReviewedState::Denied {
            blockers.insert("required_permission_denied");
        }
        if *state == ReviewedState::RetryPending {
            blockers.insert("user_prompt_pending");
        }
    }
    let required = states
        .iter()
        .map(|(name, &state)| Row {
            name: name.clone(),
            state,
            action: if state == ReviewedState::Granted {
                "keep"
            } else if !blockers.is_empty() {
                "blocked"
            } else {
                "grant"
            },
        })
        .collect();
    let manifest = &package.manifest;
    let optional_unchanged = manifest
        .permission
        .iter()
        .flat_map(|r| r.optional.builtins())
        .map(|p| p.name().to_owned())
        .chain(
            manifest
                .devices()
                .filter(|(_, _, r)| !*r)
                .map(|(name, _, _)| format!("device={name}")),
        )
        .collect();
    let legacy_unchanged = manifest
        .permissions
        .iter()
        .map(|p| p.name().to_owned())
        .collect();
    let status = if !blockers.is_empty() {
        "blocked"
    } else if states.values().all(|s| *s == ReviewedState::Granted) {
        "noop"
    } else {
        "eligible"
    };
    Ok((
        Plan {
            schema: 1,
            scope: "approved_required_permissions",
            policy_sha256: hash(&bytes),
            id: manifest.id.clone(),
            digest: package.key(),
            publisher_fingerprint: package.publisher.as_ref().map(crate::fingerprint),
            trust,
            status,
            policy_violations: violations,
            blockers,
            required,
            optional_unchanged,
            legacy_unchanged,
        },
        package,
        states,
    ))
}

fn approved_bytes(path: &Path, expected: &str) -> Result<Vec<u8>> {
    if !is_digest(expected) {
        return Err("expected lowercase SHA-256 of independently approved plan bytes".into());
    }
    let file = open_regular(path)?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT || hash(&bytes) != expected {
        return Err("approved plan is oversized or its SHA-256 does not match".into());
    }
    Ok(bytes)
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if args.is_empty() || matches!(args, [help] if help == "--help" || help == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    if let [cmd, rest @ ..] = args
        && cmd == "audit"
    {
        return super::permissions_audit::command(rest);
    }
    if let [cmd, rest @ ..] = args
        && cmd == "baseline"
    {
        return super::permissions_audit::candidate_command(rest);
    }
    // SAFETY: geteuid has no arguments or preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err("run as the target non-root user".into());
    }
    match args {
        [cmd, file, flag, policy, json]
            if cmd == "plan" && flag == "--policy" && json == "--json" =>
        {
            let (report, _, _) = plan(&mut open_regular(Path::new(file))?, Path::new(policy))?;
            output(&report, if report.status == "blocked" { 2 } else { 0 })
        }
        [cmd, file, flag, policy, pflag, supplied, sflag, sha]
            if cmd == "grant"
                && flag == "--policy"
                && pflag == "--plan"
                && sflag == "--expected-plan-sha256" =>
        {
            let sha = sha.to_str().ok_or("invalid approval hash")?;
            let supplied = approved_bytes(Path::new(supplied), sha)?;
            let mut file = open_regular(Path::new(file))?;
            let (fresh, package, states) = plan(&mut file, Path::new(policy))?;
            // Match exact output() encoding, including newline. Never execute
            // supplied fields, even after their expected hash matches.
            let mut canonical = serde_json::to_vec(&fresh)?;
            canonical.push(b'\n');
            if supplied != canonical {
                return Err(
                    "approved plan is stale or is not canonical; review a fresh plan".into(),
                );
            }
            if fresh.status == "blocked" {
                return output(&fresh, 2);
            }
            let signer = package.publisher.as_ref().ok_or("signed build required")?;
            let outcome =
                bundle_runtime::grant_reviewed_required(&mut file, &fresh.digest, signer, &states)?;
            let failed = outcome.error.is_some();
            let status = if failed {
                if outcome.applied.is_empty() && outcome.unknown.is_empty() {
                    "error"
                } else {
                    "partial"
                }
            } else if outcome.applied.is_empty() {
                "noop"
            } else {
                "granted"
            };
            output(
                &serde_json::json!({"schema":1,"scope":"approved_required_permissions",
                "id":fresh.id,"digest":fresh.digest,"plan_sha256":sha,"status":status,"result":outcome}),
                i32::from(failed),
            )
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bundle_core::Manifest;

    #[test]
    fn shared_network_manifest_blocks_reviewed_pregrant_plan_only_in_exact_mode() {
        let shared: Manifest = serde_json::from_value(serde_json::json!({
            "version":1,"id":"org.example.Project","entrypoint":"app",
            "document_recipient":"profile-v2",
            "live_file_chooser":"directory-write-shared-network-v1",
            "permission":{"required":{"network":true},"optional":{"document-folders-write":true}}
        }))
        .unwrap();
        shared.validate().unwrap();
        assert_eq!(
            manifest_pregrant_blocker(&shared),
            Some("interactive_network_consent_required")
        );
        let ordinary: Manifest = serde_json::from_value(serde_json::json!({
            "version":1,"id":"org.example.Project","entrypoint":"app",
            "permission":{"required":{"network":true}}
        }))
        .unwrap();
        ordinary.validate().unwrap();
        assert_eq!(manifest_pregrant_blocker(&ordinary), None);
    }
}

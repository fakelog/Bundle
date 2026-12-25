//! Produce review input, not review authority. Keep the writable wire types
//! separate from the audit report and its private device-path observations.
use super::{
    Identity, InputError, MAX_FILES,
    baseline::Baseline,
    candidate_output::{self, Publication},
    candidate_paths::{Scratch, Topology},
};
use crate::{
    app::store::is_digest,
    ops::{
        deploy::{hash, open_regular},
        output,
        policy::Policy,
    },
};
use bundle_core::Result;
use bundle_format::Package;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

const USAGE: &str = "bundle ops permissions baseline --policy POLICY --expected-policy-sha256 APPROVED_POLICY_SHA --out NEW_EXPECTED.json --json -- FILE...";

struct Selection<'a> {
    policy: &'a Path,
    pin: &'a str,
    out: &'a Path,
    files: &'a [OsString],
}

fn selection(args: &[OsString]) -> Option<Selection<'_>> {
    let cut = args.iter().position(|arg| arg == "--")?;
    let files = &args[cut + 1..];
    if !(1..=MAX_FILES).contains(&files.len()) {
        return None;
    }
    let (mut policy, mut pin, mut out, mut json) = (None, None, None, false);
    let mut flags = args[..cut].iter();
    while let Some(arg) = flags.next() {
        match arg.to_str()? {
            "--policy" if policy.is_none() => policy = Some(Path::new(flags.next()?)),
            "--expected-policy-sha256" if pin.is_none() => pin = Some(flags.next()?.to_str()?),
            "--out" if out.is_none() => out = Some(Path::new(flags.next()?)),
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    let pin = pin?;
    if !json || !is_digest(pin) {
        return None;
    }
    Some(Selection {
        policy: policy?,
        pin,
        out: out?,
        files,
    })
}

#[derive(Serialize)]
struct Candidate<'a> {
    schema: u32,
    policy_sha256: &'a str,
    artifacts: Vec<CandidateArtifact>,
}

#[derive(Serialize)]
struct CandidateArtifact {
    id: String,
    digest: String,
    publisher_fingerprint: String,
    scopes: Vec<Scope>,
}

#[derive(Serialize)]
struct Scope {
    name: String,
    kind: &'static str,
    state: &'static str,
}

#[derive(Serialize)]
struct Blocker {
    id: String,
    digest: String,
    scope: String,
    state: &'static str,
}

#[derive(Serialize)]
struct Report {
    schema: u32,
    scope: &'static str,
    status: &'static str,
    approved: bool,
    policy_sha256: Option<String>,
    candidate_sha256: Option<String>,
    artifact_count: usize,
    readiness_blockers: Vec<Blocker>,
    input_errors: Vec<InputError>,
    violations: Vec<InputError>,
}

impl Report {
    fn new() -> Self {
        Self {
            schema: 1,
            scope: "persistent_permission_baseline_candidate",
            status: "error",
            approved: false,
            policy_sha256: None,
            candidate_sha256: None,
            artifact_count: 0,
            readiness_blockers: vec![],
            input_errors: vec![],
            violations: vec![],
        }
    }

    fn fail(&mut self, code: &'static str) -> Result<()> {
        self.input_errors.push(InputError {
            ordinal: None,
            code,
        });
        output(self, 1)
    }
}

enum Refusal {
    Error(&'static str),
    Violation(&'static str),
}

fn capture(
    policy: &Policy,
    package: &Package,
    identity: &Identity,
) -> std::result::Result<CandidateArtifact, Refusal> {
    let publisher_fingerprint = identity
        .publisher_fingerprint
        .as_ref()
        .ok_or(Refusal::Violation("signed_build_required"))?;
    // Admission is deliberately BEFORE opening persistent profile state:
    // schema 1 permits no named devices or selected-path expectations.
    if package.manifest.devices().next().is_some() {
        return Err(Refusal::Violation("custom_device_not_admitted"));
    }
    if let Some(violation) = policy.check(package).first() {
        return Err(Refusal::Violation(violation.code));
    }
    let snapshot = bundle_runtime::audit_persistent_permissions(package)
        .map_err(|error| Refusal::Error(error.code()))?;
    if snapshot.trust != "trusted" {
        return Err(Refusal::Violation("pinned_publisher_required"));
    }

    // A new/unknown row shape cannot silently change the generator into a
    // device inventory or make a missing permission look like approval.
    let mut declarations: BTreeMap<_, _> = package
        .manifest
        .builtins()
        .map(|permission| {
            let kind = if package.manifest.permission.is_none() {
                "legacy"
            } else if package.manifest.required(permission) {
                "required"
            } else {
                "optional"
            };
            (permission.name(), kind)
        })
        .collect();
    let mut scopes = Vec::with_capacity(declarations.len());
    for row in snapshot.rows {
        if row.device.is_some()
            || declarations.remove(row.name.as_str()) != Some(row.kind)
            || !policy.declaration_allowed(&identity.id, &row.name)
        {
            return Err(Refusal::Error("unexpected_audit_scope"));
        }
        scopes.push(Scope {
            name: row.name,
            kind: row.kind,
            state: row.state,
        });
    }
    if !declarations.is_empty() {
        return Err(Refusal::Error("incomplete_audit_snapshot"));
    }
    scopes.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(CandidateArtifact {
        id: identity.id.clone(),
        digest: identity.digest.clone(),
        publisher_fingerprint: publisher_fingerprint.clone(),
        scopes,
    })
}

pub(in crate::ops) fn command(args: &[OsString]) -> Result<()> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut report = Report::new();
    let Some(choose) = selection(args) else {
        return report.fail("invalid_arguments");
    };
    // SAFETY: uid getters have no arguments or preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return report.fail("target_non_root_user_required");
    }
    let Ok((policy, bytes)) = Policy::load_with_bytes(choose.policy) else {
        return report.fail("policy_invalid");
    };
    let policy_sha256 = hash(&bytes);
    report.policy_sha256 = Some(policy_sha256.clone());
    let approved_policy = choose.pin == policy_sha256;
    if !approved_policy {
        report.violations.push(InputError {
            ordinal: None,
            code: "policy_sha256_mismatch",
        });
    }
    let Ok(topology) = Topology::read() else {
        return report.fail("mount_topology_unavailable_or_unsafe");
    };
    // Retain the exact regular input FDs used for bounded classification
    // through immutable verification. Only an all-recognized-tree input
    // set can skip the optional legacy scratch/destination exclusion proof.
    // A legacy-looking or failed classification is not a tree authority.
    let sources: Vec<_> = choose
        .files
        .iter()
        .map(|path| {
            let mut file =
                open_regular(Path::new(path)).map_err(|_| "file_unreadable_or_not_regular")?;
            let preparation =
                bundle_runtime::prepare_snapshot(&mut file).map_err(|_| "verification_failed")?;
            Ok((file, preparation))
        })
        .collect::<Vec<std::result::Result<_, &'static str>>>();
    let all_tree = sources
        .iter()
        .all(|input| matches!(input, Ok((_, preparation)) if preparation.recognized_tree()));
    // A missing/unsafe scratch directory still disables disk snapshots.
    // No scratch root is introduced when every held input is a tree.
    let scratch = if all_tree {
        None
    } else {
        Scratch::prepare(&topology).ok()
    };
    if topology.check_current().is_err() {
        return report.fail("mount_topology_unavailable_or_unsafe");
    }
    let inputs: Vec<PathBuf> = std::iter::once(choose.policy.to_owned())
        .chain(choose.files.iter().map(PathBuf::from))
        .collect();
    // Pin and check the destination without creating it or a staging file.
    let destination = candidate_output::prepare(choose.out, &inputs, &topology, scratch.as_ref());
    if let Err(&code) = destination.as_ref() {
        report.input_errors.push(InputError {
            ordinal: None,
            code,
        });
    }
    let mut identities = BTreeSet::new();
    let mut admitted = BTreeMap::new();
    for (i, input) in sources.into_iter().enumerate() {
        let problem = |code| InputError {
            ordinal: Some(i + 1),
            code,
        };
        let (mut file, preparation) = match input {
            Ok(input) => input,
            Err(code) => {
                report.input_errors.push(problem(code));
                continue;
            }
        };
        let tree = preparation.recognized_tree();
        let selected = if tree { None } else { scratch.as_ref() };
        if topology.check_current().is_err()
            || selected.is_some_and(|scratch| scratch.check(&topology).is_err())
        {
            return report.fail("verification_scratch_unavailable_or_unsafe");
        }
        let Ok(package) = bundle_runtime::verify_snapshot_pinned_scratch_prepared(
            &mut file,
            selected.map(Scratch::file),
            preparation,
        ) else {
            report.input_errors.push(problem("verification_failed"));
            continue;
        };
        // A mutable tree-looking source must not switch to a legacy
        // snapshot to escape the original destination scratch exclusion.
        if tree && package.filesystem != bundle_fs::tree::NAME {
            report.input_errors.push(problem("verification_failed"));
            continue;
        }
        let identity = Identity::from_package(&package);
        if !identities.insert(identity.clone()) {
            report.input_errors.push(problem("duplicate_artifact"));
            continue;
        }
        if approved_policy {
            match capture(&policy, &package, &identity) {
                Ok(artifact) => {
                    admitted.insert(identity, artifact);
                }
                Err(Refusal::Violation(code)) => report.violations.push(problem(code)),
                Err(Refusal::Error(code)) => report.input_errors.push(problem(code)),
            }
        }
    }
    report.artifact_count = admitted.len();
    if !report.input_errors.is_empty() {
        return output(&report, 1);
    }
    if !report.violations.is_empty() {
        report.status = "violation";
        return output(&report, 2);
    }
    let Ok(destination) = destination else {
        return report.fail("output_unavailable");
    };

    let candidate = Candidate {
        schema: 1,
        policy_sha256: &policy_sha256,
        artifacts: admitted.into_values().collect(),
    };
    let Ok(mut encoded) = serde_json::to_vec(&candidate) else {
        return report.fail("candidate_encoding_failed");
    };
    encoded.push(b'\n');
    // This is the auditor's strict parser, applied to the very same buffer
    // sent to disk (including its newline). No intermediate reserialization.
    if let Err(code) = Baseline::parse_bytes(&encoded, &policy_sha256) {
        return report.fail(code);
    }
    for artifact in &candidate.artifacts {
        for row in &artifact.scopes {
            if row.kind == "required" && row.state != "granted" {
                report.readiness_blockers.push(Blocker {
                    id: artifact.id.clone(),
                    digest: artifact.digest.clone(),
                    scope: row.name.clone(),
                    state: row.state,
                });
            }
        }
    }
    let sha = hash(&encoded);
    match destination.publish(&encoded) {
        Ok(Publication::Created) => {
            report.status = "candidate_created";
            report.candidate_sha256 = Some(sha);
            output(&report, 0)
        }
        Ok(Publication::DurabilityUnknown) => {
            report.status = "published_durability_unknown";
            report.candidate_sha256 = Some(sha);
            output(&report, 1)
        }
        Ok(Publication::Unknown) => {
            report.status = "unknown";
            output(&report, 1)
        }
        Err(code) => report.fail(code),
    }
}

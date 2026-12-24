//! Exact transition comparison of two independently SHA-pinned schema-1
//! policy documents. Structural expansion is not a grant or a statement
//! about current trust, placement, permissions or execution.
use super::{
    MAX_FILES, PinnedPolicy, is_digest, load_pinned_policy,
    review_evidence::{self, Evidence},
};
use bundle_core::Result;
use bundle_runtime::{SystemPolicy, SystemPolicyBuild};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{self, Write},
    path::Path,
};

pub(super) const USAGE: &str = "bundle ops system-policy review --base-policy BASE --expected-base-sha256 BASE_SHA --candidate-policy CAND --expected-candidate-sha256 CAND_SHA [--require-no-expansion] [--require-expanded-artifacts] --json [-- FILE...]";
const MAX_REPORT_BYTES: usize = 256 * 1024;

struct Review<'a> {
    base: (&'a Path, &'a str),
    candidate: (&'a Path, &'a str),
    require_no_expansion: bool,
    require_expanded_artifacts: bool,
    files: &'a [OsString],
}

fn policy_path(value: &OsString) -> Result<&Path> {
    // A flag-looking filename must be given as a path (./--json). A second
    // control flag may not be consumed as a policy path by accident.
    if value.is_empty() || value.as_encoded_bytes().starts_with(b"--") {
        return Err(USAGE.into());
    }
    Ok(Path::new(value))
}

fn pin(value: &OsString) -> Result<&str> {
    let sha = value.to_str().ok_or(USAGE)?;
    if !is_digest(sha) {
        return Err(
            "expected exact lowercase SHA-256 of the independently reviewed policy bytes".into(),
        );
    }
    Ok(sha)
}

fn selection(args: &[OsString]) -> Result<Review<'_>> {
    let cut = args.iter().position(|arg| arg == "--");
    let (flags, files) = match cut {
        Some(cut) => {
            let files = &args[cut + 1..];
            if !(1..=MAX_FILES).contains(&files.len())
                || files.iter().any(|file| file.is_empty() || file == "--")
            {
                return Err(
                    "select 1 to 32 explicit Bundle files after --, or omit the delimiter".into(),
                );
            }
            if files.iter().collect::<BTreeSet<_>>().len() != files.len() {
                return Err("duplicate explicit artifact input".into());
            }
            (&args[..cut], files)
        }
        None => (args, &[][..]),
    };
    let (mut base, mut base_sha, mut candidate, mut candidate_sha) = (None, None, None, None);
    let (mut json, mut no_expansion, mut expanded_artifacts) = (false, false, false);
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--base-policy") if base.is_none() => {
                base = Some(policy_path(flags.next().ok_or(USAGE)?)?);
            }
            Some("--expected-base-sha256") if base_sha.is_none() => {
                base_sha = Some(pin(flags.next().ok_or(USAGE)?)?);
            }
            Some("--candidate-policy") if candidate.is_none() => {
                candidate = Some(policy_path(flags.next().ok_or(USAGE)?)?);
            }
            Some("--expected-candidate-sha256") if candidate_sha.is_none() => {
                candidate_sha = Some(pin(flags.next().ok_or(USAGE)?)?);
            }
            Some("--require-no-expansion") if !no_expansion => no_expansion = true,
            Some("--require-expanded-artifacts") if !expanded_artifacts => {
                expanded_artifacts = true
            }
            Some("--json") if !json => json = true,
            _ => return Err(USAGE.into()),
        }
    }
    if !json {
        return Err(USAGE.into());
    }
    Ok(Review {
        base: base.zip(base_sha).ok_or(USAGE)?,
        candidate: candidate.zip(candidate_sha).ok_or(USAGE)?,
        require_no_expansion: no_expansion,
        require_expanded_artifacts: expanded_artifacts,
        files,
    })
}

// The strict common parser has already rejected duplicate rows/scopes and
// noncanonical values. This is ordering normalization for comparison only.
// The raw original candidate bytes, not this map, go to the launch evaluator.
fn normalized(policy: &SystemPolicy) -> BTreeMap<String, SystemPolicyBuild> {
    policy
        .builds
        .iter()
        .cloned()
        .map(|mut build| {
            build.allowed_requested_scopes.sort_unstable();
            build.preapproved_required.sort_unstable();
            (build.digest.clone(), build)
        })
        .collect()
}

fn difference(a: &[String], b: &[String]) -> Vec<String> {
    let a: BTreeSet<_> = a.iter().map(String::as_str).collect();
    let b: BTreeSet<_> = b.iter().map(String::as_str).collect();
    a.difference(&b).map(|value| (*value).to_owned()).collect()
}

#[derive(Serialize)]
struct Changed {
    digest: String,
    before: SystemPolicyBuild,
    after: SystemPolicyBuild,
    publisher_changed: bool,
    allowed_requested_scopes_added: Vec<String>,
    allowed_requested_scopes_removed: Vec<String>,
    preapproved_required_added: Vec<String>,
    preapproved_required_removed: Vec<String>,
    expansion: bool,
    reduction: bool,
}

impl Changed {
    fn compare(before: &SystemPolicyBuild, after: &SystemPolicyBuild) -> Option<Self> {
        let publisher_changed = before.publisher != after.publisher;
        let allowed_requested_scopes_added = difference(
            &after.allowed_requested_scopes,
            &before.allowed_requested_scopes,
        );
        let allowed_requested_scopes_removed = difference(
            &before.allowed_requested_scopes,
            &after.allowed_requested_scopes,
        );
        let preapproved_required_added =
            difference(&after.preapproved_required, &before.preapproved_required);
        let preapproved_required_removed =
            difference(&before.preapproved_required, &after.preapproved_required);
        // A replacement signer removes one identity AND admits another.
        // Do not silently interpret a changed fingerprint as key rotation.
        let expansion = publisher_changed
            || !allowed_requested_scopes_added.is_empty()
            || !preapproved_required_added.is_empty();
        let reduction = publisher_changed
            || !allowed_requested_scopes_removed.is_empty()
            || !preapproved_required_removed.is_empty();
        if !expansion && !reduction {
            return None;
        }
        Some(Self {
            digest: before.digest.clone(),
            before: before.clone(),
            after: after.clone(),
            publisher_changed,
            allowed_requested_scopes_added,
            allowed_requested_scopes_removed,
            preapproved_required_added,
            preapproved_required_removed,
            expansion,
            reduction,
        })
    }
}

#[derive(Serialize)]
struct CandidateArtifact<'a> {
    digest: &'a str,
    publisher: &'a str,
    status: &'static str,
    artifact: Option<&'a Evidence>,
}

#[derive(Serialize)]
struct Gate {
    requested: bool,
    status: &'static str,
}
impl Gate {
    fn new(requested: bool, condition: bool) -> Self {
        Self {
            requested,
            status: if !requested {
                "not_requested"
            } else if condition {
                "passed"
            } else {
                "failed"
            },
        }
    }
    fn failed(&self) -> bool {
        self.requested && self.status == "failed"
    }
}

#[derive(Serialize)]
struct Gates {
    require_no_expansion: Gate,
    require_expanded_artifacts: Gate,
}

#[derive(Serialize)]
struct Report<'a> {
    schema: u32,
    operation: &'static str,
    id: &'a str,
    base_sha256: &'a str,
    candidate_sha256: &'a str,
    unchanged_retained_count: usize,
    added: Vec<SystemPolicyBuild>,
    retired: Vec<SystemPolicyBuild>,
    changed: Vec<Changed>,
    expansion: bool,
    reduction: bool,
    candidate_artifacts: Vec<CandidateArtifact<'a>>,
    expanded_artifacts_missing: Vec<&'a str>,
    blocked_artifacts: Vec<&'a str>,
    gates: Gates,
    status: &'static str,
}

fn compare<'a>(
    choice: &'a Review<'_>,
    id: &'a str,
    before: &BTreeMap<String, SystemPolicyBuild>,
    after: &'a BTreeMap<String, SystemPolicyBuild>,
    evidence: &'a BTreeMap<String, Evidence>,
) -> Report<'a> {
    // BTreeMap ordering fixes every row order independently of input JSON,
    // parser order, whitespace or supplied file argument order.
    let added: Vec<_> = after
        .iter()
        .filter(|(digest, _)| !before.contains_key(*digest))
        .map(|(_, build)| build.clone())
        .collect();
    let retired: Vec<_> = before
        .iter()
        .filter(|(digest, _)| !after.contains_key(*digest))
        .map(|(_, build)| build.clone())
        .collect();
    let mut changed = Vec::new();
    let mut unchanged_retained_count = 0;
    let mut expanding = BTreeSet::new();
    for (digest, build) in after {
        if let Some(old) = before.get(digest) {
            if let Some(delta) = Changed::compare(old, build) {
                if delta.expansion {
                    expanding.insert(digest.as_str());
                }
                changed.push(delta);
            } else {
                unchanged_retained_count += 1;
            }
        } else {
            // Even a newly admitted digest with an empty permission ceiling
            // is a structural expansion of the executable identity set.
            expanding.insert(digest.as_str());
        }
    }
    let expansion = !expanding.is_empty();
    let reduction = !retired.is_empty() || changed.iter().any(|delta| delta.reduction);
    let candidate_artifacts: Vec<_> = after
        .values()
        .map(|row| {
            let artifact = evidence.get(&row.digest);
            let status = match artifact {
                None => "not_supplied",
                Some(artifact) if artifact.compatible() => "verified_compatible",
                Some(_) => "verified_blocked",
            };
            CandidateArtifact {
                digest: &row.digest,
                publisher: &row.publisher,
                status,
                artifact,
            }
        })
        .collect();
    let expanded_artifacts_missing: Vec<_> = expanding
        .into_iter()
        .filter(|digest| !evidence.contains_key(*digest))
        .collect();
    let blocked_artifacts: Vec<_> = evidence
        .iter()
        .filter(|(_, artifact)| !artifact.compatible())
        .map(|(digest, _)| digest.as_str())
        .collect();
    let gates = Gates {
        require_no_expansion: Gate::new(choice.require_no_expansion, !expansion),
        require_expanded_artifacts: Gate::new(
            choice.require_expanded_artifacts,
            expanded_artifacts_missing.is_empty() && blocked_artifacts.is_empty(),
        ),
    };
    let failed = gates.require_no_expansion.failed() || gates.require_expanded_artifacts.failed();
    Report {
        schema: 1,
        operation: "system_policy_review",
        id,
        base_sha256: choice.base.1,
        candidate_sha256: choice.candidate.1,
        unchanged_retained_count,
        added,
        retired,
        changed,
        expansion,
        reduction,
        candidate_artifacts,
        expanded_artifacts_missing,
        blocked_artifacts,
        gates,
        status: if failed { "gate_failed" } else { "passed" },
    }
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let choice = selection(args)?;
    // SAFETY: credential queries have no preconditions. Like candidate and
    // reduce, never read the operator's selected inputs as root/setuid.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("system policy review requires the target non-root user".into());
    }
    let base = load_pinned_policy(choice.base.0, choice.base.1, "base")?;
    let PinnedPolicy {
        bytes: candidate_bytes,
        policy: candidate,
    } = load_pinned_policy(choice.candidate.0, choice.candidate.1, "candidate")?;
    if base.policy.id != candidate.id || base.policy.schema != candidate.schema {
        return Err(
            "base and candidate system policies must have the same application ID and schema"
                .into(),
        );
    }
    let evidence = review_evidence::collect(choice.files, &candidate, &candidate_bytes)?;
    let before = normalized(&base.policy);
    let after = normalized(&candidate);
    let report = compare(&choice, &candidate.id, &before, &after, &evidence.rows);
    let code = if report.gates.require_no_expansion.failed()
        || report.gates.require_expanded_artifacts.failed()
    {
        2
    } else {
        0
    };
    // No stdout at all until all document/artifact validation, report
    // construction, hard size bound and final scratch proof have passed.
    let mut bytes = serde_json::to_vec(&report)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_REPORT_BYTES {
        return Err("system policy review report exceeds 256 KiB including final newline".into());
    }
    evidence.check()?;
    {
        let mut out = io::stdout().lock();
        out.write_all(&bytes)?;
        out.flush()?;
    }
    // Report completion is valid even when a requested gate fails. An I/O
    // error above returns exit 1, never a successful or gate-failure report.
    if code != 0 {
        drop(report);
        drop(evidence);
        std::process::exit(code);
    }
    Ok(())
}

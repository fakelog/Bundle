//! File-selected, read-only audit. Only path-free wire types are serializable.
//! Do not use state initialization, live resource inventory or launch preflight.
mod baseline;
mod candidate;
mod candidate_output;
mod candidate_paths;

pub(super) use candidate::command as candidate_command;

/// The system explanation can use the same checked anonymous snapshot root
/// as the baseline candidate, without preparing an output or changing state.
pub(crate) struct DiagnosticScratch {
    topology: candidate_paths::Topology,
    scratch: candidate_paths::Scratch,
}
impl DiagnosticScratch {
    pub(crate) fn prepare() -> Result<Self> {
        let topology = candidate_paths::Topology::read()?;
        let scratch = candidate_paths::Scratch::prepare(&topology)?;
        Ok(Self { topology, scratch })
    }
    pub(crate) fn file(&self) -> &std::fs::File {
        self.scratch.file()
    }
    pub(crate) fn check(&self) -> Result<()> {
        Ok(self.scratch.check(&self.topology)?)
    }
}

use super::{
    deploy::{hash, open_regular},
    output,
    policy::{Policy, Violation},
};
use crate::app::store::is_digest;
use baseline::{Baseline, ExpectedArtifact};
use bundle_core::Result;
use bundle_format::Package;
use bundle_runtime::{DeviceGrantMode, PersistentAuditRow, audit_persistent_permissions};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::Path,
};

const MAX_FILES: usize = 128;
const USAGE: &str = "bundle ops permissions audit --policy POLICY [--expected-policy-sha256 SHA] [--expect FILE --expected-expect-sha256 SHA] --json -- FILE...";

struct Selection<'a> {
    policy: &'a Path,
    policy_pin: Option<&'a str>,
    expect: Option<(&'a Path, &'a str)>,
    files: &'a [OsString],
}

fn selection(args: &[OsString]) -> Option<Selection<'_>> {
    let cut = args.iter().position(|arg| arg == "--")?;
    let files = &args[cut + 1..];
    if !(1..=MAX_FILES).contains(&files.len()) {
        return None;
    }
    let (mut policy, mut expected, mut policy_pin, mut expect_pin) = (None, None, None, None);
    let mut json = false;
    let mut flags = args[..cut].iter();
    while let Some(arg) = flags.next() {
        match arg.to_str()? {
            "--json" if !json => json = true,
            "--policy" if policy.is_none() => policy = Some(Path::new(flags.next()?)),
            "--expect" if expected.is_none() => expected = Some(Path::new(flags.next()?)),
            "--expected-policy-sha256" if policy_pin.is_none() => {
                policy_pin = Some(flags.next()?.to_str()?);
            }
            "--expected-expect-sha256" if expect_pin.is_none() => {
                expect_pin = Some(flags.next()?.to_str()?);
            }
            _ => return None,
        }
    }
    if !json
        || policy_pin.is_some_and(|s| !is_digest(s))
        || expect_pin.is_some_and(|s| !is_digest(s))
        || expected.is_some() != expect_pin.is_some()
    {
        return None;
    }
    Some(Selection {
        policy: policy?,
        policy_pin,
        expect: expected.zip(expect_pin),
        files,
    })
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Identity {
    id: String,
    digest: String,
    publisher_fingerprint: Option<String>,
}

impl Identity {
    fn from_package(package: &Package) -> Self {
        Self {
            id: package.manifest.id.clone(),
            digest: package.key(),
            publisher_fingerprint: package.publisher.as_ref().map(crate::fingerprint),
        }
    }
}

#[derive(Serialize)]
struct Row {
    name: String,
    kind: &'static str,
    state: &'static str,
    granted: bool,
    declaration_allowed: Option<bool>,
    mode: Option<&'static str>,
    selected_path_count: Option<usize>,
    policy_violations: BTreeSet<&'static str>,
    mismatches: BTreeSet<&'static str>,
}
#[derive(Serialize)]
struct Artifact {
    #[serde(flatten)]
    identity: Identity,
    verified: bool,
    trust: &'static str,
    admission: &'static str,
    policy_violations: Vec<Violation>,
    signer_violations: BTreeSet<&'static str>,
    rows: Vec<Row>,
    // Expected scope not present in the verified manifest. Never echo paths.
    missing_scopes: BTreeSet<String>,
    readiness_blockers: BTreeMap<String, &'static str>,
    errors: BTreeSet<&'static str>,
}

impl Artifact {
    fn observe(
        package: &Package,
        identity: Identity,
        policy: Option<&Policy>,
        expected: Option<&ExpectedArtifact>,
    ) -> Self {
        let mut artifact = Self {
            identity,
            verified: true,
            trust: "unknown",
            admission: "unknown",
            policy_violations: policy.map_or_else(Vec::new, |policy| policy.check(package)),
            signer_violations: BTreeSet::new(),
            rows: vec![],
            missing_scopes: BTreeSet::new(),
            readiness_blockers: BTreeMap::new(),
            errors: BTreeSet::new(),
        };
        if package.publisher.is_none() {
            artifact.signer_violations.insert("signed_build_required");
        }
        let snapshot = match audit_persistent_permissions(package) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                // A failed profile read cannot undo a definite policy/signature
                // violation. The report as a whole is nevertheless unknown.
                if !artifact.policy_violations.is_empty() || !artifact.signer_violations.is_empty()
                {
                    artifact.admission = "denied";
                }
                artifact.errors.insert(error.code());
                return artifact;
            }
        };
        artifact.trust = snapshot.trust;
        if snapshot.trust != "trusted" {
            artifact
                .signer_violations
                .insert("pinned_publisher_required");
        }
        artifact.admission =
            if !artifact.policy_violations.is_empty() || !artifact.signer_violations.is_empty() {
                "denied"
            } else if policy.is_some() {
                "admitted"
            } else {
                // The observed bytes do not have their required approval identity.
                "unknown"
            };
        let mut names = BTreeSet::new();
        for observed in snapshot.rows {
            let row = summarize(observed, policy, &artifact.identity.id, expected);
            names.insert(row.name.clone());
            if row.kind == "required" && !row.granted {
                artifact
                    .readiness_blockers
                    .insert(row.name.clone(), row.state);
            }
            artifact.rows.push(row);
        }
        artifact.rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if let Some(expected) = expected {
            artifact.missing_scopes = expected
                .scope_names()
                .filter(|name| !names.contains(*name))
                .map(str::to_owned)
                .collect();
        }
        artifact
    }

    fn baseline_drift(&self) -> bool {
        !self.missing_scopes.is_empty() || self.rows.iter().any(|row| !row.mismatches.is_empty())
    }
    fn policy_failure(&self) -> bool {
        self.admission == "denied"
            || self
                .rows
                .iter()
                .any(|row| !row.policy_violations.is_empty())
    }
}

fn summarize(
    observed: PersistentAuditRow,
    policy: Option<&Policy>,
    id: &str,
    expected: Option<&ExpectedArtifact>,
) -> Row {
    let mode = observed.device.as_ref().map(DeviceGrantMode::as_str);
    let selected = match &observed.device {
        Some(DeviceGrantMode::SelectedPaths(paths)) => Some(paths),
        _ => None,
    };
    let mismatches = expected.map_or_else(BTreeSet::new, |approved| {
        approved.compare(
            &observed.name,
            observed.kind,
            observed.state,
            mode,
            selected,
        )
    });
    let declaration_allowed = policy.map(|policy| policy.declaration_allowed(id, &observed.name));
    let granted = observed.state == "granted";
    let mut policy_violations = BTreeSet::new();
    if granted && declaration_allowed == Some(false) {
        policy_violations.insert("forbidden_persistent_grant");
    }
    Row {
        name: observed.name,
        kind: observed.kind,
        state: observed.state,
        granted,
        declaration_allowed,
        mode,
        selected_path_count: mode.map(|_| selected.map_or(0, BTreeSet::len)),
        policy_violations,
        mismatches,
    }
}

#[derive(Serialize)]
struct InputError {
    ordinal: Option<usize>,
    code: &'static str,
}

#[derive(Serialize)]
struct Difference {
    #[serde(flatten)]
    identity: Identity,
    code: &'static str,
}

#[derive(Serialize)]
struct Report {
    schema: u32,
    scope: &'static str,
    selection: &'static str,
    policy_sha256: Option<String>,
    policy_approval_status: &'static str,
    policy_violations: BTreeSet<&'static str>,
    expect_sha256: Option<String>,
    baseline_status: &'static str,
    status: &'static str,
    artifacts: Vec<Artifact>,
    input_errors: Vec<InputError>,
    baseline_mismatches: Vec<Difference>,
}

impl Report {
    fn new() -> Self {
        Self {
            schema: 1,
            scope: "persistent_permission_audit",
            selection: "files",
            policy_sha256: None,
            policy_approval_status: "unknown",
            policy_violations: BTreeSet::new(),
            expect_sha256: None,
            baseline_status: "not_supplied",
            status: "unknown",
            artifacts: vec![],
            input_errors: vec![],
            baseline_mismatches: vec![],
        }
    }
    fn fail(&mut self, code: &'static str, status: &'static str, exit: i32) -> Result<()> {
        self.input_errors.push(InputError {
            ordinal: None,
            code,
        });
        self.status = status;
        output(self, exit)
    }
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut report = Report::new();
    let Some(selected) = selection(args) else {
        return report.fail("invalid_arguments", "unknown", 1);
    };
    if selected.expect.is_some() {
        report.baseline_status = "unknown";
    }
    // SAFETY: geteuid takes no arguments. The policy state is user-specific.
    if unsafe { libc::geteuid() } == 0 {
        return report.fail("target_non_root_user_required", "unknown", 1);
    }
    let Ok((policy, bytes)) = Policy::load_with_bytes(selected.policy) else {
        return report.fail("policy_invalid", "unknown", 1);
    };
    let digest = hash(&bytes);
    report.policy_sha256 = Some(digest.clone());
    let policy_mismatch = selected.policy_pin.is_some_and(|pin| pin != digest);
    report.policy_approval_status = match selected.policy_pin {
        None => "not_pinned",
        Some(_) if policy_mismatch => "mismatch",
        Some(_) => "match",
    };
    if policy_mismatch {
        report.policy_violations.insert("policy_sha256_mismatch");
    }
    // Keep checking inputs and observational state for higher-priority
    // errors, but do not evaluate admission using unapproved policy bytes.
    let authority = (!policy_mismatch).then_some(&policy);
    let baseline = if let Some((path, approved)) = selected.expect {
        let b = match Baseline::load(path, approved, &digest) {
            Ok(b) => b,
            Err(code) => return report.fail(code, "unknown", 1),
        };
        report.expect_sha256 = Some(approved.to_owned());
        Some(b)
    } else {
        None
    };

    // The verifier may use temporary storage even when the command itself
    // only reads. Refuse scratch locations in protected persistent XDG roots.
    if super::check_package_verifier_scratch().is_err() {
        return report.fail("verification_scratch_unavailable_or_unsafe", "unknown", 1);
    }
    // Validate the baseline inputs regardless of the policy pin, but do not
    // claim a comparison against an unapproved policy.
    let baseline = baseline.filter(|_| authority.is_some());
    let mut identities = BTreeSet::new();
    for (index, path) in selected.files.iter().enumerate() {
        let error = |code| InputError {
            ordinal: Some(index + 1),
            code,
        };
        let Ok(mut file) = open_regular(Path::new(path)) else {
            report
                .input_errors
                .push(error("file_unreadable_or_not_regular"));
            continue;
        };
        let Ok(package) = bundle_runtime::verify_snapshot(&mut file) else {
            report.input_errors.push(error("verification_failed"));
            continue;
        };
        let identity = Identity::from_package(&package);
        if !identities.insert(identity.clone()) {
            report.input_errors.push(error("duplicate_artifact"));
            continue;
        }
        let expected = identity.publisher_fingerprint.as_deref().and_then(|fp| {
            baseline
                .as_ref()?
                .artifact(&identity.id, &identity.digest, fp)
        });
        report
            .artifacts
            .push(Artifact::observe(&package, identity, authority, expected));
    }
    report
        .artifacts
        .sort_unstable_by(|a, b| a.identity.cmp(&b.identity));
    let unknown = !report.input_errors.is_empty()
        || report.artifacts.is_empty()
        || report.artifacts.iter().any(|item| !item.errors.is_empty());
    if let Some(baseline) = &baseline
        && !unknown
    {
        let approved: BTreeSet<_> = baseline
            .identities()
            .map(|(id, digest, fp)| Identity {
                id: id.to_owned(),
                digest: digest.to_owned(),
                publisher_fingerprint: Some(fp.to_owned()),
            })
            .collect();
        // Missing or additional identities are reported only for a complete
        // observation. A failed input could be exactly the "missing" one.
        for identity in approved.symmetric_difference(&identities) {
            report.baseline_mismatches.push(Difference {
                identity: identity.clone(),
                code: if approved.contains(identity) {
                    "missing_artifact"
                } else {
                    "unexpected_artifact"
                },
            });
        }
        report.baseline_status = if !report.baseline_mismatches.is_empty()
            || report.artifacts.iter().any(Artifact::baseline_drift)
        {
            "mismatch"
        } else {
            "match"
        };
    }
    let (status, exit) = if unknown {
        ("unknown", 1)
    } else if policy_mismatch
        || report.baseline_status == "mismatch"
        || report.artifacts.iter().any(Artifact::policy_failure)
    {
        ("violation", 2)
    } else if report
        .artifacts
        .iter()
        .any(|item| !item.readiness_blockers.is_empty())
    {
        ("not_ready", 3)
    } else {
        ("pass", 0)
    };
    report.status = status;
    output(&report, exit)
}

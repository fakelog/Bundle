//! Offline system-policy candidates and transition review. Additions verify
//! explicitly selected artifacts and current local trust; reductions touch
//! only a SHA-pinned policy. Review observes exact pinned policy bytes and
//! optional explicit artifacts, without any trust or admission side effects.
//! No administrator path is opened for writing; stdout is a review document.
mod review;
mod review_evidence;
use super::{DiagnosticScratch, deploy::hash, kit::FileStamp};
use crate::app::store::is_digest;
use bundle_core::{Permission, Result};
use bundle_format::Package;
use bundle_runtime::{
    MAX_SYSTEM_POLICY_BYTES, SystemPolicy, SystemPolicyBuild, batch_scope_allowed,
    check_candidate_publisher, check_system_policy, open_system_policy_candidate_input,
    parse_system_policy, prepare_snapshot, verify_snapshot_pinned_scratch_prepared,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{self, Read, Write},
    path::Path,
};

const MAX_FILES: usize = 32;
const USAGE: &str = "bundle ops system-policy candidate [--base-policy FILE --expected-base-sha256 SHA] [--preapprove DIGEST:SCOPE ...] --json -- FILE...";
const REDUCE_USAGE: &str = "bundle ops system-policy reduce --base-policy FILE --expected-base-sha256 SHA [--retire DIGEST ...] [--unapprove DIGEST:SCOPE ...] --json";
const MAX_UNAPPROVALS: usize = MAX_FILES * 5;

struct Selection<'a> {
    base: Option<(&'a Path, &'a str)>,
    approvals: BTreeMap<String, BTreeSet<String>>,
    files: &'a [OsString],
}

fn selection(args: &[OsString]) -> Result<Selection<'_>> {
    let cut = args.iter().position(|arg| arg == "--").ok_or(USAGE)?;
    let files = &args[cut + 1..];
    if !(1..=MAX_FILES).contains(&files.len()) {
        return Err("select 1 to 32 explicit Bundle files after --".into());
    }
    let (mut base, mut expected, mut json) = (None, None, false);
    let mut approvals = BTreeMap::<String, BTreeSet<String>>::new();
    let mut flags = args[..cut].iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--base-policy") if base.is_none() => {
                base = Some(Path::new(flags.next().ok_or(USAGE)?));
            }
            Some("--expected-base-sha256") if expected.is_none() => {
                let sha = flags.next().and_then(|s| s.to_str()).ok_or(USAGE)?;
                if !is_digest(sha) {
                    return Err("expected exact lowercase SHA-256 of reviewed base bytes".into());
                }
                expected = Some(sha);
            }
            Some("--preapprove") => {
                let value = flags.next().and_then(|s| s.to_str()).ok_or(USAGE)?;
                let (digest, scope) = value.split_once(':').ok_or("expected DIGEST:SCOPE")?;
                if !is_digest(digest) || !batch_scope_allowed(scope) {
                    return Err(
                        "expected exact digest and canonical required builtin preapproval scope"
                            .into(),
                    );
                }
                if !approvals
                    .entry(digest.to_owned())
                    .or_default()
                    .insert(scope.to_owned())
                {
                    return Err("duplicate explicit preapproval".into());
                }
                if approvals.len() > MAX_FILES {
                    return Err("too many explicit preapproval digests".into());
                }
            }
            Some("--json") if !json => json = true,
            _ => return Err(USAGE.into()),
        }
    }
    if !json || base.is_some() != expected.is_some() {
        return Err(USAGE.into());
    }
    Ok(Selection {
        base: base.zip(expected),
        approvals,
        files,
    })
}

/// Exact independently SHA-pinned bytes, not a file-path or administrator
/// authority. Keep the original bytes for the common launch policy evaluator.
struct PinnedPolicy {
    bytes: Vec<u8>,
    policy: SystemPolicy,
}

fn load_pinned_policy(path: &Path, approved_sha: &str, role: &str) -> Result<PinnedPolicy> {
    let mut file = open_system_policy_candidate_input(path)
        .map_err(|_| format!("cannot safely open explicit {role} policy"))?;
    let before = FileStamp::read(&file)?;
    if before.len() > MAX_SYSTEM_POLICY_BYTES as u64 {
        return Err(format!("{role} policy exceeds 128 KiB").into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_SYSTEM_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("cannot read explicit {role} policy"))?;
    if bytes.len() as u64 != before.len() || FileStamp::read(&file)? != before {
        return Err(format!("{role} policy changed while being read").into());
    }
    if hash(&bytes) != approved_sha {
        return Err(format!(
            "{role} policy SHA-256 does not match the independently reviewed bytes"
        )
        .into());
    }
    let policy = parse_system_policy(&bytes)?;
    Ok(PinnedPolicy { bytes, policy })
}

fn load_base(path: &Path, approved_sha: &str) -> Result<SystemPolicy> {
    Ok(load_pinned_policy(path, approved_sha, "base")?.policy)
}

// Reduction is deliberately a separate parser/operation: no artifact
// arguments, new rules, new approval, replacement ceiling, or apply path.
struct Reduction<'a> {
    base: (&'a Path, &'a str),
    retire: BTreeSet<String>,
    unapprove: BTreeMap<String, BTreeSet<String>>,
}

fn reduction(args: &[OsString]) -> Result<Reduction<'_>> {
    let (mut base, mut expected, mut json) = (None, None, false);
    let mut retire = BTreeSet::new();
    let mut unapprove = BTreeMap::<String, BTreeSet<String>>::new();
    let mut count = 0usize;
    let mut flags = args.iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--base-policy") if base.is_none() => {
                let path = flags.next().ok_or(REDUCE_USAGE)?;
                // A flag-looking filename must be spelled as a path, e.g.
                // ./--json. Never consume a second control flag as input.
                if path.is_empty() || path.as_encoded_bytes().starts_with(b"--") {
                    return Err(REDUCE_USAGE.into());
                }
                base = Some(Path::new(path));
            }
            Some("--expected-base-sha256") if expected.is_none() => {
                let value = flags.next().and_then(|s| s.to_str()).ok_or(REDUCE_USAGE)?;
                if !is_digest(value) {
                    return Err("expected exact lowercase SHA-256 of reviewed base bytes".into());
                }
                expected = Some(value);
            }
            Some("--retire") => {
                let digest = flags.next().and_then(|s| s.to_str()).ok_or(REDUCE_USAGE)?;
                if !is_digest(digest) {
                    return Err("expected exact lowercase Bundle digest to retire".into());
                }
                if !retire.insert(digest.to_owned()) {
                    return Err("duplicate explicit retirement".into());
                }
                if retire.len() > MAX_FILES {
                    return Err("too many explicit retirement digests".into());
                }
            }
            Some("--unapprove") => {
                let value = flags.next().and_then(|s| s.to_str()).ok_or(REDUCE_USAGE)?;
                let (digest, scope) = value.split_once(':').ok_or("expected DIGEST:SCOPE")?;
                if !is_digest(digest) || !batch_scope_allowed(scope) {
                    return Err(
                        "expected exact digest and canonical required builtin preapproval scope"
                            .into(),
                    );
                }
                if !unapprove
                    .entry(digest.to_owned())
                    .or_default()
                    .insert(scope.to_owned())
                {
                    return Err("duplicate explicit preapproval removal".into());
                }
                count += 1;
                if unapprove.len() > MAX_FILES || count > MAX_UNAPPROVALS {
                    return Err("too many explicit preapproval removals".into());
                }
            }
            Some("--json") if !json => json = true,
            _ => return Err(REDUCE_USAGE.into()),
        }
    }
    if !json || (retire.is_empty() && unapprove.is_empty()) {
        return Err(REDUCE_USAGE.into());
    }
    if retire.iter().any(|digest| unapprove.contains_key(digest)) {
        return Err("cannot retire and unapprove the same build".into());
    }
    if retire.len() + unapprove.len() > MAX_FILES {
        return Err("too many distinct explicit reduction digests".into());
    }
    let base = base.zip(expected).ok_or(REDUCE_USAGE)?;
    Ok(Reduction {
        base,
        retire,
        unapprove,
    })
}

fn validate_removals(base: &SystemPolicy, choice: &Reduction<'_>) -> Result<()> {
    // Validate every requested action against the full strict base before
    // editing a clone. Nothing unknown, already absent or overlapping is
    // treated as a successful no-op.
    let originals: BTreeMap<_, _> = base
        .builds
        .iter()
        .map(|build| (build.digest.as_str(), build))
        .collect();
    for digest in &choice.retire {
        if !originals.contains_key(digest.as_str()) {
            return Err("retirement digest is not in the reviewed base policy".into());
        }
    }
    if choice.retire.len() == originals.len() {
        return Err("schema 1 requires at least one retained build; withdraw the system policy separately through the administrator".into());
    }
    for (digest, scopes) in &choice.unapprove {
        if choice.retire.contains(digest) {
            return Err("cannot retire and unapprove the same build".into());
        }
        let original = originals
            .get(digest.as_str())
            .ok_or("preapproval removal digest is not in the reviewed base policy")?;
        for scope in scopes {
            if !original.preapproved_required.contains(scope) {
                return Err(
                    "preapproval removal must name an existing approval on the retained build"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

// Independent semantic postcondition against the ORIGINAL base and exact
// requested removals, after reparsing the actual bytes with the launch
// policy parser. No trust/artifact lookup is involved in this proof.
fn prove_reduction(
    base: &SystemPolicy,
    output: &SystemPolicy,
    choice: &Reduction<'_>,
) -> Result<()> {
    const NOT_REDUCED: &str = "candidate is not the exact monotonic system policy reduction";
    if output.schema != base.schema || output.id != base.id {
        return Err(NOT_REDUCED.into());
    }
    let expected: BTreeSet<_> = base
        .builds
        .iter()
        .filter(|build| !choice.retire.contains(&build.digest))
        .map(|build| build.digest.as_str())
        .collect();
    let actual: BTreeSet<_> = output
        .builds
        .iter()
        .map(|build| build.digest.as_str())
        .collect();
    if expected != actual || output.builds.len() != expected.len() {
        return Err(NOT_REDUCED.into());
    }
    for retained in &output.builds {
        let original = base
            .builds
            .iter()
            .find(|old| old.digest == retained.digest)
            .ok_or(NOT_REDUCED)?;
        let old_allowed: BTreeSet<_> = original.allowed_requested_scopes.iter().collect();
        let new_allowed: BTreeSet<_> = retained.allowed_requested_scopes.iter().collect();
        if retained.publisher != original.publisher || old_allowed != new_allowed {
            return Err(NOT_REDUCED.into());
        }
        let explicitly_removed = choice.unapprove.get(&original.digest);
        let expected_approval: BTreeSet<_> = original
            .preapproved_required
            .iter()
            .filter(|scope| !explicitly_removed.is_some_and(|scopes| scopes.contains(*scope)))
            .collect();
        let actual_approval: BTreeSet<_> = retained.preapproved_required.iter().collect();
        if expected_approval != actual_approval {
            return Err(NOT_REDUCED.into());
        }
    }
    Ok(())
}

fn reduce(args: &[OsString]) -> Result<()> {
    let choice = reduction(args)?;
    // SAFETY: credential queries take no arguments. Never read the selected
    // policy as root or a different effective account; no write is needed.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("system policy reduction requires the target non-root user".into());
    }
    let base = load_base(choice.base.0, choice.base.1)?;
    validate_removals(&base, &choice)?;
    let mut candidate = base.clone();
    candidate
        .builds
        .retain(|build| !choice.retire.contains(&build.digest));
    for build in &mut candidate.builds {
        if let Some(remove) = choice.unapprove.get(&build.digest) {
            build
                .preapproved_required
                .retain(|scope| !remove.contains(scope));
        }
        // Canonical ordering only: retained ceilings, identities and all
        // unselected preapprovals keep exactly their existing semantics.
        build.allowed_requested_scopes.sort_unstable();
        build.preapproved_required.sort_unstable();
    }
    candidate
        .builds
        .sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
    let mut bytes = serde_json::to_vec(&candidate)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_SYSTEM_POLICY_BYTES {
        return Err("candidate policy exceeds 128 KiB including final newline".into());
    }
    let parsed = parse_system_policy(&bytes)?;
    prove_reduction(&base, &parsed, &choice)?;

    // Only the complete validated JSON is written to stdout. This is an
    // unapproved review artifact, not a policy installed or applied by us.
    let mut stderr = io::stderr().lock();
    writeln!(
        stderr,
        "Unapproved system policy reduction candidate; no artifact, current trust or installed-state verification; no actual permissions or policy changed."
    )?;
    writeln!(stderr, "base_sha256={}", choice.base.1)?;
    writeln!(stderr, "candidate_sha256={}", hash(&bytes))?;
    writeln!(stderr, "retained_builds={}", parsed.builds.len())?;
    for digest in &choice.retire {
        writeln!(stderr, "retired_digest={digest}")?;
    }
    for (digest, scopes) in &choice.unapprove {
        for scope in scopes {
            writeln!(stderr, "unapproved={digest}:{scope}")?;
        }
    }
    if !choice.retire.is_empty() {
        writeln!(
            stderr,
            "Retiring an active or rollback build blocks its future supported system-slot launches only after an administrator deploys the reviewed policy."
        )?;
    }
    writeln!(
        stderr,
        "Independently review and approve these exact bytes before administrator placement. No saved grant, portal right or running process was changed."
    )?;
    stderr.flush()?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    stdout.flush()?;
    Ok(())
}

fn package(path: &Path, scratch: &mut Option<DiagnosticScratch>) -> Result<Package> {
    let mut file = open_system_policy_candidate_input(path)
        .map_err(|_| "cannot safely open explicit Bundle input")?;
    // Bind scratch selection and the copy to the same held FD and its
    // sampled footer/length. Classification confers no authority: runtime
    // still verifies the actual immutable snapshot and requires sealed trees.
    let preparation =
        prepare_snapshot(&mut file).map_err(|_| "immutable Bundle verification failed")?;
    let tree = preparation.recognized_tree();
    if preparation.needs_disk_scratch() && scratch.is_none() {
        *scratch = Some(
            DiagnosticScratch::prepare()
                .map_err(|_| "large verification snapshot requires safe pinned disk scratch")?,
        );
    }
    // Preserve the existing legacy scratch checks, but do not acquire or
    // consult a stale disk-scratch witness for a recognized tree input.
    let selected = if tree { None } else { scratch.as_ref() };
    if let Some(guard) = selected {
        guard.check().map_err(|_| "verification scratch changed")?;
    }
    let package = verify_snapshot_pinned_scratch_prepared(
        &mut file,
        selected.map(DiagnosticScratch::file),
        preparation,
    )
    .map_err(|_| "immutable Bundle verification failed")?;
    if tree && package.filesystem != bundle_fs::tree::NAME {
        return Err("immutable Bundle verification failed".into());
    }
    if let Some(guard) = selected {
        guard.check().map_err(|_| "verification scratch changed")?;
    }
    Ok(package)
}

fn select_rule(
    package: &Package,
    approvals: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<SystemPolicyBuild> {
    let digest = package.key();
    let publisher = package
        .publisher
        .as_ref()
        .ok_or("new system build must be signed")?;
    if package.manifest.devices().next().is_some() {
        return Err("named device requests are not supported by system application policy".into());
    }
    let scopes: BTreeSet<_> = package
        .manifest
        .builtins()
        .map(|p| p.name().to_owned())
        .collect();
    let preapproved = approvals.remove(&digest).unwrap_or_default();
    for name in &preapproved {
        let p = Permission::parse(name)?;
        if !batch_scope_allowed(name)
            || p.name() != name.as_str()
            || !scopes.contains(name)
            || !package.manifest.required(p)
        {
            return Err(
                "preapproval must name an actual grouped required builtin of the selected build"
                    .into(),
            );
        }
    }
    Ok(SystemPolicyBuild {
        digest,
        publisher: crate::fingerprint(publisher),
        allowed_requested_scopes: scopes.into_iter().collect(),
        preapproved_required: preapproved.into_iter().collect(),
    })
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if args.is_empty() || matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}\n{REDUCE_USAGE}\n{}", review::USAGE);
        return Ok(());
    }
    let [verb, args @ ..] = args else {
        return Err(USAGE.into());
    };
    if verb == "review" {
        return review::command(args);
    }
    if verb == "reduce" {
        if matches!(args, [flag] if flag == "--help" || flag == "-h") {
            println!("{REDUCE_USAGE}");
            return Ok(());
        }
        return reduce(args);
    }
    if verb != "candidate" {
        return Err(USAGE.into());
    }
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut chosen = selection(args)?;
    // SAFETY: identity calls have no preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("system policy candidate requires the target non-root user".into());
    }
    let mut base = chosen
        .base
        .map(|(path, sha)| load_base(path, sha))
        .transpose()?;
    let retained = base.as_ref().map_or(0, |p| p.builds.len());
    if retained + chosen.files.len() > MAX_FILES {
        return Err("total system policy build count exceeds 32".into());
    }
    let mut digests: BTreeSet<String> = base
        .as_ref()
        .map(|policy| {
            policy
                .builds
                .iter()
                .map(|build| build.digest.clone())
                .collect()
        })
        .unwrap_or_default();
    let mut packages = Vec::with_capacity(chosen.files.len());
    let mut scratch = None;
    let mut rules = Vec::new();
    let mut id = base.as_ref().map(|policy| policy.id.clone());
    let mut signer = None;
    for (index, path) in chosen.files.iter().enumerate() {
        let package = package(Path::new(path), &mut scratch)
            .map_err(|e| format!("artifact {}: {e}", index + 1))?;
        if let Some(id) = &id {
            if id != &package.manifest.id {
                return Err(
                    "all selected artifacts and the base policy must have the same application ID"
                        .into(),
                );
            }
        } else {
            id = Some(package.manifest.id.clone());
        }
        let current = package.publisher.ok_or("new system build must be signed")?;
        if signer.is_some_and(|previous| previous != current) {
            return Err(
                "new artifacts do not share the one current publisher pin for this ID".into(),
            );
        }
        signer = Some(current);
        if !digests.insert(package.key()) {
            return Err(
                "duplicate or colliding Bundle digest; existing rules are never replaced".into(),
            );
        }
        // Explicit new digest:scope requests only. Base rows are never used
        // as a source of preapproval for a newly selected artifact.
        rules.push(
            select_rule(&package, &mut chosen.approvals)
                .map_err(|e| format!("artifact {}: {e}", index + 1))?,
        );
        packages.push(package);
    }
    if !chosen.approvals.is_empty() {
        return Err("preapproval digest must identify a newly selected artifact, not a base-only or unknown build".into());
    }

    let id = id.ok_or("missing verified application ID")?;
    let signer = signer.ok_or("missing verified publisher")?;
    let mut candidate = base.take().unwrap_or_else(|| SystemPolicy {
        schema: 1,
        id,
        builds: Vec::new(),
    });
    let rotated = candidate
        .builds
        .iter()
        .any(|old| old.publisher != crate::fingerprint(&signer));
    candidate.builds.extend(rules);
    // Only ordering changes for carried-forward rows; their declarations,
    // exact publisher fingerprints, digests and preapprovals remain intact.
    for build in &mut candidate.builds {
        build.allowed_requested_scopes.sort_unstable();
        build.preapproved_required.sort_unstable();
    }
    candidate
        .builds
        .sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
    let mut bytes = serde_json::to_vec(&candidate)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_SYSTEM_POLICY_BYTES {
        return Err("candidate policy exceeds 128 KiB including final newline".into());
    }

    // Use the strict owned parser and evaluate the exact output bytes for
    // EVERY newly verified package using the launch's own admission rules.
    // Existing base rows are structurally validated, not attested artifacts.
    parse_system_policy(&bytes)?;
    for package in &packages {
        check_system_policy(&bytes, &candidate.id, package)?;
    }
    if let Some(guard) = &scratch {
        guard.check().map_err(|_| "verification scratch changed")?;
    }
    check_candidate_publisher(&candidate.id, &signer)
        .map_err(|_| "existing exact local publisher pin is missing, untrusted, changed or busy")?;

    // stdout carries the complete review artifact, without logging or BOM.
    // This is not an automatic approval hash; the administrator must review
    // and independently approve the exact candidate bytes before placement.
    let sha = hash(&bytes);
    let mut stderr = io::stderr().lock();
    writeln!(
        stderr,
        "Unapproved system policy candidate; no trust, permissions or installation changed."
    )?;
    writeln!(stderr, "candidate_sha256={sha}")?;
    if retained != 0 {
        writeln!(
            stderr,
            "Retained {retained} base rules; their old artifacts and current trust were NOT verified."
        )?;
    }
    if rotated {
        writeln!(
            stderr,
            "Base includes a different publisher. Key rotation/rollback requires independent trust; no preapproval was transferred."
        )?;
    }
    stderr.flush()?;
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

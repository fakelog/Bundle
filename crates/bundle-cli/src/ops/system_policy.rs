//! Offline candidate generation only. All new artifacts are explicitly
//! selected, verified from immutable snapshots and currently locally trusted.
//! No administrator path is opened for writing; stdout is a review document.
use super::{DiagnosticScratch, deploy::hash, kit::FileStamp};
use crate::app::store::is_digest;
use bundle_core::{Permission, Result};
use bundle_format::Package;
use bundle_runtime::{
    MAX_SYSTEM_POLICY_BYTES, SystemPolicy, SystemPolicyBuild, batch_scope_allowed,
    check_candidate_publisher, check_system_policy, open_system_policy_candidate_input,
    parse_system_policy, verify_snapshot_pinned_scratch,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{self, Read, Write},
    path::Path,
};

const MAX_FILES: usize = 32;
const MEMFD_LIMIT: u64 = 64 * 1024 * 1024;
const USAGE: &str = "bundle ops system-policy candidate [--base-policy FILE --expected-base-sha256 SHA] [--preapprove DIGEST:SCOPE ...] --json -- FILE...";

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

fn load_base(path: &Path, approved_sha: &str) -> Result<SystemPolicy> {
    let mut file = open_system_policy_candidate_input(path)
        .map_err(|_| "cannot safely open explicit base policy")?;
    let before = FileStamp::read(&file)?;
    if before.len() > MAX_SYSTEM_POLICY_BYTES as u64 {
        return Err("base policy exceeds 128 KiB".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_SYSTEM_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read explicit base policy")?;
    if bytes.len() as u64 != before.len() || FileStamp::read(&file)? != before {
        return Err("base policy changed while being read".into());
    }
    if hash(&bytes) != approved_sha {
        return Err("base policy SHA-256 does not match the independently reviewed bytes".into());
    }
    parse_system_policy(&bytes)
}

fn package(path: &Path, scratch: &mut Option<DiagnosticScratch>) -> Result<Package> {
    let mut file = open_system_policy_candidate_input(path)
        .map_err(|_| "cannot safely open explicit Bundle input")?;
    let size = file.metadata()?.len();
    if size > MEMFD_LIMIT && scratch.is_none() {
        *scratch = Some(
            DiagnosticScratch::prepare()
                .map_err(|_| "large verification snapshot requires safe pinned disk scratch")?,
        );
    }
    if let Some(guard) = scratch.as_ref() {
        guard.check().map_err(|_| "verification scratch changed")?;
    }
    // No named signature temporaries or HOME/TMPDIR fallback. A small
    // input that grows across the threshold fails closed if no pin exists.
    let package =
        verify_snapshot_pinned_scratch(&mut file, scratch.as_ref().map(DiagnosticScratch::file))
            .map_err(|_| "immutable Bundle verification failed")?;
    if let Some(guard) = scratch.as_ref() {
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
        println!("{USAGE}");
        return Ok(());
    }
    let [verb, args @ ..] = args else {
        return Err(USAGE.into());
    };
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

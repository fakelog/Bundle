//! Independent evidence for the explicitly supplied candidate artifacts.
//! Verification proves the immutable selected bytes/signature and evaluates
//! only the exact reviewed candidate policy, never local publisher trust,
//! permission state, installation, system admission or launch readiness.
use super::{DiagnosticScratch, MAX_FILES, package};
use bundle_core::{Manifest, Permission, Result};
use bundle_format::Package;
use bundle_runtime::{SystemPolicy, check_system_policy};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::Path,
};

#[derive(Serialize)]
struct Declared {
    legacy: Vec<&'static str>,
    required: Vec<&'static str>,
    optional: Vec<&'static str>,
}

fn names(permissions: impl Iterator<Item = Permission>) -> Vec<&'static str> {
    // Normalize canonical built-in names, not a reserialization of the
    // possibly repetitive legacy list or any private named-device selector.
    permissions
        .map(Permission::name)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

impl Declared {
    fn read(manifest: &Manifest) -> Self {
        let legacy = names(manifest.permissions.iter().copied());
        let (required, optional) = manifest.permission.as_ref().map_or_else(
            || (Vec::new(), Vec::new()),
            |requests| {
                (
                    names(requests.required.builtins()),
                    names(requests.optional.builtins()),
                )
            },
        );
        Self {
            legacy,
            required,
            optional,
        }
    }
}

/// Only path-free exact-build evidence may be serialized. In particular,
/// never retain an input path, entrypoint, device selector, trust state,
/// verifier error, or unrelated policy identity here.
#[derive(Serialize)]
pub(super) struct Evidence {
    digest: String,
    publisher: String,
    signature_verified: bool,
    declared: Declared,
    named_devices_detected: bool,
    status: &'static str,
    reason: Option<&'static str>,
}

impl Evidence {
    fn read(
        package: &Package,
        digest: String,
        publisher: &[u8; 32],
        candidate: &SystemPolicy,
        exact_bytes: &[u8],
    ) -> Self {
        // The same complete strict policy parser/evaluator used for the
        // actual package in launch admission. No shadow evaluator: a valid
        // signed artifact may be blocked (including a different signer).
        let compatible = check_system_policy(exact_bytes, &candidate.id, package).is_ok();
        Self {
            digest,
            publisher: crate::fingerprint(publisher),
            signature_verified: true,
            declared: Declared::read(&package.manifest),
            named_devices_detected: package.manifest.devices().next().is_some(),
            status: if compatible {
                "verified_compatible"
            } else {
                "verified_blocked"
            },
            reason: if compatible {
                None
            } else {
                Some("blocked_by_policy")
            },
        }
    }

    pub(super) fn compatible(&self) -> bool {
        self.status == "verified_compatible"
    }
}

/// Retain the existing checked anonymous verification scratch guard until
/// the caller finishes building and checking its whole report. Never
/// prepare scratch for a policy-only review or an empty evidence selection.
pub(super) struct CollectedEvidence {
    pub(super) rows: BTreeMap<String, Evidence>,
    scratch: Option<DiagnosticScratch>,
}

impl CollectedEvidence {
    pub(super) fn check(&self) -> Result<()> {
        if let Some(scratch) = &self.scratch {
            scratch
                .check()
                .map_err(|_| "artifact verification scratch changed")?;
        }
        Ok(())
    }
}

pub(super) fn collect(
    files: &[OsString],
    candidate: &SystemPolicy,
    exact_bytes: &[u8],
) -> Result<CollectedEvidence> {
    if files.len() > MAX_FILES {
        return Err("select at most 32 explicit Bundle artifacts for policy review".into());
    }
    let mut evidence = CollectedEvidence {
        rows: BTreeMap::new(),
        scratch: None,
    };
    if !files.is_empty() {
        // SAFETY: credential queries take no arguments. Independently
        // enforce the review operation's non-root identity at this boundary.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid {
            return Err("artifact evidence review requires the target non-root user".into());
        }
    }

    for (index, selected) in files.iter().enumerate() {
        let ordinal = index + 1;
        // Reuse the existing strictly opened immutable package verifier,
        // including safe pinned scratch for large input. Do not invoke
        // the candidate-generation publisher/trust or policy-building path.
        let package = package(Path::new(selected), &mut evidence.scratch).map_err(|_| {
            format!("artifact {ordinal}: cannot verify explicitly selected Bundle input")
        })?;
        if package.manifest.id != candidate.id {
            return Err(format!(
                "artifact {ordinal}: application ID does not match candidate policy"
            )
            .into());
        }
        let publisher = package
            .publisher
            .as_ref()
            .ok_or_else(|| format!("artifact {ordinal}: signed Bundle required"))?;
        let digest = package.key();
        if candidate
            .builds
            .iter()
            .filter(|build| build.digest == digest)
            .count()
            != 1
        {
            return Err(
                format!("artifact {ordinal}: digest is not an exact candidate build").into(),
            );
        }
        if evidence.rows.contains_key(&digest) {
            return Err(format!("artifact {ordinal}: duplicate candidate build artifact").into());
        }

        let row = Evidence::read(&package, digest.clone(), publisher, candidate, exact_bytes);
        evidence.rows.insert(digest, row);
    }
    // All-or-nothing collection; no report or partial stdout has been
    // emitted. The parent will recheck this retained guard before output.
    evidence.check()?;
    Ok(evidence)
}

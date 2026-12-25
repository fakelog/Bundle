//! Coherent user registry inspection under the store's existing shared lock.
use super::policy::{Policy, Violation, requested_scopes};
use crate::app::store::{Revision, Store};
use bundle_format::Package;
use serde::Serialize;
use std::{collections::BTreeSet, io};

#[derive(Debug, Serialize)]
pub(super) struct Inventory {
    schema: u32,
    scope: &'static str,
    verified: bool,
    registry: &'static str,
    apps: Vec<App>,
}
#[derive(Debug, Serialize)]
struct App {
    id: String,
    active: Record,
    previous: Option<Record>,
}
#[derive(Debug, Serialize)]
struct Record {
    digest: String,
    publisher_fingerprint: Option<String>,
    integrity: &'static str,
    trust: &'static str,
    requested_scopes: Option<BTreeSet<&'static str>>,
}
#[derive(Serialize)]
pub(super) struct PolicyReport {
    schema: u32,
    scope: &'static str,
    verified: bool,
    status: &'static str,
    violations: Vec<LocatedViolation>,
    errors: Vec<CheckError>,
}
#[derive(Serialize)]
struct LocatedViolation {
    #[serde(rename = "revision")]
    which: &'static str,
    #[serde(flatten)]
    violation: Violation,
}
#[derive(Serialize)]
struct CheckError {
    id: Option<String>,
    revision: Option<&'static str>,
    code: &'static str,
}

impl PolicyReport {
    pub fn input_error() -> Self {
        Self {
            schema: 1,
            scope: "user",
            verified: false,
            status: "error",
            violations: Vec::new(),
            errors: vec![CheckError {
                id: None,
                revision: None,
                code: "policy_invalid",
            }],
        }
    }
}

fn examine(
    store: &Store,
    id: &str,
    revision: &Revision,
    verify: bool,
) -> (Record, Option<Package>) {
    let mut report = Record {
        digest: revision.digest.clone(),
        publisher_fingerprint: revision.publisher.clone(),
        integrity: "unchecked",
        trust: "unchecked",
        requested_scopes: None,
    };
    if !verify {
        return (report, None);
    }
    report.integrity = "invalid";
    let mut file = match store.open_revision(revision) {
        Ok(f) => f,
        Err(e) => {
            report.integrity = match e.kind() {
                io::ErrorKind::NotFound => "missing",
                io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::NotADirectory => "invalid",
                _ if e.raw_os_error() == Some(libc::ELOOP) => "invalid",
                _ => "unreadable",
            };
            return (report, None);
        }
    };
    let p = match bundle_runtime::verify(&mut file) {
        Ok(p) => p,
        Err(e) => {
            // Recognize only deterministic malformed input outcomes from the
            // existing format reader. An unavailable verifier or I/O failure
            // must not be misreported as a definitely damaged package.
            if let Some(tree_error) = e.downcast_ref::<bundle_fs::tree::TreeError>() {
                // Codec structural/range/path/hash failures are deterministic;
                // unavailable/unreadable input is not evidence of corruption.
                if *tree_error == bundle_fs::tree::TreeError::Unreadable {
                    report.integrity = "verification_failed";
                }
            } else if let Some(io_error) = e.downcast_ref::<io::Error>() {
                if io_error.kind() != io::ErrorKind::UnexpectedEof {
                    report.integrity = "verification_failed";
                }
            } else if !matches!(
                e.to_string().as_str(),
                "missing digest"
                    | "missing footer"
                    | "truncated package"
                    | "SHA-256 mismatch"
                    | "unsupported format, architecture or filesystem"
                    | "unsupported filesystem"
                    | "image out of bounds"
                    | "manifest out of bounds"
                    | "invalid section length"
                    | "expected x86_64 ELF"
                    | "missing EROFS magic"
                    | "invalid EROFS superblock geometry"
                    | "EROFS geometry outside image section"
                    | "external EROFS devices unsupported"
            ) {
                report.integrity = "verification_failed";
            }
            return (report, None);
        }
    };
    if p.manifest.id != id || Revision::from_package(&p) != *revision {
        return (report, None);
    }
    report.integrity = "ok";
    report.trust = bundle_runtime::publisher_status(&p).unwrap_or("unavailable");
    report.requested_scopes = Some(requested_scopes(&p.manifest));
    (report, Some(p))
}

pub(super) fn list(verify: bool) -> (Inventory, bool) {
    let mut report = Inventory {
        schema: 1,
        scope: "user",
        verified: verify,
        registry: "absent",
        apps: Vec::new(),
    };
    let result = Store::with_read(|store| {
        let Some(store) = store else {
            return Ok(());
        };
        report.registry = "ok";
        report.apps = store
            .entries()
            .iter()
            .map(|(id, entry)| App {
                id: id.clone(),
                active: examine(store, id, &entry.active, verify).0,
                previous: entry
                    .previous
                    .as_ref()
                    .map(|r| examine(store, id, r, verify).0),
            })
            .collect();
        Ok(())
    });
    if result.is_err() {
        report.registry = "invalid";
    }
    (report, result.is_ok())
}

pub(super) fn evaluate(policy: &Policy, verify: bool) -> (PolicyReport, i32) {
    let mut report = PolicyReport {
        schema: 1,
        scope: "user",
        verified: verify,
        status: "pass",
        violations: Vec::new(),
        errors: Vec::new(),
    };
    let mut unchecked = false;
    let result = Store::with_read(|store| {
        let Some(store) = store else {
            return Ok(());
        };
        for (id, entry) in store.entries() {
            for (which, revision) in std::iter::once(("active", &entry.active))
                .chain(entry.previous.iter().map(|r| ("previous", r)))
            {
                let (rec, p) = examine(store, id, revision, verify);
                let violations = if let Some(package) = p.as_ref() {
                    policy.check(package)
                } else {
                    policy.check_revision(id, &revision.digest, revision.publisher.as_deref(), None)
                };
                report.violations.extend(
                    violations
                        .into_iter()
                        .map(|violation| LocatedViolation { which, violation }),
                );
                if !verify {
                    unchecked = true;
                } else if rec.integrity != "ok" {
                    report.errors.push(CheckError {
                        id: Some(id.clone()),
                        revision: Some(which),
                        code: match rec.integrity {
                            "missing" => "object_missing",
                            "invalid" => "object_invalid",
                            "unreadable" => "object_unreadable",
                            _ => "object_verification_failed",
                        },
                    });
                } else if rec.trust == "unavailable" {
                    report.errors.push(CheckError {
                        id: Some(id.clone()),
                        revision: Some(which),
                        code: "local_publisher_status_unavailable",
                    });
                } else if !matches!(rec.trust, "trusted" | "unsigned_allowed") {
                    report.violations.push(LocatedViolation {
                        which,
                        violation: Violation {
                            id: id.clone(),
                            code: "local_publisher_not_trusted",
                            detail: "current local publisher policy does not authorize this build",
                            scope: None,
                        },
                    });
                }
            }
        }
        Ok(())
    });
    if result.is_err() {
        report.errors.push(CheckError {
            id: None,
            revision: None,
            code: "registry_invalid",
        });
    }
    let (status, code) = if !report.errors.is_empty() {
        ("error", 1)
    } else if !report.violations.is_empty() {
        ("violation", 2)
    } else if unchecked {
        ("incomplete", 3)
    } else {
        ("pass", 0)
    };
    report.status = status;
    (report, code)
}

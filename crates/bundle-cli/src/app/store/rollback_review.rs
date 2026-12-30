//! Advisory review of the registered current/previous pair. Observe Store
//! identity in short shared phases, verify packages and inspect independent
//! saved local snapshots in between. Neither launch nor mutate anything.
mod permissions;
pub(in crate::app) use permissions::{command as permissions_command, required_command};

use super::{
    Entry, Revision, Store, StoreIdentity,
    durable::{ReviewLeaf, ReviewObjects, ReviewVerifier},
};
use bundle_core::{Device, Manifest, Result};
use bundle_format::Package;
use bundle_runtime::{AuditError, DeviceGrantMode, PersistentAuditRow};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{self, Write},
};

const USAGE: &str = "bundle app rollback-review ID [--json]";
const STALE: &str = "rollback review changed or cannot be rechecked; rerun the review";

// Declarations are compared privately. Never serialize raw selector contents
// (including declared paths) or selected local device paths from an audit.
#[derive(Clone, Copy)]
struct Declaration<'a> {
    kind: &'static str,
    selector: Option<&'a Device>,
}
fn declarations(m: &Manifest) -> BTreeMap<String, Declaration<'_>> {
    let mut out = BTreeMap::new();
    for p in m.builtins() {
        let kind = if m.permission.is_none() {
            "legacy"
        } else if m.required(p) {
            "required"
        } else {
            "optional"
        };
        out.insert(
            p.name().to_owned(),
            Declaration {
                kind,
                selector: None,
            },
        );
    }
    for (name, device, required) in m.devices() {
        out.insert(
            format!("device={name}"),
            Declaration {
                kind: if required { "required" } else { "optional" },
                selector: Some(device),
            },
        );
    }
    out
}
fn selector_type(device: &Device) -> &'static str {
    match device {
        Device::Paths { .. } => "paths",
        Device::Hardware { .. } => "hardware",
        Device::Serial { .. } => "serial",
        Device::Dri(_) => "dri",
    }
}
fn same_selector(left: Option<&Device>, right: Option<&Device>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(Device::Paths { paths: a }), Some(Device::Paths { paths: b })) => {
            a.iter().collect::<BTreeSet<_>>() == b.iter().collect::<BTreeSet<_>>()
        }
        (
            Some(Device::Hardware {
                subsystem: a,
                vendor: av,
                product: ap,
            }),
            Some(Device::Hardware {
                subsystem: b,
                vendor: bv,
                product: bp,
            }),
        ) => a == b && av.eq_ignore_ascii_case(bv) && ap.eq_ignore_ascii_case(bp),
        (Some(Device::Serial { serial: a }), Some(Device::Serial { serial: b })) => a == b,
        (Some(Device::Dri(a)), Some(Device::Dri(b))) => a == b,
        _ => false,
    }
}
#[derive(Serialize)]
struct DeclarationDiff {
    scope: String,
    from_kind: Option<&'static str>,
    to_kind: Option<&'static str>,
    from_selector_type: Option<&'static str>,
    to_selector_type: Option<&'static str>,
    kind_changed: bool,
    selector_changed: bool,
}
fn compare_declarations(active: &Manifest, previous: &Manifest) -> Vec<DeclarationDiff> {
    let from = declarations(active);
    let to = declarations(previous);
    from.keys()
        .chain(to.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|name| {
            let a = from.get(name);
            let b = to.get(name);
            let from_kind = a.map(|v| v.kind);
            let to_kind = b.map(|v| v.kind);
            let left = a.and_then(|v| v.selector);
            let right = b.and_then(|v| v.selector);
            DeclarationDiff {
                scope: name.clone(),
                from_kind,
                to_kind,
                from_selector_type: left.map(selector_type),
                to_selector_type: right.map(selector_type),
                kind_changed: from_kind != to_kind,
                selector_changed: !same_selector(left, right),
            }
        })
        .collect()
}

#[derive(Serialize)]
struct ScopeRow {
    scope: String,
    kind: &'static str,
    saved_state: &'static str,
    saved_state_source: &'static str,
    device_mode: Option<&'static str>,
    selected_path_count: Option<usize>,
    portal_remote: Option<&'static str>,
}
impl ScopeRow {
    fn from_declaration(
        name: &str,
        declaration: Declaration<'_>,
        observed: Option<PersistentAuditRow>,
    ) -> Self {
        let device_mode = observed
            .as_ref()
            .and_then(|row| row.device.as_ref().map(DeviceGrantMode::as_str));
        let selected_path_count = observed.as_ref().and_then(|row| {
            row.device.as_ref().map(|mode| match mode {
                DeviceGrantMode::SelectedPaths(paths) => paths.len(),
                _ => 0,
            })
        });
        let documents = matches!(
            name,
            "documents" | "document-folders" | "documents-write" | "document-folders-write"
        );
        Self {
            scope: name.to_owned(),
            kind: declaration.kind,
            saved_state: observed.map_or("unknown", |row| row.state),
            saved_state_source: if documents {
                "local_marker"
            } else {
                "local_saved_decision"
            },
            device_mode,
            selected_path_count,
            portal_remote: documents.then_some("not_checked"),
        }
    }
}
struct AuditSample {
    trust: &'static str,
    error: Option<&'static str>,
    rows: Vec<ScopeRow>,
}
fn audit(package: &Package) -> AuditSample {
    let declared = declarations(&package.manifest);
    let unknown = |error: AuditError| AuditSample {
        trust: "unknown",
        error: Some(error.code()),
        rows: declared
            .iter()
            .map(|(name, declaration)| ScopeRow::from_declaration(name, *declaration, None))
            .collect(),
    };
    let snapshot = match bundle_runtime::audit_persistent_permissions(package) {
        Ok(snapshot) => snapshot,
        Err(error) => return unknown(error),
    };
    // A snapshot is all-or-nothing. Validate exact declaration coverage,
    // kind, and typed device rows, never let an unexpected name leak out.
    let mut rows = BTreeMap::new();
    for row in snapshot.rows {
        let Some(declaration) = declared.get(&row.name) else {
            return unknown(AuditError::InvalidState);
        };
        if row.kind != declaration.kind
            || row.device.is_some() != declaration.selector.is_some()
            || rows.insert(row.name.clone(), row).is_some()
        {
            return unknown(AuditError::InvalidState);
        }
    }
    if rows.len() != declared.len() {
        return unknown(AuditError::InvalidState);
    }
    AuditSample {
        trust: snapshot.trust,
        error: None,
        rows: declared
            .iter()
            .map(|(name, declaration)| {
                ScopeRow::from_declaration(name, *declaration, rows.remove(name))
            })
            .collect(),
    }
}

#[derive(Serialize)]
struct SlotReport {
    digest: String,
    publisher: Option<String>,
    integrity: &'static str,
    trust: &'static str,
    audit_error: Option<&'static str>,
    recipient_scheme: Option<&'static str>,
    scopes: Option<Vec<ScopeRow>>,
}
impl SlotReport {
    fn unknown(revision: &Revision, integrity: &'static str) -> Self {
        Self {
            digest: revision.digest.clone(),
            publisher: revision.publisher.clone(),
            integrity,
            trust: "unknown",
            audit_error: None,
            recipient_scheme: None,
            scopes: None,
        }
    }
    fn observed(&self) -> bool {
        self.integrity == "verified" && self.audit_error.is_none()
    }
}
struct SlotSample {
    report: SlotReport,
    // Only verified registered manifests can contribute to declarations.
    // Never serialize the Package or its private selector values directly.
    package: Option<Package>,
}
impl SlotSample {
    fn unknown(revision: &Revision, integrity: &'static str) -> Self {
        Self {
            report: SlotReport::unknown(revision, integrity),
            package: None,
        }
    }
}
struct SlotPin {
    revision: Revision,
    leaf: Option<ReviewLeaf>,
}
impl SlotPin {
    fn capture(objects: &ReviewObjects, revision: &Revision) -> Result<Self> {
        revision.validate()?;
        let leaf = objects
            .directory()
            .map(|dir| ReviewLeaf::capture(dir, &revision.digest))
            .transpose()?;
        Ok(Self {
            revision: revision.clone(),
            leaf,
        })
    }
    fn check(&self, objects: &ReviewObjects) -> Result<()> {
        if let Some(leaf) = &self.leaf {
            leaf.check(objects.directory().ok_or(STALE)?)?;
        }
        Ok(())
    }
    fn sample(&mut self, id: &str, objects: &ReviewObjects) -> Result<SlotSample> {
        self.sample_with(id, objects, ReviewVerifier::Legacy)
    }
    // Verified actual held leaf and registered identity only; no trust,
    // independent permission observation, host discovery or portal IO.
    fn verified_package(
        &mut self,
        id: &str,
        objects: &ReviewObjects,
        verifier: ReviewVerifier,
    ) -> Result<std::result::Result<Package, &'static str>> {
        let Some(leaf) = &mut self.leaf else {
            return Ok(Err(if objects.missing() {
                "missing"
            } else {
                "unavailable"
            }));
        };
        let Some(verified) = leaf.verify(objects.directory().ok_or(STALE)?, verifier)? else {
            return Ok(Err(if leaf.missing() {
                "missing"
            } else {
                "unavailable"
            }));
        };
        let package = match verified {
            Ok(package) => package,
            // Verification may also fail because host support is unavailable.
            // Never call all such failures confirmed corruption or denial.
            Err(_) => return Ok(Err("verification_failed")),
        };
        if package.manifest.id != id || Revision::from_package(&package) != self.revision {
            return Ok(Err("identity_mismatch"));
        }
        Ok(Ok(package))
    }
    fn sample_with(
        &mut self,
        id: &str,
        objects: &ReviewObjects,
        verifier: ReviewVerifier,
    ) -> Result<SlotSample> {
        let package = match self.verified_package(id, objects, verifier)? {
            Ok(package) => package,
            Err(integrity) => return Ok(SlotSample::unknown(&self.revision, integrity)),
        };
        // No require_trust, launch policy, effective discovery or portal IO.
        // Each exact package receives its independent passive local sample;
        // same-snapshot trust and rows may be unknown, even for a valid image.
        let seen = audit(&package);
        let mut report = SlotReport::unknown(&self.revision, "verified");
        report.trust = seen.trust;
        report.audit_error = seen.error;
        let contract = package.manifest.profile_contract();
        report.recipient_scheme = Some(if contract.documents_disabled() {
            "none"
        } else if contract.uses_scoped_documents() {
            "profile-v2"
        } else {
            "legacy"
        });
        report.scopes = Some(seen.rows);
        Ok(SlotSample {
            report,
            package: Some(package),
        })
    }
}

struct Captured {
    identity: StoreIdentity,
    entry: Entry,
    objects: ReviewObjects,
    active: SlotPin,
    previous: Option<SlotPin>,
}
impl Captured {
    // Phase 1: no hashing, auditing, trust or profile IO under the Store lock.
    // Capture an independent O_PATH root identity, never a clone of the Arc
    // that owns the original flock; object pins retain no Store flock either.
    fn capture(store: &Store, id: &str) -> Result<Self> {
        let entry = store.get(id)?.clone();
        let identity = store.identity()?;
        let objects = ReviewObjects::capture(&store.directory)?;
        let active = SlotPin::capture(&objects, &entry.active)?;
        let previous = entry
            .previous
            .as_ref()
            .map(|r| SlotPin::capture(&objects, r))
            .transpose()?;
        let captured = Self {
            identity,
            entry,
            objects,
            active,
            previous,
        };
        captured.check(store, id)?;
        Ok(captured)
    }
    // Phase 3: exact configured/canonical root identity, ordered registry pair
    // and all original literal observations. No full-image IO, audit or sync.
    fn check(&self, store: &Store, id: &str) -> Result<()> {
        let root = &store.directory;
        store.identity().map_err(|_| STALE)?;
        self.identity
            .check(&store.configured, &store.root, root)
            .map_err(|_| STALE)?;
        if store.get(id).map_err(|_| STALE)? != &self.entry {
            return Err(STALE.into());
        }
        self.objects.check(root)?;
        self.active.check(&self.objects)?;
        if let Some(previous) = &self.previous {
            previous.check(&self.objects)?;
        }
        self.objects.check(root)?;
        store.identity().map_err(|_| STALE)?;
        self.identity
            .check(&store.configured, &store.root, root)
            .map_err(|_| STALE)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct Report {
    schema: u32,
    status: &'static str,
    id: String,
    from: String,
    to: Option<String>,
    active: SlotReport,
    previous: Option<SlotReport>,
    declaration_diff: Option<Vec<DeclarationDiff>>,
    target_saved_scopes: Option<Vec<String>>,
    target_required_not_saved: Option<Vec<String>>,
    portal_remote: &'static str,
}
impl Report {
    fn assemble(id: &str, active: SlotSample, previous: Option<SlotSample>) -> Self {
        let declaration_diff = active
            .package
            .as_ref()
            .zip(previous.as_ref().and_then(|p| p.package.as_ref()))
            .map(|(a, b)| compare_declarations(&a.manifest, &b.manifest));
        let target = previous.as_ref().map(|sample| &sample.report);
        let saved = target
            .filter(|slot| slot.observed())
            .and_then(|slot| slot.scopes.as_ref());
        let target_saved_scopes = saved.map(|rows| {
            rows.iter()
                .filter(|row| row.saved_state == "granted")
                .map(|row| row.scope.clone())
                .collect()
        });
        let target_required_not_saved = saved.map(|rows| {
            rows.iter()
                .filter(|row| row.kind == "required" && row.saved_state != "granted")
                .map(|row| row.scope.clone())
                .collect()
        });
        let status = if active.report.observed() && target.is_none_or(SlotReport::observed) {
            "observed"
        } else {
            "incomplete"
        };
        Self {
            schema: 1,
            status,
            id: id.to_owned(),
            from: active.report.digest.clone(),
            to: target.map(|slot| slot.digest.clone()),
            active: active.report,
            previous: previous.map(|sample| sample.report),
            declaration_diff,
            target_saved_scopes,
            target_required_not_saved,
            portal_remote: "not_checked",
        }
    }
    fn text(&self) {
        fn slot(label: &str, slot: &SlotReport) {
            println!(
                "{label} {} publisher={} integrity={} trust={} recipient_scheme={}",
                slot.digest,
                slot.publisher.as_deref().unwrap_or("unsigned"),
                slot.integrity,
                slot.trust,
                slot.recipient_scheme.unwrap_or("unknown")
            );
            if let Some(error) = slot.audit_error {
                println!("  audit_error={error}");
            }
            if let Some(rows) = &slot.scopes {
                for row in rows {
                    print!(
                        "  {} ({}) saved_state={}",
                        row.scope, row.kind, row.saved_state
                    );
                    if row.portal_remote.is_some() {
                        print!(" LOCAL marker; portal_remote=not_checked");
                    }
                    if let Some(mode) = row.device_mode {
                        print!(" device_mode={mode}");
                    }
                    if let Some(count) = row.selected_path_count {
                        print!(" selected_path_count={count}");
                    }
                    println!();
                }
            } else {
                println!("  local saved scopes: unknown");
            }
        }
        println!("{} rollback-review {}", self.id, self.status);
        slot("active", &self.active);
        if let Some(previous) = &self.previous {
            slot("previous", previous);
        } else {
            println!("previous: none (no rollback target)");
        }
        if let Some(diff) = &self.declaration_diff {
            println!("Declaration comparison active -> previous:");
            for row in diff {
                println!(
                    "  {} {} -> {}; selector {} -> {}; selector_changed={}",
                    row.scope,
                    row.from_kind.unwrap_or("absent"),
                    row.to_kind.unwrap_or("absent"),
                    row.from_selector_type.unwrap_or("none"),
                    row.to_selector_type.unwrap_or("none"),
                    row.selector_changed
                );
            }
        } else {
            println!("Declaration comparison: unavailable or no target");
        }
        let names = |list: Option<&Vec<String>>| {
            list.map(|rows| {
                if rows.is_empty() {
                    "none".to_owned()
                } else {
                    rows.join(", ")
                }
            })
            .unwrap_or_else(|| "unknown or no target".to_owned())
        };
        println!(
            "Target locally saved scopes: {}",
            names(self.target_saved_scopes.as_ref())
        );
        println!(
            "Target required scopes not saved: {}",
            names(self.target_required_not_saved.as_ref())
        );
        println!(
            "Advisory: independent local samples, not an effective permission or readiness check. portal_remote=not_checked; the target's own historical rights may reactivate. No permissions are transferred or reset. Compare from/to only in this same configured Store."
        );
    }
}

pub(in crate::app) fn command(args: &[OsString]) -> Result<()> {
    let (name, json) = match args {
        [name] => (name, false),
        [name, flag] if flag == "--json" => (name, true),
        _ => return Err(USAGE.into()),
    };
    let id = crate::app::id(name)?;
    let mut captured = Store::with_read(|store| {
        Captured::capture(store.ok_or("no installed application registry")?, id)
    })?;
    // Phase 2: the original Store flock is gone. Verify only actual original
    // pinned regular files and independently audit local persistent decisions.
    let active = captured.active.sample(id, &captured.objects)?;
    let previous = captured
        .previous
        .as_mut()
        .map(|slot| slot.sample(id, &captured.objects))
        .transpose()?;
    Store::with_read(|store| captured.check(store.ok_or(STALE)?, id)).map_err(|_| STALE)?;
    drop(captured);
    // Both shared Store locks and all original observation pins have been
    // dropped before serialization/output.
    let report = Report::assemble(id, active, previous);
    if json {
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, &report)?;
        writeln!(out)?;
        out.flush()?;
    } else {
        report.text();
    }
    Ok(())
}

//! Read-only installed app permission dashboard. Reuse the rollback review
//! verifier, sanitized audit rows and exact leaf observation. Only the active
//! revision is relevant; a change solely to the previous slot is not authority
//! to invalidate the actual selected active build.
mod required;
pub(in crate::app) use required::command as required_command;

use super::{
    ReviewObjects, ReviewVerifier, Revision, ScopeRow, SlotPin, SlotReport, SlotSample, Store,
    StoreIdentity, declarations, selector_type,
};
use bundle_core::Result;
use serde::Serialize;
use std::{
    ffi::OsString,
    io::{self, Write},
};

const USAGE: &str = "bundle app permissions ID [--sha256 EXPECTED] [--json]";
const STALE: &str = "active app permissions observation changed or cannot be rechecked; refresh";

struct Captured {
    identity: StoreIdentity,
    revision: Revision,
    objects: ReviewObjects,
    active: SlotPin,
}

impl Captured {
    fn capture(store: &Store, id: &str, expected: Option<&str>) -> Result<Self> {
        // Check the exact registry digest before opening any object/discovery
        // path. This is a comparison, not a trust or generation token.
        let revision = store.get(id)?.active.clone();
        if expected.is_some_and(|expected| expected != revision.digest.as_str()) {
            return Err("active Bundle digest differs from --sha256; refresh".into());
        }
        let identity = store.identity().map_err(|_| STALE)?;
        // ReviewObjects and SlotPin retain only independent identity/data
        // pins, never the Arc holding the shared registry lock.
        let objects = ReviewObjects::capture(&store.directory).map_err(|_| STALE)?;
        let active = SlotPin::capture(&objects, &revision).map_err(|_| STALE)?;
        let captured = Self {
            identity,
            revision,
            objects,
            active,
        };
        captured.check(store, id)?;
        Ok(captured)
    }

    fn check(&self, store: &Store, id: &str) -> Result<()> {
        let root = &store.directory;
        // Same configured and canonical Store route, same independent held
        // identity, and the complete active Revision including fingerprint.
        // Do not compare the irrelevant historical previous slot.
        store.identity().map_err(|_| STALE)?;
        self.identity
            .check(&store.configured, &store.root, root)
            .map_err(|_| STALE)?;
        if &store.get(id).map_err(|_| STALE)?.active != &self.revision {
            return Err(STALE.into());
        }
        self.objects.check(root).map_err(|_| STALE)?;
        self.active.check(&self.objects).map_err(|_| STALE)?;
        self.objects.check(root).map_err(|_| STALE)?;
        store.identity().map_err(|_| STALE)?;
        self.identity
            .check(&store.configured, &store.root, root)
            .map_err(|_| STALE)?;
        Ok(())
    }
}

// Keep the established rollback-review ScopeRow representation unchanged.
// The dashboard additionally identifies only the verified declaration's
// selector type, never any selector values or selected device paths.
#[derive(Serialize)]
struct DashboardScope {
    #[serde(flatten)]
    row: ScopeRow,
    selector_type: Option<&'static str>,
}

#[derive(Serialize)]
struct Report {
    schema: u32,
    operation: &'static str,
    status: &'static str,
    id: String,
    active_digest: String,
    registered_publisher: Option<String>,
    integrity: &'static str,
    trust: &'static str,
    audit_error: Option<&'static str>,
    recipient_scheme: Option<&'static str>,
    required_summary: &'static str,
    scopes: Option<Vec<DashboardScope>>,
    portal_remote: &'static str,
    effective: &'static str,
    once: &'static str,
    running: &'static str,
    admin: &'static str,
    host_resources: &'static str,
}

fn required_summary(report: &SlotReport) -> &'static str {
    if !report.observed() {
        return "unknown";
    }
    let Some(rows) = &report.scopes else {
        return "unknown";
    };
    let mut any = false;
    let mut denied = false;
    let mut pending = false;
    for row in rows.iter().filter(|row| row.kind == "required") {
        any = true;
        match row.saved_state {
            "granted" => (),
            "denied" => denied = true,
            "undecided" | "retry_pending" => pending = true,
            // An invalid or incomplete local sample cannot support a
            // positive conclusion, even if other rows looked granted.
            _ => return "unknown",
        }
    }
    if !any {
        "no_required_scopes"
    } else if denied {
        "explicit_local_denial"
    } else if pending {
        "pending_local_consent"
    } else {
        "all_required_locally_saved"
    }
}

impl Report {
    fn assemble(id: &str, sample: SlotSample) -> Result<Self> {
        let SlotSample { report, package } = sample;
        let required_summary = required_summary(&report);
        let status = if report.observed() {
            "observed"
        } else {
            "incomplete"
        };
        let scopes = match (report.scopes, package.as_ref()) {
            (None, None) => None,
            (Some(rows), Some(package)) => {
                // SlotPin already verified exact package identity and audit()
                // validated its rows against the declaration, even on audit
                // failure. Re-project only verified selector types.
                let declared = declarations(&package.manifest);
                let mut projected = Vec::with_capacity(rows.len());
                for row in rows {
                    let declaration = declared
                        .get(&row.scope)
                        .ok_or("invalid verified scope projection")?;
                    if row.kind != declaration.kind {
                        return Err("invalid verified scope kind".into());
                    }
                    // DRI is a builtin marker even when declared in the
                    // grouped device table. It has a known type but never a
                    // named device mode or selected-path count.
                    let selector_type = if row.scope == "device=dri" {
                        Some("dri")
                    } else {
                        declaration.selector.map(selector_type)
                    };
                    projected.push(DashboardScope { selector_type, row });
                }
                if projected.len() != declared.len() {
                    return Err("incomplete verified scope projection".into());
                }
                Some(projected)
            }
            _ => return Err("inconsistent active permission observation".into()),
        };
        // Package is only a private source of verified declarations. No raw
        // paths, selector contents, or unverified declarations reach output.
        Ok(Self {
            schema: 1,
            operation: "app_permissions",
            status,
            id: id.to_owned(),
            active_digest: report.digest,
            registered_publisher: report.publisher,
            integrity: report.integrity,
            trust: report.trust,
            audit_error: report.audit_error,
            recipient_scheme: report.recipient_scheme,
            required_summary,
            scopes,
            portal_remote: "not_checked",
            effective: "not_checked",
            once: "not_checked",
            running: "not_checked",
            admin: "not_checked",
            host_resources: "not_checked",
        })
    }

    fn text(&self) {
        println!("{} app permissions {}", self.id, self.status);
        println!(
            "active_digest={} registered_publisher={} integrity={} trust={} recipient_scheme={}",
            self.active_digest,
            self.registered_publisher.as_deref().unwrap_or("unsigned"),
            self.integrity,
            self.trust,
            self.recipient_scheme.unwrap_or("unknown")
        );
        if let Some(error) = self.audit_error {
            println!("audit_error={error}");
        }
        println!("required_summary={}", self.required_summary);
        if let Some(scopes) = &self.scopes {
            for scope in scopes {
                let row = &scope.row;
                print!(
                    "  {} ({}) saved_state={} source={}",
                    row.scope, row.kind, row.saved_state, row.saved_state_source
                );
                if let Some(selector) = scope.selector_type {
                    print!(" selector_type={selector}");
                }
                if let Some(mode) = row.device_mode {
                    print!(" device_mode={mode}");
                }
                if let Some(count) = row.selected_path_count {
                    print!(" selected_path_count={count}");
                }
                if row.portal_remote.is_some() {
                    print!(" portal_remote=not_checked");
                }
                println!();
            }
        } else {
            println!("  local saved scopes: unknown");
        }
        println!(
            "Advisory: local persistent decisions only, not current or next launch authorization. portal_remote=not_checked effective=not_checked once=not_checked running=not_checked admin=not_checked host_resources=not_checked"
        );
    }
}

pub(in crate::app) fn command(args: &[OsString]) -> Result<()> {
    let [name, flags @ ..] = args else {
        return Err(USAGE.into());
    };
    let id = crate::app::id(name)?;
    let mut expected = None;
    let mut json = false;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        if flag == "--sha256" && expected.is_none() {
            expected = Some(
                flags
                    .next()
                    .and_then(|s| s.to_str())
                    .filter(|s| crate::app::store::is_digest(s))
                    .ok_or(USAGE)?,
            );
        } else if flag == "--json" && !json {
            json = true;
        } else {
            return Err(USAGE.into());
        }
    }

    // Phase 1: capture only active state, no package hash or profile/trust IO.
    let mut captured = Store::with_read(|store| {
        // Keep known, sanitized selection failures distinct from Store
        // initialization/registry errors. Never expose configured paths or
        // malformed registry contents through this dashboard's stderr.
        let captured = match store {
            Some(store) => Captured::capture(store, id, expected),
            None => Err("no installed application registry".into()),
        };
        Ok(captured)
    })
    .map_err(|_| "installed application registry unavailable or changed; refresh")??;
    // Phase 2: the shared registry flock is entirely released. The existing
    // bounded exact original-FD verifier and one independent passive audit
    // run here. Signature verification only uses anonymous sealed fixed-size
    // public inputs, no named scratch, copy of the image, or disk fallback.
    // No trust enforcement, resource/portal query, or profile initialization.
    let sample = captured
        .active
        .sample_with(id, &captured.objects, ReviewVerifier::MemorySignature)
        .map_err(|_| STALE)?;
    Store::with_read(|store| captured.check(store.ok_or(STALE)?, id)).map_err(|_| STALE)?;
    drop(captured);
    // Phase 3 succeeded and both shared Store locks plus all original identity
    // and object pins are released. Never stream a stale/partial observation.
    let report = Report::assemble(id, sample)?;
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

//! Explicit host-side withdrawal of persistent consent, never a launch path.
//! An error in one independent group does not roll back a confirmed reduction.
mod document_item;
mod host;
pub(crate) use host::HostReadGuard;
pub(crate) use profile::NativeDocumentChain;
mod profile;
use crate::{
    DocumentBinding, DocumentScope, audit, device_grants, digest_key,
    documents::withdraw as remote, withdraw_local as local,
};
use bundle_core::{Manifest, Permission, Result};
pub use document_item::{
    DocumentInspectReport, DocumentInventoryReport, DocumentRevokeReport, document_inspect,
    document_inventory, document_revoke_if,
};
use host::RowGuard;
use profile::{Chain, LockResult};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) fn acquire_document_profile(
    digest: &[u8; 32],
    allow_existing_alias: bool,
) -> Result<crate::OrdinaryProfile> {
    profile::NativeDocumentChain::acquire_ordinary(digest, allow_existing_alias)
}

const CHOICES: &str = "permission-choices.lock";
const PORTALS: [(Permission, &str); 3] = [
    (Permission::Documents, DocumentScope::Read.lock()),
    (Permission::DocumentFolders, DocumentScope::Folder.lock()),
    (Permission::DocumentsWrite, DocumentScope::Write.lock()),
];

#[derive(Serialize)]
pub struct PortalResult {
    pub status: &'static str,
    pub listed: Option<usize>,
    pub acknowledged: Option<usize>,
    pub remaining: Option<usize>,
}
impl PortalResult {
    fn empty(status: &'static str) -> Self {
        Self {
            status,
            listed: None,
            acknowledged: None,
            remaining: None,
        }
    }
}
impl From<remote::Withdrawal> for PortalResult {
    fn from(r: remote::Withdrawal) -> Self {
        Self {
            status: r.status,
            listed: r.listed,
            acknowledged: r.acknowledged,
            remaining: r.remaining,
        }
    }
}

#[derive(Serialize)]
pub struct WithdrawalRow {
    pub scope: String,
    pub kind: &'static str,
    pub before: &'static str,
    pub action: &'static str,
    pub after: &'static str,
    pub local_result: &'static str,
    /// Only native non-portal rows expose independently confirmed reduction steps.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub local_steps: BTreeMap<&'static str, &'static str>,
    pub portal: PortalResult,
}
impl WithdrawalRow {
    fn group(&self) -> &'static str {
        PORTALS
            .iter()
            .find(|(p, _)| p.name() == self.scope)
            .map(|(_, k)| *k)
            .unwrap_or(CHOICES)
    }
    fn required(&self) -> bool {
        self.kind == "required"
    }
    fn target(&self) -> &'static str {
        if self.required() {
            "denied"
        } else {
            "disabled"
        }
    }
}

#[derive(Serialize)]
pub struct WithdrawalReport {
    pub schema: u8,
    pub operation: &'static str,
    pub mode: &'static str,
    pub id: String,
    pub sha256: String,
    pub status: &'static str,
    pub scopes: Vec<WithdrawalRow>,
}
impl WithdrawalReport {
    pub fn exit_code(&self) -> i32 {
        match self.status {
            "complete" | "planned" | "noop" => 0,
            "partial" => 2,
            _ => 1,
        }
    }
}

fn observe(
    base: Option<&Path>,
    profile: Option<&std::fs::File>,
    row: &WithdrawalRow,
    serial_keys: &BTreeSet<String>,
    binding: &DocumentBinding,
    host: Option<&NativeDocumentChain>,
) -> Result<&'static str> {
    if row.group() == CHOICES {
        if serial_keys.contains(&row.scope) {
            // Do not describe an invalid legacy broad marker as effective
            // access in a typed withdrawal plan. The actual exact unlink
            // path remains usable even when the initial state is unknown.
            let (mode, decided) = if let Some(host) = host {
                crate::serial_state::native_profile::observe_host_access(host, &row.scope)?
            } else {
                crate::serial_state::observe_serial_access(profile, &row.scope)?
            };
            return match mode {
                device_grants::DeviceGrantMode::SelectedPaths(_) => Ok("selected_paths"),
                device_grants::DeviceGrantMode::None if decided => Ok("disabled"),
                device_grants::DeviceGrantMode::None => Ok("not_granted"),
                device_grants::DeviceGrantMode::AllMatching => {
                    Err("invalid typed serial state".into())
                }
            };
        }
        if let Some(host) = host {
            return crate::native_choice::observe_row(host, &row.scope, row.required());
        }
        return local::observe(base, &row.scope, row.required());
    }
    if binding.is_no_documents() {
        return Err("document recipient unavailable".into());
    }
    let document_host = if binding.is_profile_v2() {
        Some(host.ok_or("native document profile unavailable")?)
    } else {
        None
    };
    let Some(base) = base else {
        return Ok("disabled");
    };
    let present = |name: &str| match document_host {
        Some(h) => host::strict_marker(h, binding, name),
        None => local::marker_present(base, name),
    };
    let granted = present(binding.marker_name(&row.scope)?)?;
    let choosing =
        row.scope == Permission::DocumentsWrite.name() && present(binding.choosing_marker()?)?;
    Ok(match (granted, choosing) {
        (true, true) => "granted_choosing",
        (false, true) => "choosing",
        (true, false) => "granted",
        (false, false) => "disabled",
    })
}

// A double sample catches unlocked historical optional writers. Locks (even
// absent ones) and the anchored chain are checked again before returning. No
// entry is created or repaired. Busy groups don't hide independent rows.
fn snapshot(
    chain: &Chain,
    rows: &[WithdrawalRow],
    serial_keys: &BTreeSet<String>,
    binding: &DocumentBinding,
    host: Option<&NativeDocumentChain>,
) -> Vec<LockResult<&'static str>> {
    let base = chain.profile.as_ref().map(profile::at);
    let mut guards = BTreeMap::new();
    for group in std::iter::once(CHOICES).chain(PORTALS.iter().map(|(_, g)| *g)) {
        if rows.iter().any(|r| r.group() == group) {
            let guard = if group != CHOICES && binding.is_no_documents() {
                Err("unknown")
            } else {
                RowGuard::acquire(chain, host, group, false, &mut false)
            };
            guards.insert(group, guard);
        }
    }
    let sample = || {
        rows.iter()
            .map(|row| {
                let guard = guards[row.group()].as_ref().map_err(|s| *s)?;
                if host.is_none()
                    && serial_keys.contains(&row.scope)
                    && let Some(dir) = chain.profile.as_ref()
                    && let Some(choices) = guard.held_file()
                {
                    crate::serial_state::authenticate_reduction_choice(dir, choices)
                        .map_err(|_| "unknown")?;
                }
                if host.is_some() {
                    guard.current(chain, host)?;
                }
                let sample = observe(
                    base.as_deref(),
                    chain.profile.as_ref(),
                    row,
                    serial_keys,
                    binding,
                    host,
                )
                .map_err(|_| "unknown");
                if host.is_some() {
                    guard.current(chain, host)?;
                }
                sample
            })
            .collect::<Vec<_>>()
    };
    let first = sample();
    let second = sample();
    let current: BTreeMap<_, _> = guards
        .iter()
        .map(|(name, guard)| {
            (
                *name,
                guard
                    .as_ref()
                    .map_err(|s| *s)
                    .and_then(|g| g.current(chain, host)),
            )
        })
        .collect();
    rows.iter()
        .zip(first)
        .zip(second)
        .map(|((row, a), b)| {
            current[row.group()]?;
            if a != b {
                return Err("changed");
            }
            b
        })
        .collect()
}

fn apply_local(
    chain: &Chain,
    host: Option<&NativeDocumentChain>,
    rows: &mut [WithdrawalRow],
    serial_keys: &BTreeSet<String>,
    touched: &mut bool,
) {
    if !rows.iter().any(|r| r.group() == CHOICES) {
        return;
    }
    let group = RowGuard::acquire(chain, host, CHOICES, true, touched);
    let base = chain.profile.as_ref().map(profile::at);
    for row in rows.iter_mut().filter(|r| r.group() == CHOICES) {
        let result = (|| -> LockResult<()> {
            let g = group.as_ref().map_err(|s| *s)?;
            g.current(chain, host)?;
            if let Some(host) = host
                && !serial_keys.contains(&row.scope)
            {
                let current = || -> Result<()> {
                    if !matches!(g, RowGuard::Bound { file: Some(_), leaf, exclusive: true }
                        if leaf.as_c_str() == c"permission-choices.lock")
                    {
                        return Err("expected exclusive native choices lock".into());
                    }
                    g.current(chain, Some(host)).map_err(Into::into)
                };
                let required = row.required();
                let result = crate::native_choice::withdraw_row(
                    host,
                    &row.scope,
                    required,
                    current,
                    touched,
                    &mut row.local_steps,
                );
                return result.map_err(|_| {
                    if row.local_steps.values().any(|v| *v == "confirmed") {
                        "partial"
                    } else {
                        "unknown"
                    }
                });
            }
            let base = base.as_deref().ok_or("unknown")?;
            if serial_keys.contains(&row.scope) {
                if let Some(h) = host {
                    let current = || -> Result<()> {
                        g.current(chain, Some(h))
                            .map_err(|_| "native choices changed".into())
                    };
                    crate::serial_state::native_profile::withdraw_host(
                        h, &row.scope, &current, touched,
                    )
                    .map_err(|_| "unknown")?;
                    g.current(chain, Some(h))?;
                    return Ok(());
                }
                let dir = chain.profile.as_ref().ok_or("unknown")?;
                crate::serial_state::authenticate_reduction_fd(dir).map_err(|_| "unknown")?;
                let choices = g.held_file().ok_or("unknown")?;
                let exact_choices =
                    crate::serial_state::authenticate_reduction_choice(dir, choices).is_ok();
                // A legacy private lock may be usable by the existing exact
                // withdrawal guard yet fail the strict typed metadata proof.
                // Confirm that original guard again before reducing access,
                // but never publish/claim CAS invalidation from such a lock.
                g.current(chain, host)?;
                *touched = true;
                let revision = if exact_choices {
                    crate::serial_state::bump_revision(dir, &row.scope)
                } else {
                    Err("serial choice lock metadata unconfirmed".into())
                };
                let withdrawal = crate::serial_state::withdraw_serial(dir, &row.scope);
                let final_lock = crate::serial_state::authenticate_reduction_choice(dir, choices);
                g.current(chain, host)?;
                withdrawal.map_err(|_| "unknown")?;
                revision.map_err(|_| "unknown")?;
                final_lock.map_err(|_| "unknown")?;
            } else if row.required()
                && crate::system_profile::required_revision::eligible(&row.scope)
            {
                // This exact current required builtin may share a canonical
                // profile with a system launch. Advance its non-authority
                // generation even for repeated denials. An auxiliary
                // failure must not suppress otherwise safe withdrawal.
                let dir = chain.profile.as_ref().ok_or("unknown")?;
                let choices = g.held_file().ok_or("unknown")?;
                *touched = true;
                let revision = crate::system_profile::required_revision::bump(
                    dir,
                    choices,
                    &row.scope,
                    || chain.revision_current(),
                    || chain.sync_revision_parent(),
                );
                // Preserve the existing withdrawal authority before using
                // the held directory, even if revision proof failed.
                g.current(chain, host)?;
                let withdrawal = local::withdraw_in_dir(dir, base, &row.scope, true, touched);
                g.current(chain, host)?;
                withdrawal.map_err(|_| "unknown")?;
                revision.map_err(|_| "unknown")?;
            } else {
                local::withdraw(base, &row.scope, row.required(), touched)
                    .map_err(|_| "unknown")?;
            }
            g.current(chain, host)?;
            Ok(())
        })();
        row.local_result = result.err().unwrap_or("confirmed");
    }
    // Deliberately drop the choices guard before acquiring a portal lock.
}

fn apply_portals(
    chain: &Chain,
    host: Option<&NativeDocumentChain>,
    rows: &mut [WithdrawalRow],
    binding: &DocumentBinding,
    touched: &mut bool,
) -> bool {
    if binding.is_no_documents() {
        for row in rows.iter_mut().filter(|r| r.group() != CHOICES) {
            row.local_result = "unknown";
            row.portal.status = "unknown";
        }
        return false;
    }
    let document_host = if binding.is_profile_v2() {
        let Some(host) = host else {
            for row in rows.iter_mut().filter(|r| r.group() != CHOICES) {
                row.local_result = "unknown";
                row.portal.status = "unknown";
            }
            return false;
        };
        Some(host)
    } else {
        None
    };
    let base = chain.profile.as_ref().map(profile::at);
    let mut available = Vec::new();
    // Acquire non-blocking locks in fixed order. Cancel all local integration
    // before making even the first potentially slow portal call.
    for (p, name) in PORTALS {
        let Some(i) = rows.iter().position(|r| r.scope == p.name()) else {
            continue;
        };
        let row = &mut rows[i];
        let guard = match RowGuard::acquire(chain, host, name, true, touched) {
            Ok(guard) => guard,
            Err(e) => {
                row.local_result = e;
                row.portal.status = e;
                continue;
            }
        };
        if let Err(e) = guard.current(chain, host) {
            row.local_result = e;
            row.portal.status = "unknown";
            continue;
        }
        let Some(base) = base.as_deref() else {
            row.local_result = "unknown";
            row.portal.status = "unknown";
            continue;
        };
        let mut disable = |name: &str| match document_host {
            Some(h) => host::disable(h, &guard, binding, name, touched),
            None => local::disable_marker(base, name, touched),
        };
        let marker = binding.marker_name(p.name()).and_then(|name| disable(name));
        let cancel = if p == Permission::DocumentsWrite {
            binding.choosing_marker().and_then(|name| disable(name))
        } else {
            Ok(())
        };
        row.local_result = if marker.is_ok() && cancel.is_ok() && guard.current(chain, host).is_ok()
        {
            "confirmed"
        } else {
            "unknown"
        };
        // Even a bad local marker is not evidence that the remote list is empty.
        available.push((i, p, guard));
    }
    let mut consulted = false;
    // Keep already-cleaned scopes locked while independent recipients finish.
    // Never combine observations from before/after a portal service restart.
    let mut epochs = Vec::new();
    for (i, p, guard) in &available {
        let row = &mut rows[*i];
        if guard.current(chain, host).is_err() {
            row.portal.status = "unknown";
            row.local_result = "changed";
            continue;
        }
        match binding.for_permission(*p) {
            Ok(recipient) => {
                consulted = true;
                let mut result = if document_host.is_some() {
                    remote::withdraw_recipient_guarded(recipient.id(), &|| {
                        guard
                            .current(chain, host)
                            .map_err(|_| "document scope changed".into())
                    })
                } else {
                    remote::withdraw_recipient(recipient.id())
                };
                if let Some(epoch) = result.epoch.take() {
                    epochs.push((*i, epoch));
                }
                row.portal = result.into();
            }
            Err(_) => row.portal.status = "unknown",
        }
        if guard.current(chain, host).is_err() {
            row.local_result = "changed";
            row.portal.status = "unknown";
            row.portal.remaining = None;
        }
    }
    if let Some((_, last_epoch)) = epochs.last() {
        for (i, epoch) in &epochs {
            if epoch != last_epoch {
                rows[*i].portal.status = "unknown";
                rows[*i].portal.remaining = None;
            }
        }
    }
    // Recheck every held guard at the end, including the first recipient.
    for (i, _, guard) in &available {
        if guard.current(chain, host).is_err() {
            rows[*i].local_result = "changed";
            rows[*i].portal.status = "unknown";
            rows[*i].portal.remaining = None;
        }
    }
    consulted
}

/// The runtime verifies the immutable build before passing its manifest and
/// digest. This API never takes a scope, directory entry or portal recipient
/// from CLI input, and cannot grant a right, re-arm consent or stop a process.
pub fn revoke_all_permissions(
    manifest: &Manifest,
    digest: &[u8; 32],
    apply: bool,
) -> Result<WithdrawalReport> {
    // SAFETY: these credential lookups have no preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("expected the target non-root user".into());
    }
    manifest.validate()?;
    let contract = manifest.profile_contract();
    if contract.uses_scoped_documents() && !contract.requires_native_local() {
        return Err("native document profile unavailable".into());
    }
    let serial_keys = device_grants::serial_keys(manifest);
    let mut report = WithdrawalReport {
        schema: 1,
        operation: "revoke_all_permissions",
        mode: if apply { "apply" } else { "plan" },
        id: manifest.id.clone(),
        sha256: digest_key(digest),
        status: "noop",
        scopes: audit::declarations(manifest)
            .into_iter()
            .map(|(scope, kind)| {
                let portal = PORTALS.iter().any(|(p, _)| p.name() == scope);
                WithdrawalRow {
                    scope,
                    kind,
                    action: if kind == "required" {
                        "deny"
                    } else {
                        "disable"
                    },
                    before: "unknown",
                    after: "unknown",
                    local_result: "not_attempted",
                    local_steps: BTreeMap::new(),
                    portal: PortalResult::empty(if portal {
                        "unchecked"
                    } else {
                        "not_applicable"
                    }),
                }
            })
            .collect(),
    };
    if report.scopes.is_empty() {
        return Ok(report);
    }
    let mut touched = false;
    // Every opt-in profile uses the same held native chain, including
    // typed serial and ordinary non-document rows. Only reductions which
    // need a persisted tombstone/record or portal residue may provision.
    let provision = report
        .scopes
        .iter()
        .any(|r| r.required() || device_grants::named(&r.scope) || r.group() != CHOICES)
        || !serial_keys.is_empty();
    let (host, mut legacy) = if contract.requires_native_local() {
        match NativeDocumentChain::inspect(digest, apply && provision, &mut touched) {
            Ok(native) => (Some(native), None),
            Err(_) => {
                report.status = if apply {
                    if touched { "partial" } else { "blocked" }
                } else {
                    "incomplete"
                };
                for row in &mut report.scopes {
                    row.local_result = "unknown";
                    if row.group() != CHOICES {
                        row.portal.status = "unknown";
                    }
                }
                return Ok(report);
            }
        }
    } else {
        let Ok(chain) = Chain::inspect(&report.sha256) else {
            report.status = if apply { "blocked" } else { "incomplete" };
            for row in &mut report.scopes {
                row.local_result = "unknown";
            }
            return Ok(report);
        };
        (None, Some(chain))
    };
    let host = host.as_ref();
    let binding = if contract.uses_scoped_documents() {
        let h = host.ok_or("native document profile unavailable")?;
        DocumentBinding::profile_v2(h.proof(), digest)?
    } else {
        DocumentBinding::legacy(digest)
    };
    let chain = host
        .map(|h| h.chain())
        .or(legacy.as_ref())
        .ok_or("missing withdrawal authority")?;
    let initial = snapshot(chain, &report.scopes, &serial_keys, &binding, host);
    for (row, seen) in report.scopes.iter_mut().zip(initial) {
        match seen {
            Ok(state) => row.before = state,
            Err(reason) => row.local_result = reason,
        }
        if !apply {
            row.after = "not_applied";
        }
    }
    if !apply {
        report.status = if report.scopes.iter().all(|r| r.before != "unknown") {
            "planned"
        } else {
            "incomplete"
        };
        return Ok(report);
    }
    let mut portal_consulted = false;
    if chain.profile.is_none() && !provision {
        // Nothing can be locally enabled without a profile. Do not create one
        // merely to report disabled optional/legacy non-portal grants.
        for row in &mut report.scopes {
            row.local_result = "confirmed";
        }
    } else if (match host {
        Some(h) => h.current(),
        None => legacy
            .as_mut()
            .ok_or("missing withdrawal authority")?
            .provision(&mut touched),
    })
    .is_err()
    {
        // A newly created consent directory might already be visible.
        for row in &mut report.scopes {
            row.local_result = "unknown";
        }
        report.status = if touched { "partial" } else { "blocked" };
        return Ok(report);
    } else {
        let chain = host
            .map(|h| h.chain())
            .or(legacy.as_ref())
            .ok_or("missing withdrawal authority")?;
        apply_local(chain, host, &mut report.scopes, &serial_keys, &mut touched);
        portal_consulted = apply_portals(chain, host, &mut report.scopes, &binding, &mut touched);
    }
    // A new state directory, renamed profile, changed local decision, busy
    // writer or vanished lock makes the completed picture uncertain.
    let made_progress = touched
        || portal_consulted
        || report
            .scopes
            .iter()
            .any(|r| matches!(r.local_result, "confirmed" | "partial"));
    let chain = host
        .map(|h| h.chain())
        .or(legacy.as_ref())
        .ok_or("missing withdrawal authority")?;
    let final_state = snapshot(chain, &report.scopes, &serial_keys, &binding, host);
    for (row, seen) in report.scopes.iter_mut().zip(final_state) {
        match seen {
            Ok(state) => {
                row.after = state;
                if row.local_result == "confirmed" && state != row.target() {
                    row.local_result = "changed"
                }
            }
            Err(reason) => {
                row.after = "unknown";
                if row.local_result == "confirmed" {
                    row.local_result = reason;
                }
            }
        }
    }
    report.status = if report.scopes.iter().all(|r| {
        r.local_result == "confirmed"
            && r.after == r.target()
            && matches!(r.portal.status, "confirmed" | "not_applicable")
    }) {
        "complete"
    } else if made_progress {
        "partial"
    } else {
        "blocked"
    };
    Ok(report)
}

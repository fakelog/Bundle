//! Exact portal-record review. Local marker observation and the portal's
//! saved per-recipient rights are deliberately separate. This path never
//! grants access, creates a permission marker, or starts an application.
use super::{
    NativeDocumentChain, PORTALS,
    host::{RowGuard, strict_marker},
    profile::{self, Chain, Guard},
};
use crate::{
    DocumentBinding, digest_key,
    document_recipient::DocumentRecipient,
    documents::review::{self, NamedId, Observed, RevokeOutcome},
    protected_paths,
    system_profile::{DirStamp, FileStamp, Proc, User, checked_lock_stamp},
    validate_existing_document_id, withdraw_local,
};
use bundle_core::{Manifest, Permission, Result};
use serde::Serialize;
use std::{
    ffi::{CString, OsStr},
    io::ErrorKind,
};

const PICKER: &str = "documents-write-picker.lock";
const CHANGED: &str = "exact document entry local guard changed or is unavailable";

#[derive(Serialize)]
pub struct DocumentInventoryReport {
    schema: u8,
    operation: &'static str,
    id: String,
    sha256: String,
    scope: &'static str,
    local_enabled: Option<bool>,
    pub portal_status: &'static str,
    entries: Option<Vec<NamedId>>,
}

#[derive(Serialize)]
pub struct DocumentInspectReport {
    schema: u8,
    operation: &'static str,
    id: String,
    sha256: String,
    scope: &'static str,
    local_enabled: Option<bool>,
    pub status: &'static str,
    entry: Option<Observed>,
}

#[derive(Serialize)]
pub struct DocumentRevokeReport {
    schema: u8,
    operation: &'static str,
    id: String,
    sha256: String,
    scope: &'static str,
    document_id: String,
    pub status: &'static str,
    mutation_attempted: bool,
    method_acknowledged: Option<bool>,
    selected_absent: Option<bool>,
}

fn target(manifest: &Manifest, scope: Permission) -> Result<&'static str> {
    // SAFETY: these credential queries take no arguments. No publisher
    // trust prerequisite for inspecting or reducing saved portal grants.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("expected the target non-root user".into());
    }
    manifest.validate()?;
    if !manifest.builtins().any(|p| p == scope) {
        return Err("portal scope was not requested by this build".into());
    }
    PORTALS
        .iter()
        .find(|(p, _)| *p == scope)
        .map(|(_, name)| *name)
        .ok_or_else(|| "expected an exact declared document scope".into())
}

fn valid_state(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// The existing anchored Chain/Guard uses numeric procfd reopens. Before
// entering that code, and after every observation/provision/lock check, bind
// it to genuine procfs, the actual target user and full UID/GID maps. These
// are new-lane prerequisites; the old plain revoke remains independent.
fn proc_current(proc: &Proc, user: User) -> Result<()> {
    if User::read()? != user {
        return Err(CHANGED.into());
    }
    proc.revalidate_proc()?;
    proc.full_maps()?;
    proc.revalidate_proc()
}

fn anchored_chain(proc: &Proc, user: User, key: &str) -> Result<Chain> {
    proc_current(proc, user)?;
    let chain = Chain::inspect_native(key)?;
    proc_current(proc, user)?;
    Ok(chain)
}

fn guard_current(proc: &Proc, user: User, c: &Chain, guard: &Guard, name: &str) -> Result<()> {
    proc_current(proc, user)?;
    c.native_current()?;
    guard.current(c).map_err(|_| CHANGED)?;
    // The legacy guard already holds the cooperating flock. Additionally
    // prove its exact regular, native, empty, mode-0600 inode on this same
    // mount; a replaced, bound or malformed leaf is never authoritative.
    match (c.profile.as_ref(), guard.held_file()) {
        (None, None) => {}
        (Some(profile), held) => {
            let mount = DirStamp::read(profile)?
                .require(user.uid, false, None)?
                .id
                .mount;
            let leaf = CString::new(name)?;
            let expected = held
                .map(|f| checked_lock_stamp(f, user.uid, mount))
                .transpose()?;
            if FileStamp::at(profile, &leaf)? != expected {
                return Err(CHANGED.into());
            }
            if held
                .map(|f| checked_lock_stamp(f, user.uid, mount))
                .transpose()?
                != expected
            {
                return Err(CHANGED.into());
            }
        }
        (None, Some(_)) => return Err(CHANGED.into()),
    }
    proc_current(proc, user)?;
    c.native_current()?;
    proc_current(proc, user)
}

fn acquire(
    proc: &Proc,
    user: User,
    c: &Chain,
    name: &'static str,
    write: bool,
    touched: &mut bool,
) -> Result<Guard> {
    proc_current(proc, user)?;
    c.native_current()?;
    let guard = Guard::acquire(c, name, write, touched).map_err(|_| CHANGED)?;
    guard_current(proc, user, c, &guard, name)?;
    Ok(guard)
}

fn marker_sample(
    c: &Chain,
    user: User,
    recipient: &DocumentRecipient,
) -> Result<Option<FileStamp>> {
    let Some(dir) = c.profile.as_ref() else {
        return Ok(None);
    };
    let mount = DirStamp::read(dir)?
        .require(user.uid, false, None)?
        .id
        .mount;
    let name = recipient.marker();
    let leaf = recipient.marker_leaf();
    let present = withdraw_local::marker_present(&profile::at(dir), name)?;
    let result = match protected_paths::pin_child(dir, OsStr::new(name)) {
        Ok(pin) => Some(checked_lock_stamp(&pin, user.uid, mount)?),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if present != result.is_some() || FileStamp::at(dir, leaf)? != result {
        return Err(CHANGED.into());
    }
    Ok(result)
}

fn local_enabled(key: &str, recipient: &DocumentRecipient) -> Option<bool> {
    let observe = || -> Result<bool> {
        let user = User::read()?;
        let proc = Proc::open()?;
        let chain = anchored_chain(&proc, user, key)?;
        let name = recipient.lock();
        // Read-only: take a shared existing lock if present, otherwise prove
        // absence before and after. Never provision directories or a lock.
        let guard = acquire(&proc, user, &chain, name, false, &mut false)?;
        let a = marker_sample(&chain, user, recipient)?;
        guard_current(&proc, user, &chain, &guard, name)?;
        let b = marker_sample(&chain, user, recipient)?;
        guard_current(&proc, user, &chain, &guard, name)?;
        if a != b {
            return Err(CHANGED.into());
        }
        Ok(a.is_some())
    };
    // A malformed, busy or inaccessible configured local profile says
    // nothing about the independently observed per-UID portal recipient.
    observe().ok()
}

/// Keep one noncreating, native root + corresponding local scope lock (or
/// verified absence) throughout both observations. A malformed local marker
/// does not authorize anything, nor does it erase an independently visible
/// residual remote right. If the binding itself cannot be proved, do not
/// contact a portal and do not report an empty inventory.
fn read_v2<T>(
    digest: &[u8; 32],
    scope: Permission,
    query: impl FnOnce(&DocumentRecipient, &dyn Fn() -> Result<()>) -> Result<T>,
) -> Result<(Option<bool>, Option<T>)> {
    let host = NativeDocumentChain::passive(digest)?;
    let binding = DocumentBinding::profile_v2(host.proof(), digest)?;
    let recipient = binding.for_permission(scope)?;
    let guard = RowGuard::acquire(
        host.chain(),
        Some(&host),
        recipient.lock(),
        false,
        &mut false,
    )
    .map_err(|_| CHANGED)?;
    let current = || -> Result<()> {
        guard
            .current(host.chain(), Some(&host))
            .map_err(|_| CHANGED.into())
    };
    current()?;
    let sample = || strict_marker(&host, &binding, recipient.marker()).ok();
    let a = sample();
    current()?;
    let result = query(recipient, &current).ok();
    current()?;
    let b = sample();
    current()?;
    Ok((if a == b { a } else { None }, result))
}

/// Caller supplies the manifest/digest of an immutable verified package.
/// The local observation is noncreating; List is the only portal inventory.
pub fn document_inventory(
    manifest: &Manifest,
    digest: &[u8; 32],
    scope: Permission,
) -> Result<DocumentInventoryReport> {
    target(manifest, scope)?;
    let sha256 = digest_key(digest);
    let (local_enabled, entries) = if manifest.document_recipient_profile_v2() {
        read_v2(digest, scope, |recipient, current| {
            review::inventory_guarded(&manifest.id, recipient, current)
        })
        .unwrap_or((None, None))
    } else {
        let binding = DocumentBinding::legacy(digest);
        let recipient = binding.for_permission(scope)?;
        (
            local_enabled(&sha256, recipient),
            review::inventory(&manifest.id, recipient).ok(),
        )
    };
    Ok(DocumentInventoryReport {
        schema: 1,
        operation: "document_inventory",
        id: manifest.id.clone(),
        sha256,
        scope: scope.name(),
        local_enabled,
        portal_status: if entries.is_some() {
            "ok"
        } else {
            "unavailable"
        },
        entries,
    })
}

pub fn document_inspect(
    manifest: &Manifest,
    digest: &[u8; 32],
    scope: Permission,
    id: &str,
) -> Result<DocumentInspectReport> {
    target(manifest, scope)?;
    validate_existing_document_id(id)?;
    let sha256 = digest_key(digest);
    let (local_enabled, seen) = if manifest.document_recipient_profile_v2() {
        read_v2(digest, scope, |recipient, current| {
            review::inspect_guarded(&manifest.id, recipient, id, current)
        })
        .unwrap_or((None, None))
    } else {
        let binding = DocumentBinding::legacy(digest);
        let recipient = binding.for_permission(scope)?;
        (
            local_enabled(&sha256, recipient),
            review::inspect(&manifest.id, recipient, id).ok(),
        )
    };
    let (status, entry) = match seen {
        Some(Some(entry)) => ("present", Some(entry)),
        Some(None) => ("absent", None),
        None => ("unknown", None),
    };
    Ok(DocumentInspectReport {
        schema: 1,
        operation: "document_inspect",
        id: manifest.id.clone(),
        sha256,
        scope: scope.name(),
        local_enabled,
        status,
        entry,
    })
}

fn apply(
    manifest: &Manifest,
    digest: &[u8; 32],
    scope: Permission,
    id: &str,
    expected: &str,
    name: &'static str,
) -> Result<RevokeOutcome> {
    if manifest.document_recipient_profile_v2() {
        let mut touched = false;
        let host = NativeDocumentChain::inspect(digest, true, &mut touched)?;
        let binding = DocumentBinding::profile_v2(host.proof(), digest)?;
        let recipient = binding.for_permission(scope)?;
        let picker = if scope == Permission::DocumentsWrite {
            Some(
                RowGuard::acquire(host.chain(), Some(&host), PICKER, true, &mut touched)
                    .map_err(|_| CHANGED)?,
            )
        } else {
            None
        };
        let guard = RowGuard::acquire(host.chain(), Some(&host), name, true, &mut touched)
            .map_err(|_| CHANGED)?;
        let current = || -> Result<()> {
            if let Some(picker) = &picker {
                picker
                    .current(host.chain(), Some(&host))
                    .map_err(|_| CHANGED)?;
            }
            guard
                .current(host.chain(), Some(&host))
                .map_err(|_| CHANGED.into())
        };
        current()?;
        return Ok(review::revoke_if_guarded(
            &manifest.id,
            recipient,
            id,
            expected,
            &current,
            &current,
            &current,
        ));
    }
    let user = User::read()?;
    let proc = Proc::open()?;
    let mut chain = anchored_chain(&proc, user, &digest_key(digest))?;
    let mut touched = false;
    // Explicit reduction only: a residual portal entry may outlive its
    // profile. Create solely the protected native empty path needed for the
    // existing scope locks, never a grant, marker or choosing flag.
    proc_current(&proc, user)?;
    chain.native_current()?;
    chain.provision(&mut touched)?;
    proc_current(&proc, user)?;
    chain.native_current()?;
    // Keep the original writable chooser's ordering; do not invalidate its
    // marker or race with a new export. A busy lock blocks this conditional
    // operation; the old plain revoke is an explicit independent fallback.
    let picker = if scope == Permission::DocumentsWrite {
        Some(acquire(&proc, user, &chain, PICKER, true, &mut touched)?)
    } else {
        None
    };
    let guard = acquire(&proc, user, &chain, name, true, &mut touched)?;
    let current = || -> Result<()> {
        if let Some(picker) = &picker {
            guard_current(&proc, user, &chain, picker, PICKER)?;
        }
        guard_current(&proc, user, &chain, &guard, name)
    };
    current()?;
    let binding = DocumentBinding::legacy(digest);
    let recipient = binding.for_permission(scope)?;
    Ok(review::revoke_if(
        &manifest.id,
        recipient,
        id,
        expected,
        current,
        current,
    ))
}

/// Recompute this exact recipient's recorded token under the existing
/// anchored scope/picker locks. At most one reduction, never a retry or
/// marker mutation. A lost response is not evidence of absence.
pub fn document_revoke_if(
    manifest: &Manifest,
    digest: &[u8; 32],
    scope: Permission,
    id: &str,
    expected: &str,
) -> Result<DocumentRevokeReport> {
    let lock_name = target(manifest, scope)?;
    validate_existing_document_id(id)?;
    if !valid_state(expected) {
        return Err("expected a canonical lowercase entry-state SHA-256".into());
    }
    let outcome =
        apply(manifest, digest, scope, id, expected, lock_name).unwrap_or(RevokeOutcome {
            status: "blocked",
            mutation_attempted: false,
            method_acknowledged: None,
            selected_absent: None,
        });
    Ok(DocumentRevokeReport {
        schema: 1,
        operation: "document_revoke",
        id: manifest.id.clone(),
        sha256: digest_key(digest),
        scope: scope.name(),
        document_id: id.to_owned(),
        status: outcome.status,
        mutation_attempted: outcome.mutation_attempted,
        method_acknowledged: outcome.method_acknowledged,
        selected_absent: outcome.selected_absent,
    })
}

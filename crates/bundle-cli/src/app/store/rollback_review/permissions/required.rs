//! Exact managed required-row local denial. The registry is selection
//! authority only, never trust or permission authority. Review does not hold
//! a Store flock while verifying/observing the profile; apply holds the same
//! actual shared Store root only through the bounded local transition.
use super::{Captured, ReviewObjects, ReviewVerifier, Revision, SlotPin, Store, StoreIdentity};
use crate::app::{
    id,
    store::{
        durable::{ManagedStoreWitness, ReviewLeaf, managed_account, with_managed_read},
        is_digest,
    },
};
use bundle_core::Result;
use bundle_format::Package;
use bundle_runtime::{
    ManagedRequiredReason, ManagedRequiredReview, ManagedRequiredReviewStatus,
    ManagedRequiredRevoke, ManagedRequiredRevokeStatus, ManagedRequiredState, ManagedRequiredStep,
};
use serde::Serialize;
use std::{
    ffi::OsString,
    io::{self, Write},
};

const REVIEW_USAGE: &str = "bundle app permission-review ID SCOPE --sha256 DIGEST --expected-publisher FINGERPRINT|unsigned [--json]";
const REVOKE_USAGE: &str = "bundle app permission-revoke ID SCOPE --sha256 DIGEST --expected-publisher FINGERPRINT|unsigned --expected-state-sha256 TOKEN --confirm [--json]";

struct Request<'a> {
    id: &'a str,
    scope: &'a str,
    revision: Revision,
    token: Option<[u8; 32]>,
    json: bool,
}
fn parse(args: &[OsString], revoke: bool) -> Result<Request<'_>> {
    let usage = if revoke { REVOKE_USAGE } else { REVIEW_USAGE };
    let [name, scope, flags @ ..] = args else {
        return Err(usage.into());
    };
    let name = id(name)?;
    let scope = scope
        .to_str()
        .filter(|s| {
            matches!(
                *s,
                "network"
                    | "wayland"
                    | "audio"
                    | "device=dri"
                    | "notifications"
                    | "x11"
                    | "cups"
                    | "pcsc"
            )
        })
        .ok_or(usage)?;
    let mut digest = None;
    let mut publisher = None;
    let mut token = None;
    let (mut confirm, mut json) = (false, false);
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--sha256") if digest.is_none() => {
                digest = Some(
                    flags
                        .next()
                        .and_then(|s| s.to_str())
                        .filter(|s| is_digest(s))
                        .ok_or(usage)?,
                );
            }
            Some("--expected-publisher") if publisher.is_none() => {
                let value = flags.next().and_then(|s| s.to_str()).ok_or(usage)?;
                publisher = Some(if value == "unsigned" {
                    None
                } else if is_digest(value) {
                    Some(value.to_owned())
                } else {
                    return Err(usage.into());
                });
            }
            Some("--expected-state-sha256") if revoke && token.is_none() => {
                let value = flags
                    .next()
                    .and_then(|s| s.to_str())
                    .filter(|s| is_digest(s))
                    .ok_or(usage)?;
                let mut bytes = [0; 32];
                for (i, byte) in bytes.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| usage)?;
                }
                token = Some(bytes);
            }
            Some("--confirm") if revoke && !confirm => confirm = true,
            Some("--json") if !json => json = true,
            _ => return Err(usage.into()),
        }
    }
    if revoke && (!confirm || token.is_none()) {
        return Err(usage.into());
    }
    Ok(Request {
        id: name,
        scope,
        revision: Revision {
            digest: digest.ok_or(usage)?.to_owned(),
            publisher: publisher.ok_or(usage)?,
        },
        token,
        json,
    })
}

/// These fixed errors never contain backend messages, configured paths,
/// marker values, key material or newly active revision metadata.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum CliReason {
    RegistryUnavailable,
    ObjectUnavailable,
    VerificationFailed,
    IdentityMismatch,
}
#[derive(Serialize)]
#[serde(untagged)]
enum Reason {
    Core(ManagedRequiredReason),
    Cli(CliReason),
}
#[derive(Clone, Copy)]
enum Refusal {
    ActiveChanged,
    AuthorityChanged,
    RegistryUnavailable,
    ObjectUnavailable,
    VerificationFailed,
    IdentityMismatch,
}
type Checked<T> = std::result::Result<T, Refusal>;
impl Refusal {
    fn reason(self) -> Reason {
        match self {
            Self::ActiveChanged => Reason::Core(ManagedRequiredReason::ActiveChanged),
            Self::AuthorityChanged => Reason::Core(ManagedRequiredReason::AuthorityChanged),
            Self::RegistryUnavailable => Reason::Cli(CliReason::RegistryUnavailable),
            Self::ObjectUnavailable => Reason::Cli(CliReason::ObjectUnavailable),
            Self::VerificationFailed => Reason::Cli(CliReason::VerificationFailed),
            Self::IdentityMismatch => Reason::Cli(CliReason::IdentityMismatch),
        }
    }
}

struct Selection {
    captured: Captured,
    store: ManagedStoreWitness,
    context: [u8; 32],
}
impl Selection {
    fn capture(request: &Request<'_>) -> Checked<Self> {
        managed_account().map_err(|_| Refusal::AuthorityChanged)?;
        with_managed_read(None, |read| {
            Ok((|| {
                let (store, route, registry) = read.ok_or(Refusal::ActiveChanged)?;
                let registry = registry.ok_or(Refusal::RegistryUnavailable)?;
                // Compare BOTH expected identity fields before opening any
                // object or profile. Do not select or expose a replacement.
                if &store
                    .get(request.id)
                    .map_err(|_| Refusal::ActiveChanged)?
                    .active
                    != &request.revision
                {
                    return Err(Refusal::ActiveChanged);
                }
                // Do NOT use the passive Captured::capture: it intentionally
                // opens arbitrary readable regular objects for diagnosis.
                // Strict route/root/registry already qualified by the reader;
                // pin the actual native private objects before any leaf.
                let identity =
                    StoreIdentity::capture(&store.configured, &store.root, &store.directory)
                        .map_err(|_| Refusal::AuthorityChanged)?;
                let objects = ReviewObjects::capture_managed(&store.directory)
                    .map_err(|_| Refusal::ObjectUnavailable)?;
                let directory = objects.directory().ok_or(Refusal::ObjectUnavailable)?;
                let witness = ManagedStoreWitness::capture(store, directory, route, registry)
                    .map_err(|_| Refusal::AuthorityChanged)?;
                let leaf = ReviewLeaf::capture_managed(directory, &request.revision.digest)
                    .map_err(|_| Refusal::ObjectUnavailable)?;
                let marks = leaf
                    .managed_marks(directory)
                    .map_err(|_| Refusal::ObjectUnavailable)?;
                let revision = request.revision.clone();
                let context = witness
                    .context(request.id, &revision, request.scope, marks)
                    .map_err(|_| Refusal::AuthorityChanged)?;
                let captured = Captured {
                    identity,
                    revision: revision.clone(),
                    objects,
                    active: SlotPin {
                        revision,
                        leaf: Some(leaf),
                    },
                };
                let value = Self {
                    captured,
                    store: witness,
                    context,
                };
                value.full(store, request)?;
                Ok(value)
            })())
        })
        .map_err(|_| Refusal::RegistryUnavailable)?
    }
    fn verify(&mut self, request: &Request<'_>) -> Checked<Package> {
        // No Store flock or local choice custody across the potentially
        // lengthy original-FD whole-package verification. No trust check.
        match self
            .captured
            .active
            .verified_package(
                request.id,
                &self.captured.objects,
                ReviewVerifier::MemorySignature,
            )
            .map_err(|_| Refusal::AuthorityChanged)?
        {
            Ok(package) => Ok(package),
            Err("verification_failed") => Err(Refusal::VerificationFailed),
            Err("identity_mismatch") => Err(Refusal::IdentityMismatch),
            Err(_) => Err(Refusal::ObjectUnavailable),
        }
    }
    fn metadata(&self, store: &Store, request: &Request<'_>) -> Checked<()> {
        if &store
            .get(request.id)
            .map_err(|_| Refusal::ActiveChanged)?
            .active
            != &request.revision
        {
            return Err(Refusal::ActiveChanged);
        }
        // All captured objects/leafs are strictly held readable identities.
        // Only held/named metadata, no new opens, trust, profile or byte IO.
        self.store
            .check_original(&self.captured.identity, store)
            .map_err(|_| Refusal::AuthorityChanged)?;
        self.captured
            .objects
            .check(&store.directory)
            .map_err(|_| Refusal::AuthorityChanged)?;
        self.captured
            .active
            .leaf
            .as_ref()
            .ok_or(Refusal::AuthorityChanged)?
            .managed_marks(
                self.captured
                    .objects
                    .directory()
                    .ok_or(Refusal::AuthorityChanged)?,
            )
            .map_err(|_| Refusal::AuthorityChanged)?;
        self.store
            .check_original(&self.captured.identity, store)
            .map_err(|_| Refusal::AuthorityChanged)
    }
    fn full(&self, store: &Store, request: &Request<'_>) -> Checked<()> {
        self.metadata(store, request)?;
        self.store
            .full(store)
            .map_err(|_| Refusal::AuthorityChanged)?;
        self.metadata(store, request)
    }
}

#[derive(Serialize)]
struct Identity<'a> {
    schema: u32,
    operation: &'static str,
    id: &'a str,
    active_digest: &'a str,
    registered_publisher: Option<&'a str>,
    scope: &'a str,
    kind: &'static str,
}
impl<'a> Identity<'a> {
    fn new(request: &'a Request<'_>, operation: &'static str) -> Self {
        // Even unresolved outcomes echo only the caller's exact target, not
        // any newly active package. Reviewed/complete status is the proof.
        Self {
            schema: 1,
            operation,
            id: request.id,
            active_digest: &request.revision.digest,
            registered_publisher: request.revision.publisher.as_deref(),
            scope: request.scope,
            kind: "required",
        }
    }
}
#[derive(Serialize)]
struct ReviewReport<'a> {
    #[serde(flatten)]
    identity: Identity<'a>,
    status: ManagedRequiredReviewStatus,
    saved_state: ManagedRequiredState,
    state_sha256: Option<String>,
    reason_code: Option<Reason>,
}
impl<'a> ReviewReport<'a> {
    fn from_core(request: &'a Request<'_>, selected: ManagedRequiredReview) -> Self {
        Self {
            identity: Identity::new(request, "app_permission_review"),
            status: selected.status,
            saved_state: selected.saved_state,
            state_sha256: selected.token.as_ref().map(crate::fingerprint),
            reason_code: selected.reason_code.map(Reason::Core),
        }
    }
    fn refused(request: &'a Request<'_>, reason: Refusal) -> Self {
        let status = if matches!(reason, Refusal::ActiveChanged | Refusal::IdentityMismatch) {
            ManagedRequiredReviewStatus::Blocked
        } else {
            ManagedRequiredReviewStatus::Unknown
        };
        Self {
            identity: Identity::new(request, "app_permission_review"),
            status,
            saved_state: ManagedRequiredState::Unknown,
            state_sha256: None,
            reason_code: Some(reason.reason()),
        }
    }
    fn code(&self) -> i32 {
        if matches!(
            self.status,
            ManagedRequiredReviewStatus::Reviewed | ManagedRequiredReviewStatus::NotRevocable
        ) {
            0
        } else {
            1
        }
    }
}
fn review<'a>(request: &'a Request<'_>) -> ReviewReport<'a> {
    let selected = || -> Checked<ManagedRequiredReview> {
        let mut selection = Selection::capture(request)?;
        let package = selection.verify(request)?;
        // Read-only native exact row observation. Choices released before
        // the final Store lock, so no inverse lock ordering or UI wait.
        let row =
            bundle_runtime::managed_required_review(&package, request.scope, &selection.context);
        with_managed_read(Some(&selection.store), |read| {
            Ok(match read {
                Some((store, _, _)) => selection.full(store, request),
                None => Err(Refusal::ActiveChanged),
            })
        })
        .map_err(|_| Refusal::AuthorityChanged)??;
        Ok(row)
    };
    match selected() {
        Ok(row) => ReviewReport::from_core(request, row),
        Err(reason) => ReviewReport::refused(request, reason),
    }
}

#[derive(Serialize)]
struct Steps {
    revision: ManagedRequiredStep,
    denial: ManagedRequiredStep,
    retry_removal: ManagedRequiredStep,
    grant_removal: ManagedRequiredStep,
}
impl Steps {
    fn pending() -> Self {
        Self {
            revision: ManagedRequiredStep::NotAttempted,
            denial: ManagedRequiredStep::NotAttempted,
            retry_removal: ManagedRequiredStep::NotAttempted,
            grant_removal: ManagedRequiredStep::NotAttempted,
        }
    }
    fn any_confirmed(&self) -> bool {
        matches!(self.revision, ManagedRequiredStep::Confirmed)
            || matches!(self.denial, ManagedRequiredStep::Confirmed)
            || matches!(self.grant_removal, ManagedRequiredStep::Confirmed)
    }
}
#[derive(Serialize)]
struct RevokeReport<'a> {
    #[serde(flatten)]
    identity: Identity<'a>,
    status: ManagedRequiredRevokeStatus,
    before: Option<ManagedRequiredState>,
    after: Option<ManagedRequiredState>,
    mutation_attempted: bool,
    steps: Steps,
    reason_code: Option<Reason>,
}
impl<'a> RevokeReport<'a> {
    fn from_core(request: &'a Request<'_>, result: ManagedRequiredRevoke) -> Self {
        Self {
            identity: Identity::new(request, "app_permission_revoke"),
            status: result.status,
            before: result.before,
            after: result.after,
            mutation_attempted: result.mutation_attempted,
            steps: Steps {
                revision: result.revision,
                denial: result.denial,
                retry_removal: result.retry_removal,
                grant_removal: result.grant_removal,
            },
            reason_code: result.reason_code.map(Reason::Core),
        }
    }
    fn refused(request: &'a Request<'_>, reason: Refusal) -> Self {
        let status = match reason {
            Refusal::ActiveChanged => ManagedRequiredRevokeStatus::Stale,
            Refusal::IdentityMismatch => ManagedRequiredRevokeStatus::Blocked,
            _ => ManagedRequiredRevokeStatus::Unknown,
        };
        Self {
            identity: Identity::new(request, "app_permission_revoke"),
            status,
            before: None,
            after: None,
            mutation_attempted: false,
            steps: Steps::pending(),
            reason_code: Some(reason.reason()),
        }
    }
    fn authority_changed_after(&mut self, request: &'a Request<'_>) {
        if !self.mutation_attempted {
            *self = Self::refused(request, Refusal::ActiveChanged);
            return;
        }
        // A completed local write is not confirmation for a newly active
        // Store entry. Preserve the confirmed prefix, never rollback/retry;
        // the final transition cannot be claimed fully confirmed.
        if matches!(self.steps.grant_removal, ManagedRequiredStep::Confirmed) {
            self.steps.grant_removal = ManagedRequiredStep::Unconfirmed;
        }
        self.status = if self.steps.any_confirmed() {
            ManagedRequiredRevokeStatus::Partial
        } else {
            ManagedRequiredRevokeStatus::Unknown
        };
        self.after = None;
        self.reason_code = Some(Reason::Core(ManagedRequiredReason::ActiveChanged));
    }
    fn code(&self) -> i32 {
        if matches!(self.status, ManagedRequiredRevokeStatus::Complete) {
            0
        } else if self.mutation_attempted {
            2
        } else {
            1
        }
    }
}
fn revoke<'a>(request: &'a Request<'_>, token: &[u8; 32]) -> RevokeReport<'a> {
    let selected = || -> Checked<RevokeReport<'a>> {
        let mut selection = Selection::capture(request)?;
        let package = selection.verify(request)?;
        with_managed_read(Some(&selection.store), |read| {
            Ok((|| {
                let (store, _, _) = read.ok_or(Refusal::ActiveChanged)?;
                selection.full(store, request)?;
                // Hold exactly the original actual shared Store root through
                // independently confirmed existing-only native choice CAS.
                // No package read, publisher lock or remote action here.
                let result = bundle_runtime::managed_required_revoke(
                    &package,
                    request.scope,
                    &selection.context,
                    token,
                    || {
                        selection
                            .metadata(store, request)
                            .map_err(|_| "active application witness changed".into())
                    },
                );
                let mut report = RevokeReport::from_core(request, result);
                // Core released its choices; confirm raw original registry and
                // actual path now, still under the same shared Store root.
                if selection.full(store, request).is_err() {
                    report.authority_changed_after(request);
                }
                Ok(report)
            })())
        })
        .map_err(|_| Refusal::AuthorityChanged)?
    };
    match selected() {
        Ok(result) => result,
        Err(reason) => RevokeReport::refused(request, reason),
    }
}

fn output(report: &impl Serialize, json: bool, code: i32, attempted: bool) -> Result<()> {
    // All original Store/native locks and pins have been released before any
    // output. A broken pipe or unconfirmed receipt is never a claim the action
    // did not happen; use exit 2 after attempted mutation, no automatic retry.
    let write = || -> Result<()> {
        let mut out = io::stdout().lock();
        if json {
            serde_json::to_writer(&mut out, report)?;
        } else {
            serde_json::to_writer_pretty(&mut out, report)?;
        }
        writeln!(out)?;
        out.flush()?;
        Ok(())
    };
    if write().is_err() {
        let _ = writeln!(
            io::stderr().lock(),
            "permission result could not be delivered; inspect current state before retrying"
        );
        std::process::exit(if attempted { 2 } else { 1 });
    }
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

pub(in crate::app) fn command(args: &[OsString], apply: bool) -> Result<()> {
    let request = parse(args, apply)?;
    if let Some(token) = request.token {
        let report = revoke(&request, &token);
        output(
            &report,
            request.json,
            report.code(),
            report.mutation_attempted,
        )
    } else {
        let report = review(&request);
        output(&report, request.json, report.code(), false)
    }
}

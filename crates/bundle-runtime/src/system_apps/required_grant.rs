//! Conditional explicit grant of a single previously denied grouped required
//! builtin for an exact protected system slot. The only local transition is
//! Denied -> Granted: it is not admission, publisher authorization, a launch
//! or a live resource check. Bind the distinct grant token to the same exact
//! protected leaf and directory witness as the conditional retry route.
use super::reduction::{Failure, RequestedIdentity, RootProof, SystemRequiredReductionRequest};
use bundle_core::{Permission, Result};
use bundle_permissions::{
    CanonicalGrantBinding, CanonicalGrantReceipt, CanonicalGrantReview,
    grant_required_conditionally, review_required_grant,
};
use serde::Serialize;
use std::fs::File;

const ROOT_CHANGED: &str = "system_grant_root_or_scratch_changed";
const REVIEW_UNCONFIRMED: &str = "system_grant_review_unconfirmed";
const TRANSITION_UNCONFIRMED: &str = "system_grant_transition_unconfirmed";

/// Exact management request, not an admission token or consent receipt.
/// IDs and grouped required builtin keys are validated before observing a
/// slot; the hashes identify the signed artifact and protected root policy.
pub struct SystemRequiredGrantRequest<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
}
impl<'a> SystemRequiredGrantRequest<'a> {
    // Share only the root selection/verification and the exact requested
    // identity shape. The local grant path never uses either the reduction or
    // retry binding/token as authority to change an explicit Denied decision.
    fn root_request(&self) -> SystemRequiredReductionRequest<'a> {
        SystemRequiredReductionRequest {
            id: self.id,
            digest: self.digest,
            publisher: self.publisher,
            policy_sha256: self.policy_sha256,
            scope: self.scope,
        }
    }
    fn binding<'b>(
        &'b self,
        root_witness: &'b [u8; 32],
        preapproved: bool,
    ) -> CanonicalGrantBinding<'b> {
        CanonicalGrantBinding {
            id: self.id,
            digest: self.digest,
            publisher: self.publisher,
            policy_sha256: self.policy_sha256,
            scope: self.scope,
            preapproved,
            root_witness,
        }
    }
}

// These are fixed descriptions of the requested scope, not observations
// of current host resources or a proof of effective sandbox access. Even
// a structurally blocked request with a valid scope reports the same risk.
fn scope_risk(scope: Permission) -> Result<&'static str> {
    Ok(match scope {
        Permission::Network => "Host network access, including local services; no domain filter.",
        Permission::Wayland => {
            "Current Wayland compositor and its permitted window/input/clipboard protocols; not per-application clipboard isolation."
        }
        Permission::Audio => "Shared audio service: playback, microphone and system audio capture.",
        Permission::Notifications => {
            "Filtered notification method access; outgoing destinationless D-Bus broadcasts may also be possible."
        }
        Permission::DeviceDri => "All exposed DRI render nodes and their driver interfaces.",
        Permission::X11 => {
            "Shared X11 may expose other applications' input, clipboard and window contents and allow input event injection; conflicts with effective host networking."
        }
        Permission::Cups => {
            "Discloses local account name and UID/GID; shared CUPS scheduler may permit job/queue inspection, printing, administration and remote backends, not print-only."
        }
        Permission::Pcsc => {
            "Shared PC/SC service and all daemon-authorized cards/tokens; may read/write data, authenticate, sign, use unlocked cards, issue reader control and PIN attempts including card lock; per-operation consent is not guaranteed."
        }
        _ => return Err("expected canonical grouped required builtin grant scope".into()),
    })
}

fn valid_token(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[derive(Serialize)]
pub struct SystemRequiredGrantReview {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    scope_risk: &'static str,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    saved_decision: &'static str,
    profile_status: &'static str,
    revision_status: &'static str,
    prompt_lock_status: &'static str,
    local_trust: &'static str,
    grant_state_sha256: Option<String>,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemRequiredGrantReview {
    fn failure(
        request: &SystemRequiredReductionRequest<'_>,
        risk: &'static str,
        failure: Failure,
    ) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_grant_review",
            identity: RequestedIdentity::new(request),
            scope_risk: risk,
            status: failure.status,
            preapproved_by_rule: None,
            saved_decision: "unknown",
            profile_status: "unknown",
            revision_status: "unknown",
            prompt_lock_status: "unknown",
            local_trust: "not_checked",
            grant_state_sha256: None,
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        risk: &'static str,
        preapproved: bool,
        review: CanonicalGrantReview,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "required_permission_grant_review",
            identity: RequestedIdentity::new(request),
            scope_risk: risk,
            status: review.status,
            preapproved_by_rule: Some(preapproved),
            saved_decision: review.saved_decision,
            profile_status: review.profile_status,
            revision_status: review.revision_status,
            prompt_lock_status: review.prompt_lock_status,
            local_trust: review.local_trust,
            grant_state_sha256: review.grant_state_sha256,
            reason_code: review.reason_code,
            execution_origin: "unchecked",
        };
        // Only a positive exact Denied/revision/trust observation can issue
        // a token. A malformed backend success is never a usable observation.
        let valid = if report.status == "observed" {
            report.saved_decision == "denied"
                && report.profile_status == "existing"
                && report.revision_status == "valid"
                && matches!(report.prompt_lock_status, "existing" | "absent")
                && report.local_trust == "trusted"
                && valid_token(report.grant_state_sha256.as_deref())
                && report.reason_code.is_none()
        } else {
            matches!(report.status, "blocked" | "stale" | "unknown")
                && report.grant_state_sha256.is_none()
                && report.reason_code.is_some()
        };
        if !valid {
            report.invalidate(REVIEW_UNCONFIRMED);
        }
        report
    }
    fn invalidate(&mut self, reason: &'static str) {
        self.status = "unknown";
        self.preapproved_by_rule = None;
        self.saved_decision = "unknown";
        self.profile_status = "unknown";
        self.revision_status = "unknown";
        self.prompt_lock_status = "unknown";
        if self.local_trust != "not_checked" {
            self.local_trust = "not_confirmed";
        }
        self.grant_state_sha256 = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_grant_scratch_changed");
    }
}

#[derive(Serialize)]
pub struct SystemRequiredGrantReceipt {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    scope_risk: &'static str,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    before: Option<&'static str>,
    after: Option<&'static str>,
    revision_change: &'static str,
    prompt_lock_provisioning: &'static str,
    grant_marker_attempted: bool,
    local_trust: &'static str,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemRequiredGrantReceipt {
    fn failure(
        request: &SystemRequiredReductionRequest<'_>,
        risk: &'static str,
        failure: Failure,
    ) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_grant",
            identity: RequestedIdentity::new(request),
            scope_risk: risk,
            status: if failure.status == "unknown" {
                "error"
            } else {
                failure.status
            },
            preapproved_by_rule: None,
            before: None,
            after: None,
            revision_change: "not_attempted",
            prompt_lock_provisioning: "not_attempted",
            grant_marker_attempted: false,
            local_trust: "not_checked",
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        risk: &'static str,
        preapproved: bool,
        receipt: CanonicalGrantReceipt,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "required_permission_grant",
            identity: RequestedIdentity::new(request),
            scope_risk: risk,
            status: receipt.status,
            preapproved_by_rule: Some(preapproved),
            before: receipt.before,
            after: receipt.after,
            revision_change: receipt.revision_change,
            prompt_lock_provisioning: receipt.prompt_lock_provisioning,
            grant_marker_attempted: receipt.grant_marker_attempted,
            local_trust: receipt.local_trust,
            reason_code: receipt.reason_code,
            execution_origin: "unchecked",
        };
        let valid = if report.status == "confirmed" {
            report.before == Some("denied")
                && report.after == Some("granted")
                && report.revision_change == "advanced"
                && matches!(report.prompt_lock_provisioning, "not_attempted" | "created")
                && report.grant_marker_attempted
                && report.local_trust == "trusted"
                && report.reason_code.is_none()
        } else {
            matches!(report.status, "blocked" | "stale" | "error" | "unconfirmed")
                && report.after.is_none()
                && report.reason_code.is_some()
                && (report.status == "unconfirmed") == report.attempted()
        };
        if !valid {
            report.invalidate(TRANSITION_UNCONFIRMED);
        }
        report
    }
    fn attempted(&self) -> bool {
        self.grant_marker_attempted
            || self.revision_change != "not_attempted"
            || self.prompt_lock_provisioning != "not_attempted"
    }
    fn invalidate(&mut self, reason: &'static str) {
        // A previous attempt may have changed local state even though the
        // final root or scratch proof is lost. Preserve the precise attempt
        // flags and historical before, never present stale success or a
        // no-change guarantee.
        self.status = if self.attempted() {
            "unconfirmed"
        } else {
            "error"
        };
        self.preapproved_by_rule = None;
        self.after = None;
        if self.local_trust != "not_checked" {
            self.local_trust = "not_confirmed";
        }
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_grant_scratch_changed");
    }
}

pub fn review_system_required_grant(
    request: &SystemRequiredGrantRequest<'_>,
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredGrantReview> {
    let root_request = request.root_request();
    root_request.validate()?;
    let risk = scope_risk(request.scope)?;
    let proof = match RootProof::prepare(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => {
            return Ok(SystemRequiredGrantReview::failure(
                &root_request,
                risk,
                failure,
            ));
        }
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemRequiredGrantReview::failure(
                &root_request,
                risk,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness, proof.preapproved);
    let local = review_required_grant(
        &binding,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report =
        SystemRequiredGrantReview::from_local(&root_request, risk, proof.preapproved, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

pub fn grant_system_required_permission(
    request: &SystemRequiredGrantRequest<'_>,
    token: &[u8; 32],
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredGrantReceipt> {
    let root_request = request.root_request();
    root_request.validate()?;
    let risk = scope_risk(request.scope)?;
    let proof = match RootProof::prepare(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => {
            return Ok(SystemRequiredGrantReceipt::failure(
                &root_request,
                risk,
                failure,
            ));
        }
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemRequiredGrantReceipt::failure(
                &root_request,
                risk,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness, proof.preapproved);
    let local = grant_required_conditionally(
        &binding,
        token,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report =
        SystemRequiredGrantReceipt::from_local(&root_request, risk, proof.preapproved, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

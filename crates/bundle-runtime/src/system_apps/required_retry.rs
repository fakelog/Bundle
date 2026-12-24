//! Conditional retry of a single previously denied grouped required builtin
//! for an exact protected system slot. The only effect may be Denied ->
//! RetryPending; never a grant, admission, publisher authorization or launch.
//! Reuse the root observation used by reduction, but bind the retry token
//! additionally to the exact protected leaf and directory witnesses.
use super::reduction::{Failure, RequestedIdentity, RootProof, SystemRequiredReductionRequest};
use bundle_core::{Permission, Result};
use bundle_permissions::{
    CanonicalRetryBinding, CanonicalRetryReceipt, CanonicalRetryReview,
    retry_required_conditionally, review_required_retry,
};
use serde::Serialize;
use std::fs::File;

const ROOT_CHANGED: &str = "system_retry_root_or_scratch_changed";
const REVIEW_UNCONFIRMED: &str = "system_retry_review_unconfirmed";
const TRANSITION_UNCONFIRMED: &str = "system_retry_transition_unconfirmed";

/// Exact management request, not an admission token or consent receipt.
/// IDs and grouped required builtin keys are validated before observing a
/// slot; the hashes identify the signed artifact and protected root policy.
pub struct SystemRequiredRetryRequest<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
}
impl<'a> SystemRequiredRetryRequest<'a> {
    // Share only the root selection/verification and the exact requested
    // identity shape. The local retry path never uses the reduction binding
    // or interprets its token as authority to change a Denied decision.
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
    ) -> CanonicalRetryBinding<'b> {
        CanonicalRetryBinding {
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

fn valid_token(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[derive(Serialize)]
pub struct SystemRequiredRetryReview {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    saved_decision: &'static str,
    profile_status: &'static str,
    revision_status: &'static str,
    prompt_lock_status: &'static str,
    local_trust: &'static str,
    retry_state_sha256: Option<String>,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemRequiredRetryReview {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_retry_review",
            identity: RequestedIdentity::new(request),
            status: failure.status,
            preapproved_by_rule: None,
            saved_decision: "unknown",
            profile_status: "unknown",
            revision_status: "unknown",
            prompt_lock_status: "unknown",
            local_trust: "not_checked",
            retry_state_sha256: None,
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        preapproved: bool,
        review: CanonicalRetryReview,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "required_permission_retry_review",
            identity: RequestedIdentity::new(request),
            status: review.status,
            preapproved_by_rule: Some(preapproved),
            saved_decision: review.saved_decision,
            profile_status: review.profile_status,
            revision_status: review.revision_status,
            prompt_lock_status: review.prompt_lock_status,
            local_trust: review.local_trust,
            retry_state_sha256: review.retry_state_sha256,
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
                && valid_token(report.retry_state_sha256.as_deref())
                && report.reason_code.is_none()
        } else {
            matches!(report.status, "blocked" | "stale" | "unknown")
                && report.retry_state_sha256.is_none()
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
        self.retry_state_sha256 = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_retry_scratch_changed");
    }
}

#[derive(Serialize)]
pub struct SystemRequiredRetryReceipt {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    before: Option<&'static str>,
    after: Option<&'static str>,
    revision_change: &'static str,
    prompt_lock_provisioning: &'static str,
    retry_marker_attempted: bool,
    local_trust: &'static str,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemRequiredRetryReceipt {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_retry",
            identity: RequestedIdentity::new(request),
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
            retry_marker_attempted: false,
            local_trust: "not_checked",
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        preapproved: bool,
        receipt: CanonicalRetryReceipt,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "required_permission_retry",
            identity: RequestedIdentity::new(request),
            status: receipt.status,
            preapproved_by_rule: Some(preapproved),
            before: receipt.before,
            after: receipt.after,
            revision_change: receipt.revision_change,
            prompt_lock_provisioning: receipt.prompt_lock_provisioning,
            retry_marker_attempted: receipt.retry_marker_attempted,
            local_trust: receipt.local_trust,
            reason_code: receipt.reason_code,
            execution_origin: "unchecked",
        };
        let valid = if report.status == "confirmed" {
            report.before == Some("denied")
                && report.after == Some("retry_pending")
                && report.revision_change == "advanced"
                && matches!(report.prompt_lock_provisioning, "not_attempted" | "created")
                && report.retry_marker_attempted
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
        self.retry_marker_attempted
            || self.revision_change != "not_attempted"
            || self.prompt_lock_provisioning != "not_attempted"
    }
    fn invalidate(&mut self, reason: &'static str) {
        // A previous attempt may have changed local state even though the
        // final root or scratch proof is lost. Preserve the precise attempt
        // flags and historical before, never present stale success or retry.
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
        self.invalidate("system_retry_scratch_changed");
    }
}

pub fn review_system_required_retry(
    request: &SystemRequiredRetryRequest<'_>,
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredRetryReview> {
    let root_request = request.root_request();
    root_request.validate()?;
    let proof = match RootProof::prepare(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => return Ok(SystemRequiredRetryReview::failure(&root_request, failure)),
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemRequiredRetryReview::failure(
                &root_request,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness, proof.preapproved);
    let local = review_required_retry(
        &binding,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report = SystemRequiredRetryReview::from_local(&root_request, proof.preapproved, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

pub fn retry_system_required_permission(
    request: &SystemRequiredRetryRequest<'_>,
    token: &[u8; 32],
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredRetryReceipt> {
    let root_request = request.root_request();
    root_request.validate()?;
    let proof = match RootProof::prepare(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => return Ok(SystemRequiredRetryReceipt::failure(&root_request, failure)),
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemRequiredRetryReceipt::failure(
                &root_request,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness, proof.preapproved);
    let local = retry_required_conditionally(
        &binding,
        token,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report =
        SystemRequiredRetryReceipt::from_local(&root_request, proof.preapproved, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

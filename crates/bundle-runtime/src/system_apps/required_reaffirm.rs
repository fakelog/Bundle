//! Explicit, trust-independent initialization of the missing revision of a
//! previously denied grouped required builtin in an exact canonical profile.
//! Neither operation changes the saved permission markers. Reuse the root
//! observation used by reduction, plus its exact physical slot/policy
//! witness, without acquiring launch or positive consent authority.
use super::reduction::{Failure, RequestedIdentity, RootProof, SystemRequiredReductionRequest};
use bundle_core::{Permission, Result};
use bundle_permissions::{
    CanonicalReaffirmBinding, CanonicalReaffirmReceipt, CanonicalReaffirmReview,
    reaffirm_denied_revision, review_required_reaffirm,
};
use serde::Serialize;
use std::fs::File;

const ROOT_CHANGED: &str = "system_reaffirm_root_or_scratch_changed";
const REVIEW_UNCONFIRMED: &str = "system_reaffirm_review_unconfirmed";
const INITIALIZATION_UNCONFIRMED: &str = "system_reaffirm_initialization_unconfirmed";
const NO_TRUST_CHECK: &str = "not_checked_for_reaffirm";

/// Exact signed root-slot and rule identification. This is not a publisher
/// trust assertion, positive token, or launch request.
pub struct SystemRequiredReaffirmRequest<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
}
impl<'a> SystemRequiredReaffirmRequest<'a> {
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
    ) -> CanonicalReaffirmBinding<'b> {
        CanonicalReaffirmBinding {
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

fn known_decision(value: &str) -> bool {
    matches!(value, "denied" | "granted" | "retry_pending" | "undecided")
}
fn observation_status(value: &str) -> bool {
    matches!(value, "existing" | "absent" | "unknown" | "not_checked")
}
fn revision_status(value: &str) -> bool {
    matches!(value, "missing" | "valid" | "unknown")
}

#[derive(Serialize)]
pub struct SystemRequiredReaffirmReview {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    saved_decision: &'static str,
    profile_status: &'static str,
    choices_lock_status: &'static str,
    prompt_lock_status: &'static str,
    revision_status: &'static str,
    local_trust: &'static str,
    reaffirm_state_sha256: Option<String>,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemRequiredReaffirmReview {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_reaffirm_denied_review",
            identity: RequestedIdentity::new(request),
            status: failure.status,
            preapproved_by_rule: None,
            saved_decision: "unknown",
            profile_status: "unknown",
            choices_lock_status: "unknown",
            prompt_lock_status: "unknown",
            revision_status: "unknown",
            local_trust: NO_TRUST_CHECK,
            reaffirm_state_sha256: None,
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        preapproved: bool,
        review: CanonicalReaffirmReview,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "required_permission_reaffirm_denied_review",
            identity: RequestedIdentity::new(request),
            status: review.status,
            preapproved_by_rule: Some(preapproved),
            saved_decision: review.saved_decision,
            profile_status: review.profile_status,
            choices_lock_status: review.choices_lock_status,
            prompt_lock_status: review.prompt_lock_status,
            revision_status: review.revision_status,
            local_trust: NO_TRUST_CHECK,
            reaffirm_state_sha256: review.reaffirm_state_sha256,
            reason_code: review.reason_code,
            execution_origin: "unchecked",
        };
        // An observed result may initialize only a genuine absent revision
        // of an unchanged denial. Never treat existing or unreadable
        // revision bytes as absence and never output a positive token.
        let valid = if report.status == "observed" {
            report.saved_decision == "denied"
                && report.profile_status == "existing"
                && report.choices_lock_status == "existing"
                && matches!(report.prompt_lock_status, "existing" | "absent")
                && report.revision_status == "missing"
                && valid_token(report.reaffirm_state_sha256.as_deref())
                && report.reason_code.is_none()
        } else {
            matches!(report.status, "blocked" | "stale" | "unknown")
                && report.reaffirm_state_sha256.is_none()
                && report.reason_code.is_some()
                && (known_decision(report.saved_decision) || report.saved_decision == "unknown")
                && observation_status(report.profile_status)
                && observation_status(report.choices_lock_status)
                && observation_status(report.prompt_lock_status)
                && (revision_status(report.revision_status)
                    || report.revision_status == "not_checked")
                && (report.status == "blocked"
                    || (report.saved_decision == "unknown"
                        && matches!(report.profile_status, "unknown" | "not_checked")
                        && matches!(report.choices_lock_status, "unknown" | "not_checked")
                        && matches!(report.prompt_lock_status, "unknown" | "not_checked")
                        && matches!(report.revision_status, "unknown" | "not_checked")))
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
        self.choices_lock_status = "unknown";
        self.prompt_lock_status = "unknown";
        self.revision_status = "unknown";
        self.reaffirm_state_sha256 = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_reaffirm_scratch_changed");
    }
}

#[derive(Serialize)]
pub struct SystemRequiredReaffirmReceipt {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    before: Option<&'static str>,
    revision_before: Option<&'static str>,
    after: Option<&'static str>,
    revision_after: Option<&'static str>,
    revision_initialization: &'static str,
    permission_marker_mutation_attempted: bool,
    local_trust: &'static str,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemRequiredReaffirmReceipt {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_reaffirm_denied_revision",
            identity: RequestedIdentity::new(request),
            status: if failure.status == "unknown" {
                "error"
            } else {
                failure.status
            },
            preapproved_by_rule: None,
            before: None,
            revision_before: None,
            after: None,
            revision_after: None,
            revision_initialization: "not_attempted",
            permission_marker_mutation_attempted: false,
            local_trust: NO_TRUST_CHECK,
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        preapproved: bool,
        receipt: CanonicalReaffirmReceipt,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "required_permission_reaffirm_denied_revision",
            identity: RequestedIdentity::new(request),
            status: receipt.status,
            preapproved_by_rule: Some(preapproved),
            before: receipt.before,
            revision_before: receipt.revision_before,
            after: receipt.after,
            revision_after: receipt.revision_after,
            revision_initialization: receipt.revision_initialization,
            permission_marker_mutation_attempted: receipt.permission_marker_mutation_attempted,
            local_trust: NO_TRUST_CHECK,
            reason_code: receipt.reason_code,
            execution_origin: "unchecked",
        };
        let valid = !report.permission_marker_mutation_attempted
            && if report.status == "confirmed" {
                report.before == Some("denied")
                    && report.revision_before == Some("missing")
                    && report.after == Some("denied")
                    && report.revision_after == Some("valid")
                    && report.revision_initialization == "initialized"
                    && report.reason_code.is_none()
            } else {
                matches!(report.status, "blocked" | "stale" | "error" | "unconfirmed")
                    && report.after.is_none()
                    && report.revision_after.is_none()
                    && report.reason_code.is_some()
                    && matches!(
                        report.revision_initialization,
                        "not_attempted" | "initialized" | "unconfirmed"
                    )
                    && (report.status == "unconfirmed") == report.attempted()
                    && report.before.is_none_or(known_decision)
                    && report.revision_before.is_none_or(revision_status)
                    && (!report.attempted()
                        || (report.before == Some("denied")
                            && report.revision_before == Some("missing")))
            };
        if !valid {
            report.invalidate(INITIALIZATION_UNCONFIRMED);
        }
        report
    }
    fn attempted(&self) -> bool {
        self.revision_initialization != "not_attempted" || self.permission_marker_mutation_attempted
    }
    fn invalidate(&mut self, reason: &'static str) {
        // Even without marker writes by this command a publication can
        // already have occurred, and another actor could change the state.
        // Preserve historical before and initialization flags only.
        self.status = if self.attempted() {
            "unconfirmed"
        } else {
            "error"
        };
        self.preapproved_by_rule = None;
        self.after = None;
        self.revision_after = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_reaffirm_scratch_changed");
    }
}

pub fn review_system_required_reaffirm(
    request: &SystemRequiredReaffirmRequest<'_>,
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredReaffirmReview> {
    let root_request = request.root_request();
    root_request.validate()?;
    let proof = match RootProof::prepare(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => {
            return Ok(SystemRequiredReaffirmReview::failure(
                &root_request,
                failure,
            ));
        }
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemRequiredReaffirmReview::failure(
                &root_request,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness, proof.preapproved);
    let local = review_required_reaffirm(
        &binding,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report =
        SystemRequiredReaffirmReview::from_local(&root_request, proof.preapproved, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

pub fn reaffirm_system_required_denied_revision(
    request: &SystemRequiredReaffirmRequest<'_>,
    token: &[u8; 32],
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredReaffirmReceipt> {
    let root_request = request.root_request();
    root_request.validate()?;
    let proof = match RootProof::prepare(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => {
            return Ok(SystemRequiredReaffirmReceipt::failure(
                &root_request,
                failure,
            ));
        }
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemRequiredReaffirmReceipt::failure(
                &root_request,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness, proof.preapproved);
    let local = reaffirm_denied_revision(
        &binding,
        token,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report =
        SystemRequiredReaffirmReceipt::from_local(&root_request, proof.preapproved, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

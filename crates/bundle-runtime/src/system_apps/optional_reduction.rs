//! Exact selected grouped optional builtin reduction in a canonical
//! system-slot profile. Signature and root policy select the exact scope;
//! they confer no access, admission, or local publisher trust.
use super::{
    inventory::validate_system_slot_id,
    reduction::{Failure, RequestedIdentity, RootProof, SystemRequiredReductionRequest},
};
use bundle_core::{Permission, Result};
use bundle_permissions::{
    CanonicalOptionalReductionBinding, CanonicalOptionalReductionReceipt,
    CanonicalOptionalReductionReview, review_optional_reduction, revoke_optional_reduction,
};
use serde::Serialize;
use std::fs::File;

const ROOT_CHANGED: &str = "system_optional_root_or_scratch_changed";
const REVIEW_UNCONFIRMED: &str = "system_optional_review_unconfirmed";
const REDUCTION_UNCONFIRMED: &str = "system_optional_reduction_unconfirmed";
const NO_TRUST_CHECK: &str = "not_checked_for_reduction";

/// Canonical grouped nonportal optional builtin names only. The actual
/// declaration must separately pass the existing manifest validator on the
/// exact verified signed artifact. Never infer an optional declaration from
/// a key alone or allow aliases, named devices, documents or required scopes.
pub fn validate_system_optional_reduction_scope(key: &str) -> Result<Permission> {
    let scope = Permission::parse(key)?;
    if scope.name() != key
        || !matches!(
            scope,
            Permission::Network
                | Permission::Wayland
                | Permission::Audio
                | Permission::Notifications
                | Permission::X11
                | Permission::Cups
                | Permission::Pcsc
                | Permission::DeviceDri
                | Permission::DesktopSettings
                | Permission::RegionalSettings
                | Permission::UserFonts
        )
    {
        return Err("expected canonical grouped nonportal optional builtin scope".into());
    }
    Ok(scope)
}

pub struct SystemOptionalReductionRequest<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
}
impl<'a> SystemOptionalReductionRequest<'a> {
    fn validate(&self) -> Result<()> {
        validate_system_slot_id(self.id)?;
        validate_system_optional_reduction_scope(self.scope.name())?;
        Ok(())
    }

    // Only the shape of the exact root identity is shared. Use the distinct
    // optional declaration proof and never the required reduction binding.
    fn root_request(&self) -> SystemRequiredReductionRequest<'a> {
        SystemRequiredReductionRequest {
            id: self.id,
            digest: self.digest,
            publisher: self.publisher,
            policy_sha256: self.policy_sha256,
            scope: self.scope,
        }
    }
    fn binding<'b>(&'b self, root_witness: &'b [u8; 32]) -> CanonicalOptionalReductionBinding<'b> {
        CanonicalOptionalReductionBinding {
            id: self.id,
            digest: self.digest,
            publisher: self.publisher,
            policy_sha256: self.policy_sha256,
            scope: self.scope,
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
fn known_saved(value: &str) -> bool {
    matches!(value, "granted" | "disabled")
}
fn known_request(value: &str) -> bool {
    matches!(value, "present" | "absent")
}

#[derive(Serialize)]
pub struct SystemOptionalPermissionReview {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    canonical_rule_confirmed: Option<bool>,
    profile_status: &'static str,
    choices_lock_status: &'static str,
    saved_decision: &'static str,
    request_marker_status: &'static str,
    revocable: Option<bool>,
    optional_state_sha256: Option<String>,
    local_trust: &'static str,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemOptionalPermissionReview {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "optional_permission_review",
            identity: RequestedIdentity::new(request),
            status: failure.status,
            canonical_rule_confirmed: None,
            profile_status: "unknown",
            choices_lock_status: "unknown",
            saved_decision: "unknown",
            request_marker_status: "unknown",
            revocable: None,
            optional_state_sha256: None,
            local_trust: NO_TRUST_CHECK,
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        local: CanonicalOptionalReductionReview,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "optional_permission_review",
            identity: RequestedIdentity::new(request),
            status: local.status,
            canonical_rule_confirmed: Some(true),
            profile_status: local.profile_status,
            choices_lock_status: local.choices_lock_status,
            saved_decision: local.saved_decision,
            request_marker_status: local.request_marker_status,
            revocable: local.revocable,
            optional_state_sha256: local.optional_state_sha256,
            local_trust: NO_TRUST_CHECK,
            reason_code: local.reason_code,
            execution_origin: "unchecked",
        };
        // A present optional request marker is a cancellation rendezvous,
        // not a grant. The comparison token is useful if either of the two
        // exact markers exists. Proven absence is distinct from unknown.
        let valid = if report.status == "observed" {
            let any_marker =
                report.saved_decision == "granted" || report.request_marker_status == "present";
            known_saved(report.saved_decision)
                && known_request(report.request_marker_status)
                && report.revocable == Some(any_marker)
                && ((report.profile_status == "existing"
                    && report.choices_lock_status == "existing")
                    || (report.profile_status == "absent"
                        && report.choices_lock_status == "not_checked"
                        && !any_marker))
                && (if any_marker {
                    valid_token(report.optional_state_sha256.as_deref())
                } else {
                    report.optional_state_sha256.is_none()
                })
                && report.reason_code.is_none()
        } else {
            matches!(report.status, "blocked" | "stale" | "unknown")
                && report.revocable.is_none()
                && report.optional_state_sha256.is_none()
                && report.reason_code.is_some()
                && report.saved_decision == "unknown"
                && (if report.status == "blocked"
                    && report.profile_status == "existing"
                    && report.choices_lock_status == "absent"
                {
                    matches!(report.request_marker_status, "unknown" | "not_checked")
                } else {
                    matches!(report.profile_status, "unknown" | "not_checked")
                        && matches!(report.choices_lock_status, "unknown" | "not_checked")
                        && matches!(report.request_marker_status, "unknown" | "not_checked")
                })
        };
        if !valid {
            report.invalidate(REVIEW_UNCONFIRMED);
        }
        report
    }
    fn invalidate(&mut self, reason: &'static str) {
        self.status = "unknown";
        self.canonical_rule_confirmed = None;
        self.profile_status = "unknown";
        self.choices_lock_status = "unknown";
        self.saved_decision = "unknown";
        self.request_marker_status = "unknown";
        self.revocable = None;
        self.optional_state_sha256 = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_optional_scratch_changed");
    }
}

#[derive(Serialize)]
pub struct SystemOptionalPermissionRevoke {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    canonical_rule_confirmed: Option<bool>,
    before: Option<&'static str>,
    request_marker_before: Option<&'static str>,
    after: Option<&'static str>,
    request_marker_after: Option<&'static str>,
    request_cancellation_attempted: bool,
    grant_removal_attempted: bool,
    local_trust: &'static str,
    reason_code: Option<&'static str>,
    execution_origin: &'static str,
}
impl SystemOptionalPermissionRevoke {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "optional_permission_revoke",
            identity: RequestedIdentity::new(request),
            status: if failure.status == "unknown" {
                "error"
            } else {
                failure.status
            },
            canonical_rule_confirmed: None,
            before: None,
            request_marker_before: None,
            after: None,
            request_marker_after: None,
            request_cancellation_attempted: false,
            grant_removal_attempted: false,
            local_trust: NO_TRUST_CHECK,
            reason_code: Some(failure.reason),
            execution_origin: "unchecked",
        }
    }
    fn from_local(
        request: &SystemRequiredReductionRequest<'_>,
        local: CanonicalOptionalReductionReceipt,
    ) -> Self {
        let mut report = Self {
            schema: 1,
            operation: "optional_permission_revoke",
            identity: RequestedIdentity::new(request),
            status: local.status,
            canonical_rule_confirmed: Some(true),
            before: local.before,
            request_marker_before: local.request_marker_before,
            after: local.after,
            request_marker_after: local.request_marker_after,
            request_cancellation_attempted: local.request_cancellation_attempted,
            grant_removal_attempted: local.grant_removal_attempted,
            local_trust: NO_TRUST_CHECK,
            reason_code: local.reason_code,
            execution_origin: "unchecked",
        };
        let before_known = report.before.is_some_and(known_saved)
            && report.request_marker_before.is_some_and(known_request);
        let valid = if report.status == "confirmed" {
            before_known
                && report.attempted()
                && report.request_cancellation_attempted
                    == (report.request_marker_before == Some("present"))
                && report.grant_removal_attempted == (report.before == Some("granted"))
                && report.after == Some("disabled")
                && report.request_marker_after == Some("absent")
                && report.reason_code.is_none()
        } else {
            matches!(report.status, "blocked" | "stale" | "error" | "unconfirmed")
                && report.after.is_none()
                && report.request_marker_after.is_none()
                && report.reason_code.is_some()
                && (report.status == "unconfirmed") == report.attempted()
                && (before_known
                    || (!report.attempted()
                        && report.before.is_none()
                        && report.request_marker_before.is_none()))
                && (!report.request_cancellation_attempted
                    || report.request_marker_before == Some("present"))
                && (!report.grant_removal_attempted || report.before == Some("granted"))
        };
        if !valid {
            report.invalidate(REDUCTION_UNCONFIRMED);
        }
        report
    }
    fn attempted(&self) -> bool {
        self.request_cancellation_attempted || self.grant_removal_attempted
    }
    fn invalidate(&mut self, reason: &'static str) {
        // Never discard actual attempted flags or historic before if the
        // final root or scratch proof is lost. No assertion of unchanged
        // permission markers or current denial after an uncertain action.
        self.status = if self.attempted() {
            "unconfirmed"
        } else {
            "error"
        };
        self.canonical_rule_confirmed = None;
        self.after = None;
        self.request_marker_after = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_optional_scratch_changed");
    }
}

pub fn review_system_optional_permission(
    request: &SystemOptionalReductionRequest<'_>,
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemOptionalPermissionReview> {
    request.validate()?;
    let root_request = request.root_request();
    let proof = match RootProof::prepare_optional(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => {
            return Ok(SystemOptionalPermissionReview::failure(
                &root_request,
                failure,
            ));
        }
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemOptionalPermissionReview::failure(
                &root_request,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness);
    let local = review_optional_reduction(
        &binding,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report = SystemOptionalPermissionReview::from_local(&root_request, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

pub fn revoke_system_optional_permission(
    request: &SystemOptionalReductionRequest<'_>,
    token: &[u8; 32],
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemOptionalPermissionRevoke> {
    request.validate()?;
    let root_request = request.root_request();
    let proof = match RootProof::prepare_optional(&root_request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => {
            return Ok(SystemOptionalPermissionRevoke::failure(
                &root_request,
                failure,
            ));
        }
    };
    let witness = match proof.retry_witness(request.id, &check_scratch) {
        Ok(witness) => witness,
        Err(_) => {
            return Ok(SystemOptionalPermissionRevoke::failure(
                &root_request,
                Failure::stale(ROOT_CHANGED),
            ));
        }
    };
    let binding = request.binding(&witness);
    let local = revoke_optional_reduction(
        &binding,
        token,
        || proof.full(request.id, &check_scratch),
        || proof.retry_metadata(request.id),
    );
    let mut report = SystemOptionalPermissionRevoke::from_local(&root_request, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate(ROOT_CHANGED);
    }
    Ok(report)
}

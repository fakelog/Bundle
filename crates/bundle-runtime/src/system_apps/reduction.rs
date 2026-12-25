//! Explicit, exact-build canonical required-right reduction and the shared
//! immutable root-slot proof for exact management lanes. This is not
//! Admission, Origin, SystemProfile::acquire or a local publisher trust
//! operation. Root tuple and verified declaration select a profile to
//! observe/manage; they do not themselves confer a grant or authorize a launch.
use super::{
    inventory::validate_system_slot_id,
    origin::{self, ObservedSlot, PolicyPin},
    policy,
};
use crate::snapshot::{self, SYSTEM_INSPECT_MAX_BYTES};
use bundle_core::{Permission, Result};
use bundle_permissions::{
    CanonicalReductionBinding, CanonicalReductionReceipt, CanonicalReductionReview,
    review_required_reduction, revoke_required_reduction,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;

/// All three hashes refer to the exact independently observed system-slot
/// artifact and protected root policy; not to the current local trust pin.
/// This is only a request, never an admission token.
pub struct SystemRequiredReductionRequest<'a> {
    pub id: &'a str,
    pub digest: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub policy_sha256: &'a [u8; 32],
    pub scope: Permission,
}

/// Canonical grouped required builtins eligible for explicit reduction.
/// No optional, legacy, portal, named-device, arbitrary or positive action.
pub fn validate_system_reduction_scope(key: &str) -> Result<Permission> {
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
        )
    {
        return Err("expected canonical grouped required builtin reduction scope".into());
    }
    Ok(scope)
}

impl SystemRequiredReductionRequest<'_> {
    pub(super) fn validate(&self) -> Result<()> {
        validate_system_slot_id(self.id)?;
        validate_system_reduction_scope(self.scope.name())?;
        Ok(())
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Serialize)]
pub(super) struct RequestedIdentity {
    id: String,
    sha256: String,
    publisher_sha256: String,
    policy_sha256: String,
    scope: &'static str,
}
impl RequestedIdentity {
    pub(super) fn new(request: &SystemRequiredReductionRequest<'_>) -> Self {
        Self {
            id: request.id.to_owned(),
            sha256: hex(request.digest),
            publisher_sha256: hex(request.publisher),
            policy_sha256: hex(request.policy_sha256),
            scope: request.scope.name(),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Failure {
    pub(super) status: &'static str,
    pub(super) reason: &'static str,
}
impl Failure {
    fn unknown(reason: &'static str) -> Self {
        Self {
            status: "unknown",
            reason,
        }
    }
    fn blocked(reason: &'static str) -> Self {
        Self {
            status: "blocked",
            reason,
        }
    }
    pub(super) fn stale(reason: &'static str) -> Self {
        Self {
            status: "stale",
            reason,
        }
    }
}

#[derive(Serialize)]
pub struct SystemRequiredPermissionReview {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    saved_decision: &'static str,
    profile_status: &'static str,
    effect: &'static str,
    state_sha256: Option<String>,
    reason_code: Option<&'static str>,
    local_trust: &'static str,
    execution_origin: &'static str,
}
impl SystemRequiredPermissionReview {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_review",
            identity: RequestedIdentity::new(request),
            status: failure.status,
            preapproved_by_rule: None,
            saved_decision: "unknown",
            profile_status: "unknown",
            effect: "unknown",
            state_sha256: None,
            reason_code: Some(failure.reason),
            local_trust: "not_checked_for_reduction",
            execution_origin: "unchecked",
        }
    }
    fn observed(
        request: &SystemRequiredReductionRequest<'_>,
        review: CanonicalReductionReview,
    ) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_review",
            identity: RequestedIdentity::new(request),
            status: review.status,
            preapproved_by_rule: Some(review.preapproved_by_rule),
            saved_decision: review.saved_decision,
            profile_status: review.profile_status,
            effect: review.effect,
            state_sha256: review.state_sha256,
            reason_code: review.reason_code,
            local_trust: "not_checked_for_reduction",
            execution_origin: "unchecked",
        }
    }
    fn invalidate(&mut self, reason: &'static str) {
        self.status = "unknown";
        self.preapproved_by_rule = None;
        self.saved_decision = "unknown";
        self.profile_status = "unknown";
        self.effect = "unknown";
        self.state_sha256 = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_reduction_scratch_changed");
    }
}

#[derive(Serialize)]
pub struct SystemRequiredPermissionRevoke {
    schema: u32,
    operation: &'static str,
    #[serde(flatten)]
    identity: RequestedIdentity,
    pub status: &'static str,
    preapproved_by_rule: Option<bool>,
    before: Option<&'static str>,
    after: Option<&'static str>,
    mutation_attempted: bool,
    profile_provisioning: &'static str,
    choices_provisioning: &'static str,
    reason_code: Option<&'static str>,
    local_trust: &'static str,
    execution_origin: &'static str,
}
impl SystemRequiredPermissionRevoke {
    fn failure(request: &SystemRequiredReductionRequest<'_>, failure: Failure) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_revoke",
            identity: RequestedIdentity::new(request),
            status: if failure.status == "unknown" {
                "error"
            } else {
                failure.status
            },
            preapproved_by_rule: None,
            before: None,
            after: None,
            mutation_attempted: false,
            profile_provisioning: "not_attempted",
            choices_provisioning: "not_attempted",
            reason_code: Some(failure.reason),
            local_trust: "not_checked_for_reduction",
            execution_origin: "unchecked",
        }
    }
    fn from_receipt(
        request: &SystemRequiredReductionRequest<'_>,
        preapproved: bool,
        receipt: CanonicalReductionReceipt,
    ) -> Self {
        Self {
            schema: 1,
            operation: "required_permission_revoke",
            identity: RequestedIdentity::new(request),
            status: receipt.status,
            preapproved_by_rule: Some(preapproved),
            before: receipt.before,
            after: receipt.after,
            mutation_attempted: receipt.mutation_attempted,
            profile_provisioning: receipt.profile_provisioning,
            choices_provisioning: receipt.choices_provisioning,
            reason_code: receipt.reason_code,
            local_trust: "not_checked_for_reduction",
            execution_origin: "unchecked",
        }
    }
    fn invalidate(&mut self, reason: &'static str) {
        // Preserve every observed may-have-mutated signal. A root or scratch
        // observation changing after an attempted action is NOT a stale/no-op
        // receipt, and never implies that local state is unchanged.
        self.status = if self.mutation_attempted
            || self.profile_provisioning != "not_attempted"
            || self.choices_provisioning != "not_attempted"
        {
            "unconfirmed"
        } else {
            "error"
        };
        self.preapproved_by_rule = None;
        self.after = None;
        self.reason_code = Some(reason);
    }
    pub fn invalidate_scratch(&mut self) {
        self.invalidate("system_reduction_scratch_changed");
    }
}

/// Held exact root slot and policy witnesses. No launch object or local
/// publisher proof can be obtained from this type.
pub(super) struct RootProof {
    slot: ObservedSlot,
    policy: PolicyPin,
    policy_bytes: Vec<u8>,
    pub(super) preapproved: bool,
}
// The exact root observation is common; declaration eligibility is
// deliberately distinct for required and selected optional reductions.
// All existing required callers keep their original declaration check.
#[derive(Clone, Copy)]
enum DeclarationMode {
    Required,
    Optional,
}

impl RootProof {
    pub(super) fn prepare(
        request: &SystemRequiredReductionRequest<'_>,
        scratch: impl FnOnce() -> Option<File>,
        check_scratch: &impl Fn() -> Result<()>,
    ) -> std::result::Result<Self, Failure> {
        Self::prepare_with_declaration(request, DeclarationMode::Required, scratch, check_scratch)
    }

    pub(super) fn prepare_optional(
        request: &SystemRequiredReductionRequest<'_>,
        scratch: impl FnOnce() -> Option<File>,
        check_scratch: &impl Fn() -> Result<()>,
    ) -> std::result::Result<Self, Failure> {
        Self::prepare_with_declaration(request, DeclarationMode::Optional, scratch, check_scratch)
    }

    fn prepare_with_declaration(
        request: &SystemRequiredReductionRequest<'_>,
        declaration: DeclarationMode,
        scratch: impl FnOnce() -> Option<File>,
        check_scratch: &impl Fn() -> Result<()>,
    ) -> std::result::Result<Self, Failure> {
        let mut slot = origin::open_observed_slot(request.id).map_err(|failure| {
            if failure.status == "changed" || failure.status == "missing" {
                Failure::stale(failure.reason_code)
            } else if failure.status == "unsafe_or_unavailable" {
                Failure::blocked(failure.reason_code)
            } else {
                Failure::unknown(failure.reason_code)
            }
        })?;
        let len = slot.bytes();
        let check_slot = |slot: &ObservedSlot| {
            slot.revalidate()
                .map_err(|_| Failure::stale("system_slot_observation_changed"))
        };
        check_slot(&slot)?;
        if !(64..=SYSTEM_INSPECT_MAX_BYTES).contains(&len) {
            return Err(Failure::blocked(
                "system_slot_size_outside_diagnostic_limit",
            ));
        }
        let preparation = snapshot::prepare(slot.file_mut()).and_then(|preparation| {
            preparation.check_slot_length(len)?;
            Ok(preparation)
        });
        check_slot(&slot)?;
        let preparation =
            preparation.map_err(|_| Failure::blocked("system_slot_verification_failed"))?;
        let scratch_fd = if preparation.needs_disk_scratch() {
            Some(scratch().ok_or(Failure::unknown("system_slot_scratch_unavailable"))?)
        } else {
            None
        };
        check_scratch().map_err(|_| Failure::unknown("system_reduction_scratch_changed"))?;
        check_slot(&slot)?;
        // Exactly the phase-one bounded immutable slot snapshot and common
        // format/checksum/signature verifier. No generic outside-file route.
        let verified = snapshot::snapshot_pinned_scratch_for_slot(
            slot.file_mut(),
            scratch_fd.as_ref(),
            len,
            preparation,
        )
        .and_then(|mut snapshot| crate::verify_immutable_image(&mut snapshot, true));
        check_slot(&slot)?;
        check_scratch().map_err(|_| Failure::unknown("system_reduction_scratch_changed"))?;
        let package = verified.map_err(|_| Failure::blocked("system_slot_verification_failed"))?;
        let signer = package
            .publisher
            .as_ref()
            .ok_or(Failure::blocked("system_signature_required"))?;
        if package.manifest.id != request.id
            || &package.digest != request.digest
            || signer != request.publisher
        {
            return Err(Failure::stale("system_reduction_artifact_tuple_changed"));
        }
        match declaration {
            DeclarationMode::Required => {
                if package.manifest.permission.is_none()
                    || !package.manifest.required(request.scope)
                {
                    return Err(Failure::blocked(
                        "system_reduction_scope_not_grouped_required",
                    ));
                }
            }
            DeclarationMode::Optional => {
                if bundle_permissions::validate_optional_scope(
                    &package.manifest,
                    request.scope.name(),
                )
                .ok()
                    != Some(request.scope)
                {
                    return Err(Failure::blocked(
                        "system_optional_scope_not_grouped_optional",
                    ));
                }
            }
        }
        let policy = origin::open_policy(request.id)
            .map_err(|_| Failure::blocked("system_policy_unavailable_or_unsafe"))?;
        let policy_bytes = policy
            .read_bytes()
            .map_err(|_| Failure::unknown("system_policy_unreadable_or_changed"))?;
        let policy_hash: [u8; 32] = Sha256::digest(&policy_bytes).into();
        if &policy_hash != request.policy_sha256 {
            return Err(Failure::stale("system_reduction_policy_sha256_changed"));
        }
        // The same complete evaluator as actual root admission, including
        // exact selected signer/digest and ceiling, never trust pin lookup.
        let evaluated = policy::evaluate(&policy_bytes, request.id, &package);
        check_slot(&slot)?;
        policy
            .revalidate(request.id, &policy_bytes)
            .map_err(|_| Failure::stale("system_reduction_policy_observation_changed"))?;
        check_slot(&slot)?;
        check_scratch().map_err(|_| Failure::unknown("system_reduction_scratch_changed"))?;
        let rule = evaluated.map_err(|failure| Failure::blocked(failure.code))?;
        if rule.preapproved.is_empty() {
            return Err(Failure::blocked("system_reduction_canonical_rule_required"));
        }
        let preapproved = rule.preapproved.contains(&request.scope);
        // An optional reduction never borrows a root-required approval.
        // The common evaluator already enforces required-only preapproval;
        // keep an independent explicit check at this new entry boundary.
        if matches!(declaration, DeclarationMode::Optional) && preapproved {
            return Err(Failure::blocked("system_optional_scope_in_preapproval"));
        }
        let proof = Self {
            slot,
            policy,
            policy_bytes,
            preapproved,
        };
        proof
            .full(request.id, check_scratch)
            .map_err(|_| Failure::stale("system_reduction_root_or_scratch_changed"))?;
        Ok(proof)
    }
    fn binding<'a>(
        &self,
        request: &SystemRequiredReductionRequest<'a>,
    ) -> CanonicalReductionBinding<'a> {
        CanonicalReductionBinding {
            id: request.id,
            digest: request.digest,
            publisher: request.publisher,
            policy_sha256: request.policy_sha256,
            scope: request.scope,
            preapproved: self.preapproved,
        }
    }
    // The positive conditional retry is more strictly bound than reduction:
    // exact verified root objects must survive from review to apply, not
    // merely the same bytes. This digest carries no launch authority and is
    // never serialized or returned on its own.
    pub(super) fn retry_witness(
        &self,
        id: &str,
        check_scratch: &impl Fn() -> Result<()>,
    ) -> Result<[u8; 32]> {
        self.full(id, check_scratch)?;
        let slot = self.slot.retry_witness()?;
        let policy = self.policy.retry_witness(id, &self.policy_bytes)?;
        let mut hash = Sha256::new();
        for field in [
            b"bundle-system-required-retry-root/v1".as_slice(),
            slot.as_slice(),
            policy.as_slice(),
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        self.full(id, check_scratch)?;
        Ok(hash.finalize().into())
    }

    pub(super) fn full(&self, id: &str, check_scratch: &impl Fn() -> Result<()>) -> Result<()> {
        self.slot.revalidate()?;
        self.policy.revalidate(id, &self.policy_bytes)?;
        check_scratch()?;
        self.slot.revalidate()?;
        self.policy.revalidate_metadata(id)
    }
    // Retry's shared publisher guard must remain short. Full root slot,
    // account/maps, policy bytes and the CLI scratch/topology proof run
    // outside that lock. Only fixed-path pinned metadata here.
    pub(super) fn retry_metadata(&self, id: &str) -> Result<()> {
        self.slot.retry_metadata()?;
        self.policy.revalidate_metadata(id)?;
        self.slot.retry_metadata()?;
        self.policy.revalidate_metadata(id)
    }

    pub(super) fn metadata(&self, id: &str, check_scratch: &impl Fn() -> Result<()>) -> Result<()> {
        // Only held slot/proc and policy metadata here, not policy bytes or
        // a publisher guard, while the local choices lock is retained.
        self.slot.revalidate()?;
        self.policy.revalidate_metadata(id)?;
        check_scratch()?;
        self.slot.revalidate()?;
        self.policy.revalidate_metadata(id)
    }
}

pub fn review_system_required_permission(
    request: &SystemRequiredReductionRequest<'_>,
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredPermissionReview> {
    request.validate()?;
    let proof = match RootProof::prepare(request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => return Ok(SystemRequiredPermissionReview::failure(request, failure)),
    };
    let binding = proof.binding(request);
    let local = review_required_reduction(&binding, || proof.full(request.id, &check_scratch));
    let mut report = SystemRequiredPermissionReview::observed(request, local);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate("system_reduction_root_or_scratch_changed");
    }
    Ok(report)
}

pub fn revoke_system_required_permission(
    request: &SystemRequiredReductionRequest<'_>,
    token: &[u8; 32],
    scratch: impl FnOnce() -> Option<File>,
    check_scratch: impl Fn() -> Result<()>,
) -> Result<SystemRequiredPermissionRevoke> {
    request.validate()?;
    let proof = match RootProof::prepare(request, scratch, &check_scratch) {
        Ok(proof) => proof,
        Err(failure) => return Ok(SystemRequiredPermissionRevoke::failure(request, failure)),
    };
    let binding = proof.binding(request);
    let receipt = revoke_required_reduction(
        &binding,
        token,
        || proof.full(request.id, &check_scratch),
        || proof.metadata(request.id, &check_scratch),
    );
    let mut report =
        SystemRequiredPermissionRevoke::from_receipt(request, proof.preapproved, receipt);
    if proof.full(request.id, &check_scratch).is_err() {
        report.invalidate("system_reduction_root_or_scratch_changed");
    }
    // A backend confirmation must denote an affirmative durable Denied
    // observation, not merely a marker syscall or unverified absence.
    if report.status == "confirmed"
        && (report.after != Some("denied") || !report.mutation_attempted)
    {
        report.invalidate("system_reduction_denial_unconfirmed");
    }
    Ok(report)
}

//! A distro-owned slot has an additional launch ceiling and can authorize
//! a limited required-only in-memory approval, subject to local consent.
//! Ordinary portable copies and CLI-pinned launches do not acquire this
//! authority. Keep the origin/policy witnesses alive through actual spawn.
pub(super) mod diagnosis;
mod inventory;
mod optional_reduction;
mod origin;
mod reduction;
mod required_grant;
mod required_reaffirm;
mod required_retry;
pub use inventory::{
    DeclaredBuiltin, InspectedArtifact, SystemSlotInspection, inspect_system_slot_with_scratch,
    list_system_slots, validate_system_slot_id,
};
pub use optional_reduction::{
    SystemOptionalPermissionReview, SystemOptionalPermissionRevoke, SystemOptionalReductionRequest,
    review_system_optional_permission, revoke_system_optional_permission,
    validate_system_optional_reduction_scope,
};
pub use origin::{SlotList, SlotRow};
pub(crate) use origin::{
    open_inspection_input, reopen_anonymous_inspection_snapshot, reopen_inspection_input,
};
pub use reduction::{
    SystemRequiredPermissionReview, SystemRequiredPermissionRevoke, SystemRequiredReductionRequest,
    review_system_required_permission, revoke_system_required_permission,
    validate_system_reduction_scope,
};
pub use required_grant::{
    SystemRequiredGrantReceipt, SystemRequiredGrantRequest, SystemRequiredGrantReview,
    grant_system_required_permission, review_system_required_grant,
};
pub use required_reaffirm::{
    SystemRequiredReaffirmReceipt, SystemRequiredReaffirmRequest, SystemRequiredReaffirmReview,
    reaffirm_system_required_denied_revision, review_system_required_reaffirm,
};
pub use required_retry::{
    SystemRequiredRetryReceipt, SystemRequiredRetryRequest, SystemRequiredRetryReview,
    retry_system_required_permission, review_system_required_retry,
};
pub(super) fn open_candidate_input(path: &std::path::Path) -> bundle_core::Result<std::fs::File> {
    origin::open_candidate_input(path)
}
pub(super) fn open_service_candidate_input(
    path: &std::path::Path,
) -> bundle_core::Result<std::fs::File> {
    origin::open_service_candidate_input(path)
}

mod policy;
pub use policy::{
    MAX_SYSTEM_POLICY_BYTES, SystemPolicy, SystemPolicyBuild, check_system_policy,
    parse_system_policy,
};

use bundle_core::Result;
use bundle_format::Package;
use std::fs::File;

pub(super) struct Admission {
    origin: origin::Origin,
    policy: origin::PolicyPin,
    bytes: Vec<u8>,
}

impl Admission {
    pub(super) fn prepare(executable: &File) -> Result<Option<Self>> {
        let Some(origin) = origin::classify(executable)? else {
            return Ok(None);
        };
        let policy = origin::open_policy(origin.id())?;
        let bytes = policy.read_bytes()?;
        let admission = Self {
            origin,
            policy,
            bytes,
        };
        admission.revalidate(executable)?;
        Ok(Some(admission))
    }

    /// Check both the source observation (before profile acquisition) and the
    /// immutable verified snapshot. The administrator's policy selects exact
    /// signed artifacts and their declarations, not the user's saved rights.
    /// Canonical local account/trust is verified by the acquisition path for
    /// any actual preapproved launch. Empty and state-only rules retain the
    /// phase-one ordinary local trust decision.
    pub(super) fn admit(
        &self,
        executable: &File,
        package: &Package,
    ) -> Result<Vec<bundle_core::Permission>> {
        self.revalidate(executable)?;
        policy::admit(&self.bytes, self.origin.id(), package)
    }

    /// Repeat the exact-byte root checks after consent and completed resource
    /// staging, before taking any final publisher guard.
    pub(super) fn revalidate(&self, executable: &File) -> Result<()> {
        self.origin.revalidate(executable)?;
        self.policy.revalidate(self.origin.id(), &self.bytes)?;
        self.origin.revalidate(executable)
    }

    /// Immediately before spawn use only the secure path and pinned metadata
    /// witnesses for the bytes checked before the publisher lock. There is
    /// no policy-content read or parser work under that short guard.
    pub(super) fn revalidate_metadata(&self, executable: &File) -> Result<()> {
        self.origin.revalidate_metadata(executable)?;
        self.policy.revalidate_metadata(self.origin.id())?;
        Ok(())
    }
}

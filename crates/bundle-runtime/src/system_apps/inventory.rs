//! The operator's explicitly selected, read-only view of system slots.
//! This is never an Admission or execution-origin proof. It neither scans
//! policies/user profiles in list mode nor stages resources in inspect mode.
use super::{
    diagnosis::{self, SystemAppExplanation},
    origin::{self, ObservedSlot, SlotFailure, SlotList},
};
use crate::snapshot::{self, SYSTEM_INSPECT_MAX_BYTES};
use bundle_core::Result;
use bundle_format::Package;
use serde::Serialize;
use std::{collections::BTreeMap, fs::File};

#[derive(Serialize)]
pub struct DeclaredBuiltin {
    pub scope: &'static str,
    pub required: bool,
}

#[derive(Serialize)]
pub struct InspectedArtifact {
    pub manifest_id: String,
    pub sha256: String,
    pub publisher_sha256: Option<String>,
    pub filesystem: &'static str,
    pub bytes: u64,
    pub declared_builtins: Vec<DeclaredBuiltin>,
    // Never expose raw custom selector names, paths or values.
    pub named_device_requests: u32,
}

impl InspectedArtifact {
    fn verified(package: &Package, bytes: u64) -> Result<Self> {
        let manifest = &package.manifest;
        let sha256 = package.key();
        // Package.publisher is the already verified SHA-256 fingerprint,
        // not the raw publisher key or a value to hash a second time.
        let publisher_sha256 = package
            .publisher
            .as_ref()
            .map(|key| key.iter().map(|byte| format!("{byte:02x}")).collect());
        let builtins: BTreeMap<_, _> = manifest
            .builtins()
            .map(|scope| (scope.name(), manifest.required(scope)))
            .collect();
        let declared_builtins = builtins
            .into_iter()
            .map(|(scope, required)| DeclaredBuiltin { scope, required })
            .collect();
        Ok(Self {
            manifest_id: manifest.id.clone(),
            sha256,
            publisher_sha256,
            filesystem: package.filesystem,
            bytes,
            declared_builtins,
            named_device_requests: u32::try_from(manifest.devices().count())?,
        })
    }
}

#[derive(Serialize)]
pub struct SystemSlotInspection {
    pub schema: u32,
    pub operation: &'static str,
    pub id: String,
    pub status: &'static str,
    pub slot_status: &'static str,
    pub artifact: Option<InspectedArtifact>,
    pub system_app: Option<SystemAppExplanation>,
    pub reason_code: Option<&'static str>,
    pub execution_origin: &'static str,
}

impl SystemSlotInspection {
    fn unavailable(id: &str, slot_status: &'static str, reason_code: &'static str) -> Self {
        Self {
            schema: 1,
            operation: "inspect",
            id: id.to_owned(),
            status: if matches!(slot_status, "unknown" | "changed") {
                "unknown"
            } else {
                "unavailable"
            },
            slot_status,
            artifact: None,
            system_app: None,
            reason_code: Some(reason_code),
            execution_origin: "unchecked",
        }
    }
    fn changed(id: &str) -> Self {
        Self::unavailable(id, "changed", "system_slot_observation_changed")
    }
    fn failure(id: &str, failure: SlotFailure) -> Self {
        Self::unavailable(id, failure.status, failure.reason_code)
    }
    /// The CLI retains the original diagnostic scratch topology proof while
    /// we use its duplicate. If that witness changes before stdout, never
    /// retain a seemingly observed package or rule in the wire response.
    pub fn invalidate_scratch(&mut self) {
        self.status = "unknown";
        self.slot_status = "unknown";
        self.artifact = None;
        self.system_app = None;
        self.reason_code = Some("system_slot_scratch_changed");
    }
}

/// Check only this textual ID, before any filesystem observation. The
/// accepted spelling is the exact canonical fixed-slot application ID.
pub fn validate_system_slot_id(id: &str) -> Result<()> {
    origin::validate_slot_id(id)
}

/// Observe only the fixed root-owned system slot directory and bounded leaf
/// metadata, without hashing a package or reading any policy/profile data.
pub fn list_system_slots() -> SlotList {
    origin::list_slots()
}

fn failed_snapshot(id: &str, slot: &ObservedSlot, reason: &'static str) -> SystemSlotInspection {
    if slot.revalidate().is_err() {
        SystemSlotInspection::changed(id)
    } else {
        SystemSlotInspection::unavailable(id, "observed_matching_slot", reason)
    }
}

/// A fresh selected-slot observation by exact ID only. This entrypoint never
/// falls through to an outside-file verifier, generic permission explanation,
/// installed registry or executable launch. Large snapshots need a caller-
/// pinned checked anonymous disk scratch directory; no named temporary file.
pub fn inspect_system_slot_with_scratch(
    id: &str,
    scratch: impl FnOnce() -> Option<File>,
) -> Result<SystemSlotInspection> {
    validate_system_slot_id(id)?;
    let mut slot = match origin::open_observed_slot(id) {
        Ok(slot) => slot,
        Err(failure) => return Ok(SystemSlotInspection::failure(id, failure)),
    };
    let bytes = slot.bytes();
    if !(64..=SYSTEM_INSPECT_MAX_BYTES).contains(&bytes) {
        return Ok(failed_snapshot(
            id,
            &slot,
            "system_slot_size_outside_diagnostic_limit",
        ));
    }
    // The callback is only called after verified slot origin/size proof, for
    // a bounded large input. A before-copy recheck prevents using a now-
    // superseded slot; the copy helper also pins the exact length per read.
    if slot.revalidate().is_err() {
        return Ok(SystemSlotInspection::changed(id));
    }
    let preparation = match snapshot::prepare(slot.file_mut()).and_then(|preparation| {
        preparation.check_slot_length(bytes)?;
        Ok(preparation)
    }) {
        Ok(preparation) => preparation,
        Err(_) => {
            if slot.revalidate().is_err() {
                return Ok(SystemSlotInspection::changed(id));
            }
            return Ok(failed_snapshot(
                id,
                &slot,
                "system_slot_verification_failed",
            ));
        }
    };
    let scratch = if preparation.needs_disk_scratch() {
        let Some(dir) = scratch() else {
            return Ok(failed_snapshot(
                id,
                &slot,
                "system_slot_scratch_unavailable",
            ));
        };
        Some(dir)
    } else {
        None
    };
    if slot.revalidate().is_err() {
        return Ok(SystemSlotInspection::changed(id));
    }
    let verified = snapshot::snapshot_pinned_scratch_for_slot(
        slot.file_mut(),
        scratch.as_ref(),
        bytes,
        preparation,
    )
    .and_then(|mut snapshot| crate::verify_immutable_image(&mut snapshot, true));
    // Always recheck the exact original file/chain/proc/user witness even
    // when verification failed. A superseded file must not be reported as
    // a failed/observed artifact of the current slot.
    if slot.revalidate().is_err() {
        return Ok(SystemSlotInspection::changed(id));
    }
    let package = match verified {
        Ok(package) => package,
        Err(_) => {
            return Ok(failed_snapshot(
                id,
                &slot,
                "system_slot_verification_failed",
            ));
        }
    };

    // Only after the immutable snapshot verified and the root slot still
    // matches. Use precisely the existing policy evaluator and read-only
    // local/canonical inspection, not the generic explanation (which also
    // probes host resource candidates). An unsigned or wrong-ID but valid
    // format remains a verified byte observation, NOT admitted by policy.
    let Some(system_app) = diagnosis::observe(slot.input(), slot.file(), &package) else {
        return Ok(SystemSlotInspection::changed(id));
    };
    if slot.revalidate().is_err()
        || system_app.classification != "reserved_fd_target"
        || system_app.slot_status != "observed_matching_slot"
        || system_app.execution_origin != "unchecked"
    {
        return Ok(SystemSlotInspection::changed(id));
    }
    let artifact = InspectedArtifact::verified(&package, bytes)?;
    if slot.revalidate().is_err() {
        return Ok(SystemSlotInspection::changed(id));
    }
    Ok(SystemSlotInspection {
        schema: 1,
        operation: "inspect",
        id: id.to_owned(),
        status: "observed",
        slot_status: "observed_matching_slot",
        artifact: Some(artifact),
        system_app: Some(system_app),
        reason_code: None,
        execution_origin: "unchecked",
    })
}

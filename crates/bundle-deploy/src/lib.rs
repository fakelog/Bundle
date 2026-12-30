//! Shared checked deployment metadata, independent of execution or admission.
pub mod native;
mod revision;
pub use revision::RevisionId;

/// Verify an explicit native service candidate as an immutable structural/signed snapshot.
/// The caller must decide separately whether its signer and revision are admitted.
pub fn verify_service_candidate(
    path: &std::path::Path,
) -> bundle_core::Result<bundle_format::service::VerifiedServiceSnapshot> {
    bundle_format::service::verify(&mut native::open_service_candidate_input(path)?)
}

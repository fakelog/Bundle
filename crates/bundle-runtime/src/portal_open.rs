//! Exact portable file-open origin, not a second managed launcher or a grant.
//! The installed host opener consumes this witness; embedded argv cannot
//! construct this launch variant. It is not executable identity attestation
//! against arbitrary same-UID native code.
use crate::{Action, Launch, ManagedInput, launch};
use bundle_core::Result;
use bundle_format::Package;
use std::fs::File;

#[doc(hidden)]
pub struct PortalOpenInput(ManagedInput);

impl PortalOpenInput {
    /// Capture inherited stdin before opening the package or helper FDs.
    pub fn capture() -> Self {
        Self(ManagedInput::capture())
    }

    /// Review the already verified snapshot before any publisher dialog.
    /// This does not enroll a publisher, create a profile, or grant access.
    pub fn review(self, package: &Package) -> Result<ReviewedPortalOpen> {
        Ok(ReviewedPortalOpen(PortableReview::new(self.0, package)?))
    }
}

/// Exact reviewed package and initial input observation, shared by two
/// distinct runtime launch origins. It conveys no publisher or portal grant.
pub(super) struct PortableReview {
    input: ManagedInput,
    id: String,
    digest: [u8; 32],
    publisher: [u8; 32],
    filesystem: &'static str,
    offset: u64,
    size: u64,
}

impl PortableReview {
    pub(super) fn new(input: ManagedInput, package: &Package) -> Result<Self> {
        let reviewed = Self {
            input,
            id: package.manifest.id.clone(),
            digest: package.digest,
            publisher: package
                .publisher
                .ok_or("shared-network FileChooser requires a signed, locally trusted publisher")?,
            filesystem: package.filesystem,
            offset: package.offset,
            size: package.size,
        };
        reviewed.check(package, false)?;
        Ok(reviewed)
    }

    fn check_identity(&self, package: &Package, admitted: bool) -> Result<()> {
        if admitted || !package.manifest.live_file_chooser_shared_network_v1() {
            return Err("portable open is available only for shared-network FileChooser without system admission".into());
        }
        if self.id != package.manifest.id
            || self.digest != package.digest
            || Some(self.publisher) != package.publisher
            || self.filesystem != package.filesystem
            || self.offset != package.offset
            || self.size != package.size
        {
            return Err("portable package or publisher changed after review".into());
        }
        Ok(())
    }

    pub(super) fn check_eligible(&self) -> Result<()> {
        if !self.input.interactive() {
            return Err("portable shared-network FileChooser requires eligible inherited stdin and a non-root graphical session".into());
        }
        Ok(())
    }

    pub(super) fn check(&self, package: &Package, admitted: bool) -> Result<()> {
        self.check_identity(package, admitted)?;
        self.check_eligible()
    }
}

#[doc(hidden)]
pub struct ReviewedPortalOpen(PortableReview);

impl ReviewedPortalOpen {
    pub(super) fn check_eligible(&self) -> Result<()> {
        self.0.check_eligible()
    }

    pub(super) fn check(&self, package: &Package, admitted: bool) -> Result<()> {
        self.0.check(package, admitted)
    }

    /// The host opener revalidates a fresh verified snapshot after any
    /// publisher dialog, before recording the publisher decision.
    pub fn recheck(&self, package: &Package) -> Result<()> {
        self.check(package, false)
    }

    /// Only the plain host open uses this action. No user argv, pathname
    /// proposal, system-slot admission, or managed registry authority.
    pub fn run(self, file: &mut File) -> Result<i32> {
        self.check_eligible()?;
        launch(file, Action::Launch(Launch::PortalOpen(&self)), None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package() -> Package {
        let manifest = serde_json::from_value(serde_json::json!({
            "version": 1,
            "id": "org.example.Portable",
            "entrypoint": "AppRun",
            "document_recipient": "profile-v2",
            "live_file_chooser": "directory-write-shared-network-v1",
            "permission": {"required": {"network": true}, "optional": {"document-folders-write": true}}
        })).unwrap();
        Package {
            manifest,
            publisher: Some([7; 32]),
            digest: [11; 32],
            filesystem: "tree-v1",
            offset: 3,
            size: 4,
        }
    }

    #[test]
    fn embedded_variant_rejects_system_admission_and_changed_review_before_eligibility() {
        let mut package = package();
        let reviewed = PortableReview {
            input: ManagedInput::capture(),
            id: package.manifest.id.clone(),
            digest: package.digest,
            publisher: package.publisher.unwrap(),
            filesystem: package.filesystem,
            offset: package.offset,
            size: package.size,
        };
        assert!(reviewed.check_identity(&package, false).is_ok());
        let direct = crate::embedded_direct::ReviewedEmbeddedDirect::new(reviewed);
        let action = Action::Launch(Launch::EmbeddedDirect(&direct));
        assert!(
            crate::check_live_chooser_origin(&package, &action, true)
                .unwrap_err()
                .to_string()
                .contains("without system admission")
        );
        package.digest[0] ^= 1;
        assert!(
            crate::check_live_chooser_origin(&package, &action, false)
                .unwrap_err()
                .to_string()
                .contains("changed after review")
        );
        package.digest[0] ^= 1;
        package.publisher = None;
        assert!(
            crate::check_live_chooser_origin(&package, &action, false)
                .unwrap_err()
                .to_string()
                .contains("changed after review")
        );
        package.publisher = Some([7; 32]);
        package.manifest.live_file_chooser = Some(bundle_core::LiveFileChooser::DirectoryWriteV1);
        assert!(
            crate::check_live_chooser_origin(&package, &action, false)
                .unwrap_err()
                .to_string()
                .contains("only for shared-network")
        );
    }

    #[test]
    fn portable_origin_pins_exact_mode_artifact_and_publisher() {
        let mut package = package();
        let origin = PortableReview {
            input: ManagedInput::capture(),
            id: package.manifest.id.clone(),
            digest: package.digest,
            publisher: package.publisher.unwrap(),
            filesystem: package.filesystem,
            offset: package.offset,
            size: package.size,
        };
        assert!(origin.check_identity(&package, false).is_ok());
        assert!(origin.check_identity(&package, true).is_err());
        package.digest[0] ^= 1;
        assert!(origin.check_identity(&package, false).is_err());
        package.digest[0] ^= 1;
        package.publisher = None;
        assert!(origin.check_identity(&package, false).is_err());
        package.publisher = Some([8; 32]);
        assert!(origin.check_identity(&package, false).is_err());
        package.publisher = Some([7; 32]);
        package.offset += 1;
        assert!(origin.check_identity(&package, false).is_err());
        package.offset -= 1;
        package.size += 1;
        assert!(origin.check_identity(&package, false).is_err());
        package.size -= 1;
        package.filesystem = "erofs";
        assert!(origin.check_identity(&package, false).is_err());
        package.filesystem = "tree-v1";
        package.manifest.id = "org.example.Other".into();
        assert!(origin.check_identity(&package, false).is_err());
        package.manifest.id = origin.id.clone();
        let origin = ReviewedPortalOpen(origin);
        for mode in [
            None,
            Some(bundle_core::LiveFileChooser::DirectoryWriteV1),
            Some(bundle_core::LiveFileChooser::FilesV1),
        ] {
            package.manifest.live_file_chooser = mode;
            assert!(origin.0.check_identity(&package, false).is_err());
            assert!(
                crate::check_live_chooser_origin(
                    &package,
                    &Action::Launch(Launch::PortalOpen(&origin)),
                    false
                )
                .is_err()
            );
        }
    }
}

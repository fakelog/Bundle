//! Shared enrollment for the two explicitly reviewed shared-network launch
//! origins. This does not grant permissions or create an application profile.
use bundle_core::Result;
use bundle_format::Package;
use std::fs::File;

#[doc(hidden)]
pub fn ensure_reviewed_portable_publisher(
    file: &mut File,
    package: &Package,
    recheck: impl Fn(&File, &Package) -> Result<()>,
) -> Result<()> {
    checked_publisher(package)?;
    recheck(file, package)?;
    // As in the host opener, a previously unknown publisher may only be
    // enrolled if no decision exists. A revocation or another key cannot
    // become a new enrollment, even if it changes during the dialog.
    if crate::publisher_status(package)? == "untrusted"
        && bundle_permissions::publisher_status(&package.manifest.id, None)? == "unsigned_allowed"
    {
        confirm_and_pin(
            file,
            package,
            &recheck,
            bundle_permissions::confirm_publisher,
            crate::verify_snapshot,
            bundle_permissions::enroll_publisher_if_absent,
        )?;
    }
    crate::require_trust(package)?;
    crate::require_tree_execution(package)?;
    recheck(file, package)
}

fn checked_publisher(package: &Package) -> Result<&[u8; 32]> {
    if !package.manifest.live_file_chooser_shared_network_v1() {
        return Err("reviewed enrollment is only for shared-network FileChooser".into());
    }
    package
        .publisher
        .as_ref()
        .ok_or("shared-network FileChooser requires a signed, locally trusted publisher".into())
}

fn confirm_and_pin(
    file: &mut File,
    package: &Package,
    recheck: &impl Fn(&File, &Package) -> Result<()>,
    confirm: impl FnOnce(&str, &[u8; 32]) -> Result<bool>,
    verify: impl FnOnce(&mut File) -> Result<Package>,
    enroll: impl FnOnce(&str, &[u8; 32]) -> Result<()>,
) -> Result<()> {
    let publisher = checked_publisher(package)?;
    if !confirm(&package.manifest.id, publisher)? {
        return Err("publisher enrollment cancelled; no trust recorded".into());
    }
    // Re-read through the exact held FD into a freshly verified immutable
    // snapshot, not a pathname or unchecked manifest. A changed package,
    // context, or trust decision cannot be silently substituted.
    let reviewed = verify(file)?;
    if reviewed.filesystem != package.filesystem
        || reviewed.digest != package.digest
        || reviewed.publisher != package.publisher
        || reviewed.manifest.id != package.manifest.id
        || reviewed.offset != package.offset
        || reviewed.size != package.size
    {
        return Err(
            "portable package changed during publisher confirmation; no trust recorded".into(),
        );
    }
    checked_publisher(&reviewed)?;
    recheck(file, &reviewed)?;
    // The real operation takes the publisher lock and cannot overwrite a
    // concurrent enrollment or revocation.
    enroll(&package.manifest.id, publisher)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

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
    fn portable_enrollment_checks_exact_mode_and_signature_before_prompt() {
        let mut held = tempfile::tempfile().unwrap();
        let mut package = package();
        assert_eq!(checked_publisher(&package).unwrap(), &[7; 32]);
        package.publisher = None;
        assert!(
            confirm_and_pin(
                &mut held,
                &package,
                &|_, _| Ok(()),
                |_, _| panic!("unsigned prompt"),
                |_| panic!("unsigned verification"),
                |_, _| panic!("unsigned enrollment")
            )
            .is_err()
        );
        package.publisher = Some([7; 32]);
        for mode in [
            None,
            Some(bundle_core::LiveFileChooser::DirectoryWriteV1),
            Some(bundle_core::LiveFileChooser::FilesV1),
        ] {
            package.manifest.live_file_chooser = mode;
            assert!(
                confirm_and_pin(
                    &mut held,
                    &package,
                    &|_, _| Ok(()),
                    |_, _| panic!("wrong mode prompt"),
                    |_| panic!("wrong mode verification"),
                    |_, _| panic!("wrong mode enrollment")
                )
                .is_err()
            );
        }
    }

    #[test]
    fn portable_enrollment_is_exact_and_after_fresh_verification() -> Result<()> {
        let mut held = tempfile::tempfile().unwrap();
        let original = package();
        let events = RefCell::new(Vec::new());
        confirm_and_pin(
            &mut held,
            &original,
            &|_, reviewed| {
                assert_eq!(reviewed.digest, original.digest);
                events.borrow_mut().push("recheck");
                Ok(())
            },
            |id, fingerprint| {
                assert_eq!(id, "org.example.Portable");
                assert_eq!(fingerprint, &[7; 32]);
                events.borrow_mut().push("confirm");
                Ok(true)
            },
            |_| {
                events.borrow_mut().push("verify");
                Ok(package())
            },
            |id, publisher| {
                assert_eq!(id, "org.example.Portable");
                assert_eq!(publisher, &[7; 32]);
                events.borrow_mut().push("pin");
                Ok(())
            },
        )?;
        assert_eq!(events.into_inner(), ["confirm", "verify", "recheck", "pin"]);
        Ok(())
    }

    #[test]
    fn portable_enrollment_refuses_cancelled_changed_or_ineligible_review() {
        let mut held = tempfile::tempfile().unwrap();
        let original = package();
        assert!(
            confirm_and_pin(
                &mut held,
                &original,
                &|_, _| Ok(()),
                |_, _| Ok(false),
                |_| panic!("cancelled verification"),
                |_, _| panic!("cancelled enrollment")
            )
            .is_err()
        );
        for field in 0..7 {
            let mut changed = package();
            match field {
                0 => changed.digest[0] ^= 1,
                1 => changed.publisher = Some([8; 32]),
                2 => changed.publisher = None,
                3 => changed.manifest.id = "org.example.Other".into(),
                4 => changed.filesystem = "erofs",
                5 => changed.offset += 1,
                6 => changed.size += 1,
                _ => unreachable!(),
            }
            assert!(
                confirm_and_pin(
                    &mut held,
                    &original,
                    &|_, _| Ok(()),
                    |_, _| Ok(true),
                    |_| Ok(changed),
                    |_, _| panic!("changed enrollment")
                )
                .is_err()
            );
        }
        assert!(
            confirm_and_pin(
                &mut held,
                &original,
                &|_, _| Err("origin changed".into()),
                |_, _| Ok(true),
                |_| Ok(package()),
                |_, _| panic!("ineligible enrollment")
            )
            .is_err()
        );
        assert!(
            confirm_and_pin(
                &mut held,
                &original,
                &|_, _| Ok(()),
                |_, _| Ok(true),
                |_| Err("snapshot verification failed".into()),
                |_, _| panic!("unverified enrollment")
            )
            .is_err()
        );
        assert!(
            confirm_and_pin(
                &mut held,
                &original,
                &|_, _| Ok(()),
                |_, _| Ok(true),
                |_| Ok(package()),
                |_, _| Err("concurrent publisher decision".into())
            )
            .is_err()
        );
    }
}

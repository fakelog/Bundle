use super::*;
use bundle_core::Requests;

fn manifest() -> Manifest {
    let mut requests = Requests::default();
    requests.required.network = true;
    requests.required.wayland = true;
    requests.required.audio = true;
    requests.required.notifications = true;
    requests
        .required
        .device
        .insert("dri".into(), Device::Dri(true));
    for (name, subsystem, vendor, product) in [
        ("camera", "usb", "046D", "0825"),
        ("compute", "pci", "10de", "1EB8"),
    ] {
        requests.required.device.insert(
            name.into(),
            Device::Hardware {
                subsystem: subsystem.into(),
                vendor: vendor.into(),
                product: product.into(),
            },
        );
    }
    requests.required.device.insert(
        "serial".into(),
        Device::Paths {
            paths: vec!["/dev/ttyUSB[0-9]*".into(), "/dev/ttyS0".into()],
        },
    );
    requests.optional.documents = true;
    let mut manifest = Manifest::new("org.demo".into(), "app".into(), vec![]);
    manifest.permission = Some(requests);
    manifest.validate().unwrap();
    manifest
}

#[test]
fn grouped_access_then_one_decision_per_exact_selector() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let m = manifest();
    let p = crate::test_profile(dir.path(), &[1; 32], &m)?;
    let group = p.next_request(&m, &ReviewedStates::new())?.unwrap();
    assert_eq!(
        group.keys,
        ["network", "wayland", "device=dri", "audio", "notifications"]
    );
    for text in ["сеть", "Wayland", "DRI", "микрофон", "уведомлений"] {
        assert!(group.access.contains(text));
    }
    assert!(!p.allows(Permission::Network)?);
    p.commit_request(&m, &group, &mut ReviewedStates::new(), Outcome::Allow)?;
    for (key, selector) in [
        ("device=camera", "USB 046D:0825"),
        ("device=compute", "PCI 10de:1EB8"),
        ("device=serial", "/dev/ttyUSB[0-9]*, /dev/ttyS0"),
    ] {
        let device = p.next_request(&m, &ReviewedStates::new())?.unwrap();
        assert_eq!(device.keys, [key]);
        assert!(device.access.contains(selector));
        assert!(!p.allows_device(key)?);
        p.commit_request(&m, &device, &mut ReviewedStates::new(), Outcome::Allow)?;
        assert!(p.allows_device(key)?);
    }
    let reopened = crate::test_profile(dir.path(), &[1; 32], &m)?;
    assert!(reopened.next_request(&m, &ReviewedStates::new())?.is_none());
    assert!(!reopened.allows(Permission::Documents)?);
    reopened.check_required()
}

#[test]
fn denial_is_final_without_revoking_existing_grants() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let m = manifest();
    let p = crate::test_profile(dir.path(), &[1; 32], &m)?;
    p.change("network", true)?;
    let group = p.next_request(&m, &ReviewedStates::new())?.unwrap();
    assert!(!group.keys.contains(&"network"));
    p.commit_request(&m, &group, &mut ReviewedStates::new(), Outcome::Deny)?;
    assert!(p.next_request(&m, &ReviewedStates::new()).is_err());
    p.grant_required_defaults()?;
    assert!(p.allows(Permission::Network)?);
    assert!(!p.allows(Permission::Wayland)?);
    assert!(p.check_required().is_err());
    Ok(())
}

#[test]
fn revoke_while_prompt_is_open_rejects_the_entire_stale_answer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let m = manifest();
    let p = crate::test_profile(dir.path(), &[1; 32], &m)?;
    let group = p.next_request(&m, &ReviewedStates::new())?.unwrap();
    p.change("audio", false)?;
    assert!(
        p.commit_request(&m, &group, &mut ReviewedStates::new(), Outcome::Allow)
            .is_err()
    );
    assert!(!p.allows(Permission::Audio)?);
    assert!(!p.allows(Permission::Network)?);
    assert!(!p.marker("decided-network")?);
    Ok(())
}

#[test]
fn existing_grants_bypass_prompt_and_launch_serializes_with_revocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let m = manifest();
    let p = crate::test_profile(dir.path(), &[1; 32], &m)?;
    p.grant_required_defaults()?;
    let prompt = p.private_lock_file("permission-prompt.lock")?;
    prompt.try_lock()?;
    let _ = p.request_required(&m, &[1; 32], None)?;
    let launch = p.lock_required_for_launch()?;
    let other = p.private_lock_file("permission-choices.lock")?;
    assert!(matches!(
        other.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(launch);
    p.change("notifications", false)?;
    assert!(p.lock_required_for_launch().is_err());
    Ok(())
}

#[test]
fn shared_network_warning_is_a_separate_exact_network_request() -> Result<()> {
    let m: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":"org.example.Project", "entrypoint":"app",
        "document_recipient":"profile-v2",
        "live_file_chooser":"directory-write-shared-network-v1",
        "permission":{"required":{"network":true,"wayland":true},
                      "optional":{"document-folders-write":true}}
    }))?;
    m.validate()?;
    let observed = [
        ("network".to_owned(), ReviewedState::RetryPending),
        ("wayland".to_owned(), ReviewedState::Undecided),
    ]
    .into_iter()
    .collect();
    let request = shared_network_request(&m, &["network", "wayland"], &observed).unwrap();
    assert_eq!(request.keys, ["network"]);
    assert_eq!(request.pending.len(), 1);
    assert_eq!(request.pending["network"], ReviewedState::RetryPending);
    for text in ["AF_UNIX", "сеть хоста", "вне фильтрованной", "папки"]
    {
        assert!(request.access.contains(text), "{text}");
    }
    assert!(shared_network_request(&m, &["wayland"], &observed).is_none());
    assert!(shared_network_request(&manifest(), &["network"], &observed).is_none());
    Ok(())
}

#[test]
fn shared_network_chooser_refuses_unwarned_host_and_bulk_pregrants() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let m: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":"org.example.Project", "entrypoint":"app",
        "document_recipient":"profile-v2",
        "live_file_chooser":"directory-write-shared-network-v1",
        "permission":{"required":{"network":true,"wayland":true},
                      "optional":{"document-folders-write":true}}
    }))?;
    m.validate()?;
    // Synthetic private profile, no D-Bus or real publisher policy. Every
    // forbidden acquisition must stop before asking for native proof.
    let p = crate::test_profile(dir.path(), &[8; 32], &m)?;
    assert!(p.validate_native_manifest_contract(&manifest()).is_err());
    for error in [
        p.set(Permission::Network, true).unwrap_err(),
        p.change_verified("network", Some(&[7; 32])).unwrap_err(),
        p.grant_required_defaults_inner(None).unwrap_err(),
    ] {
        assert!(
            error.to_string().contains("interactive network consent"),
            "{error}"
        );
    }
    let expected = [
        ("network".to_owned(), ReviewedState::Undecided),
        ("wayland".to_owned(), ReviewedState::Undecided),
    ]
    .into_iter()
    .collect();
    assert!(
        p.grant_reviewed_required_verified(&expected, &[7; 32])
            .err()
            .unwrap()
            .to_string()
            .contains("interactive network consent")
    );
    assert!(!p.base.join("network").exists());
    assert!(!p.base.join("wayland").exists());
    Ok(())
}

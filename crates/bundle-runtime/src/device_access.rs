//! Host-side controls for named manifest selectors. A selection authorizes
//! paths intersected with the verified selector, never physical identities.
use bundle_core::{Device, Manifest, Result};
use bundle_permissions::{DeviceGrantMode, PermissionView, Policy, with_publisher_policy};
use serde::Serialize;
use std::{collections::BTreeSet, fs::File};

#[derive(Serialize)]
pub struct DeviceCandidate {
    pub path: String,
    pub selected: bool,
}

#[derive(Serialize)]
pub struct DeviceInventory {
    pub schema: u8,
    pub id: String,
    pub sha256: String,
    pub name: String,
    pub selector: serde_json::Value,
    pub required: bool,
    pub access_mode: &'static str,
    pub candidates: Vec<DeviceCandidate>,
    pub stored_absent_paths: Vec<String>,
}

fn declaration<'a>(manifest: &'a Manifest, name: &str) -> Result<(&'a Device, bool)> {
    manifest
        .devices()
        .find(|(n, _, _)| *n == name)
        .map(|(_, s, req)| (s, req))
        .ok_or("expected a declared custom device name (not dri)".into())
}

pub fn device_inventory(file: &mut File, name: &str) -> Result<DeviceInventory> {
    let package = super::verify_snapshot(file)?;
    super::require_trust(&package)?;
    let (selector, required) = declaration(&package.manifest, name)?;
    let key = format!("device={name}");
    let view = PermissionView::open(&package.digest, &package.manifest)?;
    let mode = view.device_mode(&key)?;
    let eligible: BTreeSet<_> = bundle_sandbox::device_candidates(selector)
        .into_iter()
        .collect();
    let stored_absent_paths = match &mode {
        DeviceGrantMode::SelectedPaths(stored) => stored.difference(&eligible).cloned().collect(),
        _ => Vec::new(),
    };
    let candidates = eligible
        .into_iter()
        .map(|path| DeviceCandidate {
            selected: match &mode {
                DeviceGrantMode::AllMatching => true,
                DeviceGrantMode::None => false,
                DeviceGrantMode::SelectedPaths(stored) => stored.contains(&path),
            },
            path,
        })
        .collect();
    Ok(DeviceInventory {
        schema: 1,
        id: package.manifest.id.clone(),
        sha256: package.key(),
        name: name.to_owned(),
        selector: serde_json::to_value(selector)?,
        required,
        access_mode: mode.as_str(),
        candidates,
        stored_absent_paths,
    })
}

fn verified(file: &mut File, expected: Option<&str>) -> Result<bundle_format::Package> {
    let package = super::verify_snapshot(file)?;
    if expected.is_some_and(|digest| digest != package.key()) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    Ok(package)
}

pub fn grant_device_paths(
    file: &mut File,
    expected: Option<&str>,
    name: &str,
    paths: &BTreeSet<String>,
) -> Result<()> {
    let package = verified(file, expected)?;
    let (selector, _) = declaration(&package.manifest, name)?;
    super::require_trust(&package)?;
    // Reject incomplete, stale or non-matching choices before creating a
    // profile. The launcher rechecks the entire set independently.
    bundle_sandbox::validate_device_paths(selector, paths)?;
    with_publisher_policy(&package.manifest.id, package.publisher.as_ref(), || {
        let policy = Policy::open(&package.digest, &package.manifest)?;
        policy.grant_device_paths(&format!("device={name}"), paths, || {
            bundle_sandbox::validate_device_paths(selector, paths)
        })
    })
}

/// Existing explicit all-matching grant or withdrawal. Revocation is always
/// available, including after removal of the publisher's trust.
pub fn change_named_device(
    file: &mut File,
    expected: Option<&str>,
    name: &str,
    grant: bool,
) -> Result<()> {
    let package = verified(file, expected)?;
    declaration(&package.manifest, name)?;
    let key = format!("device={name}");
    let change = || Policy::open(&package.digest, &package.manifest)?.change(&key, grant);
    if grant {
        with_publisher_policy(&package.manifest.id, package.publisher.as_ref(), change)
    } else {
        change()
    }
}

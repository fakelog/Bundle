//! Host-side controls for named manifest selectors. A selection authorizes
//! paths intersected with the verified selector, never physical identities.
use bundle_core::{Device, Manifest, Result};
use bundle_permissions::{
    DeviceGrantMode, PermissionView, Policy, check_serial_publisher, observe_serial_state,
    with_publisher_policy,
};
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
    // Typed-only fields; generic device schema remains byte-compatible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher_sha256: Option<String>,
    // Some(None) is an explicit unknown typed choice, not a usable token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_state_sha256: Option<Option<String>>,
}

fn declaration<'a>(manifest: &'a Manifest, name: &str) -> Result<(&'a Device, bool)> {
    manifest
        .devices()
        .find(|(n, _, _)| *n == name)
        .map(|(_, s, req)| (s, req))
        .ok_or("expected a declared custom device name (not dri)".into())
}

pub fn device_inventory(file: &mut File, name: &str) -> Result<DeviceInventory> {
    device_inventory_pinned(file, None, name)
}

pub fn device_inventory_pinned(
    file: &mut File,
    expected: Option<&str>,
    name: &str,
) -> Result<DeviceInventory> {
    // Verify the exact input digest before observing any device metadata.
    let package = verified(file, expected)?;
    let (selector, required) = declaration(&package.manifest, name)?;
    let key = format!("device={name}");
    let mut native_candidates = None;
    let (mode, publisher_sha256, serial_state_sha256) = if selector.is_serial() {
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("typed serial inventory requires a signed, locally trusted publisher")?;
        let state = if package.manifest.profile_contract().requires_native_local() {
            let (state, candidates) = bundle_permissions::observe_native_serial_state_with(
                &package.digest,
                &package.manifest,
                publisher,
                &key,
                || bundle_sandbox::device_candidates(selector),
            )?;
            native_candidates = Some(candidates);
            state
        } else {
            check_serial_publisher(&package.manifest.id, publisher)?;
            let state =
                observe_serial_state(&package.digest, &package.manifest, publisher, &key).ok();
            // A busy, malformed or changed typed state is not an empty grant.
            // Only give a read-only unknown result after a strict trust check.
            if state.is_none() {
                check_serial_publisher(&package.manifest.id, publisher)?;
            }
            state
        };
        let fingerprint = publisher
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let (mode, token) = match state {
            Some(seen) => (Some(seen.mode), Some(seen.token)),
            None => (None, None),
        };
        (mode, Some(fingerprint), Some(token))
    } else if package.manifest.profile_contract().requires_native_local() {
        let (mode, candidates) = bundle_permissions::inspect_native_device(
            &package.digest,
            &package.manifest,
            package.publisher.as_ref(),
            name,
            || bundle_sandbox::device_candidates(selector),
        )?;
        native_candidates = Some(candidates);
        (Some(mode), None, None)
    } else {
        super::require_trust(&package)?;
        let view = PermissionView::open(&package.digest, &package.manifest)?;
        (Some(view.device_mode(&key)?), None, None)
    };
    let eligible: BTreeSet<_> = native_candidates
        .unwrap_or_else(|| bundle_sandbox::device_candidates(selector))
        .into_iter()
        .collect();
    let stored_absent_paths = match &mode {
        Some(DeviceGrantMode::SelectedPaths(stored)) => {
            stored.difference(&eligible).cloned().collect()
        }
        _ => Vec::new(),
    };
    let candidates = eligible
        .into_iter()
        .map(|path| DeviceCandidate {
            selected: match &mode {
                Some(DeviceGrantMode::AllMatching) => true,
                Some(DeviceGrantMode::SelectedPaths(stored)) => stored.contains(&path),
                Some(DeviceGrantMode::None) | None => false,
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
        access_mode: mode.as_ref().map_or("unknown", DeviceGrantMode::as_str),
        candidates,
        stored_absent_paths,
        publisher_sha256,
        serial_state_sha256,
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
    grant_device_paths_conditional(file, expected, None, name, paths)
}

pub fn grant_device_paths_conditional(
    file: &mut File,
    expected: Option<&str>,
    if_state: Option<&str>,
    name: &str,
    paths: &BTreeSet<String>,
) -> Result<()> {
    if let Some(token) = if_state
        && (expected.is_none()
            || token.len() != 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err("expected --sha256 DIGEST and a canonical --if-state token".into());
    }
    let package = verified(file, expected)?;
    let (selector, _) = declaration(&package.manifest, name)?;
    if if_state.is_some() && !selector.is_serial() {
        return Err("--if-state is supported only for typed serial path selection".into());
    }
    if selector.is_serial() {
        if expected.is_none() {
            return Err("typed serial grant-paths requires the reviewed --sha256 DIGEST".into());
        }
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("typed serial requires a signed, locally trusted publisher")?;
        // SAFETY: credential queries take no arguments.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid {
            return Err("typed serial grants require the target non-root user".into());
        }
        if package.manifest.profile_contract().requires_native_local() {
            // Verify exact original native root/key/state BEFORE opening
            // hardware or provisioning a profile. The opaque transaction
            // retains that same publisher across hardware selection.
            let key = format!("device={name}");
            let transaction = bundle_permissions::prepare_native_serial_grant(
                &package.digest,
                &package.manifest,
                publisher,
                &key,
                if_state,
            )?;
            let selection = bundle_sandbox::SerialSelection::open(paths)?;
            return transaction.apply(
                &package.manifest,
                paths,
                || selection.recheck(),
                || selection.recheck_metadata(),
            );
        }
        check_serial_publisher(&package.manifest.id, publisher)?;
        // Verify the complete exact typed selection BEFORE any profile write.
        // Retain its pins through the full recheck and short final commit.
        let selection = bundle_sandbox::SerialSelection::open(paths)?;
        let key = format!("device={name}");
        if let Some(expected_state) = if_state {
            // Reject a stale/unknown comparison BEFORE provisioning a fresh
            // empty profile or choices lock. The CAS is repeated under the
            // actual grant transaction's locks; this first sample is not
            // permission authority and never creates state.
            let observation =
                observe_serial_state(&package.digest, &package.manifest, publisher, &key)
                    .map_err(|_| "typed serial state unavailable; reload current inventory")?;
            if observation.token != expected_state {
                return Err("typed serial state changed; reload current inventory".into());
            }
        }
        let policy = Policy::open(&package.digest, &package.manifest)?;
        return policy.grant_serial_paths_conditional(
            &key,
            paths,
            publisher,
            if_state,
            || selection.recheck(),
            || selection.recheck_metadata(),
        );
    }
    if !package.manifest.profile_contract().requires_native_local() {
        super::require_trust(&package)?;
    }
    // Reject incomplete, stale or non-matching choices before creating a
    // profile. The launcher rechecks the entire set independently.
    bundle_sandbox::validate_device_paths(selector, paths)?;
    if package.manifest.profile_contract().requires_native_local() {
        let policy = Policy::open(&package.digest, &package.manifest)?;
        return policy.grant_device_paths_verified(
            &format!("device={name}"),
            paths,
            package.publisher.as_ref(),
            || bundle_sandbox::validate_device_paths(selector, paths),
        );
    }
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
    let (selector, _) = declaration(&package.manifest, name)?;
    if grant && selector.is_serial() {
        return Err("typed serial requires exact selected paths; broad grant rejected".into());
    }
    let key = format!("device={name}");
    if selector.is_serial() {
        if package.manifest.profile_contract().requires_native_local() {
            return bundle_permissions::revoke_native_serial_paths(
                &package.digest,
                &package.manifest,
                &key,
            );
        }
        // No general Policy::open before checking the reduction route: an
        // unsupported legacy XDG path may only reduce an existing profile.
        return bundle_permissions::revoke_serial_paths(&package.digest, &package.manifest, &key);
    }
    if package.manifest.profile_contract().requires_native_local() {
        let policy = Policy::open(&package.digest, &package.manifest)?;
        return if grant {
            policy.change_verified(&key, package.publisher.as_ref())
        } else {
            policy.change(&key, false)
        };
    }
    let change = || Policy::open(&package.digest, &package.manifest)?.change(&key, grant);
    if grant {
        with_publisher_policy(&package.manifest.id, package.publisher.as_ref(), change)
    } else {
        change()
    }
}

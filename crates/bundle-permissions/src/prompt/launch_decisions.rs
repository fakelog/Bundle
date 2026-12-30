//! The nonportal decisions for ONE verified launch. The guard in LaunchAccess
//! serializes cooperating writers. Retained leaf witnesses also detect a
//! withdrawn/recreated entry whose effective boolean happens to be identical.
use super::{OnceConsent, Policy, ReviewedState, optional_request_key, pending_state};
use crate::{DeviceGrantMode, device_grants, serial_state::launch_leaf::LaunchLeaf};
use bundle_core::{Manifest, Permission, Result};
use std::{collections::BTreeMap, fs::File};

const CHANGED: &str = "permission decision changed during staging; reopen the application";

fn profile(policy: &Policy) -> Result<&File> {
    policy
        .profile
        .as_deref()
        .ok_or_else(|| "missing held permission profile".into())
}

struct Markers {
    grant: LaunchLeaf,
    details: Option<(LaunchLeaf, LaunchLeaf)>, // retry, decided
    native_local: bool,
}
impl Markers {
    fn capture(
        dir: &File,
        key: &str,
        named: bool,
        details: bool,
        native_local: bool,
    ) -> Result<Self> {
        let grant = LaunchLeaf::capture(dir, key, if named { 64 * 1024 } else { 0 })?;
        let details = if details {
            Some((
                LaunchLeaf::capture(dir, &format!("retry-{key}"), 0)?,
                LaunchLeaf::capture(dir, &format!("decided-{key}"), 0)?,
            ))
        } else {
            None
        };
        let m = Self {
            grant,
            details,
            native_local,
        };
        m.validate(dir)?;
        Ok(m)
    }
    fn validate(&self, dir: &File) -> Result<()> {
        self.grant.validate(dir)?;
        if let Some((retry, decided)) = &self.details {
            retry.validate(dir)?;
            decided.validate(dir)?;
        }
        Ok(())
    }

    // A native marker is an exact private zero-byte regular file on this
    // profile's mount, with one link and this account's ownership. The
    // LaunchLeaf limit is zero for markers, not for named device records.
    fn empty_marker(&self, leaf: &LaunchLeaf) -> bool {
        if self.native_local {
            leaf.strict_regular()
        } else {
            leaf.empty_regular()
        }
    }

    fn valid_details(&self) -> bool {
        self.details.as_ref().is_none_or(|(retry, decided)| {
            (!retry.exists() || self.empty_marker(retry))
                && (!decided.exists() || self.empty_marker(decided))
        })
    }

    fn state(&self, granted: bool, selected_paths: bool, serial: bool) -> Option<ReviewedState> {
        let (retry, decided) = self.details.as_ref()?;
        if !self.valid_details()
            || (retry.exists() && (!decided.exists() || serial))
            || (selected_paths && (retry.exists() || !decided.strict_regular()))
        {
            return None;
        }
        Some(if granted {
            ReviewedState::Granted
        } else if retry.exists() {
            ReviewedState::RetryPending
        } else if decided.exists() {
            ReviewedState::Denied
        } else {
            ReviewedState::Undecided
        })
    }
}

struct Builtin {
    markers: Markers,
    saved: bool,
    effective: bool,
    required: Option<ReviewedState>,
}

/// Independent optional authority for a typed handler in a private
/// portal instance. Unlike launch-time effective booleans, the original
/// exact saved marker (and its decision leaves) remains witnessed throughout
/// live queries. A recreated grant cannot enable this running instance.
pub(super) struct SavedPortalGrant(Permission, Markers);

impl SavedPortalGrant {
    pub(super) fn validate(&self, policy: &Policy, expected: Permission) -> Result<()> {
        if self.0 != expected
            || !policy.profile_contract.requires_native_local()
            || !policy.document_runtime
            || policy.host_administration
            || policy.system.is_some()
            || !policy.requested.contains(&self.0)
            || policy.required.iter().any(|key| key == self.0.name())
        {
            return Err("expected ordinary native optional private portal authority".into());
        }
        self.1.validate(profile(policy)?)?;
        if !self.1.grant.strict_regular() || !self.1.valid_details() {
            return Err("private portal grant no longer confirmed".into());
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct KnownDevice {
    saved: DeviceGrantMode,
    effective: DeviceGrantMode,
    state: ReviewedState,
}
struct Named {
    markers: Markers,
    known: Option<KnownDevice>,
    serial: bool,
    required: bool,
}

fn required_overlay(
    once: Option<&OnceConsent<'_>>,
    key: &str,
    state: ReviewedState,
) -> Result<bool> {
    let temporary = once.and_then(|c| c.scopes.get(key));
    if once
        .and_then(|c| c.system.as_ref())
        .is_some_and(|s| s.scopes.contains_key(key))
    {
        if state != ReviewedState::Undecided || temporary.is_some() {
            return Err("administrator-approved required decision changed".into());
        }
        Ok(true)
    } else if let Some(prior) = temporary {
        if state != *prior || !pending_state(state) {
            return Err("one-time required decision changed".into());
        }
        Ok(true)
    } else if state != ReviewedState::Granted {
        Err(format!(
            "required permission not granted: {key} ({})",
            if state == ReviewedState::Denied {
                "previously denied or revoked; grant explicitly or use bundle permissions retry"
            } else {
                "awaiting consent; open the package in a graphical session or grant explicitly"
            }
        )
        .into())
    } else {
        Ok(false)
    }
}

// An unknown optional record is not the same observation as a known empty
// decision. Never turn an invalid record into AllMatching or a one-shot.
fn observe_named(
    m: &Markers,
    dir: &File,
    key: &str,
    serial: bool,
    required: bool,
    once: Option<&OnceConsent<'_>>,
) -> Result<Option<KnownDevice>> {
    m.validate(dir)?;
    let saved = if !m.grant.exists() {
        Some(DeviceGrantMode::None)
    } else if m.grant.strict_regular() {
        m.grant
            .read_bytes(dir)?
            .and_then(|bytes| device_grants::decode(&bytes).ok())
    } else {
        None
    };
    m.validate(dir)?;
    let Some(saved) = saved else { return Ok(None) };
    let selection = matches!(&saved, DeviceGrantMode::SelectedPaths(_));
    if serial
        && (required
            || matches!(&saved, DeviceGrantMode::AllMatching)
            || matches!(&saved, DeviceGrantMode::SelectedPaths(p) if !device_grants::valid_serial_paths(p)))
    {
        return Ok(None);
    }
    let Some(state) = m.state(saved.granted(), selection, serial) else {
        return Ok(None);
    };
    let overlay = required && required_overlay(once, key, state)?;
    let effective = if overlay {
        if serial {
            return Err("typed serial cannot have a broad one-shot grant".into());
        }
        DeviceGrantMode::AllMatching
    } else {
        saved.clone()
    };
    Ok(Some(KnownDevice {
        saved,
        effective,
        state,
    }))
}

pub(super) struct Decisions {
    builtins: BTreeMap<&'static str, Builtin>,
    named: BTreeMap<String, Named>,
}
impl Decisions {
    pub(super) fn capture(
        policy: &Policy,
        manifest: &Manifest,
        once: Option<&OnceConsent<'_>>,
    ) -> Result<Self> {
        let dir = profile(policy)?;
        if !manifest.builtins().eq(policy.requested.iter().copied())
            || crate::required_keys(manifest) != policy.required
            || !manifest
                .devices()
                .map(|(name, _, _)| format!("device={name}"))
                .eq(policy.devices.iter().cloned())
            || device_grants::serial_keys(manifest) != policy.serial_devices
        {
            return Err("permission declarations do not match the verified launch".into());
        }
        if let Some(token) = once {
            token.validate_native_choices(policy)?;
            if let Some(approval) = &token.system {
                approval.check(policy)?;
            }
            if token
                .scopes
                .keys()
                .chain(token.system.iter().flat_map(|s| s.scopes.keys()))
                .any(|key| !policy.required.contains(key))
            {
                return Err("unexpected required consent scope".into());
            }
            if let Some(optional) = &token.optional {
                super::validate_optional_scope(manifest, optional.scope().name())?;
            }
        }
        let native_local = policy.profile_contract.requires_native_local();
        let mut builtins = BTreeMap::new();
        for p in manifest.builtins() {
            if !optional_request_key(p.name())
                && !matches!(
                    p,
                    Permission::OpenUriHttps | Permission::PortalNotifications
                )
            {
                if manifest.required(p) {
                    return Err("portal permission cannot be required".into());
                }
                continue;
            }
            let required = manifest.required(p);
            let markers =
                Markers::capture(dir, p.name(), false, required || native_local, native_local)?;
            let marker_granted = markers.empty_marker(&markers.grant);
            let malformed = native_local
                && ((markers.grant.exists() && !marker_granted) || !markers.valid_details());
            // A malformed optional marker is not permission to fall back
            // to a once-grant. It is disabled for this launch, and its
            // precise metadata still participates in the final cutover.
            let saved = marker_granted && !malformed;
            if let Some(system) = &policy.system
                && system.marker(p.name())? != saved
            {
                return Err(CHANGED.into());
            }
            let state = if required {
                if malformed || (markers.grant.exists() && !saved) {
                    return Err("invalid required permission marker".into());
                }
                let state = markers
                    .state(saved, false, false)
                    .ok_or("invalid required permission decisions")?;
                if let Some(system) = &policy.system
                    && system.required_state(p.name())? != state
                {
                    return Err(CHANGED.into());
                }
                Some(state)
            } else {
                None
            };
            let required_once = if let Some(state) = state {
                required_overlay(once, p.name(), state)?
            } else {
                false
            };
            let optional_once = !malformed
                && once
                    .and_then(|c| c.optional.as_ref())
                    .is_some_and(|o| o.scope() == p && o.is_once());
            let effective = saved || required_once || optional_once;
            builtins.insert(
                p.name(),
                Builtin {
                    markers,
                    saved,
                    effective,
                    required: state,
                },
            );
        }
        let mut named = BTreeMap::new();
        for (name, selector, required) in manifest.devices() {
            let key = format!("device={name}");
            let markers = Markers::capture(dir, &key, true, true, native_local)?;
            let serial = selector.is_serial();
            let known = observe_named(&markers, dir, &key, serial, required, once)?;
            if required && known.is_none() {
                return Err("invalid required named device state".into());
            }
            named.insert(
                key,
                Named {
                    markers,
                    known,
                    serial,
                    required,
                },
            );
        }
        let snapshot = Self { builtins, named };
        snapshot.validate_quick(policy, once)?;
        Ok(snapshot)
    }
    pub(super) fn builtin(&self, p: Permission) -> bool {
        self.builtins.get(p.name()).is_some_and(|b| b.effective)
    }

    /// Capture only an independently saved, effective optional scope while
    /// the launch's original choices guard and frozen decision are held.
    /// Missing/denied authority never creates a handler or host connection.
    pub(super) fn saved_portal_grant(
        &self,
        policy: &Policy,
        scope: Permission,
    ) -> Result<Option<SavedPortalGrant>> {
        if !matches!(
            scope,
            Permission::OpenUriHttps
                | Permission::DesktopSettings
                | Permission::PortalNotifications
        ) {
            return Err("not a saved private portal scope".into());
        }
        let Some(b) = self.builtins.get(scope.name()) else {
            return Ok(None);
        };
        if !b.effective {
            return Ok(None);
        }
        if !b.saved || b.required.is_some() || !b.markers.native_local {
            return Err("private portal requires the exact saved optional grant".into());
        }
        let dir = profile(policy)?;
        b.markers.validate(dir)?;
        let grant = SavedPortalGrant(
            scope,
            Markers::capture(dir, scope.name(), false, true, true)?,
        );
        grant.validate(policy, scope)?;
        b.markers.validate(dir)?;
        Ok(Some(grant))
    }
    pub(super) fn device(&self, key: &str) -> Result<DeviceGrantMode> {
        self.named
            .get(key)
            .and_then(|n| n.known.as_ref())
            .map(|k| k.effective.clone())
            .ok_or_else(|| "undeclared device or invalid device selection".into())
    }
    pub(super) fn full(&self, policy: &Policy, once: Option<&OnceConsent<'_>>) -> Result<()> {
        let dir = profile(policy)?;
        for (key, n) in &self.named {
            if observe_named(&n.markers, dir, key, n.serial, n.required, once)? != n.known {
                return Err(CHANGED.into());
            }
        }
        self.validate_quick(policy, once)
    }
    // Held choices + exact stamps only. In particular never open/decode the
    // entire variable-length selected device path vector under publisher.
    pub(super) fn validate_quick(
        &self,
        policy: &Policy,
        once: Option<&OnceConsent<'_>>,
    ) -> Result<()> {
        let dir = profile(policy)?;
        if let Some(token) = once {
            token.validate_native_choices(policy)?;
            super::launch_authority::check_prompt(policy, &token._prompt)?;
            if let Some(approval) = &token.system {
                approval.check(policy)?;
            }
        }
        for (key, b) in &self.builtins {
            if b.markers.native_local != policy.profile_contract.requires_native_local() {
                return Err(CHANGED.into());
            }
            b.markers.validate(dir)?;
            if let Some(system) = &policy.system {
                if system.marker(key)? != b.saved {
                    return Err(CHANGED.into());
                }
                if let Some(state) = b.required
                    && system.required_state(key)? != state
                {
                    return Err(CHANGED.into());
                }
            }
        }
        for n in self.named.values() {
            if n.markers.native_local != policy.profile_contract.requires_native_local() {
                return Err(CHANGED.into());
            }
            n.markers.validate(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod private_portal_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    #[test]
    fn open_uri_witness_rejects_withdrawn_and_recreated_saved_grant() {
        let t = tempfile::tempdir().unwrap();
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let dir = File::open(t.path()).unwrap();
        let key = Permission::OpenUriHttps.name();
        let path = t.path().join(key);
        let create = || {
            drop(
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap(),
            );
        };
        // A running instance that observed absence cannot acquire a fresh
        // grant. An equal-content recreation also cannot revive an old one.
        let absent = Markers::capture(&dir, key, false, true, true).unwrap();
        create();
        assert!(absent.validate(&dir).is_err());
        let original = Markers::capture(&dir, key, false, true, true).unwrap();
        assert!(original.grant.strict_regular());
        fs::remove_file(&path).unwrap();
        assert!(original.validate(&dir).is_err());
        create();
        assert!(original.validate(&dir).is_err());
        assert!(
            Markers::capture(&dir, key, false, true, true)
                .unwrap()
                .grant
                .strict_regular()
        );
    }
}

use super::{OnceConsent, Policy};
use crate::{DeviceGrantMode, Directory, device_grants, try_with_publisher_policy};
use bundle_core::{Manifest, Permission, Result};
use std::{fs::File, path::PathBuf};

/// Effective rights during resource staging and one spawn only. Management
/// APIs deliberately accept Policy/PermissionView, never this type.
pub struct LaunchAccess<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    once: Option<OnceConsent<'p>>,
    _choices: Option<File>,
}

impl Policy {
    pub fn launch_access<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        once: Option<OnceConsent<'p>>,
    ) -> Result<LaunchAccess<'p>> {
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        if let Some(t) = &once
            && (!std::ptr::eq(self, t.policy)
                || !std::ptr::eq(manifest, t.manifest)
                || &t.digest != digest
                || t.publisher.as_ref() != publisher)
        {
            return Err("one-time consent does not match the verified launch".into());
        }
        if once.is_none() {
            return Ok(LaunchAccess {
                policy: self,
                manifest,
                once: None,
                _choices: self.lock_required_for_launch()?,
            });
        }
        let choices = Some(self.choices_lock()?);
        let access = LaunchAccess {
            policy: self,
            manifest,
            once,
            _choices: choices,
        };
        access.check_required()?;
        Ok(access)
    }
}

impl LaunchAccess<'_> {
    fn check_required(&self) -> Result<()> {
        if let Some(t) = &self.once {
            if self
                .policy
                .next_request(self.manifest, &t.scopes)?
                .is_some()
            {
                return Err("required permission still awaiting consent".into());
            }
            Ok(())
        } else {
            self.policy.check_required()
        }
    }

    fn once_covers(&self, key: &str) -> bool {
        self.once
            .as_ref()
            .is_some_and(|t| t.scopes.contains_key(key))
    }

    pub fn manifest(&self) -> &Manifest {
        self.manifest
    }

    pub fn allows(&self, p: Permission) -> Result<bool> {
        if self.once_covers(p.name()) {
            Ok(true)
        } else {
            self.policy.allows(p)
        }
    }

    pub fn device_mode(&self, key: &str) -> Result<DeviceGrantMode> {
        if device_grants::named(key) && self.once_covers(key) {
            Ok(DeviceGrantMode::AllMatching)
        } else {
            self.policy.device_mode(key)
        }
    }

    pub fn directory(&self, which: Directory) -> Result<PathBuf> {
        self.policy.directory(which)
    }
    pub fn documents(&self) -> Result<Option<PathBuf>> {
        self.policy.documents()
    }
    pub fn folder_view(&self) -> Result<Option<PathBuf>> {
        self.policy.folder_view()
    }
    pub fn writable_document_view(&self) -> Result<Option<File>> {
        self.policy.writable_document_view()
    }

    /// Keep choices and prompt guards through spawn, never through supervision.
    pub fn start<T>(self, spawn: impl FnOnce() -> Result<T>) -> Result<T> {
        if let Some(t) = &self.once {
            self.check_required()?;
            // choices -> publisher is the reverse of management's normal
            // order. Never block here: abort if an editor holds publisher.
            try_with_publisher_policy(&t.manifest.id, t.publisher.as_ref(), || {
                t.stamp.validate(&t.manifest.id, t.publisher.as_ref())?;
                spawn()
            })
        } else {
            spawn()
        }
    }
}

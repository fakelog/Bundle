use super::{
    Policy, ReviewedState, ReviewedStates, batch, digest_key,
    notify::{Outcome, notify},
    open_pin, with_publisher_policy,
};
use bundle_core::{Device, Manifest, Permission, Result};
use std::{fs::File, os::unix::fs::MetadataExt};

mod access;
mod folder;
mod optional;
mod selected;
pub use access::LaunchAccess;
pub use folder::{ReadFolderPath, SelectedFolder};
pub use optional::validate_optional_scope;
pub(crate) use optional::{cancel_optional_request, optional_request_key};
pub use selected::{BatchFailure, ReadDocumentBatch, ReadDocumentPath, SelectedDocument};

#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq)]
struct Request<'a> {
    pending: ReviewedStates,
    keys: Vec<&'a str>,
    access: String,
}

impl Policy {
    fn next_request(
        &self,
        manifest: &Manifest,
        once: &ReviewedStates,
    ) -> Result<Option<Request<'_>>> {
        let mut pending = Vec::new();
        let mut observed = ReviewedStates::new();
        for key in &self.required {
            let state = batch::inspect(Some(&self.base), key)?;
            if let Some(before) = once.get(key) {
                if state != *before || !pending_state(state) {
                    return Err("a one-time permission decision changed; reopen the package".into());
                }
                continue;
            }
            match state {
                ReviewedState::Granted => {}
                ReviewedState::Undecided | ReviewedState::RetryPending => {
                    pending.push(key.as_str());
                    observed.insert(key.clone(), state);
                }
                ReviewedState::Denied => {
                    return Err(format!(
                        "required permission not granted: {key} (previously denied or revoked; grant explicitly or use bundle permissions retry)"
                    )
                    .into());
                }
            }
        }
        if pending.is_empty() {
            return Ok(None);
        }
        let mut keys = Vec::new();
        let mut access = Vec::new();
        for permission in manifest.builtins().filter(|p| pending.contains(&p.name())) {
            keys.push(permission.name());
            access.push(match permission {
                Permission::Network => "сеть, включая локальные службы",
                Permission::Wayland => "окна Wayland",
                Permission::DeviceDri => "графика DRI (все узлы рендеринга)",
                Permission::Audio => "звук, микрофон и запись системного звука",
                Permission::Notifications => "показ и закрытие уведомлений",
                Permission::UserFonts => {
                    return Err("user-fonts must be optional".into());
                }
                Permission::RegionalSettings => {
                    return Err("regional-settings must be optional".into());
                }
                Permission::DesktopSettings => {
                    return Err("desktop-settings must be optional".into());
                }
                Permission::Documents
                | Permission::DocumentFolders
                | Permission::DocumentsWrite => {
                    return Err("documents require the file portal".into());
                }
            });
        }
        if !keys.is_empty() {
            observed.retain(|key, _| keys.contains(&key.as_str()));
            return Ok(Some(Request {
                pending: observed,
                keys,
                access: access.join("; "),
            }));
        }
        let key = pending[0];
        let (_, selector, _) = manifest
            .devices()
            .find(|(name, _, required)| *required && Some(*name) == key.strip_prefix("device="))
            .ok_or("missing required device selector")?;
        let selector = match selector {
            Device::Hardware {
                subsystem,
                vendor,
                product,
            } => format!("{} {vendor}:{product}", subsystem.to_ascii_uppercase()),
            Device::Paths { paths } => paths.join(", "),
            Device::Dri(_) => return Err("unexpected named DRI selector".into()),
        };
        observed.retain(|k, _| k == key);
        Ok(Some(Request {
            pending: observed,
            keys: vec![key],
            access: format!("{key} — все подходящие устройства: {selector}"),
        }))
    }

    // Caller serializes publisher -> choices, and has revalidated the publisher stamp.
    fn commit_request(
        &self,
        manifest: &Manifest,
        request: &Request,
        once: &mut ReviewedStates,
        outcome: Outcome,
    ) -> Result<()> {
        // Do not make a publisher transaction wait behind slow resource staging.
        let _choices = self.private_lock_file("permission-choices.lock")?;
        _choices
            .try_lock()
            .map_err(|e| format!("permission choices busy; reopen the package: {e}"))?;
        if self.next_request(manifest, once)?.as_ref() != Some(request) {
            return Err("permission choices changed during notification".into());
        }
        match outcome {
            Outcome::AllowOnce => once.extend(request.pending.clone()),
            Outcome::Allow | Outcome::Deny => {
                let allow = matches!(outcome, Outcome::Allow);
                for key in &request.keys {
                    self.store_required(key, allow)?;
                }
            }
            Outcome::Unanswered(_) => return Err("permission request not answered".into()),
        }
        Ok(())
    }

    pub fn request_required<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<Option<OnceConsent<'p>>> {
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        if self.check_required().is_ok() {
            return Ok(None);
        }
        let prompt = self.private_lock_file("permission-prompt.lock")?;
        prompt.try_lock()?;
        let summary = format!("Bundle: {}", manifest.id);
        let signature = if publisher.is_some() {
            "Доверенный издатель"
        } else {
            "Без подписи"
        };
        let hex_digest = digest_key(digest);
        let stamp = with_publisher_policy(&manifest.id, publisher, || {
            PublisherStamp::read(&manifest.id, publisher)
        })?;
        let mut once = ReviewedStates::new();
        loop {
            let request = {
                let _choices = self.choices_lock()?;
                self.next_request(manifest, &once)?
            };
            let Some(request) = request else {
                if once.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(OnceConsent {
                    policy: self,
                    manifest,
                    digest: *digest,
                    publisher: publisher.copied(),
                    scopes: once,
                    _prompt: prompt,
                    stamp,
                    optional: None,
                }));
            };
            let body = format!(
                "Разрешить запрошенный доступ: {}?\n{signature} · SHA-256: {hex_digest}",
                request.access
            );
            let outcome = notify(&summary, &body).map_err(|e| {
                format!("could not complete permission prompt: {e}; no decision recorded for this request; check desktop notifications and reopen the package")
            })?;
            if let Outcome::Unanswered(reason) = outcome {
                return Err(format!(
                    "permission request not answered ({reason}); no decision recorded for {}; open the package again from the desktop to retry",
                    request.keys.join(", ")
                ).into());
            }
            let denied = matches!(outcome, Outcome::Deny);
            with_publisher_policy(&manifest.id, publisher, || {
                stamp.validate(&manifest.id, publisher)?;
                self.commit_request(manifest, &request, &mut once, outcome)
            })?;
            if denied {
                return Err(format!(
                    "required permission not granted: {} (denied by user)",
                    request.keys[0]
                )
                .into());
            }
        }
    }
}

fn pending_state(state: ReviewedState) -> bool {
    matches!(
        state,
        ReviewedState::Undecided | ReviewedState::RetryPending
    )
}

// Only read while holding the publisher-policy lock. Do not retain the lock
// across a dialog, portal call or mount/proxy setup.
struct PublisherStamp(Option<File>);
impl PublisherStamp {
    fn read(id: &str, publisher: Option<&[u8; 32]>) -> Result<Self> {
        let path = Policy::state_home()?.join("bundle/publishers").join(id);
        match (open_pin(&path)?, publisher) {
            (None, None) => Ok(Self(None)),
            (Some((fd, bytes)), Some(key)) if bytes.as_slice() == key => Ok(Self(Some(fd))),
            _ => Err("publisher policy changed; reopen the package".into()),
        }
    }

    fn validate(&self, id: &str, publisher: Option<&[u8; 32]>) -> Result<()> {
        let current = Self::read(id, publisher)?;
        match (&self.0, current.0) {
            (None, None) => Ok(()),
            (Some(original), Some(new)) => {
                let a = original.metadata()?;
                let b = new.metadata()?;
                if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                    return Err("publisher pin replaced; reopen the package".into());
                }
                Ok(())
            }
            _ => Err("publisher policy changed; reopen the package".into()),
        }
    }
}

/// Non-serializable consent for this particular launch. Required once choices
/// and the explicit optional request have disjoint authority and state.
/// The prompt lock prevents a second prompt or re-arming a required denial.
pub struct OnceConsent<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    digest: [u8; 32],
    publisher: Option<[u8; 32]>,
    scopes: ReviewedStates,
    _prompt: File,
    stamp: PublisherStamp,
    optional: Option<optional::Consent>,
}

use super::{
    Policy, RequiredDecision, digest_key,
    notify::{Outcome, notify},
    required_decision, with_publisher_policy,
};
use bundle_core::{Device, Manifest, Permission, Result};

#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq)]
struct Request<'a> {
    keys: Vec<&'a str>,
    access: String,
}

impl Policy {
    fn next_request(&self, manifest: &Manifest) -> Result<Option<Request<'_>>> {
        let mut pending = Vec::new();
        for key in &self.required {
            match required_decision(&self.base, key)? {
                RequiredDecision::Granted => {}
                RequiredDecision::Pending => pending.push(key.as_str()),
                RequiredDecision::Denied => {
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
            return Ok(Some(Request {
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
        Ok(Some(Request {
            keys: vec![key],
            access: format!("{key} — все подходящие устройства: {selector}"),
        }))
    }

    fn commit_request(&self, manifest: &Manifest, request: &Request, allow: bool) -> Result<()> {
        let _choices = self.choices_lock()?;
        if self.next_request(manifest)?.as_ref() != Some(request) {
            return Err("permission choices changed during notification".into());
        }
        for key in &request.keys {
            self.store_required(key, allow)?;
        }
        Ok(())
    }

    pub fn request_required(
        &self,
        manifest: &Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<()> {
        if self.check_required().is_ok() {
            return Ok(());
        }
        // Serialize prompts, not management: a revoke must not wait for the user.
        let prompt = self.private_lock_file("permission-prompt.lock")?;
        prompt.try_lock()?;
        let summary = format!("Bundle: {}", manifest.id);
        let signature = if publisher.is_some() {
            "Доверенный издатель"
        } else {
            "Без подписи"
        };
        let digest = digest_key(digest);
        loop {
            let request = {
                let _choices = self.choices_lock()?;
                self.next_request(manifest)?
            };
            let Some(request) = request else {
                return Ok(());
            };
            let body = format!(
                "Разрешить для этой сборки: {}?\n{signature} · SHA-256: {digest}",
                request.access
            );
            let outcome = notify(&summary, &body).map_err(|e| {
                format!(
                    "could not complete permission prompt: {e}; no decision recorded for this request; check desktop notifications and reopen the package"
                )
            })?;
            let allow = match outcome {
                Outcome::Allow => true,
                Outcome::Deny => false,
                Outcome::Unanswered(reason) => {
                    return Err(format!(
                        "permission request not answered ({reason}); no decision recorded for {}; open the package again from the desktop to retry",
                        request.keys.join(", ")
                    )
                    .into());
                }
            };
            with_publisher_policy(&manifest.id, publisher, || {
                self.commit_request(manifest, &request, allow)
            })?;
            if !allow {
                return Err(format!(
                    "required permission not granted: {} (denied by user)",
                    request.keys[0]
                )
                .into());
            }
        }
    }
}

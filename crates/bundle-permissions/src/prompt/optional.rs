//! Explicit user-initiated optional consent. The per-scope active marker is
//! only a cancellation rendezvous: by itself it never confers any right.
//! The actual decision lives in a non-serializable launch token.
use super::{OnceConsent, Policy, ReviewedStates, digest_key, request_consent};
use crate::portal::Outcome;
use bundle_core::{Manifest, Permission, Result};
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

fn wording(p: Permission) -> Option<&'static str> {
    Some(match p {
        Permission::Network => "сеть, включая локальные службы",
        Permission::Wayland => "окна Wayland",
        Permission::X11 => {
            "общий X11-сервер: перехват ввода, чтение буфера обмена и содержимого окон других приложений, отправка событий ввода"
        }
        Permission::Cups => {
            "общий планировщик CUPS: приложению передаются имя пользователя и UID/GID; по политике сервера возможны просмотр очередей и заданий, печать, управление принтерами и настройками. Сервер может использовать свои учётные данные для удалённых принтеров"
        }
        Permission::Pcsc => {
            "общий PC/SC-сервис и доступные ему смарт-карты и токены: чтение и изменение данных, аутентификация, подпись, использование разблокированных карт, команды управления и PIN-коды (риск блокировки карты); отдельное подтверждение каждой операции не гарантируется"
        }
        Permission::DeviceDri => "графика DRI (все подходящие узлы рендеринга)",
        Permission::Audio => "звук, микрофон и запись системного звука",
        Permission::Notifications => {
            "показ и закрытие уведомлений через фильтрованную шину D-Bus, возможны исходящие широковещательные сигналы без адресата"
        }
        Permission::DesktopSettings => {
            "чтение опубликованных настроек рабочего стола и получение сигналов изменений через фильтрованную шину D-Bus; возможны исходящие широковещательные сигналы без адресата"
        }
        Permission::RegionalSettings => "язык, региональные форматы и часовой пояс",
        Permission::UserFonts => "чтение копий пользовательских шрифтов",
        _ => return None,
    })
}

/// No implicit declarations, aliases, required scopes, named devices or
/// portal exports can enter this path.
pub fn validate_optional_scope(manifest: &Manifest, key: &str) -> Result<Permission> {
    let p = Permission::parse(key)?;
    if p.name() != key
        || !p.supports_optional_launch_request()
        || wording(p).is_none()
        || !manifest
            .permission
            .as_ref()
            .is_some_and(|r| r.optional.builtins().any(|item| item == p) && !manifest.required(p))
    {
        return Err("expected one declared non-portal optional builtin permission".into());
    }
    Ok(p)
}

pub(crate) fn optional_request_key(key: &str) -> bool {
    Permission::parse(key).is_ok_and(|p| {
        p.name() == key && p.supports_optional_launch_request() && wording(p).is_some()
    })
}

fn active_path(base: &Path, key: &str) -> PathBuf {
    base.join(format!("optional-request-{key}"))
}

// Called only under the choices lock. Never follow the leaf or touch any
// host resource. Current grant/revoke writers cancel even an absent grant.
pub(crate) fn cancel_optional_request(base: &Path, key: &str) -> Result<bool> {
    if !optional_request_key(key) {
        return Ok(false);
    }
    match fs::remove_file(active_path(base, key)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn checked(file: &File) -> Result<()> {
    let m = file.metadata()?;
    // SAFETY: geteuid takes no arguments.
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.nlink() != 1
        || m.len() != 0
        || m.mode() & 0o7177 != 0
    {
        return Err("invalid private optional permission marker".into());
    }
    Ok(())
}

fn pin(path: &Path) -> Result<Option<File>> {
    // Inspect the inode without opening a device or FIFO for IO.
    match File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(fd) => {
            checked(&fd)?;
            Ok(Some(fd))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn create(path: &Path) -> Result<File> {
    let file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    checked(&file)?;
    Ok(file)
}

fn matches_pin(original: &File, path: &Path) -> Result<bool> {
    // A replaced path can denote the leased profile itself. Metadata only:
    // opening and closing a second FD could release its POSIX record lock.
    let b = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let a = original.metadata()?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Ok(false);
    }
    checked(original)?;
    Ok(true)
}

// Dispatch through the exact held profile for the native local contract. Preserve
// legacy marker spelling/behavior and error reporting for old bundles.
fn pin_for(policy: &Policy, name: &str) -> Result<Option<File>> {
    if policy.profile_contract.requires_native_local() {
        crate::native_choice::pin_marker(policy, name)
    } else {
        pin(&policy.base.join(name))
    }
}
fn create_for(policy: &Policy, name: &str) -> Result<File> {
    if policy.profile_contract.requires_native_local() {
        crate::native_choice::create_marker(policy, name)
    } else {
        create(&policy.base.join(name))
    }
}

enum ChoicePin {
    Legacy(File),
    Native(crate::native_choice::SavedLeaf),
}
impl ChoicePin {
    fn file(&self) -> &File {
        match self {
            Self::Legacy(f) => f,
            Self::Native(s) => &s.file,
        }
    }
}

struct Pending {
    scope: Permission,
    native_local: bool,
    active: ChoicePin,
    native_choices: Option<std::sync::Arc<super::native_request::Choices>>,
}

impl Pending {
    fn validate(&self, policy: &Policy) -> Result<()> {
        let name = format!("optional-request-{}", self.scope.name());
        let same = match (
            &self.active,
            &self.native_choices,
            policy.profile_contract.requires_native_local(),
        ) {
            (ChoicePin::Native(saved), Some(choices), true) => {
                choices.current(policy)?;
                saved.current(policy, &name)?;
                true
            }
            (ChoicePin::Legacy(file), None, false) => {
                matches_pin(file, &active_path(&policy.base, self.scope.name()))?
            }
            _ => false,
        };
        if !same {
            return Err("optional permission request superseded; reopen the package".into());
        }
        Ok(())
    }

    // Used after a negative/unanswered consent request. The prompt lock is held,
    // but a concurrent host writer may already have removed this marker.
    fn cleanup(&self, policy: &Policy) {
        if policy.profile_contract.requires_native_local() {
            if let Some(choices) = &self.native_choices {
                let _ = choices.locked(policy, |_| {
                    self.validate(policy)?;
                    policy.cancel_optional_choice(self.scope.name()).map(|_| ())
                });
            }
            return;
        }
        let Ok(lock) = policy.private_lock_file("permission-choices.lock") else {
            return;
        };
        if lock.try_lock().is_ok()
            && policy
                .validate_lock("permission-choices.lock", &lock)
                .is_ok()
            && self.validate(policy).is_ok()
        {
            let _ = policy.cancel_optional_choice(self.scope.name());
        }
    }
}

enum Grant {
    Once,
    Persistent(ChoicePin),
}

pub(super) struct Consent {
    pending: Pending,
    grant: Grant,
}

impl Consent {
    pub(super) fn scope(&self) -> Permission {
        self.pending.scope
    }

    pub(super) fn is_once(&self) -> bool {
        matches!(self.grant, Grant::Once)
    }

    // Actual launch uses the already-held digest FD and exact active/saved
    // inode. No lookup via HOME, no second open of a substituted leaf.
    pub(super) fn validate(&self, profile: &File) -> Result<()> {
        use crate::system_profile::{DirStamp, FileStamp};
        use std::ffi::CString;
        let mount = DirStamp::read(profile)?.id.mount;
        // SAFETY: geteuid requires no arguments.
        let uid = unsafe { libc::geteuid() };
        let same = |name: &str, held: Option<&ChoicePin>| -> Result<()> {
            let name = CString::new(name)?;
            let expected = held
                .map(|pin| {
                    let fd = pin.file();
                    checked(fd)?;
                    let stamp = FileStamp::read(fd)?;
                    match (self.pending.native_local, pin) {
                        (true, ChoicePin::Native(saved)) if saved.original() == stamp => {
                            stamp.launch_empty_marker(uid, mount, true)?;
                        }
                        (false, ChoicePin::Legacy(_)) => {}
                        _ => return Err("optional permission witness changed".into()),
                    }
                    stamp.launch_regular(uid, mount, 0)
                })
                .transpose()?;
            if FileStamp::at(profile, &name)? != expected {
                return Err("optional permission choice changed; reopen the package".into());
            }
            Ok(())
        };
        same(
            &format!("optional-request-{}", self.scope().name()),
            Some(&self.pending.active),
        )?;
        same(
            self.scope().name(),
            match &self.grant {
                Grant::Once => None,
                Grant::Persistent(grant) => Some(grant),
            },
        )
    }

    // Exact cooperative cancellation rendezvous, not a grant or a retry.
    // A crashed/abandoned request alone confers no permission.
    pub(super) fn consume(&self, profile: &File) -> Result<()> {
        use std::{ffi::CString, os::fd::AsRawFd};
        self.validate(profile)?;
        let name = CString::new(format!("optional-request-{}", self.scope().name()))?;
        // SAFETY: held profile and literal component for the validated scope.
        if unsafe { libc::unlinkat(profile.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if self.pending.native_local && crate::native_choice::marker_at(profile, name.to_str()?)? {
            return Err("optional request consumption unconfirmed".into());
        }
        Ok(())
    }
}

impl Policy {
    /// Explicit embedded or opted-in managed launch. Reuse the required
    /// one-shot lock/stamp if present; otherwise take the same prompt lock
    /// for this one action.
    pub fn request_optional_for_launch<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        required_once: Option<OnceConsent<'p>>,
        scope: Permission,
    ) -> Result<OnceConsent<'p>> {
        // SAFETY: identity queries have no preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid || self.app_id != manifest.id || &self.digest != digest {
            return Err("optional request requires the verified package and non-root user".into());
        }
        self.validate_native_manifest_contract(manifest)?;
        validate_optional_scope(manifest, scope.name())?;
        if scope == Permission::Cups && publisher.is_none() {
            return Err("cups requires a signed, locally trusted publisher".into());
        }
        if scope == Permission::Pcsc && publisher.is_none() {
            return Err("pcsc requires a signed, locally trusted publisher".into());
        }
        let mut token = match required_once {
            Some(token) => {
                if !std::ptr::eq(self, token.policy)
                    || !std::ptr::eq(manifest, token.manifest)
                    || &token.digest != digest
                    || token.publisher.as_ref() != publisher
                    || token.optional.is_some()
                {
                    return Err("consent does not match the verified launch".into());
                }
                token
            }
            None => {
                if self.system.is_some() {
                    return Err("missing system required approval before optional request".into());
                }
                let prompt = self.private_lock_file("permission-prompt.lock")?;
                prompt.try_lock()?;
                self.validate_lock("permission-prompt.lock", &prompt)?;
                let stamp = self.with_captured_publisher(publisher, Ok)?;
                OnceConsent {
                    policy: self,
                    manifest,
                    digest: *digest,
                    publisher: publisher.copied(),
                    scopes: ReviewedStates::new(),
                    native: super::native_request::NativeConsent::open(self)?,
                    _prompt: prompt,
                    stamp,
                    optional: None,
                    system: None,
                }
            }
        };
        let check_required = || -> Result<()> {
            token.validate_native_choices(self)?;
            if self
                .next_request_with_system(manifest, &token.scopes, token.system.as_ref())?
                .is_some()
            {
                return Err("required permission still awaiting consent".into());
            }
            Ok(())
        };
        // As in the required prompt: publisher -> try choices, never a
        // publisher lock across a dialog or resource staging.
        let (pending, previous) = if let Some(native) = &token.native {
            native.choices.locked(self, |choices| {
                self.validate_lock("permission-prompt.lock", &token._prompt)?;
                check_required()?;
                let previous = pin_for(self, scope.name())?
                    .map(|f| crate::native_choice::SavedLeaf::from_pin(self, scope.name(), f))
                    .transpose()?;
                let check = || -> Result<File> {
                    let held = self.native_choice_guard(&token.stamp, publisher, choices)?;
                    self.validate_lock("permission-prompt.lock", &token._prompt)?;
                    token.validate_native_choices(self)?;
                    match &previous {
                        Some(saved) => saved.current(self, scope.name())?,
                        None if !self.checked_local_marker(scope.name())? => {}
                        None => return Err("optional permission marker changed".into()),
                    }
                    Ok(held)
                };
                let name = format!("optional-request-{}", scope.name());
                crate::native_choice::durable_marker(self, &name, false, &check)?;
                let active =
                    crate::native_choice::replace_record(self, &name, None, &[], || Ok(()), check)?;
                Ok((
                    Pending {
                        scope,
                        active: ChoicePin::Native(active),
                        native_local: true,
                        native_choices: Some(std::sync::Arc::clone(&native.choices)),
                    },
                    previous.map(ChoicePin::Native),
                ))
            })?
        } else {
            token.stamp.with_current(self, publisher, false, || {
                let choices = self.private_lock_file("permission-choices.lock")?;
                choices.try_lock()?;
                self.validate_lock("permission-choices.lock", &choices)?;
                self.validate_lock("permission-prompt.lock", &token._prompt)?;
                token.stamp.validate(self, publisher)?;
                check_required()?;
                let previous = pin_for(self, scope.name())?;
                if self.checked_local_marker(scope.name())? != previous.is_some() {
                    return Err("optional permission marker changed".into());
                }
                self.cancel_optional_choice(scope.name())?;
                let active = create_for(self, &format!("optional-request-{}", scope.name()))?;
                if !self.checked_local_marker(&format!("optional-request-{}", scope.name()))? {
                    return Err("optional request marker not confirmed".into());
                }
                Ok((
                    Pending {
                        scope,
                        active: ChoicePin::Legacy(active),
                        native_local: false,
                        native_choices: None,
                    },
                    previous.map(ChoicePin::Legacy),
                ))
            })?
        };
        let decision = if let Some(grant) = previous {
            Grant::Persistent(grant)
        } else {
            let signature = if publisher.is_some() {
                "Доверенный издатель"
            } else {
                "Без подписи"
            };
            let access = wording(scope).ok_or("invalid optional permission")?;
            let hex = digest_key(digest);
            let body = format!(
                "Запрошено необязательное разрешение: {access}. Разрешить, если ресурс доступен?\n{signature} · SHA-256: {hex}"
            );
            let outcome = match self
                .consent_context()
                .and_then(|ctx| request_consent(&manifest.id, &body, ctx))
            {
                Ok(Outcome::Allow) => Outcome::Allow,
                Ok(Outcome::AllowOnce) => Outcome::AllowOnce,
                Ok(Outcome::Deny) => {
                    pending.cleanup(self);
                    return Err(
                        "optional permission denied by user; application was not launched".into(),
                    );
                }
                Ok(Outcome::Unanswered(reason)) => {
                    pending.cleanup(self);
                    return Err(format!(
                        "optional permission request not answered ({reason}); application was not launched"
                    ).into());
                }
                Err(error) => {
                    pending.cleanup(self);
                    return Err(format!(
                        "could not complete optional permission prompt: {error}; application was not launched"
                    ).into());
                }
            };
            let committed = if let Some(native) = &token.native {
                native.choices.locked(self, |choices| -> Result<Grant> {
                    self.validate_lock("permission-prompt.lock", &token._prompt)?;
                    check_required()?;
                    pending.validate(self)?;
                    if self.checked_local_marker(scope.name())? {
                        return Err("optional permission choice changed; reopen the package".into());
                    }
                    let check = || -> Result<File> {
                        let held = self.native_choice_guard(&token.stamp, publisher, choices)?;
                        token.validate_native_choices(self)?;
                        self.validate_lock("permission-prompt.lock", &token._prompt)?;
                        pending.validate(self)?;
                        Ok(held)
                    };
                    match outcome {
                        Outcome::AllowOnce => {
                            let _held = check()?;
                            if self.checked_local_marker(scope.name())? {
                                return Err("optional permission choice changed".into());
                            }
                            Ok(Grant::Once)
                        }
                        Outcome::Allow => {
                            let saved = crate::native_choice::replace_record(
                                self,
                                scope.name(),
                                None,
                                &[],
                                || Ok(()),
                                check,
                            )?;
                            Ok(Grant::Persistent(ChoicePin::Native(saved)))
                        }
                        _ => Err("optional permission was not authorized".into()),
                    }
                })
            } else {
                token.stamp.with_current(self, publisher, false, || {
                let choices = self.private_lock_file("permission-choices.lock")?;
                choices.try_lock()?;
                self.validate_lock("permission-choices.lock", &choices)?;
                self.validate_lock("permission-prompt.lock", &token._prompt)?;
                token.stamp.validate(self, publisher)?;
                check_required()?;
                pending.validate(self)?;
                if pin_for(self, scope.name())?.is_some() || self.checked_local_marker(scope.name())? {
                    return Err("optional permission choice changed; reopen the package".into());
                }
                match outcome {
                    Outcome::AllowOnce => Ok(Grant::Once),
                    Outcome::Allow => {
                        // Old-compatible marker, but no reentrant choices
                        // lock or cancellation of this very request.
                        let grant = create_for(self, scope.name()).map_err(|e| format!(
                            "could not confirm permanent optional permission ({e}); inspect saved rights before retrying"
                        ))?;
                        Ok(Grant::Persistent(ChoicePin::Legacy(grant)))
                    }
                    _ => Err("optional permission was not authorized".into()),
                }
            })
            };
            match committed {
                Ok(grant) => grant,
                Err(error) => {
                    pending.cleanup(self);
                    return Err(error);
                }
            }
        };
        token.optional = Some(Consent {
            pending,
            grant: decision,
        });
        Ok(token)
    }
}

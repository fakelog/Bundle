use super::{
    Policy, ReviewedState, ReviewedStates, SystemProfile, digest_key, open_pin,
    portal::{Outcome, request_consent},
};
use bundle_core::{Device, Manifest, Permission, Result};
use std::{fs::File, os::unix::fs::MetadataExt, sync::Arc};

mod access;
mod copy_selected;
mod folder;
pub(super) mod launch_authority;
mod launch_decisions;
mod launch_portals;
#[doc(hidden)]
pub mod live_file_chooser;
mod native_request;
mod optional;
mod selected;
mod writable_selected;
pub use access::LaunchAccess;
pub use copy_selected::{SelectedCopies, SelectedCopy};
pub use folder::{ReadFolderPath, SelectedFolder};
pub use optional::validate_optional_scope;
pub(crate) use optional::{cancel_optional_request, optional_request_key};
pub use selected::{BatchFailure, ReadDocumentBatch, ReadDocumentPath, SelectedDocument};
pub use writable_selected::SelectedWritable;

#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq)]
struct Request<'a> {
    pending: ReviewedStates,
    keys: Vec<&'a str>,
    access: String,
}

// This mode deliberately retains the host network namespace. The private
// portal bus is still the configured application bus, but it cannot promise
// isolation from host abstract AF_UNIX sockets in the shared namespace.
const SHARED_NETWORK_WARNING: &str = "общую сеть хоста: Интернет, локальные службы и абстрактные UNIX-сокеты хоста (AF_UNIX). Приложение может обращаться к службам через эти сокеты вне фильтрованной или приватной шины D-Bus; сетевой доступ не изолирован. Выбор папки выполняется отдельно";

fn shared_network_request<'a>(
    manifest: &Manifest,
    pending: &[&'a str],
    observed: &ReviewedStates,
) -> Option<Request<'a>> {
    if !manifest.live_file_chooser_shared_network_v1() {
        return None;
    }
    let key = pending
        .iter()
        .copied()
        .find(|key| *key == Permission::Network.name())?;
    let state = *observed.get(key)?;
    Some(Request {
        pending: [(key.to_owned(), state)].into_iter().collect(),
        keys: vec![key],
        access: SHARED_NETWORK_WARNING.into(),
    })
}

#[derive(Clone, Copy)]
struct NativeCommit<'a> {
    stamp: &'a PublisherStamp,
    publisher: Option<&'a [u8; 32]>,
    prompt: &'a File,
    retained: &'a native_request::NativeConsent,
    rows: &'a native_request::Rows,
}

#[derive(Default)]
struct CommitAuthority<'a> {
    system: Option<&'a SystemApproval>,
    native: Option<NativeCommit<'a>>,
}

impl Policy {
    #[cfg(test)]
    fn next_request(
        &self,
        manifest: &Manifest,
        once: &ReviewedStates,
    ) -> Result<Option<Request<'_>>> {
        self.next_request_with_system(manifest, once, None)
    }

    fn next_request_with_system(
        &self,
        manifest: &Manifest,
        once: &ReviewedStates,
        system: Option<&SystemApproval>,
    ) -> Result<Option<Request<'_>>> {
        if let Some(system) = system {
            system.check(self)?;
        } else if self.system.is_some() {
            return Err("system launch requires its canonical approval proof".into());
        }
        let mut pending = Vec::new();
        let mut observed = ReviewedStates::new();
        for key in &self.required {
            let state = self.reviewed_launch_state(key)?;
            if system.is_some_and(|approval| approval.scopes.contains_key(key)) {
                if state != ReviewedState::Undecided || once.contains_key(key) {
                    return Err("administrator-approved required permission decision changed; reopen the package".into());
                }
                continue;
            }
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
        // Never bundle the compatibility-risk decision with unrelated scopes.
        if let Some(request) = shared_network_request(manifest, &pending, &observed) {
            return Ok(Some(request));
        }
        let mut keys = Vec::new();
        let mut access = Vec::new();
        for permission in manifest.builtins().filter(|p| pending.contains(&p.name())) {
            // X11, CUPS and PC/SC reach shared host services. Each gets an individual
            // decision, never bundled with other builtin approvals or each other.
            let description = match permission {
                Permission::X11 | Permission::Cups | Permission::Pcsc => continue,
                Permission::Network => "сеть, включая локальные службы",
                Permission::Wayland => "окна Wayland",
                Permission::DeviceDri => "графика DRI (все узлы рендеринга)",
                Permission::Audio => "звук, микрофон и запись системного звука",
                Permission::Notifications => {
                    "показ и закрытие уведомлений через фильтрованную шину D-Bus, возможны исходящие широковещательные сигналы без адресата"
                }
                Permission::UserFonts => {
                    return Err("user-fonts must be optional".into());
                }
                Permission::RegionalSettings => {
                    return Err("regional-settings must be optional".into());
                }
                Permission::PortalNotifications => {
                    return Err("portal-notifications must be optional".into());
                }
                Permission::OpenUriHttps => return Err("open-uri-https must be optional".into()),
                Permission::DesktopSettings => {
                    return Err("desktop-settings must be optional".into());
                }
                Permission::Documents
                | Permission::DocumentFolders
                | Permission::DocumentFoldersWrite
                | Permission::DocumentsWrite => {
                    return Err("documents require the file portal".into());
                }
            };
            keys.push(permission.name());
            access.push(description);
        }
        if !keys.is_empty() {
            observed.retain(|key, _| keys.contains(&key.as_str()));
            return Ok(Some(Request {
                pending: observed,
                keys,
                access: access.join("; "),
            }));
        }
        if pending.contains(&Permission::X11.name()) {
            let key = Permission::X11.name();
            observed.retain(|scope, _| scope == key);
            return Ok(Some(Request {
                pending: observed,
                keys: vec![key],
                access: "общий X11-сервер: приложение может перехватывать ввод, читать буфер обмена и содержимое окон других приложений, отправлять события ввода".into(),
            }));
        }
        if pending.contains(&Permission::Cups.name()) {
            let key = Permission::Cups.name();
            observed.retain(|scope, _| scope == key);
            return Ok(Some(Request {
                pending: observed,
                keys: vec![key],
                access: "общий планировщик CUPS: приложению передаются имя пользователя и UID/GID; по политике сервера возможны просмотр очередей и заданий, печать, управление принтерами и настройками. Сервер может использовать свои учётные данные для удалённых принтеров".into(),
            }));
        }
        if pending.contains(&Permission::Pcsc.name()) {
            let key = Permission::Pcsc.name();
            observed.retain(|scope, _| scope == key);
            return Ok(Some(Request {
                pending: observed,
                keys: vec![key],
                access: "общий PC/SC-сервис и доступные ему смарт-карты и токены: приложение может читать и изменять данные, выполнять аутентификацию и подпись, использовать разблокированные карты, отправлять команды управления считывателем и PIN-коды (риск блокировки карты). Отдельное подтверждение каждой операции не гарантируется".into(),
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
            Device::Serial { .. } => {
                return Err("typed serial must be optional and selected explicitly".into());
            }
        };
        observed.retain(|k, _| k == key);
        Ok(Some(Request {
            pending: observed,
            keys: vec![key],
            access: format!("{key} — все подходящие устройства: {selector}"),
        }))
    }

    // Caller serializes publisher -> choices, and has revalidated the publisher stamp.
    #[cfg(test)]
    fn commit_request(
        &self,
        manifest: &Manifest,
        request: &Request,
        once: &mut ReviewedStates,
        outcome: Outcome,
    ) -> Result<()> {
        self.commit_request_with_system(
            manifest,
            request,
            once,
            outcome,
            CommitAuthority::default(),
            || Ok(()),
        )
    }

    // An ordinary historical lock may still be safe for reduction even if
    // stricter revision metadata cannot be confirmed. Compare its exact
    // existing inode and prior private-lock requirements, not a new
    // publication prerequisite. System mode uses its anchored lock proof.
    fn validate_denial_lock(&self, name: &str, lock: &File) -> Result<()> {
        let profile = self
            .profile
            .as_deref()
            .ok_or("missing held permission profile")?;
        self.validate_held_profile(profile)?;
        if self.system.is_some() || self.profile_contract.requires_native_local() {
            self.validate_lock(name, lock)?;
        } else {
            let held = lock.metadata()?;
            let current = self.base.join(name).symlink_metadata()?;
            // SAFETY: geteuid takes no arguments.
            let uid = unsafe { libc::geteuid() };
            if !held.is_file()
                || !current.is_file()
                || held.uid() != uid
                || current.uid() != uid
                || held.mode() & 0o077 != 0
                || current.mode() & 0o077 != 0
                || held.nlink() != 1
                || current.nlink() != 1
                || (held.dev(), held.ino()) != (current.dev(), current.ino())
            {
                return Err("permission choice/prompt lock changed".into());
            }
        }
        self.validate_held_profile(profile)
    }

    fn commit_request_with_system(
        &self,
        manifest: &Manifest,
        request: &Request,
        once: &mut ReviewedStates,
        outcome: Outcome,
        CommitAuthority { system, native }: CommitAuthority<'_>,
        check_denial_authority: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let mut run = |choices: &File| -> Result<()> {
            self.validate_lock("permission-choices.lock", choices)?;
            let native_guard = || -> Result<File> {
                let NativeCommit {
                    stamp,
                    publisher,
                    prompt,
                    retained,
                    ..
                } = native.ok_or("missing native consent authority")?;
                let held = self.native_choice_guard(stamp, publisher, choices)?;
                if matches!(outcome, Outcome::Deny) {
                    retained.choices.current(self)?;
                } else {
                    retained.validate(self)?;
                }
                self.validate_lock("permission-prompt.lock", prompt)?;
                if let Some(system) = system {
                    system.check(self)?;
                }
                Ok(held)
            };
            if native.is_some() {
                drop(native_guard()?);
            }
            // Positive/once consent still requires the whole original request.
            // An explicit denial is reduction-only: one malformed or changed
            // selected row must not suppress another independently safe row.
            if !matches!(&outcome, Outcome::Deny)
                && self
                    .next_request_with_system(manifest, once, system)?
                    .as_ref()
                    != Some(request)
            {
                return Err("permission choices changed during consent".into());
            }
            if !matches!(outcome, Outcome::Deny)
                && let Some(NativeCommit { rows, .. }) = native
            {
                let _guard = native_guard()?;
                if rows.len() != request.pending.len() {
                    return Err("unexpected consent scope".into());
                }
                for key in &request.keys {
                    rows.get(*key).ok_or("missing consent row")?.current(self)?;
                }
            }
            match outcome {
                Outcome::AllowOnce => {
                    let _held = native.map(|_| native_guard()).transpose()?;
                    if let Some(NativeCommit { rows, .. }) = native {
                        for row in rows.values() {
                            row.current(self)?;
                        }
                    }
                    once.extend(request.pending.clone())
                }
                Outcome::Allow => {
                    // Positive decisions still stop at the first failure.
                    for key in &request.keys {
                        if let Some(NativeCommit { rows, .. }) = native {
                            rows.get(*key).ok_or("missing consent row")?.run(
                                self,
                                native_guard,
                                |cutover| super::native_choice::grant(self, key, cutover),
                            )?;
                        } else {
                            self.store_required(key, true, choices)?;
                        }
                    }
                }
                Outcome::Deny => {
                    let shared = || -> Result<()> {
                        let _held = native.map(|_| native_guard()).transpose()?;
                        check_denial_authority()?;
                        self.validate_denial_lock("permission-choices.lock", choices)?;
                        if let Some(system) = system {
                            system.check(self)?;
                        } else if self.system.is_some() {
                            return Err("system approval proof changed".into());
                        }
                        Ok(())
                    };
                    let mut failures = Vec::new();
                    for (index, key) in request.keys.iter().enumerate() {
                        // The user explicitly denied all these original rows.
                        // Keep the same choices/prompt/publisher/canonical
                        // authority through the group. A shared drift stops
                        // further writes rather than re-adopting another lock.
                        if let Err(error) = shared() {
                            failures.push(format!(
                            "shared permission authority no longer confirmed ({error}); not attempted: {}",
                            request.keys[index..].join(", ")
                        ));
                            break;
                        }
                        let result = (|| -> Result<()> {
                            // Do not rebuild the whole request after a prior
                            // denial: it would reject every remaining row.
                            // Confirm this exact originally displayed pending
                            // decision independently instead.
                            let expected = request
                                .pending
                                .get(*key)
                                .ok_or("missing reviewed required scope")?;
                            if let Some(NativeCommit { rows, .. }) = native {
                                rows.get(*key).ok_or("missing consent row")?.current(self)?;
                            }
                            if self.reviewed_launch_state(key)? != *expected
                                || !pending_state(*expected)
                            {
                                return Err("selected pending decision changed".into());
                            }
                            if let Some(NativeCommit { rows, .. }) = native {
                                rows.get(*key).ok_or("missing consent row")?.run(
                                    self,
                                    native_guard,
                                    |cutover| super::native_choice::deny(self, key, cutover),
                                )?;
                            } else {
                                self.store_required(key, false, choices)?;
                            }
                            if self.reviewed_launch_state(key)? != ReviewedState::Denied {
                                return Err("selected denial not confirmed".into());
                            }
                            Ok(())
                        })();
                        if let Err(error) = result {
                            // A malformed marker, I/O failure, or failed revision
                            // for this one scope may leave uncertainty, but must
                            // not starve the other independently safe denials.
                            failures.push(format!("{key}: {error}"));
                        }
                    }
                    if let Err(error) = shared() {
                        failures.push(format!(
                            "final shared permission authority not confirmed ({error})"
                        ));
                    }
                    if !failures.is_empty() {
                        return Err(format!(
                        "required permission denial not fully confirmed: {}; inspect current permissions",
                        failures.join("; ")
                    ).into());
                    }
                }
                Outcome::Unanswered(_) => return Err("permission request not answered".into()),
            }
            Ok(())
        };
        match native {
            Some(NativeCommit { retained, .. }) => retained.choices.locked(self, run),
            None => {
                let choices = self.private_lock_file("permission-choices.lock")?;
                choices
                    .try_lock()
                    .map_err(|e| format!("permission choices busy; reopen the package: {e}"))?;
                run(&choices)
            }
        }
    }

    pub fn request_required<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
    ) -> Result<Option<OnceConsent<'p>>> {
        self.request_required_inner(manifest, digest, publisher, None, true)
    }

    /// Called only after exact root-slot admission and canonical profile
    /// acquisition in the embedded runtime. Approval is nonpersistent and
    /// never replaces an explicit local denial or an armed retry.
    pub fn request_system_required<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        approved: &[Permission],
        allow_prompt: bool,
    ) -> Result<OnceConsent<'p>> {
        self.request_required_inner(
            manifest,
            digest,
            Some(publisher),
            Some(approved),
            allow_prompt,
        )?
        .ok_or_else(|| "missing canonical system approval proof".into())
    }

    fn request_required_inner<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: Option<&[u8; 32]>,
        approved: Option<&[Permission]>,
        allow_prompt: bool,
    ) -> Result<Option<OnceConsent<'p>>> {
        if self.app_id != manifest.id || &self.digest != digest {
            return Err("permission policy does not match verified package".into());
        }
        self.validate_native_manifest_contract(manifest)?;
        if manifest.required(Permission::Cups) && publisher.is_none() {
            return Err("cups requires a signed, locally trusted publisher".into());
        }
        if manifest.required(Permission::Pcsc) && publisher.is_none() {
            return Err("pcsc requires a signed, locally trusted publisher".into());
        }
        if self.shared_network_chooser && approved.is_some() {
            return Err("shared-network FileChooser requires ordinary interactive consent".into());
        }
        if approved.is_some() != self.system.is_some() {
            return Err("system approval requires the exact canonical profile".into());
        }
        if approved.is_none() && self.check_required().is_ok() {
            return Ok(None);
        }
        self.revalidate_system_profile()?;
        let prompt = self.private_lock_file("permission-prompt.lock")?;
        prompt.try_lock()?;
        self.validate_lock("permission-prompt.lock", &prompt)?;
        let mut native = native_request::NativeConsent::open(self)?;
        let (system, original_approved) = match approved {
            Some(scopes) => native_request::choices(self, native.as_ref(), |_| {
                let system = SystemApproval::capture(self, manifest, scopes)?;
                let rows = if native.is_some() {
                    native_request::NativeConsent::capture(self, &system.scopes)?
                } else {
                    Default::default()
                };
                Ok((Some(system), rows))
            })?,
            None => (None, Default::default()),
        };
        if let Some(n) = &mut native {
            n.overlays = original_approved;
        }
        let signature = if publisher.is_some() {
            "Доверенный издатель"
        } else {
            "Без подписи"
        };
        let hex_digest = digest_key(digest);
        let stamp = self.with_captured_publisher(publisher, Ok)?;
        let mut once = ReviewedStates::new();
        loop {
            self.revalidate_system_profile()?;
            let (request, original) = native_request::choices(self, native.as_ref(), |_| {
                self.validate_lock("permission-prompt.lock", &prompt)?;
                if let Some(n) = &native {
                    n.validate(self)?;
                }
                let req = self.next_request_with_system(manifest, &once, system.as_ref())?;
                let rows = if native.is_some()
                    && let Some(r) = &req
                {
                    native_request::NativeConsent::capture(self, &r.pending)?
                } else {
                    Default::default()
                };
                Ok((req, rows))
            })?;
            let Some(request) = request else {
                if once.is_empty() && system.is_none() && native.is_none() {
                    return Ok(None);
                }
                // Even an entirely persistent v2 dialogue retains its
                // original prompt, publisher and choices OFD for final
                // launch. No dialog on an already-saved launch above.
                return Ok(Some(OnceConsent {
                    policy: self,
                    manifest,
                    digest: *digest,
                    publisher: publisher.copied(),
                    scopes: once,
                    native,
                    _prompt: prompt,
                    stamp,
                    optional: None,
                    system,
                }));
            };
            if !allow_prompt {
                return Err(format!(
                    "required permission not granted: {} (no interactive consent in this launch mode)",
                    request.keys.join(", ")
                ).into());
            }
            let body = format!(
                "Разрешить запрошенный доступ: {}?\n{signature} · SHA-256: {hex_digest}",
                request.access
            );
            let outcome = self.consent_context().and_then(|ctx| request_consent(&manifest.id, &body, ctx)).map_err(|e| {
                format!("could not complete permission prompt: {e}; no decision recorded for this request; check the desktop AccessDialog backend and reopen the package")
            })?;
            if let Outcome::Unanswered(reason) = outcome {
                return Err(format!(
                    "permission request not answered ({reason}); no decision recorded for {}; open the package again from the desktop to retry",
                    request.keys.join(", ")
                ).into());
            }
            let denied = matches!(outcome, Outcome::Deny);
            if let Some(n) = &mut native {
                self.commit_request_with_system(
                    manifest,
                    &request,
                    &mut once,
                    outcome,
                    CommitAuthority {
                        system: system.as_ref(),
                        native: Some(NativeCommit {
                            stamp: &stamp,
                            publisher,
                            prompt: &prompt,
                            retained: n,
                            rows: &original,
                        }),
                    },
                    || Ok(()),
                )?;
                if matches!(outcome, Outcome::AllowOnce) {
                    n.overlays.extend(original);
                }
            } else {
                stamp.with_current(self, publisher, false, || {
                    stamp.validate(self, publisher)?;
                    self.validate_lock("permission-prompt.lock", &prompt)?;
                    self.commit_request_with_system(
                        manifest,
                        &request,
                        &mut once,
                        outcome,
                        CommitAuthority {
                            system: system.as_ref(),
                            native: None,
                        },
                        || {
                            stamp.validate(self, publisher)?;
                            self.validate_denial_lock("permission-prompt.lock", &prompt)
                        },
                    )
                })?;
            }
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

impl Policy {
    /// Capture the actual acquired profile's publisher before publishing
    /// the runtime snapshot lease. Keep this exact witness through every
    /// prompt, resource selection, retry and final launch transaction.
    #[doc(hidden)]
    pub fn prepare_runtime_trust(&mut self, publisher: Option<&[u8; 32]>) -> Result<()> {
        if !self.document_runtime
            || !self.profile_contract.requires_native_local()
            || self.runtime_publisher.is_some()
        {
            return Err("expected fresh profile-v2 runtime trust authority".into());
        }
        if self.system.is_some() {
            return self.recheck_runtime_trust(publisher);
        }
        let bound = Arc::new(launch_authority::Ordinary::capture_bound(self, publisher)?);
        {
            let _guard = bound.bound_guard(self, publisher)?;
        }
        self.runtime_publisher = Some(bound);
        Ok(())
    }

    #[doc(hidden)]
    pub fn recheck_runtime_trust(&self, publisher: Option<&[u8; 32]>) -> Result<()> {
        if !self.document_runtime || !self.profile_contract.requires_native_local() {
            return Err("expected profile-v2 runtime trust authority".into());
        }
        self.with_captured_publisher(publisher, |_| Ok(()))
    }

    pub(super) fn with_captured_publisher<T>(
        &self,
        publisher: Option<&[u8; 32]>,
        commit: impl FnOnce(PublisherStamp) -> Result<T>,
    ) -> Result<T> {
        if self.profile_contract.requires_native_local() && self.system.is_none() {
            let bound = if self.document_runtime {
                Arc::clone(
                    self.runtime_publisher
                        .as_ref()
                        .ok_or("missing pre-lease publisher witness")?,
                )
            } else {
                Arc::new(launch_authority::Ordinary::capture_bound(self, publisher)?)
            };
            let _guard = bound.bound_guard(self, publisher)?;
            return commit(PublisherStamp::ProfileBound(bound));
        }
        // The legacy/system branch takes the underlying guard directly.
        // Do not recurse through the generic with_launch_publisher adapter:
        // that adapter itself dispatches the ordinary v2 case here.
        let _guard = self.launch_publisher_guard(publisher, false)?;
        commit(PublisherStamp::read(self, publisher)?)
    }
}

fn pending_state(state: ReviewedState) -> bool {
    matches!(
        state,
        ReviewedState::Undecided | ReviewedState::RetryPending
    )
}

// Administrator approval and user one-shot choices are distinct. Even when
// every approved right is already saved, retain the verified canonical proof
// through launch. Only the originally Undecided subset can overlay access.
struct SystemApproval {
    proof: Arc<SystemProfile>,
    scopes: ReviewedStates,
}

impl SystemApproval {
    fn capture(policy: &Policy, manifest: &Manifest, scopes: &[Permission]) -> Result<Self> {
        let proof = policy
            .system
            .as_ref()
            .ok_or("missing canonical system profile")?;
        proof.revalidate_metadata()?;
        if scopes.is_empty() || manifest.devices().next().is_some() {
            return Err("invalid system preapproval scopes".into());
        }
        let mut declared = std::collections::BTreeSet::new();
        for p in scopes {
            if !crate::batch_scope_allowed(p.name())
                || !manifest.required(*p)
                || !manifest.builtins().any(|scope| scope == *p)
                || !declared.insert(p.name())
            {
                return Err("system preapproval is not an exact grouped required builtin".into());
            }
        }
        let mut approved = ReviewedStates::new();
        // Observe every required state before any UI. A prior denial always
        // wins; a retry remains eligible solely for ordinary user consent.
        for key in &policy.required {
            let state = policy.reviewed_launch_state(key)?;
            if state == ReviewedState::Denied {
                return Err(format!("required permission previously denied: {key}").into());
            }
            if declared.contains(key.as_str()) && state == ReviewedState::Undecided {
                approved.insert(key.clone(), state);
            }
        }
        Ok(Self {
            proof: Arc::clone(proof),
            scopes: approved,
        })
    }

    fn check(&self, policy: &Policy) -> Result<()> {
        if !policy
            .system
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(p, &self.proof))
        {
            return Err("system approval does not match the canonical profile".into());
        }
        self.proof.revalidate_metadata()
    }
}

// Only read while holding the publisher-policy lock. Do not retain the lock
// across a dialog, portal call or mount/proxy setup.
pub(super) enum PublisherStamp {
    Ordinary(Option<File>),
    System(Arc<SystemProfile>),
    ProfileBound(Arc<launch_authority::Ordinary>),
}
impl PublisherStamp {
    fn read(policy: &Policy, publisher: Option<&[u8; 32]>) -> Result<Self> {
        if let Some(proof) = &policy.system {
            if !publisher.is_some_and(|key| proof.publisher_matches(&policy.app_id, key)) {
                return Err("system publisher changed".into());
            }
            proof.revalidate_metadata()?;
            return Ok(Self::System(Arc::clone(proof)));
        }
        if policy.profile_contract.requires_native_local() {
            return Err("profile-v2 requires a pre-captured publisher witness".into());
        }
        let path = Policy::state_home()?
            .join("bundle/publishers")
            .join(&policy.app_id);
        match (open_pin(&path)?, publisher) {
            (None, None) => Ok(Self::Ordinary(None)),
            (Some((fd, bytes)), Some(key)) if bytes.as_slice() == key => {
                Ok(Self::Ordinary(Some(fd)))
            }
            _ => Err("publisher policy changed; reopen the package".into()),
        }
    }

    fn validate(&self, policy: &Policy, publisher: Option<&[u8; 32]>) -> Result<()> {
        if let Self::ProfileBound(original) = self {
            return original.validate_bound(policy, publisher);
        }
        let current = Self::read(policy, publisher)?;
        match (self, current) {
            (Self::Ordinary(None), Self::Ordinary(None)) => Ok(()),
            (Self::Ordinary(Some(original)), Self::Ordinary(Some(new))) => {
                let a = original.metadata()?;
                let b = new.metadata()?;
                if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                    return Err("publisher pin replaced; reopen the package".into());
                }
                Ok(())
            }
            (Self::System(original), Self::System(now)) if Arc::ptr_eq(original, &now) => Ok(()),
            _ => Err("publisher policy changed; reopen the package".into()),
        }
    }

    pub(super) fn guard(
        &self,
        policy: &Policy,
        publisher: Option<&[u8; 32]>,
        try_only: bool,
    ) -> Result<File> {
        if let Self::ProfileBound(original) = self {
            return original.bound_guard(policy, publisher);
        }
        let guard = policy.launch_publisher_guard(publisher, try_only)?;
        self.validate(policy, publisher)?;
        Ok(guard)
    }

    pub(super) fn with_current<T>(
        &self,
        policy: &Policy,
        publisher: Option<&[u8; 32]>,
        try_only: bool,
        commit: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _guard = self.guard(policy, publisher, try_only)?;
        commit()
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
    native: Option<native_request::NativeConsent>,
    _prompt: File,
    stamp: PublisherStamp,
    optional: Option<optional::Consent>,
    system: Option<SystemApproval>,
}

impl OnceConsent<'_> {
    pub(super) fn validate_native_choices(&self, policy: &Policy) -> Result<()> {
        match (
            &self.native,
            policy.profile_contract.requires_native_local(),
        ) {
            (Some(n), true) => {
                let system_keys = self.system.iter().flat_map(|s| s.scopes.keys());
                if self
                    .scopes
                    .keys()
                    .chain(system_keys)
                    .any(|k| !n.overlays.contains_key(k))
                    || n.overlays.keys().any(|k| {
                        !self.scopes.contains_key(k)
                            && !self
                                .system
                                .as_ref()
                                .is_some_and(|s| s.scopes.contains_key(k))
                    })
                {
                    return Err("incomplete required consent witnesses".into());
                }
                n.validate(policy)
            }
            (None, false) => Ok(()),
            _ => Err("native consent identity changed".into()),
        }
    }
}

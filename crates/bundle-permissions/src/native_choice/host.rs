//! An explicit nonserial, non-document row of host-side v2 revoke-all.
//! No publisher prerequisite, grant API, path-based row or legacy fallback.
use super::{CHANGED, DirStamp, File, FileStamp, Result, ScopeIo};
use crate::{device_grants, withdraw::NativeDocumentChain};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

pub(crate) fn observe_row(
    host: &NativeDocumentChain,
    key: &str,
    required: bool,
) -> Result<&'static str> {
    crate::withdraw_local::check_scope(key)?;
    host.held_current()?;
    let dir = host.profile_fd();
    let named = device_grants::named(key);
    let marker = |name: &str| -> Result<bool> {
        Ok(dir
            .map(|d| super::marker_at(d, name))
            .transpose()?
            .unwrap_or(false))
    };
    let value = if !required && !named {
        if marker(key)? { "granted" } else { "disabled" }
    } else {
        let (decided, retry, granted) = if named {
            let seen = device_grants::observe_at(dir, key, host.proof())?;
            let granted = match seen.mode {
                device_grants::DeviceGrantMode::SelectedPaths(_) => Some("selected_paths"),
                device_grants::DeviceGrantMode::AllMatching if seen.retry => {
                    Some("all_matching_retry_pending")
                }
                device_grants::DeviceGrantMode::AllMatching => Some("all_matching"),
                device_grants::DeviceGrantMode::None => None,
            };
            (seen.decided, seen.retry, granted)
        } else {
            let decided = marker(&format!("decided-{key}"))?;
            let retry = marker(&format!("retry-{key}"))?;
            let granted = marker(key)?.then_some(if retry {
                "granted_retry_pending"
            } else {
                "granted"
            });
            (decided, retry, granted)
        };
        if retry && !decided {
            return Err(CHANGED.into());
        }
        granted.unwrap_or(match (retry, decided, required) {
            (true, _, _) => "retry_pending",
            (false, true, true) => "denied",
            (false, true, false) => "disabled",
            (false, false, true) => "undecided",
            (false, false, false) => "not_granted",
        })
    };
    host.held_current()?;
    Ok(value)
}

struct Row<'a> {
    host: &'a NativeDocumentChain,
    key: &'a str,
    required: bool,
    check: &'a dyn Fn() -> Result<()>,
    touched: Cell<bool>,
    steps: RefCell<BTreeMap<&'static str, &'static str>>,
}
impl ScopeIo for Row<'_> {
    fn permits(&self, name: &str) -> Result<()> {
        let key = self.key;
        let auxiliary = self.required || device_grants::named(key);
        if name == key
            || (auxiliary
                && ["decided-", "retry-"]
                    .iter()
                    .any(|prefix| name.strip_prefix(*prefix) == Some(key)))
            || (self.required
                && crate::system_profile::required_revision::eligible(key)
                && name.strip_prefix("required-revision-") == Some(key))
            || (!self.required
                && crate::prompt::optional_request_key(key)
                && name.strip_prefix("optional-request-") == Some(key))
        {
            return Ok(());
        }
        Err(CHANGED.into())
    }
    fn directory(&self) -> Result<(&File, DirStamp)> {
        let dir = self.host.profile_fd().ok_or(CHANGED)?;
        self.validate_held_profile(dir)?;
        Ok((
            dir,
            DirStamp::read_profile_route(dir)?.launch_private(super::uid(), None)?,
        ))
    }
    fn validate_held_profile(&self, dir: &File) -> Result<()> {
        if !self
            .host
            .profile_fd()
            .is_some_and(|held| std::ptr::eq(held, dir))
        {
            return Err(CHANGED.into());
        }
        self.host.held_current()?;
        (self.check)()
    }
    fn reopen_native_choice(&self, fd: &File, mark: FileStamp, flags: i32) -> Result<File> {
        self.directory()?;
        self.host.proof().reopen_choice(fd, mark, flags)
    }
    fn sync_required_directory(&self, dir: &File) -> Result<()> {
        self.validate_held_profile(dir)?;
        dir.sync_all()?;
        self.host.root_fd()?.sync_all()?;
        self.validate_held_profile(dir)
    }
    fn required_key(&self, key: &str) -> bool {
        self.required && self.key == key
    }
    fn confirm_denied(&self, key: &str) -> Result<()> {
        if key != self.key
            || observe_row(self.host, key, self.required)?
                != if self.required { "denied" } else { "disabled" }
        {
            return Err(CHANGED.into());
        }
        if !self.required && crate::prompt::optional_request_key(key) {
            let (dir, _) = self.directory()?;
            if super::marker_at(dir, &format!("optional-request-{key}"))? {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
    fn note_mutation(&self) {
        self.touched.set(true);
    }
    fn note_step(&self, step: &'static str, confirmed: bool) {
        self.steps.borrow_mut().insert(
            step,
            if confirmed {
                "confirmed"
            } else {
                "unconfirmed"
            },
        );
    }
}

pub(crate) fn withdraw_row(
    host: &NativeDocumentChain,
    key: &str,
    required: bool,
    check_exclusive: impl Fn() -> Result<()>,
    touched: &mut bool,
    steps: &mut BTreeMap<&'static str, &'static str>,
) -> Result<()> {
    crate::withdraw_local::check_scope(key)?;
    check_exclusive()?;
    let row = Row {
        host,
        key,
        required,
        check: &check_exclusive,
        touched: Cell::new(false),
        steps: RefCell::new(BTreeMap::new()),
    };
    let result = if required || device_grants::named(key) {
        super::deny(&row, key, &check_exclusive)
    } else {
        let cancel = if crate::prompt::optional_request_key(key) {
            let cancel = super::reduce(&row, &format!("optional-request-{key}"), &check_exclusive);
            row.note_step("request_removal", cancel.is_ok());
            cancel
        } else {
            Ok(())
        };
        let effective = super::reduce(&row, key, &check_exclusive);
        row.note_step("grant_removal", effective.is_ok());
        cancel.and(effective).and_then(|_| row.confirm_denied(key))
    };
    *touched |= row.touched.get();
    *steps = row.steps.into_inner();
    result?;
    check_exclusive()
}

//! Explicit, reviewed required grants. Input scope names are never used as paths:
//! derive keys from the verified manifest and compare the whole state vector.
use super::{PermissionView, Policy, checked_marker, device_grants};
use bundle_core::Result;
use serde::Serialize;
use std::{collections::BTreeMap, path::Path};

/// The bulk reviewed-grant and system preapproval allowlist, not the full
/// builtin scope inventory. X11, CUPS and PC/SC deliberately require individual consent.
pub fn batch_scope_allowed(key: &str) -> bool {
    matches!(
        key,
        "network" | "wayland" | "audio" | "device=dri" | "notifications"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewedState {
    Granted,
    Undecided,
    Denied,
    RetryPending,
}

pub type ReviewedStates = BTreeMap<String, ReviewedState>;

pub(super) fn inspect(base: Option<&Path>, key: &str) -> Result<ReviewedState> {
    let Some(base) = base else {
        return Ok(ReviewedState::Undecided);
    };
    if device_grants::named(key) {
        return Ok(device_state(&device_grants::observe(Some(base), key)?));
    }
    let grant = checked_marker(base, key)?;
    let retry = checked_marker(base, &format!("retry-{key}"))?;
    let decided = checked_marker(base, &format!("decided-{key}"))?;
    from_markers(grant, retry, decided)
}

pub(super) fn from_markers(grant: bool, retry: bool, decided: bool) -> Result<ReviewedState> {
    if retry && !decided {
        return Err("invalid permission profile: retry without prior decision".into());
    }
    // Older tools may have granted access without clearing a retry marker.
    // Never change that effective grant in a batch.
    Ok(if grant {
        ReviewedState::Granted
    } else if retry {
        ReviewedState::RetryPending
    } else if decided {
        ReviewedState::Denied
    } else {
        ReviewedState::Undecided
    })
}

pub(super) fn device_state(state: &device_grants::Observation) -> ReviewedState {
    if state.mode.granted() {
        ReviewedState::Granted
    } else if state.retry {
        ReviewedState::RetryPending
    } else if state.decided {
        ReviewedState::Denied
    } else {
        ReviewedState::Undecided
    }
}

fn states(base: Option<&Path>, keys: &[String]) -> Result<ReviewedStates> {
    keys.iter()
        .map(|key| Ok((key.clone(), inspect(base, key)?)))
        .collect()
}

impl PermissionView {
    /// Observational only. A concurrent edit can stale this snapshot; the writer
    /// is required to compare the entire vector again under the choices lock.
    pub fn reviewed_required(&self) -> Result<ReviewedStates> {
        self.document_operation(|| {
            if let Some(host) = &self.document_host {
                let guard = host
                    .read_guard("permission-choices.lock")
                    .map_err(|_| "native choices unavailable")?;
                let capture = || -> Result<ReviewedStates> {
                    self.required
                        .iter()
                        .map(|key| {
                            let state = if device_grants::named(key) {
                                device_state(&self.native_device_observation(host, key)?)
                            } else {
                                from_markers(
                                    self.marker(key)?,
                                    self.marker(&format!("retry-{key}"))?,
                                    self.marker(&format!("decided-{key}"))?,
                                )?
                            };
                            Ok((key.clone(), state))
                        })
                        .collect()
                };
                let first = capture()?;
                guard.current(host).map_err(|_| "native choices changed")?;
                let second = capture()?;
                guard.current(host).map_err(|_| "native choices changed")?;
                if first != second {
                    return Err("native choices changed".into());
                }
                return Ok(second);
            }
            self.required
                .iter()
                .map(|key| {
                    let state = if device_grants::named(key) {
                        device_state(&self.device_observation(key)?)
                    } else {
                        inspect(self.base.as_deref(), key)?
                    };
                    Ok((key.clone(), state))
                })
                .collect()
        })
    }
}

#[derive(Default, Serialize)]
pub struct BatchOutcome {
    pub applied: Vec<String>,
    pub kept: Vec<String>,
    pub not_applied: Vec<String>,
    pub unknown: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Policy {
    #[doc(hidden)]
    pub fn grant_reviewed_required_verified(
        &self,
        expected: &ReviewedStates,
        publisher: &[u8; 32],
    ) -> Result<BatchOutcome> {
        if self.shared_network_chooser {
            return Err("shared-network FileChooser requires interactive network consent; reviewed bulk grants are unavailable".into());
        }
        if self.profile_contract.requires_native_local() {
            let stamp = self.with_captured_publisher(Some(publisher), Ok)?;
            return self.grant_reviewed_inner(expected, Some((&stamp, publisher)));
        }
        self.with_launch_publisher(Some(publisher), false, || {
            self.grant_reviewed_inner(expected, None)
        })
    }

    pub fn grant_reviewed_required(&self, expected: &ReviewedStates) -> Result<BatchOutcome> {
        if self.profile_contract.requires_native_local() {
            return Err(
                "profile-v2 requires the exact verified publisher for reviewed grants".into(),
            );
        }
        self.grant_reviewed_inner(expected, None)
    }

    fn grant_reviewed_inner(
        &self,
        expected: &ReviewedStates,
        native: Option<(&super::prompt::PublisherStamp, &[u8; 32])>,
    ) -> Result<BatchOutcome> {
        let choices = if self.profile_contract.requires_native_local() {
            let file = self.private_lock_file("permission-choices.lock")?;
            file.try_lock().map_err(|_| "permission choices busy")?;
            self.validate_lock("permission-choices.lock", &file)?;
            file
        } else {
            self.choices_lock()?
        };
        let now = if self.profile_contract.requires_native_local() {
            self.required
                .iter()
                .map(|key| Ok((key.clone(), self.reviewed_launch_state(key)?)))
                .collect::<Result<ReviewedStates>>()?
        } else {
            states(Some(&self.base), &self.required)?
        };
        if let Some((stamp, publisher)) = native {
            drop(self.native_choice_guard(stamp, Some(publisher), &choices)?);
        }
        if &now != expected {
            return Err("required permission decisions changed; review a fresh plan".into());
        }
        if now.iter().any(|(key, state)| {
            !batch_scope_allowed(key)
                || matches!(state, ReviewedState::Denied | ReviewedState::RetryPending)
        }) {
            return Err("scope or prior decision prevents approved required grant".into());
        }
        // Never complete unattended approval underneath an open user prompt.
        // Nonblocking because the prompt acquires choices in the opposite order.
        let _prompt = if now.values().any(|s| *s == ReviewedState::Undecided) {
            let prompt = self.private_lock_file("permission-prompt.lock")?;
            prompt
                .try_lock()
                .map_err(|e| format!("cannot grant while a consent prompt may be active: {e}"))?;
            Some(prompt)
        } else {
            None
        };
        let grant = |key: &str| -> Result<()> {
            if let Some((stamp, publisher)) = native {
                super::native_choice::grant(self, key, || {
                    let held = self.native_choice_guard(stamp, Some(publisher), &choices)?;
                    self.validate_lock(
                        "permission-prompt.lock",
                        _prompt.as_ref().ok_or("missing prompt lock")?,
                    )?;
                    Ok(held)
                })
            } else {
                self.store_required(key, true, &choices)
            }
        };
        let mut outcome = BatchOutcome::default();
        for (key, state) in &now {
            if *state == ReviewedState::Undecided
                && let Err(error) = grant(key)
            {
                outcome.error = Some(format!(
                    "could not record {key}: {error}; review a fresh plan before another grant"
                ));
                break;
            }
        }
        // Report the observed result, including the failed key. A failed write
        // is not evidence that a grant was created, nor that it was rolled back.
        for (key, before) in now {
            match if self.profile_contract.requires_native_local() {
                self.reviewed_launch_state(&key)
            } else {
                inspect(Some(&self.base), &key)
            } {
                Ok(ReviewedState::Granted) if before == ReviewedState::Granted => {
                    outcome.kept.push(key)
                }
                Ok(ReviewedState::Granted) => outcome.applied.push(key),
                Ok(_) => outcome.not_applied.push(key),
                Err(_) => outcome.unknown.push(key),
            }
        }
        if outcome.error.is_none()
            && (!outcome.not_applied.is_empty() || !outcome.unknown.is_empty())
        {
            outcome.error = Some("could not confirm all approvals; review a fresh plan".into());
        }
        // A no-op batch has no per-row writer to perform this check. For
        // a partial batch retain observed rows and tell the caller explicitly
        // when the exact publisher/choices witness no longer confirms them.
        if let Some((stamp, publisher)) = native
            && let Err(e) = self.native_choice_guard(stamp, Some(publisher), &choices)
        {
            let detail =
                format!("final publisher/choices not confirmed ({e}); inspect current permissions");
            outcome.error = Some(match outcome.error.take() {
                Some(prior) => format!("{prior}; {detail}"),
                None => detail,
            });
        }
        Ok(outcome)
    }
}

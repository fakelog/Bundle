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
        self.required
            .iter()
            .map(|key| {
                let state = if device_grants::named(key) {
                    device_state(self.device_observation(key)?)
                } else {
                    inspect(self.base.as_deref(), key)?
                };
                Ok((key.clone(), state))
            })
            .collect()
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
    pub fn grant_reviewed_required(&self, expected: &ReviewedStates) -> Result<BatchOutcome> {
        let choices = self.choices_lock()?;
        let now = states(Some(&self.base), &self.required)?;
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
        let mut outcome = BatchOutcome::default();
        for (key, state) in &now {
            if *state == ReviewedState::Undecided
                && let Err(error) = self.store_required(key, true, &choices)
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
            match inspect(Some(&self.base), &key) {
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
        Ok(outcome)
    }
}

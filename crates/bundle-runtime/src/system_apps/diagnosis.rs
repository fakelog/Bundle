//! Read-only observation of an input file, not its execution origin or an
//! Admission. Root policy, local saved decisions and prospective privileges
//! are separate observations; no portal, launch or permission mutation.
use super::{
    origin::{self, InputKind, InspectionInput},
    policy,
};
use bundle_core::Permission;
use bundle_format::Package;
use bundle_permissions::ReviewedState;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
};

pub(crate) use super::origin::InspectionInput as Input;

#[derive(Serialize)]
pub struct SystemRule {
    pub digest: String,
    pub publisher: String,
    pub allowed_requested_scopes: Vec<&'static str>,
    pub preapproved_required: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct RequiredObservation {
    pub scope: String,
    pub preapproved_by_rule: bool,
    pub saved_decision: &'static str,
    pub prospective_effect: &'static str,
    pub reason_code: &'static str,
}

#[derive(Serialize)]
pub struct SystemAppExplanation {
    pub classification: &'static str,
    pub execution_origin: &'static str,
    pub slot_status: &'static str,
    pub root_policy_match: &'static str,
    pub policy_sha256: Option<String>,
    pub selected_rule: Option<SystemRule>,
    pub local_decisions_status: &'static str,
    pub local_trust: &'static str,
    pub account_status: &'static str,
    pub profile_status: &'static str,
    pub required: Vec<RequiredObservation>,
    pub blockers: BTreeSet<&'static str>,
    pub unknowns: BTreeSet<&'static str>,
    pub limitations: &'static str,
}

impl SystemAppExplanation {
    fn new(input: &InspectionInput) -> Self {
        let (classification, slot_status) = match input.kind {
            InputKind::Outside => ("outside", "not_checked"),
            InputKind::Unknown => ("unknown_fd_target", "unknown"),
            InputKind::Malformed => ("malformed_reserved_fd_target", "blocked"),
            InputKind::Reserved if input.slot_matched() => {
                ("reserved_fd_target", "observed_matching_slot")
            }
            InputKind::Reserved
                if input.issue == Some("system_inspector_identity_maps_unverified")
                    || input.issue == Some("system_slot_observation_changed") =>
            {
                ("reserved_fd_target", "unknown")
            }
            InputKind::Reserved => ("reserved_fd_target", "blocked"),
        };
        Self {
            classification,
            execution_origin: "unchecked",
            slot_status,
            root_policy_match: "not_checked",
            policy_sha256: None,
            selected_rule: None,
            local_decisions_status: "not_checked",
            local_trust: "not_checked",
            account_status: "not_checked",
            profile_status: "not_checked",
            required: Vec::new(),
            blockers: BTreeSet::new(),
            unknowns: BTreeSet::new(),
            limitations: "Observation of the supplied file and current local/root policy only, not execution origin, an admission token, an effective grant or launch readiness. No system-overlay resource, portal, prompt delivery or prompt-lock contention, sandbox or application probes. Recheck all authority during an actual direct embedded system launch.",
        }
    }

    fn invalidate(&mut self, slot_changed: bool) {
        self.unknowns.clear();
        if slot_changed {
            self.slot_status = "unknown";
            self.unknowns.insert("system_slot_observation_changed");
        } else {
            self.unknowns.insert("system_policy_observation_changed");
        }
        self.root_policy_match = "unknown";
        self.policy_sha256 = None;
        self.selected_rule = None;
        self.local_decisions_status = "not_checked";
        self.local_trust = "not_checked";
        self.account_status = "not_checked";
        self.profile_status = "not_checked";
        self.required.clear();
        // Previous blocker/local observations belonged to a superseded root
        // observation. Do not present them as the current rule's findings.
        self.blockers.clear();
    }
}

pub(crate) fn prepare(file: &File) -> Input {
    Input::prepare(file)
}

pub(crate) fn outside(input: &Input) -> bool {
    input.kind == InputKind::Outside
}

pub(crate) fn authenticated(input: &Input) -> bool {
    input.authenticated()
}

pub(crate) fn check_outside(input: &Input, file: &File) -> bundle_core::Result<()> {
    input
        .revalidate(file)
        .map_err(|_| "input location changed during explanation".into())
}

fn saved(state: ReviewedState) -> &'static str {
    match state {
        ReviewedState::Granted => "granted",
        ReviewedState::Undecided => "undecided",
        ReviewedState::Denied => "denied",
        ReviewedState::RetryPending => "retry_pending",
    }
}

fn ordinary_local(
    report: &mut SystemAppExplanation,
    package: &Package,
) -> Option<BTreeMap<String, &'static str>> {
    // Empty rule uses the ordinary saved-decision observation, not the
    // canonical preapproval contract. No state creation in audit.
    report.account_status = "ordinary_profile";
    report.profile_status = "not_reported";
    match crate::audit_persistent_permissions(package) {
        Ok(snapshot) => {
            report.local_trust = snapshot.trust;
            report.local_decisions_status = "observed";
            if snapshot.trust != "trusted" {
                report.blockers.insert(match snapshot.trust {
                    "revoked" => "system_local_publisher_revoked",
                    "untrusted" => "system_local_publisher_untrusted",
                    "signature_required" => "system_local_signature_required",
                    _ => "system_local_trust_not_confirmed",
                });
            }
            Some(
                snapshot
                    .rows
                    .into_iter()
                    .filter(|r| r.kind == "required")
                    .map(|r| (r.name, r.state))
                    .collect(),
            )
        }
        Err(error) => {
            report.local_trust = "unknown";
            report.local_decisions_status = "unknown";
            report.profile_status = "unknown";
            report.unknowns.insert(error.code());
            None
        }
    }
}

fn canonical_local(
    report: &mut SystemAppExplanation,
    package: &Package,
    required: &[Permission],
) -> Option<BTreeMap<String, &'static str>> {
    let Some(publisher) = package.publisher.as_ref() else {
        report.local_decisions_status = "unknown";
        report.unknowns.insert("system_signature_unverified");
        return None;
    };
    let observed = bundle_permissions::inspect_system_profile(
        &package.manifest.id,
        &package.digest,
        publisher,
        required,
    );
    report.account_status = observed.account_status;
    report.profile_status = observed.profile_status;
    report.local_trust = observed.trust;
    report.blockers.extend(observed.blockers);
    report.unknowns.extend(observed.unknowns);
    report.local_decisions_status = if observed.states.is_some() {
        "observed"
    } else if !report.blockers.is_empty() && report.unknowns.is_empty() {
        "blocked"
    } else {
        "unknown"
    };
    observed.states.map(|states| {
        states
            .into_iter()
            .map(|(key, state)| (key, saved(state)))
            .collect()
    })
}

fn required_rows(
    report: &mut SystemAppExplanation,
    rule: &policy::MatchedRule,
    required: &[Permission],
    states: Option<&BTreeMap<String, &'static str>>,
) {
    let complete = states.is_some_and(|s| {
        s.len() == required.len() && required.iter().all(|p| s.contains_key(p.name()))
    });
    let denied = complete && states.is_some_and(|s| s.values().any(|state| *state == "denied"));
    if denied {
        report.blockers.insert("system_required_explicitly_denied");
    }
    if !complete && report.local_decisions_status == "observed" {
        report.local_decisions_status = "unknown";
        report.unknowns.insert("system_required_state_incomplete");
    }
    // A scope-specific candidate is NOT permission to start: only report
    // one when root rule, trustworthy canonical state and the whole saved
    // required vector are known, and no required denial already stops launch.
    let eligible_observation = complete
        && !denied
        && report.root_policy_match == "matched"
        && report.local_trust == "trusted"
        && report.account_status == "ok"
        && report.local_decisions_status == "observed"
        && report.blockers.is_empty()
        && report.unknowns.is_empty();
    let mut required = required.to_vec();
    required.sort_by_key(|p| p.name());
    for scope in required {
        let preapproved = rule.preapproved.contains(&scope);
        let decision = states
            .and_then(|s| s.get(scope.name()))
            .copied()
            .unwrap_or("unknown");
        let (effect, reason) = match decision {
            "denied" => ("blocked", "required_explicitly_denied"),
            "retry_pending" => ("user_consent_required", "required_retry_user_consent_only"),
            "granted" => ("saved_grant", "required_saved_grant"),
            "undecided" if preapproved && eligible_observation => {
                ("candidate_preapproval", "required_undecided_rule_selected")
            }
            "undecided" if preapproved && denied => {
                ("not_authorized", "other_required_permission_denied")
            }
            "undecided" if preapproved => ("unknown", "preapproval_conditions_unverified"),
            "undecided" => ("user_consent_required", "required_not_preapproved"),
            _ => ("unknown", "required_state_unverified"),
        };
        report.required.push(RequiredObservation {
            scope: scope.name().to_owned(),
            preapproved_by_rule: preapproved,
            saved_decision: decision,
            prospective_effect: effect,
            reason_code: reason,
        });
    }
}

pub(crate) fn observe(
    input: &Input,
    file: &File,
    package: &Package,
) -> Option<SystemAppExplanation> {
    if outside(input) {
        return None;
    }
    let mut report = SystemAppExplanation::new(input);
    if !input.authenticated() {
        report.unknowns.insert("system_input_location_unverified");
        return Some(report);
    }
    if input.revalidate(file).is_err() {
        report.invalidate(true);
        return Some(report);
    }
    if let Some(issue) = input.issue {
        if report.slot_status == "unknown" {
            report.unknowns.insert(issue);
        } else {
            report.blockers.insert(issue);
        }
        return Some(report);
    }
    let Some(id) = input.id.as_deref().filter(|_| input.slot_matched()) else {
        report.unknowns.insert("system_slot_unverified");
        return Some(report);
    };
    // The root slot matched this supplied FD both before snapshot and now;
    // do not assert actual execution origin. Verify the root policy pin
    // independently, including its security chain and exact original bytes.
    let policy_pin = match origin::open_policy(id) {
        Ok(pin) => pin,
        Err(error) => {
            report.root_policy_match = "blocked";
            report.blockers.insert(
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                {
                    "system_policy_missing"
                } else {
                    "system_policy_unavailable_or_unsafe"
                },
            );
            if input.revalidate(file).is_err() {
                report.invalidate(true);
            }
            return Some(report);
        }
    };
    let bytes = match policy_pin.read_bytes() {
        Ok(bytes) => bytes,
        Err(_) => {
            report.root_policy_match = "unknown";
            report
                .unknowns
                .insert("system_policy_unreadable_or_changed");
            if input.revalidate(file).is_err() {
                report.invalidate(true);
            }
            return Some(report);
        }
    };
    report.policy_sha256 = Some(format!("{:x}", Sha256::digest(&bytes)));
    let matched = match policy::evaluate(&bytes, id, package) {
        Ok(rule) => rule,
        Err(error) => {
            report.root_policy_match = "blocked";
            report.blockers.insert(error.code);
            if input.revalidate(file).is_err() {
                report.invalidate(true);
            } else if policy_pin.revalidate(id, &bytes).is_err() {
                report.invalidate(false);
            }
            return Some(report);
        }
    };
    report.root_policy_match = "matched";
    report.selected_rule = Some(SystemRule {
        digest: matched.digest.clone(),
        publisher: matched.publisher.clone(),
        allowed_requested_scopes: matched.allowed.clone(),
        preapproved_required: matched.preapproved.iter().map(|p| p.name()).collect(),
    });
    let required: Vec<_> = package
        .manifest
        .builtins()
        .filter(|p| package.manifest.required(*p))
        .collect();
    let states = if matched.preapproved.is_empty() {
        ordinary_local(&mut report, package)
    } else {
        canonical_local(&mut report, package, &required)
    };
    required_rows(&mut report, &matched, &required, states.as_ref());
    // All locks in the local observers have been released. Full root bytes
    // may be re-read now; never certify an earlier rule after observation
    // changes. No authority survives an uncertain revalidation.
    if input.revalidate(file).is_err() {
        report.invalidate(true);
    } else if policy_pin.revalidate(id, &bytes).is_err() {
        report.invalidate(false);
    } else if input.revalidate(file).is_err() {
        report.invalidate(true);
    }
    Some(report)
}

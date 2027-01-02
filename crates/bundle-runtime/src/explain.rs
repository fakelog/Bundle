//! Describe the current CLI runtime's launch contract. An observation is not
//! an authorization token: the launcher still checks everything independently.
use super::system_apps::diagnosis::{self, SystemAppExplanation};
use bundle_core::{Permission, Result};
use bundle_permissions::PermissionView;
use bundle_sandbox::explain::{self, Evidence};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::FileTypeExt,
};

#[derive(Serialize)]
pub struct Row {
    pub scope: String,
    pub required_declared: bool,
    pub legacy: bool,
    pub decision: &'static str,
    pub granted: Option<bool>,
    pub resource_requirement: &'static str,
    pub fact: &'static str,
    pub effect: &'static str,
    pub reason_code: &'static str,
    pub detail: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_access: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_path_count: Option<usize>,
}

#[derive(Serialize)]
pub struct Entry {
    pub status: &'static str,
    pub blockers: BTreeSet<&'static str>,
    pub unknowns: BTreeSet<&'static str>,
    pub consent: Option<&'static str>,
}

#[derive(Serialize)]
pub struct EntryPaths {
    pub direct: Entry,
    pub pinned: Entry,
}

#[derive(Serialize)]
pub struct Host {
    pub filesystem_driver: Option<bool>,
    // Legacy candidate flag, not an active check of the version or CLI flags.
    pub bwrap_executable: bool,
    pub bwrap_metadata_status: &'static str,
    pub fuse_character_device: Option<bool>,
    pub graphical_session_cue: bool,
    pub consent_address_resolved: Option<bool>,
    pub proxy_version_and_startup: &'static str,
}

#[derive(Serialize)]
pub struct LaunchExplanation {
    pub schema: u8,
    pub scope: &'static str,
    pub id: String,
    pub sha256: String,
    pub filesystem: &'static str,
    pub publisher_status: &'static str,
    pub host_candidates: Host,
    pub entry_paths: EntryPaths,
    pub permissions: Vec<Row>,
    pub runtime_unchecked: BTreeSet<&'static str>,
    pub limitations: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_app: Option<SystemAppExplanation>,
}

fn finish(
    blockers: BTreeSet<&'static str>,
    unknowns: &BTreeSet<&'static str>,
    consent: Option<&'static str>,
) -> Entry {
    let status = if !blockers.is_empty() {
        "blocked"
    } else if !unknowns.is_empty() {
        "unknown"
    } else if consent.is_some() {
        "needs_consent"
    } else {
        "no_known_blockers"
    };
    Entry {
        status,
        blockers,
        unknowns: unknowns.clone(),
        consent,
    }
}

/// Open a regular input through its authenticated procfd pin for the CLI
/// inspector and explicit operations that require the same regular-file proof.
pub fn open_explain_input(path: &std::path::Path) -> Result<File> {
    super::system_apps::open_inspection_input(path)
}

pub fn explain_permissions(file: &mut File) -> Result<LaunchExplanation> {
    explain_permissions_with_scratch(file, || None)
}

/// A caller may lazily supply an already validated, pinned safe disk scratch
/// directory for a large possible-system snapshot. Ordinary outside-slot
/// explanation never invokes this callback and retains its existing verifier.
pub fn explain_permissions_with_scratch(
    file: &mut File,
    scratch: impl FnOnce() -> Option<File>,
) -> Result<LaunchExplanation> {
    let input = diagnosis::prepare(file);
    let outside = diagnosis::outside(&input);
    let package = if outside {
        let package = super::verify_snapshot(file).map_err(|_| "cannot verify package snapshot")?;
        // Do not silently omit a location warning if the held outside input
        // changed during verification; stable outside JSON is unchanged.
        diagnosis::check_outside(&input, file)?;
        package
    } else {
        let preparation = super::prepare_snapshot(file)
            .map_err(|_| "cannot verify package snapshot with safe anonymous scratch")?;
        let dir = if diagnosis::authenticated(&input) && preparation.needs_disk_scratch() {
            scratch()
        } else {
            // If procfd itself was unverifiable, do not trust a directory
            // obtained through a topology helper. Small memfd remains usable.
            None
        };
        super::verify_snapshot_pinned_scratch_prepared(file, dir.as_ref(), preparation)
            .map_err(|_| "cannot verify package snapshot with safe anonymous scratch")?
    };
    let system_app = diagnosis::observe(&input, file, &package);
    let tree = package.filesystem == bundle_fs::tree::NAME;
    let manifest = &package.manifest;
    let live_file_chooser = manifest.live_file_chooser_enabled();
    let legacy = manifest.permission.is_none();
    let unsigned_required_x11 = package.publisher.is_none() && manifest.required(Permission::X11);
    let unsigned_required_cups = package.publisher.is_none() && manifest.required(Permission::Cups);
    let unsigned_required_pcsc = package.publisher.is_none() && manifest.required(Permission::Pcsc);
    let mut blockers = BTreeSet::new();
    if live_file_chooser {
        // Generic direct/embedded and pinned-file entry paths remain
        // rejected. The narrow current-runtime plain embedded exception
        // for shared-network mode is projected separately below; this
        // inspector cannot authenticate an actual executable or its stdin.
        blockers.insert("live_file_chooser_managed_launch_required");
        if package.publisher.is_none() {
            blockers.insert("live_file_chooser_signed_publisher_required");
        }
    }
    if manifest.open_uri_https() {
        blockers.insert("open_uri_managed_launch_required");
        if package.publisher.is_none() {
            blockers.insert("open_uri_signed_publisher_required");
        }
    }
    if manifest.portal_notifications() {
        blockers.insert("portal_notifications_managed_launch_required");
        if package.publisher.is_none() {
            blockers.insert("portal_notifications_signed_publisher_required");
        }
    }
    if tree && package.publisher.is_none() {
        blockers.insert("tree_v1_signed_publisher_required");
    }
    if unsigned_required_x11 {
        // Runtime refuses this before asking for any permissions.
        blockers.insert("x11_signed_publisher_required");
    }
    if unsigned_required_cups {
        blockers.insert("cups_signed_publisher_required");
    }
    if unsigned_required_pcsc {
        blockers.insert("pcsc_signed_publisher_required");
    }
    let mut unknowns = BTreeSet::new();

    // The legacy ordinary publisher/view readers are not the strict,
    // nonblocking read-only observers used by system diagnosis. Do not
    // follow a second (possibly alternate HOME/XDG) ordinary state path for
    // a possible system input, even if its matched root rule is empty.
    let publisher_status = if outside {
        if tree && manifest.profile_contract().requires_native_local() {
            // For the new native tree launch, use the noncreating rooted
            // audit, not a legacy pin observed through another path.
            super::audit_persistent_permissions(&package)
                .map(|audit| audit.trust)
                .unwrap_or("state_error")
        } else {
            super::publisher_status(&package).unwrap_or("state_error")
        }
    } else {
        "unchecked"
    };
    match publisher_status {
        "trusted" | "unsigned_allowed" => {}
        "revoked" => {
            blockers.insert("publisher_revoked");
        }
        "signature_required" => {
            blockers.insert("signature_required");
        }
        "untrusted" => {
            blockers.insert("publisher_untrusted");
        }
        "unchecked" => {
            unknowns.insert("ordinary_saved_state_unchecked_for_system_input");
        }
        _ => {
            unknowns.insert("publisher_state_unreadable");
        }
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        blockers.insert("root_execution_refused");
    }
    if tree && super::require_tree_launch_credentials().is_err() {
        blockers.insert("tree_v1_user_credentials_unsupported");
    }
    // The direct path checks publisher trust and qualifies the host bwrap
    // before consent. Explain checks only the passive part of qualification.
    let view = if outside {
        PermissionView::open(&package.digest, manifest).ok()
    } else {
        None
    };
    let mut consent_state_readable = view.is_some();
    if outside && view.is_none() {
        unknowns.insert("profile_state_unreadable");
    }
    // Grouped and legacy builtins can share an iteration API. Deduplicate
    // before reading, so decision and effective access have the same source.
    let mut declarations = BTreeMap::new();
    for p in manifest.builtins() {
        declarations.insert(p.name().to_owned(), (manifest.required(p), Some(p)));
    }
    for (name, _, required) in manifest.devices() {
        declarations.insert(format!("device={name}"), (required, None));
    }
    let mut rows = Vec::new();
    let mut granted = BTreeSet::new();
    let mut device_modes = BTreeMap::new();
    let mut pending = false;
    let mut denied = false;
    for (scope, (required, builtin)) in declarations {
        // The view snapshots each named grant once, including its path set.
        // Missing or malformed policy must never be mapped to all_matching.
        let mode = if builtin.is_none() {
            view.as_ref().and_then(|v| v.device_mode(&scope).ok())
        } else {
            None
        };
        let ephemeral_file = manifest.live_file_chooser_files_v1()
            && matches!(
                builtin,
                Some(Permission::Documents | Permission::DocumentsWrite)
            );
        let state = if outside && ephemeral_file {
            Some((false, None))
        } else {
            view.as_ref()
                .and_then(|v| v.scope_status(&scope).ok())
                .filter(|_| builtin.is_some() || mode.is_some())
        };
        let device_access = mode.as_ref().map(|m| m.as_str());
        let selected_path_count = match &mode {
            Some(bundle_permissions::DeviceGrantMode::SelectedPaths(paths)) => Some(paths.len()),
            _ => None,
        };
        if let Some(mode) = mode {
            device_modes.insert(scope.clone(), mode);
        }
        let (decision, access) = match state {
            Some((g, Some(d))) => (d.as_str(), Some(g)),
            Some((true, None)) => ("granted", Some(true)),
            Some((false, None)) => ("not_granted", Some(false)),
            None if !outside => ("unchecked", None),
            None => ("state_error", None),
        };
        if access == Some(true) {
            granted.insert(scope.clone());
        }
        consent_state_readable &= !required || decision != "state_error";
        pending |= decision == "pending";
        denied |= decision == "denied";
        let optional = builtin.map_or(!required, |p| explain::resource_optional(manifest, p));
        let requirement = match builtin {
            Some(Permission::Network) => "namespace_if_granted",
            _ if optional => "optional_if_granted",
            _ => "required_if_granted",
        };
        let (fact, effect, reason_code, detail) = match decision {
            "unchecked" => (
                "dynamic_unchecked",
                "unverified",
                "ordinary_saved_state_unchecked_for_system_input",
                "Ordinary saved decisions and resources are not inspected for a possible system input; see the separate system observation.",
            ),
            "state_error" => {
                unknowns.insert("scope_state_unreadable");
                (
                    "state_error",
                    "unverified",
                    "scope_state_unreadable",
                    "Local permission state was not readable; resource not inspected.",
                )
            }
            "denied" => (
                "not_exposed",
                "known_blocker",
                "required_explicitly_denied",
                "Required access was explicitly denied or revoked; retry only reopens consent.",
            ),
            "pending" => (
                "not_exposed",
                "not_exposed",
                "required_pending",
                "No decision authorizes this scope; retry is not a grant.",
            ),
            _ => (
                "not_exposed",
                "not_exposed",
                "scope_not_granted",
                "No effective grant; resource not inspected.",
            ),
        };
        rows.push(Row {
            scope,
            required_declared: required,
            legacy,
            decision,
            granted: access,
            resource_requirement: requirement,
            fact,
            effect,
            reason_code,
            detail,
            candidate_count: None,
            device_access,
            selected_path_count,
        });
    }
    if denied {
        blockers.insert("required_explicitly_denied");
    }

    // Non-probed runtime conditions are not failures and are not evidence of
    // readiness. Keep them separate from unreadable policy and hard blockers.
    let mut runtime_unchecked = BTreeSet::from([
        "bwrap_version_and_options",
        if tree {
            "tree_payload_materialization_and_read_only_mount"
        } else {
            "driver_abi_and_mount"
        },
        "namespace_setup",
        "application_startup",
        "file_manager_routing",
        "embedded_runtime_version",
        "managed_registration_and_pin",
    ]);
    if manifest.open_uri_https() {
        runtime_unchecked.insert("open_uri_trusted_confirmation_and_host_handoff");
    }
    if manifest.portal_notifications() {
        runtime_unchecked.insert("portal_notification_host_and_display_unchecked");
    }
    if live_file_chooser {
        runtime_unchecked.insert("managed_live_file_chooser_transport_and_response");
    }
    let resources = if outside
        && tree
        && (package.publisher.is_none()
            || publisher_status != "trusted"
            || super::require_tree_launch_credentials().is_err())
    {
        // In particular, do not resolve a consent or filtered-session-bus
        // address for a tree that cannot currently pass execution trust.
        runtime_unchecked.insert("tree_resources_unchecked_without_execution_trust");
        explain::Resources::default()
    } else if outside {
        let publisher_trusted = match publisher_status {
            "trusted" => Some(true),
            "revoked" | "untrusted" | "signature_required" | "unsigned_allowed" => Some(false),
            _ => None,
        };
        explain::observe(
            manifest,
            &granted,
            &device_modes,
            package.publisher.is_some(),
            publisher_trusted,
        )
    } else {
        // Possible system input deserves a static policy/decision diagnosis,
        // not live device enumeration or inspection of granted host resources.
        // Generic ordinary routes remain unknown; no duplicate state path
        // reads and no inference from a prospective administrator approval.
        unknowns.insert("ordinary_resources_unchecked_for_system_input");
        runtime_unchecked.insert("ordinary_saved_state_unchecked_for_system_input");
        runtime_unchecked.insert("ordinary_resources_unchecked_for_system_input");
        explain::Resources::default()
    };
    if let Some(code) = resources.selection_blocker {
        blockers.insert(code);
    }
    let proxy_required = granted.contains(Permission::Notifications.name())
        && !explain::resource_optional(manifest, Permission::Notifications);
    for row in &mut rows {
        if ((manifest.live_file_chooser_directory_write_v1()
            && row.scope == Permission::DocumentFoldersWrite.name())
            || (manifest.live_file_chooser_files_v1()
                && matches!(row.scope.as_str(), "documents" | "documents-write")))
            && outside
            && row.decision != "state_error"
        {
            row.fact = "dynamic_unchecked";
            row.effect = "unverified";
            row.reason_code = "live_file_chooser_confirmation_required";
            row.detail = if manifest.live_file_chooser_shared_network_v1() {
                "A fresh request in an installed managed or trusted host-opened instance needs explicit user confirmation; neither the declaration nor a saved marker authorizes mounting previously selected content."
            } else {
                "A fresh request in an installed managed instance needs explicit user confirmation; neither the declaration nor a saved marker authorizes mounting previously selected content."
            };
            continue;
        }
        if unsigned_required_x11 && row.scope == Permission::X11.name() {
            row.fact = "unavailable";
            row.effect = "known_blocker";
            row.reason_code = "x11_signed_publisher_required";
            row.detail = "Required X11 credential transfer is unavailable without a signed, locally trusted publisher.";
            continue;
        }
        if unsigned_required_cups && row.scope == Permission::Cups.name() {
            row.fact = "unavailable";
            row.effect = "known_blocker";
            row.reason_code = "cups_signed_publisher_required";
            row.detail = "Required CUPS scheduler access is unavailable without a signed, locally trusted publisher.";
            continue;
        }
        if unsigned_required_pcsc && row.scope == Permission::Pcsc.name() {
            row.fact = "unavailable";
            row.effect = "known_blocker";
            row.reason_code = "pcsc_signed_publisher_required";
            row.detail = "Required PC/SC service access is unavailable without a signed, locally trusted publisher.";
            continue;
        }
        let Some(resource) = resources.scopes.get(&row.scope) else {
            continue;
        };
        row.reason_code = resource.code;
        row.detail = resource.detail;
        row.candidate_count = resource.count;
        // Proxy setup is one operation for both filters. Its failure is fatal
        // when notifications are both granted and required by the launcher.
        if row.scope == Permission::DesktopSettings.name() && proxy_required {
            row.resource_requirement = "required_by_shared_proxy";
        }
        (row.fact, row.effect) = match resource.evidence {
            Evidence::Candidate => ("candidate_present", "candidate_if_launch_reaches"),
            Evidence::Dynamic => {
                runtime_unchecked.insert(resource.code);
                ("dynamic_unchecked", "unverified")
            }
            Evidence::Unavailable if row.resource_requirement == "optional_if_granted" => {
                ("unavailable", "optional_omitted")
            }
            Evidence::Unavailable => {
                blockers.insert(resource.code);
                ("unavailable", "known_blocker")
            }
        };
    }

    let bwrap_metadata_status = match bundle_sandbox::passive_bwrap_metadata() {
        Ok(()) => "ok",
        Err(error) => match error.kind() {
            "missing" => {
                blockers.insert("bwrap_executable_unavailable");
                "missing"
            }
            "unsupported" => {
                blockers.insert("bwrap_metadata_unsupported");
                "unsupported"
            }
            _ => {
                unknowns.insert("bwrap_metadata_unverified");
                "unknown"
            }
        },
    };
    let mut host = Host {
        filesystem_driver: (!tree).then(|| super::driver(package.filesystem).is_ok()),
        bwrap_executable: bwrap_metadata_status == "ok",
        bwrap_metadata_status,
        fuse_character_device: (!tree)
            .then(|| fs::metadata("/dev/fuse").is_ok_and(|m| m.file_type().is_char_device())),
        graphical_session_cue: super::desktop_session(),
        consent_address_resolved: None,
        proxy_version_and_startup: if !outside
            || granted.contains(Permission::Notifications.name())
            || (!manifest.private_portal_enabled()
                && granted.contains(Permission::DesktopSettings.name()))
        {
            "unchecked"
        } else {
            "not_requested_by_grants"
        },
    };
    if host.proxy_version_and_startup == "unchecked" {
        runtime_unchecked.insert("proxy_version_startup_services");
    }
    for (candidate, why) in [
        (host.filesystem_driver, "filesystem_driver_unavailable"),
        (
            host.fuse_character_device,
            "fuse_character_device_unavailable",
        ),
    ] {
        if candidate == Some(false) {
            blockers.insert(why);
        }
    }
    let mut direct = blockers.clone();
    let mut direct_unknowns = unknowns.clone();
    let mut pinned = blockers;
    if manifest.live_file_chooser_shared_network_v1() {
        direct.remove("live_file_chooser_managed_launch_required");
        direct_unknowns.insert("embedded_plain_launch_origin_and_input_unchecked");
        runtime_unchecked.insert("portable_publisher_confirmation_and_shared_network_consent");
        if !host.graphical_session_cue {
            direct.insert("portable_shared_network_requires_graphical_session");
        }
    }
    let mut consent = None;
    if pending {
        pinned.insert("required_pending_no_prompt");
        if !manifest.private_portal_enabled()
            && !denied
            && !unsigned_required_x11
            && !unsigned_required_cups
            && !unsigned_required_pcsc
            && consent_state_readable
            && host.bwrap_executable
            && if tree {
                package.publisher.is_some()
                    && publisher_status == "trusted"
                    && super::require_tree_launch_credentials().is_ok()
            } else {
                matches!(publisher_status, "trusted" | "unsigned_allowed")
            }
        {
            if !host.graphical_session_cue {
                direct.insert("required_pending_no_graphical_session");
            } else {
                let address = bundle_permissions::consent_address_available();
                host.consent_address_resolved = Some(address);
                if !address {
                    direct.insert("required_pending_consent_address_unavailable");
                } else {
                    // A possible prompt is distinct from permission to start.
                    // Even a later deterministic blocker need not prevent
                    // the notification from being attempted first.
                    consent = Some("required_pending_desktop_consent");
                    runtime_unchecked.insert("consent_delivery_and_response");
                }
            }
        }
    }
    Ok(LaunchExplanation {
        schema: 1,
        scope: "launch_eligibility",
        sha256: package.key(),
        id: package.manifest.id,
        filesystem: package.filesystem,
        publisher_status,
        host_candidates: host,
        entry_paths: EntryPaths {
            direct: finish(direct, &direct_unknowns, consent),
            pinned: finish(pinned, &unknowns, None),
        },
        permissions: rows,
        runtime_unchecked,
        limitations: if tree {
            "Ordinary runtime rules, not launch readiness. Tree payload does not use a FUSE filesystem driver; separate Documents Portal resources may still require FUSE. System slot admission, desktop routing, managed registration/pin identity, historical embedded runtime, bwrap tree options, service responses, open handles, namespace creation, bounded tree materialization, read-only mount and application startup are not verified."
        } else {
            "Ordinary runtime rules, not launch readiness. System application slot admission, desktop routing, managed registration/pin identity, historical embedded runtime, bwrap version and advertised options, service responses, open handles, namespace creation, driver ABI, mount and application startup are not verified."
        },
        system_app,
    })
}

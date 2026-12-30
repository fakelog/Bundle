//! Passive observations only. Callers supply the effective grants read once
//! for the verified build. Never bind, open device nodes, connect or run helpers.
use super::{devices, launch, proxy_binary::ProxyBinary};
use bundle_core::{Manifest, Permission};
use bundle_permissions::DeviceGrantMode;
use std::collections::{BTreeMap, BTreeSet};

pub use launch::resource_optional;

#[derive(Clone, Copy)]
pub enum Evidence {
    Candidate,
    Unavailable,
    Dynamic,
}

#[derive(Clone, Copy)]
pub struct Observation {
    pub evidence: Evidence,
    pub code: &'static str,
    pub detail: &'static str,
    pub count: Option<usize>,
}

impl Observation {
    fn new(evidence: Evidence, code: &'static str, detail: &'static str) -> Self {
        Self {
            evidence,
            code,
            detail,
            count: None,
        }
    }

    fn nodes(n: usize) -> Self {
        let mut o = if n == 0 {
            Self::new(
                Evidence::Unavailable,
                "device_no_matches",
                "No eligible character nodes matched.",
            )
        } else {
            Self::new(
                Evidence::Candidate,
                "device_candidates",
                "Matching nodes were inspected by metadata only.",
            )
        };
        o.count = Some(n);
        o
    }
}

#[derive(Default)]
pub struct Resources {
    pub scopes: BTreeMap<String, Observation>,
    pub selection_blocker: Option<&'static str>,
}

fn filtered_bus() -> Observation {
    if let Err(error) = bundle_permissions::session_bus::SessionBusProof::open() {
        let (code, detail) = error.diagnostic();
        Observation::new(Evidence::Unavailable, code, detail)
    } else if ProxyBinary::open().is_err() {
        Observation::new(
            Evidence::Unavailable,
            "proxy_candidate_unavailable",
            "No acceptable system proxy executable.",
        )
    } else {
        Observation::new(
            Evidence::Candidate,
            "proxy_candidate_present",
            "Canonical upstream socket and fixed proxy executable metadata only; minimum version, startup, actual later peer, filters and desktop service responses unchecked.",
        )
    }
}

pub fn observe(
    manifest: &Manifest,
    granted: &BTreeSet<String>,
    device_modes: &BTreeMap<String, DeviceGrantMode>,
    signed_package: bool,
    publisher_trusted: Option<bool>,
) -> Resources {
    use Evidence::*;
    use Permission::*;
    let mut out = Resources::default();
    let mut nodes = devices::Nodes::new();
    let mut proxy = None;
    for p in manifest.builtins() {
        if !granted.contains(p.name()) || out.scopes.contains_key(p.name()) {
            continue;
        }
        let o = match p {
            Wayland => match launch::wayland_socket() {
                Ok(_) => Observation::new(
                    Candidate,
                    "wayland_socket_candidate",
                    "Current user's Wayland socket found; not connected.",
                ),
                Err(e) => {
                    let (code, detail) = e.diagnostic();
                    Observation::new(Unavailable, code, detail)
                }
            },
            X11 if granted.contains(Network.name()) => Observation::new(
                Unavailable,
                "x11_network_conflict",
                "Effective host networking conflicts with the exact local X11 socket boundary.",
            ),
            X11 if !signed_package => Observation::new(
                Unavailable,
                "x11_signed_publisher_required",
                "Local X11 credential transfer requires a signed, locally trusted publisher.",
            ),
            X11 => match super::x11::observe() {
                Ok(()) => Observation::new(
                    Dynamic,
                    "x11_authority_content_unchecked",
                    "Local socket and authority metadata only; no cookie read, connection or X11 readiness check.",
                ),
                Err(e) => {
                    let (code, detail) = e.diagnostic();
                    Observation::new(Unavailable, code, detail)
                }
            },
            Cups if !signed_package => Observation::new(
                Unavailable,
                "cups_signed_publisher_required",
                "CUPS scheduler access requires a signed, locally trusted publisher.",
            ),
            Cups => match super::cups::observe() {
                Ok(()) => Observation::new(
                    Dynamic,
                    "cups_account_content_unchecked",
                    "Local CUPS socket and account-file metadata only; no account contents, connection, queue or authentication check.",
                ),
                Err(e) => {
                    let (code, detail) = e.diagnostic();
                    Observation::new(Unavailable, code, detail)
                }
            },
            Pcsc if !signed_package => Observation::new(
                Unavailable,
                "pcsc_signed_publisher_required",
                "PC/SC service access requires a signed, locally trusted publisher.",
            ),
            Pcsc => match super::pcsc::observe() {
                Ok(()) => Observation::new(
                    Dynamic,
                    "pcsc_daemon_authorization_unchecked",
                    "Fixed local PC/SC socket metadata only; no connection, daemon authorization, reader or card inspection.",
                ),
                Err(e) => {
                    let (code, detail) = e.diagnostic();
                    Observation::new(Unavailable, code, detail)
                }
            },
            Audio => match super::audio::socket() {
                Ok(_) => Observation::new(
                    Candidate,
                    "audio_socket_candidate",
                    "Current user's Pulse-compatible socket found; not connected.",
                ),
                Err(_) => Observation::new(
                    Unavailable,
                    "audio_socket_unavailable",
                    "No Pulse-compatible socket passed the launcher's checks.",
                ),
            },
            DeviceDri => {
                nodes = devices::resolve_dri();
                Observation::nodes(nodes.len())
            }
            Network => Observation::new(
                Candidate,
                "host_network_namespace",
                "Launch would share the host network namespace; no destination contacted.",
            ),
            DocumentFoldersWrite => Observation::new(
                Dynamic,
                "workspace_selection_required",
                "Ordinary launches do not mount a workspace. An explicit managed folder selection and its exact portal view are required.",
            ),
            Documents | DocumentFolders | DocumentsWrite => Observation::new(
                Dynamic,
                "portal_runtime_unchecked",
                "The portal and actual recipient view are only resolved at runtime; items not queried.",
            ),
            UserFonts => Observation::new(
                Dynamic,
                "user_fonts_snapshot_unchecked",
                "Font sources are not inspected; the optional snapshot is prepared only at launch.",
            ),
            RegionalSettings => {
                let regional = super::regional::selected();
                let (code, detail) = regional.observation();
                Observation::new(Candidate, code, detail)
            }
            OpenUriHttps => Observation::new(
                Dynamic,
                "open_uri_host_consent_unchecked",
                "Exact saved grant and trusted per-request HTTPS confirmation in a private broker. No host handler contacted.",
            ),
            PortalNotifications => Observation::new(
                Dynamic,
                "portal_notification_host_unchecked",
                "Independent saved grant for the private notification interface. Neither host acceptance nor presentation was checked.",
            ),
            DesktopSettings if manifest.private_portal_enabled() => Observation::new(
                Dynamic,
                "private_appearance_settings_unchecked",
                "Independently granted standardized appearance subset in the private portal instance; authenticated host snapshot, supported keys and changes are not checked.",
            ),
            Notifications | DesktopSettings => *proxy.get_or_insert_with(filtered_bus),
        };
        out.scopes.insert(p.name().into(), o);
    }
    for (name, selector, _) in manifest.devices() {
        let key = format!("device={name}");
        if !granted.contains(&key) {
            continue;
        }
        if selector.is_serial() {
            let observation = if !signed_package {
                Observation::new(
                    Unavailable,
                    "serial_signed_publisher_required",
                    "Typed serial access requires a signed, locally trusted publisher.",
                )
            } else if publisher_trusted == Some(false) {
                Observation::new(
                    Unavailable,
                    "serial_publisher_not_trusted",
                    "Typed serial has no confirmed current local publisher trust.",
                )
            } else if publisher_trusted.is_none() {
                Observation::new(
                    Dynamic,
                    "serial_publisher_unchecked",
                    "Publisher trust is unverified; serial resources were not inspected.",
                )
            } else if granted.contains(Network.name()) {
                Observation::new(
                    Unavailable,
                    "serial_network_conflict",
                    "Effective host networking conflicts with typed serial.",
                )
            } else if granted.contains(X11.name()) {
                Observation::new(
                    Unavailable,
                    "serial_x11_conflict",
                    "Effective X11 access conflicts with typed serial.",
                )
            } else {
                match device_modes.get(&key) {
                    Some(DeviceGrantMode::SelectedPaths(paths)) => {
                        match super::serial::Selection::open(paths) {
                            Ok(_) => {
                                let mut value = Observation::new(
                                    Candidate,
                                    "serial_candidates",
                                    "The complete selected typed serial set matched by pinned kernel metadata only; no device was opened for data.",
                                );
                                value.count = Some(paths.len());
                                value
                            }
                            Err(_) => Observation::new(
                                Unavailable,
                                "serial_selected_paths_unavailable",
                                "The complete selected typed serial set is not currently eligible; no substitute nodes selected.",
                            ),
                        }
                    }
                    _ => Observation::new(
                        Unavailable,
                        "serial_selection_invalid",
                        "No valid exact typed serial decision was observed.",
                    ),
                }
            };
            // Never pass a typed declaration through a generic resolver or
            // combine its metadata with a generic device access profile.
            out.scopes.insert(key, observation);
            continue;
        }
        let (found, observation) = match device_modes.get(&key) {
            Some(DeviceGrantMode::AllMatching) => {
                let found = devices::resolve(selector);
                let observation = Observation::nodes(found.len());
                (found, observation)
            }
            Some(DeviceGrantMode::SelectedPaths(paths)) => {
                match devices::resolve_restricted(selector, paths) {
                    Some(found) => {
                        let mut o = Observation::new(
                            Candidate,
                            "selected_device_candidates",
                            "Only the complete selected subset matched, by metadata inspection.",
                        );
                        o.count = Some(found.len());
                        (found, o)
                    }
                    None => {
                        let mut o = Observation::new(
                            Unavailable,
                            "selected_device_paths_unavailable",
                            "At least one selected path or declared pattern is no longer eligible; no nodes selected.",
                        );
                        o.count = Some(0);
                        (devices::Nodes::new(), o)
                    }
                }
            }
            _ => {
                let o = Observation::new(
                    Unavailable,
                    "device_grant_mode_unavailable",
                    "Named device authorization could not be resolved.",
                );
                (devices::Nodes::new(), o)
            }
        };
        out.scopes.insert(key, observation);
        if devices::merge(&mut nodes, found).is_err() {
            out.selection_blocker = Some("device_identity_changed");
        }
    }
    if out.selection_blocker.is_none() && !devices::within_limit(&nodes) {
        out.selection_blocker = Some("device_selection_over_limit");
    }
    out
}

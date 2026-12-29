use crate::{Permission, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Default, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Requests {
    pub required: Group,
    pub optional: Group,
}

#[derive(Default, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Group {
    pub device: BTreeMap<String, Device>,
    pub network: bool,
    pub wayland: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub x11: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub cups: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub pcsc: bool,
    pub audio: bool,
    pub documents: bool,
    #[serde(rename = "document-folders", skip_serializing_if = "is_false")]
    pub document_folders: bool,
    #[serde(rename = "document-folders-write", skip_serializing_if = "is_false")]
    pub document_folders_write: bool,
    #[serde(rename = "documents-write", skip_serializing_if = "is_false")]
    pub documents_write: bool,
    pub notifications: bool,
    #[serde(rename = "desktop-settings", skip_serializing_if = "is_false")]
    pub desktop_settings: bool,
    #[serde(rename = "open-uri-https", skip_serializing_if = "is_false")]
    pub open_uri_https: bool,
    #[serde(rename = "portal-notifications", skip_serializing_if = "is_false")]
    pub portal_notifications: bool,
    #[serde(rename = "regional-settings", skip_serializing_if = "is_false")]
    pub regional_settings: bool,
    #[serde(rename = "user-fonts", skip_serializing_if = "is_false")]
    pub user_fonts: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Device {
    Dri(bool),
    Paths {
        paths: Vec<String>,
    },
    Hardware {
        subsystem: String,
        vendor: String,
        product: String,
    },
    Serial {
        serial: bool,
    },
}

impl Device {
    /// Whether the selector is typed serial. Validation separately requires
    /// exactly `serial: true` and the exclusive optional-device contract.
    pub fn is_serial(&self) -> bool {
        matches!(self, Self::Serial { .. })
    }
}

/// Decode only a canonical, exact path for a supported serial character
/// device. The result is the expected Linux major/minor, not evidence that
/// the node exists or that it is associated with a particular physical unit.
pub fn serial_node(path: &str) -> Option<(u32, u32)> {
    let (major, suffix) = if let Some(number) = path.strip_prefix("/dev/ttyUSB") {
        (188, number)
    } else {
        (166, path.strip_prefix("/dev/ttyACM")?)
    };
    if suffix.is_empty()
        || suffix.len() > 3
        || !suffix.bytes().all(|b| b.is_ascii_digit())
        || (suffix.len() > 1 && suffix.starts_with('0'))
    {
        return None;
    }
    let minor = suffix.parse::<u32>().ok()?;
    (minor <= 255).then_some((major, minor))
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Group {
    pub fn builtins(&self) -> impl Iterator<Item = Permission> {
        use Permission::*;
        [
            (Network, self.network),
            (Wayland, self.wayland),
            (X11, self.x11),
            (Cups, self.cups),
            (Pcsc, self.pcsc),
            (
                DeviceDri,
                matches!(self.device.get("dri"), Some(Device::Dri(true))),
            ),
            (Audio, self.audio),
            (Documents, self.documents),
            (DocumentsWrite, self.documents_write),
            (DocumentFolders, self.document_folders),
            (DocumentFoldersWrite, self.document_folders_write),
            (Notifications, self.notifications),
            (DesktopSettings, self.desktop_settings),
            (OpenUriHttps, self.open_uri_https),
            (PortalNotifications, self.portal_notifications),
            (RegionalSettings, self.regional_settings),
            (UserFonts, self.user_fonts),
        ]
        .into_iter()
        .filter_map(|(p, on)| on.then_some(p))
    }
}

impl Requests {
    pub fn devices(&self) -> impl Iterator<Item = (&str, &Device, bool)> {
        [(&self.required, true), (&self.optional, false)]
            .into_iter()
            .flat_map(|(g, r)| {
                g.device
                    .iter()
                    .filter(|(name, _)| name.as_str() != "dri")
                    .map(move |(n, d)| (n.as_str(), d, r))
            })
    }
    pub fn validate(&self) -> Result<()> {
        let typed_serial = self
            .required
            .device
            .values()
            .chain(self.optional.device.values())
            .any(Device::is_serial);
        if typed_serial
            && (self
                .required
                .device
                .iter()
                .any(|(name, device)| name != "dri" || !matches!(device, Device::Dri(false)))
                || self
                    .optional
                    .device
                    .iter()
                    .filter(|(name, device)| {
                        name.as_str() != "dri" || !matches!(device, Device::Dri(false))
                    })
                    .count()
                    != 1
                || !self
                    .optional
                    .device
                    .values()
                    .any(|device| matches!(device, Device::Serial { serial: true })))
        {
            return Err(
                "typed serial must be optional and the only active device declaration".into(),
            );
        }
        if (self.required.x11 || self.optional.x11)
            && (self.required.wayland || self.optional.wayland)
        {
            return Err("x11 and wayland declarations are mutually exclusive".into());
        }
        if self.required.x11 && self.required.network {
            return Err("required x11 cannot be combined with required network".into());
        }
        if self.required.user_fonts {
            return Err("user-fonts must be optional".into());
        }
        if self.required.regional_settings {
            return Err("regional-settings must be optional".into());
        }
        if self.required.portal_notifications {
            return Err("portal-notifications must be optional".into());
        }
        if self.required.open_uri_https {
            return Err("open-uri-https must be optional".into());
        }
        if self.required.desktop_settings {
            return Err("desktop-settings must be optional".into());
        }
        if self.required.documents_write {
            return Err("documents-write must be optional".into());
        }
        if self.required.document_folders {
            return Err("document-folders must be optional".into());
        }
        if self.required.document_folders_write {
            return Err("document-folders-write must be optional".into());
        }
        if self.required.documents {
            return Err("documents must be optional".into());
        }
        for group in [&self.required, &self.optional] {
            if group.device.len() > 32 {
                return Err("too many device requests".into());
            }
            for (name, device) in &group.device {
                if !identifier(name)
                    || self.required.device.contains_key(name)
                        && self.optional.device.contains_key(name)
                {
                    return Err(format!("invalid or conflicting device name: {name}").into());
                }
                let valid = match device {
                    Device::Dri(_) => name == "dri",
                    Device::Serial { serial } => name != "dri" && *serial,
                    Device::Paths { paths } => {
                        name != "dri"
                            && (1..=32).contains(&paths.len())
                            && paths.iter().all(|p| valid_pattern(p))
                    }
                    Device::Hardware {
                        subsystem,
                        vendor,
                        product,
                    } => {
                        name != "dri"
                            && matches!(subsystem.as_str(), "usb" | "pci")
                            && [vendor, product].iter().all(|id| {
                                id.len() == 4 && id.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                    }
                };
                if !valid {
                    return Err(format!("invalid selector for device={name}").into());
                }
            }
        }
        Ok(())
    }
}

fn identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn valid_pattern(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/dev/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let leaf = parts.next_back().unwrap();
    let prefix = leaf
        .strip_suffix("[0-9]*")
        .or_else(|| leaf.strip_suffix('*'))
        .unwrap_or(leaf);
    parts.all(identifier) && identifier(prefix)
}

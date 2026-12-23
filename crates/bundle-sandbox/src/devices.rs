//! Resolve explicitly approved selectors on the host. Only bind individual
//! character nodes, never a manifest-supplied directory or symlink.
use bundle_core::{Device, Manifest, Permission, Result};
use bundle_permissions::Policy;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
};

fn matches_leaf(pattern: &str, name: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("[0-9]*") {
        return name
            .strip_prefix(prefix)
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()));
    }
    pattern
        .strip_suffix('*')
        .map_or(pattern == name, |prefix| name.starts_with(prefix))
}

fn trusted_dir(dir: &Path) -> bool {
    dir.starts_with("/dev")
        && dir
            .ancestors()
            .take_while(|p| *p != Path::new("/"))
            .all(|p| {
                p.symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
            })
}

pub(super) type Nodes = BTreeMap<PathBuf, fs::Metadata>;

fn valid_node(path: &Path) -> Option<fs::Metadata> {
    let name = path.strip_prefix("/dev").ok()?.to_str()?;
    if !name.split('/').all(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }) {
        return None;
    }
    if !trusted_dir(path.parent()?) {
        return None;
    }
    let m = path.symlink_metadata().ok()?;
    if !m.file_type().is_char_device() {
        return None;
    }
    let id = m.rdev();
    // Memory, virtual terminals, pseudo terminals and raw audio/video/input
    // must not be exposed via the generic device mechanism.
    if matches!(
        libc::major(id),
        1 | 4 | 5 | 7 | 13 | 14 | 29 | 81 | 88 | 89 | 116 | 128..=143
    ) || matches!(
        name,
        "fuse"
            | "kmsg"
            | "uinput"
            | "uhid"
            | "snapshot"
            | "userfaultfd"
            | "vhost-net"
            | "vfio/vfio"
    ) || name.starts_with("dri/card")
    {
        return None;
    }
    Some(m)
}

fn id_matches(dir: &Path, attr: &str, id: &str) -> bool {
    fs::read_to_string(dir.join(attr))
        .is_ok_and(|v| v.trim().trim_start_matches("0x").eq_ignore_ascii_case(id))
}

fn hardware_matches(dir: &Path, subsystem: &str, vendor: &str, product: &str) -> bool {
    let (v, p) = if subsystem == "usb" {
        ("idVendor", "idProduct")
    } else {
        ("vendor", "device")
    };
    for ancestor in dir.ancestors() {
        let Ok(link) = fs::read_link(ancestor.join("subsystem")) else {
            continue;
        };
        if !matches!(
            link.file_name().and_then(|s| s.to_str()),
            Some("usb" | "pci")
        ) {
            continue;
        }
        if link.file_name() != Some(subsystem.as_ref()) {
            return false;
        }
        if !ancestor.join(v).is_file() {
            continue;
        }
        return id_matches(ancestor, v, vendor) && id_matches(ancestor, p, product);
    }
    false
}

fn hardware_nodes(sys: &Path, subsystem: &str, vendor: &str, product: &str) -> Nodes {
    let mut nodes = BTreeMap::new();
    let Ok(entries) = fs::read_dir(sys) else {
        return nodes;
    };
    for entry in entries.flatten() {
        let Ok(dir) = entry.path().canonicalize() else {
            continue;
        };
        let Ok(info) = fs::read_to_string(dir.join("uevent")) else {
            continue;
        };
        let Some(name) = info.lines().find_map(|line| line.strip_prefix("DEVNAME=")) else {
            continue;
        };
        let path = Path::new("/dev").join(name);
        let Some(meta) = valid_node(&path) else {
            continue;
        };
        let id = meta.rdev();
        if entry.file_name().to_str() != Some(&format!("{}:{}", libc::major(id), libc::minor(id))) {
            continue;
        }
        if hardware_matches(&dir, subsystem, vendor, product) {
            nodes.insert(path, meta);
        }
    }
    nodes
}

pub(super) fn resolve(selector: &Device) -> Nodes {
    let mut nodes = BTreeMap::new();
    match selector {
        Device::Paths { paths } => {
            for pattern in paths {
                let path = Path::new(pattern);
                let (Some(dir), Some(leaf)) =
                    (path.parent(), path.file_name().and_then(|n| n.to_str()))
                else {
                    return BTreeMap::new();
                };
                if !trusted_dir(dir) {
                    return BTreeMap::new();
                }
                let Ok(entries) = fs::read_dir(dir) else {
                    return BTreeMap::new();
                };
                let mut matched = false;
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|s| matches_leaf(leaf, s))
                        && let Some(meta) = valid_node(&entry.path())
                    {
                        matched = true;
                        nodes.insert(entry.path(), meta);
                    }
                }
                if !matched {
                    return BTreeMap::new();
                }
            }
        }
        Device::Hardware {
            subsystem,
            vendor,
            product,
        } => return hardware_nodes(Path::new("/sys/dev/char"), subsystem, vendor, product),
        Device::Dri(_) => {}
    }
    nodes
}

pub(super) fn resolve_dri() -> Nodes {
    let mut nodes = resolve(&Device::Paths {
        paths: vec!["/dev/dri/renderD[0-9]*".into()],
    });
    nodes.retain(|path, meta| super::gpu::render_node(path, meta.rdev()));
    nodes
}

pub(super) fn merge(nodes: &mut Nodes, found: Nodes) -> Result<()> {
    for (path, meta) in found {
        if let Some(prev) = nodes.insert(path, meta.clone())
            && identity(&prev) != identity(&meta)
        {
            return Err("device changed during selection".into());
        }
    }
    Ok(())
}

pub(super) fn within_limit(nodes: &Nodes) -> bool {
    nodes.len() <= 256
}

pub(super) fn collect(manifest: &Manifest, policy: &Policy) -> Result<Nodes> {
    let mut nodes = BTreeMap::new();
    if policy.allows(Permission::DeviceDri)? {
        nodes = resolve_dri();
        if nodes.is_empty() && !super::launch::resource_optional(manifest, Permission::DeviceDri) {
            return Err("device=dri: no DRM render nodes available".into());
        }
    }
    for (name, selector, required) in manifest.devices() {
        let key = format!("device={name}");
        if !policy.allows_device(&key)? {
            if required {
                return Err(format!("required permission not granted: {key}").into());
            }
            continue;
        }
        let found = resolve(selector);
        if required && found.is_empty() {
            return Err(format!("required device unavailable: {key}").into());
        }
        merge(&mut nodes, found)?;
    }
    if !within_limit(&nodes) {
        return Err("too many matching devices".into());
    }
    Ok(nodes)
}

fn identity(meta: &fs::Metadata) -> String {
    format!("{}:{}:{}", meta.dev(), meta.ino(), meta.rdev())
}

pub(super) fn identities(nodes: &Nodes) -> String {
    nodes.values().map(identity).collect::<Vec<_>>().join(",")
}

// Verify the actual bind mounts before the filesystem driver or application starts.
use super::filter::DeviceAccess;
pub(super) fn verify_staged(expected: &str, root: &Path) -> Result<DeviceAccess> {
    if expected.is_empty() {
        return Ok(DeviceAccess::None);
    }
    let mut access = DeviceAccess::Drm;
    for (index, expected) in expected.split(',').enumerate() {
        let meta = root.join(index.to_string()).symlink_metadata()?;
        if !meta.file_type().is_char_device() || identity(&meta) != expected {
            return Err("device changed before launch".into());
        }
        if libc::major(meta.rdev()) != 226 {
            access = DeviceAccess::Custom;
        }
    }
    Ok(access)
}

pub(super) fn bind(command: &mut Command, nodes: &Nodes, outer: bool) {
    for (index, node) in nodes.keys().enumerate() {
        let stage = format!("/run/bundle-devices/{index}");
        command.arg("--dev-bind");
        if outer {
            command.arg(node).arg(stage);
        } else {
            command.arg(stage).arg(node);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn match_numbered_nodes() {
        assert!(matches_leaf("nvidia[0-9]*", "nvidia12"));
        assert!(!matches_leaf("nvidia[0-9]*", "nvidia0ctl"));
        assert!(matches_leaf("ttyUSB*", "ttyUSB0"));
        assert!(!matches_leaf("ttyUSB1", "ttyUSB10"));
        assert!(valid_node(Path::new("/dev/null")).is_none());
        assert!(valid_node(Path::new("/dev/stdin")).is_none());
    }
    #[test]
    fn nearest_hardware_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let pci = root.path();
        symlink("/sys/bus/pci", pci.join("subsystem")).unwrap();
        fs::write(pci.join("vendor"), "0x10de\n").unwrap();
        fs::write(pci.join("device"), "0x1234\n").unwrap();
        assert!(hardware_matches(pci, "pci", "10DE", "1234"));
        let usb = pci.join("usb1");
        fs::create_dir_all(usb.join("tty/ttyUSB0")).unwrap();
        symlink("/sys/bus/usb", usb.join("subsystem")).unwrap();
        fs::write(usb.join("idVendor"), "046d\n").unwrap();
        fs::write(usb.join("idProduct"), "c534\n").unwrap();
        let node = usb.join("tty/ttyUSB0");
        assert!(hardware_matches(&node, "usb", "046D", "C534"));
        assert!(!hardware_matches(&node, "usb", "046d", "0000"));
        assert!(!hardware_matches(&node, "pci", "10de", "1234"));
    }
    #[test]
    fn staged_device_must_match() {
        let root = tempfile::tempdir().unwrap();
        let meta = fs::metadata("/dev/null").unwrap();
        let expected = identity(&meta);
        symlink("/dev/null", root.path().join("0")).unwrap();
        assert!(verify_staged(&expected, root.path()).is_err());
        assert!(verify_staged("", root.path()).is_ok());
    }
    #[test]
    fn mounts_in_both_namespaces() {
        let paths = BTreeMap::from([(
            PathBuf::from("/dev/ttyUSB0"),
            fs::metadata("/dev/null").unwrap(),
        )]);
        let mut cmd = Command::new("bwrap");
        bind(&mut cmd, &paths, true);
        bind(&mut cmd, &paths, false);
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            [
                "--dev-bind",
                "/dev/ttyUSB0",
                "/run/bundle-devices/0",
                "--dev-bind",
                "/run/bundle-devices/0",
                "/dev/ttyUSB0"
            ]
        );
    }
}

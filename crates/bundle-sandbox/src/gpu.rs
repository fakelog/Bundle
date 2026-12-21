//! Discover DRM render nodes by device number, independently of the PCI vendor.
use super::devices::Nodes;
use std::{os::unix::fs::MetadataExt, path::Path, process::Command};

pub(super) fn render_node(path: &Path, id: u64) -> bool {
    let minor = libc::minor(id);
    libc::major(id) == 226 && minor >= 128 && path == Path::new(&format!("/dev/dri/renderD{minor}"))
}

pub(super) fn graphics(nodes: &Nodes) -> bool {
    nodes.iter().any(|(path, meta)| {
        render_node(path, meta.rdev())
            || path
                .to_str()
                .and_then(|s| s.strip_prefix("/dev/nvidia"))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
    })
}

// libdrm looks up the bus by dev_t. Expose only identification files for
// the selected nodes. The inner sandbox sees the same reconstructed layout.
pub(super) fn bind_metadata(command: &mut Command, nodes: &Nodes) {
    for (path, meta) in nodes {
        if !render_node(path, meta.rdev()) {
            continue;
        }
        let minor = libc::minor(meta.rdev());
        let base = format!("/sys/dev/char/226:{minor}/device");
        let Ok(link) = std::fs::read_link(format!("{base}/subsystem")) else {
            continue;
        };
        let Some(bus) = link.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !bus
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            continue;
        }
        for attr in [
            "uevent",
            "vendor",
            "device",
            "subsystem_vendor",
            "subsystem_device",
            "revision",
            "class",
            "numa_node",
        ] {
            let file = format!("{base}/{attr}");
            command.args(["--ro-bind-try", &file, &file]);
        }
        let target = format!("/sys/bus/{bus}");
        command.args([
            "--dir",
            &target,
            "--symlink",
            &target,
            &format!("{base}/subsystem"),
            "--dir",
            &format!("{base}/drm/renderD{minor}"),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_nodes_must_match_drm_device_number() {
        for index in [128, 129, 134] {
            assert!(render_node(
                Path::new(&format!("/dev/dri/renderD{index}")),
                libc::makedev(226, index)
            ));
        }
        let path = Path::new("/dev/dri/renderD129");
        assert!(!render_node(path, libc::makedev(226, 128)));
        assert!(!render_node(path, libc::makedev(1, 129)));
        assert!(!render_node(
            Path::new("/dev/dri/card0"),
            libc::makedev(226, 0)
        ));
    }
}

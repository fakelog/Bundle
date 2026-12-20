//! Single virtio GPU on PCI. Keep primary nodes and unrelated sysfs out.
use bundle_core::Result;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    process::Command,
};

const NODE: &str = "/dev/dri/renderD128";
const PCI: &str = "/sys/dev/char/226:128/device";

pub(super) fn prepare(command: &mut Command) -> Result<()> {
    let meta = fs::symlink_metadata(NODE).map_err(|e| format!("device=dri: {NODE}: {e}"))?;
    if !meta.file_type().is_char_device() || meta.rdev() != libc::makedev(226, 128) {
        return Err("device=dri: expected DRM renderD128".into());
    }
    let info = fs::read_to_string(format!("{PCI}/uevent"))?;
    if !info.lines().any(|l| l == "PCI_ID=1AF4:1050") {
        return Err("device=dri: expected virtio-gpu PCI on renderD128".into());
    }
    bind(command);
    Ok(())
}

pub(super) fn bind(command: &mut Command) {
    command.args(["--dev-bind", NODE, NODE]);
    // libdrm looks up PCI identity by dev_t. Recreate only its lookup path.
    for name in [
        "uevent",
        "vendor",
        "device",
        "subsystem_vendor",
        "subsystem_device",
        "revision",
    ] {
        let path = format!("{PCI}/{name}");
        command.args(["--ro-bind", &path, &path]);
    }
    command.args([
        "--dir",
        "/sys/bus/pci",
        "--symlink",
        "/sys/bus/pci",
        &format!("{PCI}/subsystem"),
        "--dir",
        &format!("{PCI}/drm/renderD128"),
    ]);
}

// Linux x86_64 drm.h and virtgpu_drm.h. No modesetting or master requests.
pub(super) const REQUESTS: &[u32] = &[
    0xc0106441, // VIRTGPU_MAP
    0xc0406442, // VIRTGPU_EXECBUFFER
    0xc0106443, // VIRTGPU_GETPARAM
    0xc0386444, // VIRTGPU_RESOURCE_CREATE
    0xc0106445, // VIRTGPU_RESOURCE_INFO
    0xc02c6446, // VIRTGPU_TRANSFER_FROM_HOST
    0xc02c6447, // VIRTGPU_TRANSFER_TO_HOST
    0xc0086448, // VIRTGPU_WAIT
    0xc0186449, // VIRTGPU_GET_CAPS
    0xc030644a, // VIRTGPU_RESOURCE_CREATE_BLOB
    0xc010644b, // VIRTGPU_CONTEXT_INIT
    0xc0406400, // VERSION
    0xc010640c, // GET_CAP
    0x40086409, // GEM_CLOSE
    0xc00c642d, // PRIME_HANDLE_TO_FD
    0xc00c642e, // PRIME_FD_TO_HANDLE
    0xc00864bf, // SYNCOBJ_CREATE
    0xc00864c0, // SYNCOBJ_DESTROY
    0xc01864c1, // SYNCOBJ_HANDLE_TO_FD
    0xc01864c2, // SYNCOBJ_FD_TO_HANDLE
    0xc02864c3, // SYNCOBJ_WAIT
    0xc01064c4, // SYNCOBJ_RESET
    0xc01064c5, // SYNCOBJ_SIGNAL
    0xc03064ca, // SYNCOBJ_TIMELINE_WAIT
    0xc01864cb, // SYNCOBJ_QUERY
    0xc02064cc, // SYNCOBJ_TRANSFER
    0xc01864cd, // SYNCOBJ_TIMELINE_SIGNAL
    0xc01864cf, // SYNCOBJ_EVENTFD
];

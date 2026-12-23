use bundle_core::{Manifest, Permission, Result};
use bundle_permissions::{Directory, Policy};
use std::{
    fs::File,
    os::fd::AsRawFd,
    os::unix::process::{CommandExt, ExitStatusExt},
    path::Path,
};

fn available<T>(result: Result<T>, optional: bool) -> Result<Option<T>> {
    match result {
        Err(error) if optional => {
            eprintln!("optional resource unavailable: {error}");
            Ok(None)
        }
        other => other.map(Some),
    }
}

fn wayland_socket_path(dir: &Path, display: Option<&Path>) -> Result<std::path::PathBuf> {
    const INVALID: &str = "expected a Wayland socket name in XDG_RUNTIME_DIR";
    let display = display.unwrap_or(Path::new("wayland-0"));
    let name = display
        .file_name()
        .filter(|name| name.to_str().is_some_and(|s| s.starts_with("wayland-")))
        .ok_or(INVALID)?;
    let socket = dir.join(name);
    // Compare the original spelling; Path equality normalizes some components.
    if !dir.is_absolute()
        || (display.as_os_str() != name && display.as_os_str() != socket.as_os_str())
    {
        return Err(INVALID.into());
    }
    Ok(socket)
}

fn wayland_socket() -> Result<std::path::PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let dir = std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR missing")?;
    let display = std::env::var_os("WAYLAND_DISPLAY");
    let socket = wayland_socket_path(Path::new(&dir), display.as_deref().map(Path::new))?;
    let metadata = socket.symlink_metadata()?;
    // SAFETY: geteuid has no arguments or preconditions.
    if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err("Wayland socket must belong to the current user".into());
    }
    Ok(socket)
}

pub fn launch(
    driver: (&Path, super::FuseKind),
    image: File,
    original: (&File, &File),
    bounds: (u64, u64),
    manifest: &Manifest,
    policy: &Policy,
    args: &[std::ffi::OsString],
) -> Result<i32> {
    // SAFETY: identity queries have no preconditions. Map these IDs in a
    // fresh user namespace so D-Bus EXTERNAL uses the actual peer identity.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Err("refusing root execution".into());
    }
    let runtime = format!("/run/user/{uid}");
    let optional = |p| manifest.permission.is_some() && !manifest.required(p);
    let choices = policy.lock_required_for_launch()?;
    let network = policy.allows(Permission::Network)?;
    let (path, kind) = driver;
    let mut command = super::mount_command(path);
    command.args(["--cap-add", "CAP_SETFCAP"]);
    let notifications = policy.allows(Permission::Notifications)?;
    let settings = policy.allows(Permission::DesktopSettings)?;
    let proxy = if notifications || settings {
        available(
            super::bus::Proxy::start(notifications, settings),
            !notifications || optional(Permission::Notifications),
        )?
    } else {
        None
    };
    if let Some(bus) = &proxy {
        command.arg("--ro-bind").arg(&bus.socket).arg("/bus");
    }
    let documents = available(policy.documents(), optional(Permission::Documents))?.flatten();
    if let Some(dir) = &documents {
        command.arg("--ro-bind").arg(dir).arg("/documents");
    }
    let folders = available(policy.folder_view(), optional(Permission::DocumentFolders))?.flatten();
    if let Some(view) = &folders {
        command
            .arg("--ro-bind")
            .arg(view)
            .arg("/bundle-folder-view");
    }
    let writable = available(
        policy.writable_document_view(),
        optional(Permission::DocumentsWrite),
    )?
    .flatten();
    if let Some(view) = &writable {
        // bwrap verifies the mounted inode against the supplied descriptor.
        // Pass only the exact recipient view. No path lookup fallback.
        let fd = view.as_raw_fd();
        command.args(["--bind-fd", &fd.to_string(), "/bundle-writable-view"]);
        // SAFETY: only async-signal-safe fcntl in the child. The File remains
        // live through spawn; bwrap consumes and closes this setup descriptor.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let nodes = super::devices::collect(manifest, policy)?;
    super::devices::bind(&mut command, &nodes, true);
    let audio = if policy.allows(Permission::Audio)? {
        available(
            super::audio::socket(),
            !manifest.required(Permission::Audio),
        )?
    } else {
        None
    };
    if let Some(socket) = &audio {
        command.arg("--ro-bind").arg(socket).arg("/pulse-native");
    }
    let gpu = super::gpu::graphics(&nodes);
    super::gpu::bind_metadata(&mut command, &nodes);
    let display = if policy.allows(Permission::Wayland)? {
        available(wayland_socket(), optional(Permission::Wayland))?
    } else {
        None
    };
    if let Some(socket) = &display {
        command.args(["--ro-bind", "/etc/fonts", "/etc/fonts"]);
        command.arg("--ro-bind").arg(socket).arg("/display");
    }
    if network {
        command.arg("--share-net");
        for path in ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs"] {
            command.args(["--ro-bind-try", path, path]);
        }
    }
    for (name, path) in [
        (Directory::Config, "/config"),
        (Directory::Data, "/data"),
        (Directory::Cache, "/cache"),
    ] {
        command.arg("--bind").arg(policy.directory(name)?).arg(path);
    }
    super::helper(&mut command, "run")?;
    command
        .arg(network.to_string())
        .arg(super::devices::identities(&nodes))
        .arg(kind.key())
        .arg(bounds.0.to_string())
        .arg(bounds.1.to_string())
        .arg(&manifest.entrypoint)
        .args(["--unshare-user", "--disable-userns", "--uid"])
        .arg(uid.to_string())
        .arg("--gid")
        .arg(gid.to_string())
        .args([
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
        ]);
    for path in ["/usr/lib", "/usr/bin", "/usr/share", "/app"] {
        command.args(["--ro-bind", path, path]);
    }
    for (source, target) in [
        ("usr/lib", "/lib64"),
        ("usr/lib", "/lib"),
        ("usr/bin", "/bin"),
    ] {
        command.args(["--symlink", source, target]);
    }
    command.args([
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/home/app",
        "--perms",
        "0700",
        "--dir",
        &runtime,
    ]);
    super::gpu::bind_metadata(&mut command, &nodes);
    super::devices::bind(&mut command, &nodes, false);
    if documents.is_some() {
        command.args([
            "--ro-bind",
            "/documents",
            &format!("{runtime}/doc"),
            "--setenv",
            "BUNDLE_DOCUMENTS",
            &format!("{runtime}/doc"),
        ]);
    }
    if folders.is_some() {
        let target = format!("{runtime}/bundle-folders");
        command.args([
            "--ro-bind",
            "/bundle-folder-view",
            &target,
            "--setenv",
            "BUNDLE_DOCUMENT_FOLDERS",
            &target,
        ]);
    }
    if writable.is_some() {
        let target = format!("{runtime}/bundle-writable-documents");
        command.args([
            "--bind",
            "/bundle-writable-view",
            &target,
            "--setenv",
            "BUNDLE_WRITABLE_DOCUMENTS",
            &target,
        ]);
    }
    if audio.is_some() {
        let socket = format!("{runtime}/pulse/native");
        command.args([
            "--ro-bind",
            "/pulse-native",
            &socket,
            "--setenv",
            "PULSE_SERVER",
            &format!("unix:{socket}"),
        ]);
    }
    for name in ["data", "config", "cache"] {
        command.args(["--bind", &format!("/{name}"), &format!("/home/app/{name}")]);
    }
    for (key, value) in [
        ("HOME", "/home/app"),
        ("PATH", "/app/bin:/usr/bin"),
        ("LANG", "C.UTF-8"),
        ("XDG_DATA_HOME", "/home/app/data"),
        ("XDG_CONFIG_HOME", "/home/app/config"),
        ("XDG_CACHE_HOME", "/home/app/cache"),
        ("XDG_RUNTIME_DIR", &runtime),
        ("BUNDLE_ROOT", "/app"),
        ("APPDIR", "/app"),
    ] {
        command.args(["--setenv", key, value]);
    }
    command.args(["--chdir", "/app"]);
    if proxy.is_some() {
        command.args([
            "--ro-bind",
            "/bus",
            &format!("{runtime}/bus"),
            "--setenv",
            "DBUS_SESSION_BUS_ADDRESS",
            &format!("unix:path={runtime}/bus"),
        ]);
    }
    if network {
        for path in ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs"] {
            command.args(["--ro-bind-try", path, path]);
        }
    }
    if display.is_some() {
        command.args(["--ro-bind", "/etc/fonts", "/etc/fonts"]);
        command.args([
            "--ro-bind",
            "/display",
            &format!("{runtime}/wayland-0"),
            "--setenv",
            "WAYLAND_DISPLAY",
            "wayland-0",
            "--setenv",
            "QT_QPA_PLATFORM",
            "wayland",
            "--setenv",
            "GDK_BACKEND",
            "wayland",
        ]);
        if !gpu {
            command.args([
                "--setenv",
                "QT_QUICK_BACKEND",
                "software",
                "--setenv",
                "LIBGL_ALWAYS_SOFTWARE",
                "1",
            ]);
        }
    }
    for (key, value) in &manifest.environment {
        command.args(["--setenv", key, value]);
    }
    command
        .arg("--")
        .arg(format!("/app/{}", manifest.entrypoint))
        .args(&manifest.argv)
        .args(args)
        .stdin(image);
    let signals = super::supervisor::Signals::install()?;
    let mut child = command.spawn()?;
    drop(choices);
    // Keep supervising even if optional registration fails. Only a real
    // spawned child can have an instance record, never a consent dialog.
    let lease = match bundle_permissions::instances::SupervisorLease::register(original.0, original.1) {
        Ok(lease) => Some(lease),
        Err(error) => {
            eprintln!("instance control unavailable: {error}");
            None
        }
    };
    let status = signals.wait(&mut child, lease)?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_socket_path_accepts_default_and_both_session_spellings() {
        let dir = Path::new("/run/user/1000");
        assert_eq!(
            wayland_socket_path(dir, None).unwrap(),
            dir.join("wayland-0")
        );
        for display in ["wayland-1", "/run/user/1000/wayland-1"] {
            assert_eq!(
                wayland_socket_path(dir, Some(Path::new(display))).unwrap(),
                dir.join("wayland-1")
            );
        }
    }

    #[test]
    fn wayland_socket_path_requires_an_exact_direct_child() {
        let dir = Path::new("/run/user/1000");
        for display in [
            "",
            "/tmp/wayland-1",
            "/run/user/1000/other",
            "/run/user/1000/sub/wayland-1",
            "/run/user/1000/./wayland-1",
            "sub/wayland-1",
            "wayland-1/",
        ] {
            assert!(
                wayland_socket_path(dir, Some(Path::new(display))).is_err(),
                "{display}"
            );
        }
        assert!(wayland_socket_path(Path::new("relative"), None).is_err());
    }
}

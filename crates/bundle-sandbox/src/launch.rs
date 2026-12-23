use bundle_core::{Manifest, Permission, Result};
use bundle_permissions::{Directory, Policy};
use std::{fs::File, os::unix::process::ExitStatusExt, path::Path};

fn available<T>(result: Result<T>, optional: bool) -> Result<Option<T>> {
    match result {
        Err(error) if optional => {
            eprintln!("optional resource unavailable: {error}");
            Ok(None)
        }
        other => other.map(Some),
    }
}

fn wayland_socket() -> Result<std::path::PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let dir = std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR missing")?;
    let name = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
    if !Path::new(&dir).is_absolute() || !name.starts_with("wayland-") || name.contains('/') {
        return Err("expected a Wayland socket name in XDG_RUNTIME_DIR".into());
    }
    let socket = Path::new(&dir).join(name);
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
    let proxy = if policy.allows(Permission::Notifications)? {
        available(
            super::bus::Proxy::start(),
            optional(Permission::Notifications),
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
    let status = signals.wait(&mut child)?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

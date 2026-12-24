use bundle_core::{Manifest, Permission, Result};
use bundle_permissions::{Directory, LaunchAccess};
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

#[derive(Debug, Clone, Copy)]
pub(super) enum WaylandError {
    RuntimeMissing,
    NameInvalid,
    Missing,
    Metadata,
    NotSocket,
    OwnerMismatch,
}

impl WaylandError {
    pub(super) fn diagnostic(self) -> (&'static str, &'static str) {
        match self {
            Self::RuntimeMissing => ("xdg_runtime_missing", "XDG_RUNTIME_DIR missing"),
            Self::NameInvalid => (
                "wayland_name_invalid",
                "expected a Wayland socket name in XDG_RUNTIME_DIR",
            ),
            Self::Missing => ("wayland_socket_missing", "Wayland socket not found"),
            Self::Metadata => (
                "wayland_metadata_unavailable",
                "cannot inspect Wayland socket metadata",
            ),
            Self::NotSocket => ("wayland_not_socket", "Wayland candidate is not a socket"),
            Self::OwnerMismatch => (
                "wayland_owner_mismatch",
                "Wayland socket must belong to the current user",
            ),
        }
    }
}
impl std::fmt::Display for WaylandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for WaylandError {}

fn wayland_socket_path(
    dir: &Path,
    display: Option<&Path>,
) -> std::result::Result<std::path::PathBuf, WaylandError> {
    let display = display.unwrap_or(Path::new("wayland-0"));
    let name = display
        .file_name()
        .filter(|name| name.to_str().is_some_and(|s| s.starts_with("wayland-")))
        .ok_or(WaylandError::NameInvalid)?;
    let socket = dir.join(name);
    // Compare the original spelling; Path equality normalizes some components.
    if !dir.is_absolute()
        || (display.as_os_str() != name && display.as_os_str() != socket.as_os_str())
    {
        return Err(WaylandError::NameInvalid);
    }
    Ok(socket)
}

pub(super) fn wayland_socket() -> std::result::Result<std::path::PathBuf, WaylandError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let dir = std::env::var_os("XDG_RUNTIME_DIR").ok_or(WaylandError::RuntimeMissing)?;
    let display = std::env::var_os("WAYLAND_DISPLAY");
    let socket = wayland_socket_path(Path::new(&dir), display.as_deref().map(Path::new))?;
    let metadata = socket
        .symlink_metadata()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => WaylandError::Missing,
            _ => WaylandError::Metadata,
        })?;
    if !metadata.file_type().is_socket() {
        return Err(WaylandError::NotSocket);
    }
    // SAFETY: geteuid has no arguments or preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(WaylandError::OwnerMismatch);
    }
    Ok(socket)
}

/// Is an unavailable *granted* resource omitted rather than fatal? Legacy
/// declarations do not request mandatory consent, but only audio is best effort.
pub fn resource_optional(manifest: &Manifest, permission: Permission) -> bool {
    (permission == Permission::Audio || manifest.permission.is_some())
        && !manifest.required(permission)
}

pub fn launch(
    bwrap: &super::CheckedBwrap,
    driver: (&Path, super::FuseKind),
    image: File,
    original: (&File, &File),
    bounds: (u64, u64),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
) -> Result<i32> {
    launch_checked(
        bwrap,
        driver,
        image,
        original,
        bounds,
        access,
        args,
        None,
        || Ok(()),
        || Ok(()),
    )
}

/// Preserve the staged launch and its consent locks. Full observations run
/// before the short publisher guard; the final hook checks only the pinned
/// metadata witnesses immediately before the actual spawn.
pub fn launch_checked(
    bwrap: &super::CheckedBwrap,
    driver: (&Path, super::FuseKind),
    image: File,
    original: (&File, &File),
    bounds: (u64, u64),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
    required_signer: Option<&[u8; 32]>,
    before_publisher: impl FnOnce() -> Result<()>,
    before_spawn: impl FnOnce() -> Result<()>,
) -> Result<i32> {
    // SAFETY: identity queries have no preconditions. Map these IDs in a
    // fresh user namespace so D-Bus EXTERNAL uses the actual peer identity.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Err("refusing root execution".into());
    }
    let runtime = format!("/run/user/{uid}");
    let manifest = access.manifest();
    let explicit = access.explicit_optional_scope();
    let optional = |p| resource_optional(manifest, p) && explicit != Some(p);
    let network = access.allows(Permission::Network)?;
    // A host network grant would also expose the host's abstract AF_UNIX
    // sockets, defeating the exact filesystem X11 socket boundary. Preserve
    // both saved choices; never silently turn off network or use Wayland.
    let x11 = if access.allows(Permission::X11)? {
        let candidate = if network {
            Err("x11: incompatible with effective host network access".into())
        } else if !access.x11_has_signed_publisher() {
            Err("x11: a signed, locally trusted publisher is required".into())
        } else {
            super::x11::Snapshot::prepare(uid).map_err(Into::into)
        };
        available(candidate, optional(Permission::X11))?
    } else {
        None
    };
    // CUPS exposes a broad local scheduler and a minimal account projection.
    // Duplicate every setup descriptor before adding ANY CUPS arguments;
    // ordinary optional failure omits the complete resource, including NSS.
    let cups = if access.allows(Permission::Cups)? {
        let prepare = || -> Result<_> {
            if !access.cups_has_signed_publisher() {
                return Err("cups: a signed, locally trusted publisher is required".into());
            }
            let view = super::cups::Snapshot::prepare(uid, gid)?;
            let duplicate = |file: &File| {
                super::bwrap::dup_setup(file).map_err(|_| "cups: setup descriptors unavailable")
            };
            let socket = duplicate(view.socket())?;
            let passwd = duplicate(view.passwd())?;
            let nss = duplicate(view.nsswitch())?;
            Ok((view, socket, passwd, nss))
        };
        available(prepare(), optional(Permission::Cups))?
    } else {
        None
    };
    // PC/SC is a raw local smart-card daemon interface. Prepare its exact
    // socket and the setup-only duplicate before adding any of its arguments.
    let pcsc = if access.allows(Permission::Pcsc)? {
        let prepare = || -> Result<_> {
            if !access.pcsc_has_signed_publisher() {
                return Err("pcsc: a signed, locally trusted publisher is required".into());
            }
            let view = super::pcsc::Snapshot::prepare(uid, gid)?;
            let socket = super::bwrap::dup_setup(view.socket())
                .map_err(|_| "pcsc: setup descriptor unavailable")?;
            Ok((view, socket))
        };
        available(prepare(), optional(Permission::Pcsc))?
    } else {
        None
    };
    let (path, kind) = driver;
    let mut command = super::mount_command(bwrap, path)?;
    // This setup-only duplicate is consumed by Bubblewrap after it verifies
    // the device/inode of the read-only mount. Keep the exec pin CLOEXEC.
    let mount_fd = bwrap.mount_source()?;
    command
        .arg("--ro-bind-fd")
        .arg(mount_fd.as_raw_fd().to_string())
        .arg(super::mount::STAGED_BWRAP);
    super::mount::inherit(&mut command, mount_fd);
    command.args(["--cap-add", "CAP_SETFCAP"]);
    if let Some(view) = &x11 {
        // Only the authenticated socket pin and a sealed one-record copy
        // cross the outer setup boundary. Never pass the host authority path
        // or original credential file descriptor to either Bubblewrap stage.
        let socket = super::bwrap::dup_setup(view.socket())?;
        command.args([
            "--ro-bind-fd",
            &socket.as_raw_fd().to_string(),
            "/bundle-x11-socket",
        ]);
        super::mount::inherit(&mut command, socket);
        let auth = super::bwrap::dup_setup(view.authority())?;
        command.args([
            "--perms",
            "0400",
            "--ro-bind-data",
            &auth.as_raw_fd().to_string(),
            "/bundle-x11-authority",
        ]);
        super::mount::inherit(&mut command, auth);
    }
    let cups = if let Some((view, socket, passwd, nss)) = cups {
        // Only the fixed local socket and distinct, sealed synthetic text
        // files cross into the outer stage; never bind the host account file,
        // parent directories, CUPS configuration, spool or client credentials.
        command.args([
            "--ro-bind-fd",
            &socket.as_raw_fd().to_string(),
            "/bundle-cups-socket",
        ]);
        super::mount::inherit(&mut command, socket);
        for (file, target) in [
            (passwd, "/bundle-cups-passwd"),
            (nss, "/bundle-cups-nsswitch"),
        ] {
            command.args([
                "--perms",
                "0400",
                "--ro-bind-data",
                &file.as_raw_fd().to_string(),
                target,
            ]);
            super::mount::inherit(&mut command, file);
        }
        Some(view)
    } else {
        None
    };
    let pcsc = if let Some((view, socket)) = pcsc {
        command.args([
            "--ro-bind-fd",
            &socket.as_raw_fd().to_string(),
            "/bundle-pcsc-socket",
        ]);
        super::mount::inherit(&mut command, socket);
        Some(view)
    } else {
        None
    };
    let notifications = access.allows(Permission::Notifications)?;
    let settings = access.allows(Permission::DesktopSettings)?;
    let proxy = if notifications || settings {
        available(
            super::bus::Proxy::start(notifications, settings),
            (!notifications || optional(Permission::Notifications))
                && (!settings || optional(Permission::DesktopSettings)),
        )?
    } else {
        None
    };
    if let Some(bus) = &proxy {
        command.arg("--ro-bind").arg(&bus.socket).arg("/bus");
    }
    let selected = access.selected_document_view();
    let documents = if let Some(view) = selected {
        // Bind the single verified FUSE view for the entire selection. Explicit
        // open must not fall through to optional best-effort document staging.
        if !args.is_empty() {
            return Err("selected-file launch does not take extra application arguments".into());
        }
        let pin = view.try_clone()?;
        command.args(["--ro-bind-fd", &pin.as_raw_fd().to_string(), "/documents"]);
        super::mount::inherit(&mut command, pin);
        true
    } else if let Some(dir) =
        available(access.documents(), optional(Permission::Documents))?.flatten()
    {
        command.arg("--ro-bind").arg(dir).arg("/documents");
        true
    } else {
        false
    };
    let selected_folder = access.selected_folder();
    let folders = if let Some((view, _)) = selected_folder {
        if selected.is_some() || !args.is_empty() {
            return Err("selected-folder launch accepts only the confirmed folder".into());
        }
        // Explicit selection is mandatory, never best-effort. Stage the
        // validated recipient directory, not the host source or its parent.
        let pin = view.try_clone()?;
        command.args([
            "--ro-bind-fd",
            &pin.as_raw_fd().to_string(),
            "/bundle-folder-view",
        ]);
        super::mount::inherit(&mut command, pin);
        true
    } else if let Some(view) =
        available(access.folder_view(), optional(Permission::DocumentFolders))?.flatten()
    {
        command
            .arg("--ro-bind")
            .arg(view)
            .arg("/bundle-folder-view");
        true
    } else {
        false
    };
    let writable = available(
        access.writable_document_view(),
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
    let (nodes, device_pins) = super::devices::collect(&access)?;
    super::devices::bind(&mut command, &nodes, true);
    let audio = if access.allows(Permission::Audio)? {
        available(super::audio::socket(), optional(Permission::Audio))?
    } else {
        None
    };
    if let Some(socket) = &audio {
        command.arg("--ro-bind").arg(socket).arg("/pulse-native");
    }
    let gpu = super::gpu::graphics(&nodes);
    super::gpu::bind_metadata(&mut command, &nodes);
    let display = if access.allows(Permission::Wayland)? {
        available(
            wayland_socket().map_err(Into::into),
            optional(Permission::Wayland),
        )?
    } else {
        None
    };
    if let Some(socket) = &display {
        command.args(["--ro-bind", "/etc/fonts", "/etc/fonts"]);
        command.arg("--ro-bind").arg(socket).arg("/display");
    }
    let fonts = if access.allows(Permission::UserFonts)? {
        match super::fonts::Snapshot::prepare(uid, display.is_some()) {
            Ok(None) if explicit == Some(Permission::UserFonts) => {
                return Err("user-fonts: no eligible user fonts available".into());
            }
            Ok(view) => view.map(|view| view.outer(&mut command)),
            Err(_) if explicit == Some(Permission::UserFonts) => {
                return Err("user-fonts: safe font snapshot unavailable".into());
            }
            Err(_) => {
                // Preparation is all-or-nothing. Never print host filenames.
                eprintln!("optional user-fonts snapshot unavailable");
                None
            }
        }
    } else {
        None
    };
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
        command.arg("--bind").arg(access.directory(name)?).arg(path);
    }
    super::helper(&mut command, "run")?;
    command
        .arg(bwrap.identity().encode())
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
    if let Some(view) = fonts {
        view.bind(&mut command);
    }
    if documents {
        command.args([
            "--ro-bind",
            "/documents",
            &format!("{runtime}/doc"),
            "--setenv",
            "BUNDLE_DOCUMENTS",
            &format!("{runtime}/doc"),
        ]);
    }
    if folders {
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
        ("XDG_DATA_HOME", "/home/app/data"),
        ("XDG_CONFIG_HOME", "/home/app/config"),
        ("XDG_CACHE_HOME", "/home/app/cache"),
        ("XDG_RUNTIME_DIR", &runtime),
        ("BUNDLE_ROOT", "/app"),
        ("APPDIR", "/app"),
    ] {
        command.args(["--setenv", key, value]);
    }
    if access.allows(Permission::RegionalSettings)? {
        let selected = super::regional::selected();
        if explicit == Some(Permission::RegionalSettings) {
            let (status, reason) = selected.observation();
            if status == "regional_default" {
                return Err(format!("regional-settings: {reason}").into());
            }
            // A locale or timezone alone is useful, but say which part is
            // unavailable without disclosing the user's actual preferences.
            eprintln!("regional-settings: {reason}");
        }
        for (key, value) in selected.environment() {
            command.args(["--setenv", key, value]);
        }
    } else {
        command.args(["--setenv", "LANG", super::regional::DEFAULT_LANG]);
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
    }
    if let Some(view) = &x11 {
        let socket = format!("/tmp/.X11-unix/X{}", view.number());
        let authority = format!("{runtime}/bundle-x11-authority");
        // The fresh outer network namespace contains no host abstract
        // sockets. The inner filesystem socket is a single read-only bind,
        // and the local Xau record addresses this private UTS hostname.
        command.args([
            "--dir",
            "/tmp/.X11-unix",
            "--ro-bind",
            "/bundle-x11-socket",
            &socket,
            "--ro-bind",
            "/bundle-x11-authority",
            &authority,
            "--hostname",
            super::x11::SANDBOX_HOSTNAME,
            "--setenv",
            "DISPLAY",
            view.display(),
            "--setenv",
            "XAUTHORITY",
            &authority,
            "--setenv",
            "QT_QPA_PLATFORM",
            "xcb",
            "--setenv",
            "GDK_BACKEND",
            "x11",
        ]);
    }
    if let Some(view) = &cups {
        // No host client configuration, HOME, group file, device or extra
        // network/IPC authority. The server itself still decides access and
        // can use its own configuration, backend services and credentials.
        command.args([
            "--dir",
            "/run/cups",
            "--ro-bind",
            "/bundle-cups-socket",
            super::cups::SOCKET_PATH,
            "--ro-bind",
            "/bundle-cups-passwd",
            "/etc/passwd",
            "--ro-bind",
            "/bundle-cups-nsswitch",
            "/etc/nsswitch.conf",
            "--setenv",
            "CUPS_SERVER",
            super::cups::SOCKET_PATH,
            "--setenv",
            "CUPS_USER",
            view.username(),
        ]);
    }
    if pcsc.is_some() {
        // No host pcscd directory, raw USB device, credentials, config or
        // host socket override. The daemon remains the authorization point.
        command.args([
            "--dir",
            "/run/pcscd",
            "--ro-bind",
            "/bundle-pcsc-socket",
            super::pcsc::SOCKET_PATH,
            "--setenv",
            "PCSCLITE_CSOCK_NAME",
            super::pcsc::SOCKET_PATH,
        ]);
    }
    if (display.is_some() || x11.is_some()) && !gpu {
        command.args([
            "--setenv",
            "QT_QUICK_BACKEND",
            "software",
            "--setenv",
            "LIBGL_ALWAYS_SOFTWARE",
            "1",
        ]);
    }
    for (key, value) in &manifest.environment {
        command.args(["--setenv", key, value]);
    }
    command
        .arg("--")
        .arg(format!("/app/{}", manifest.entrypoint))
        .args(&manifest.argv);
    if selected.is_some() {
        // One argv element per portal path, after fixed manifest arguments.
        // No shell parsing, host path, or separate launch for individual files.
        let mut paths = access.selected_document_paths().peekable();
        if paths.peek().is_none() {
            return Err("document selection has no confirmed paths".into());
        }
        command.args(paths);
    } else if let Some((_, virtual_path)) = selected_folder {
        command.arg(virtual_path);
    } else {
        command.args(args);
    }
    command.stdin(image);
    super::bwrap::seal_exec(&mut command)?;
    let signals = super::supervisor::Signals::install()?;
    let mut child = access.start_checked(required_signer, || {
        before_publisher()?;
        // Re-read the exact bounded authority and account outside the short
        // publisher guard. A staged resource that changed is now a launch
        // failure, not an opportunity to silently alter prepared arguments.
        if let Some(view) = &x11 {
            view.recheck()?;
        }
        if let Some(view) = &cups {
            view.recheck()?;
        }
        if let Some(view) = &pcsc {
            view.recheck()?;
        }
        Ok(())
    }, || {
        bwrap.recheck()?;
        before_spawn()?;
        if let Some(view) = &x11 {
            view.recheck_metadata()?;
        }
        if let Some(view) = &cups {
            view.recheck_metadata()?;
        }
        if let Some(view) = &pcsc {
            view.recheck_metadata()?;
        }
        Ok(command.spawn()?)
    })?;
    // Release parent copies of setup descriptors, including sealed fonts,
    // X11 proof/transport, CUPS proof/account records and the PC/SC socket proof.
    drop(command);
    drop(x11);
    drop(cups);
    drop(pcsc);
    // Keep supervising even if optional registration fails. Only a real
    // spawned child can have an instance record, never a consent dialog.
    let lease =
        match bundle_permissions::instances::SupervisorLease::register(original.0, original.1) {
            Ok(lease) => Some(lease),
            Err(error) => {
                eprintln!("instance control unavailable: {error}");
                None
            }
        };
    let status = signals.wait(&mut child, lease)?;
    // The outer helper checks the staged mount identities before starting
    // the application. Keep the host pins through supervision (there is no
    // separate staged-ready acknowledgement); they have never been inherited.
    drop(device_pins);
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

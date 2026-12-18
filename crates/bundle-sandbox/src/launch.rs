use bundle_core::{Permission, Result};
use bundle_permissions::{Directory, Policy};
use std::{fs::File, os::unix::process::ExitStatusExt, path::Path};

// The outer namespace owns the FUSE mount. The inner one cannot see the
// package descriptor, the FUSE device, the driver process or policy files.
const LAUNCH: &str = r#"
set -euo pipefail
timeout 12 setpriv --no-new-privs --seccomp-filter /driver-filter /driver -o ro,nosuid,nodev "$1" /proc/self/fd/0 /app >/dev/null 2>&1 || {
  echo 'bundle: could not start the isolated EROFS driver' >&2
  exit 125
}
exec </dev/null
grep -q ' /app fuse\.driver ro,' /proc/mounts || { echo 'bundle: missing read-only FUSE mount' >&2; exit 125; }
trap 'fusermount3 -u /app' EXIT
runtime="/run/user/$2"
uid=$2
gid=$3
shift 3
/usr/bin/bwrap --unshare-user --disable-userns --uid "$uid" --gid "$gid" --unshare-pid --unshare-ipc --unshare-uts --die-with-parent \
  --new-session --cap-drop ALL --clearenv --seccomp 3 \
  --ro-bind /usr/lib /usr/lib --ro-bind /usr/bin /usr/bin \
  --ro-bind /usr/share /usr/share --symlink usr/lib /lib64 --symlink usr/lib /lib \
  --symlink usr/bin /bin --ro-bind /app /app --proc /proc --dev /dev \
  --tmpfs /tmp --dir /home/app --perms 0700 --dir "$runtime" \
  --bind /data /home/app/data --bind /config /home/app/config --bind /cache /home/app/cache \
  --setenv HOME /home/app --setenv PATH /app/bin:/usr/bin --setenv LANG C.UTF-8 \
  --setenv XDG_DATA_HOME /home/app/data --setenv XDG_CONFIG_HOME /home/app/config \
  --setenv XDG_CACHE_HOME /home/app/cache --setenv XDG_RUNTIME_DIR "$runtime" \
  --setenv APPDIR /app --chdir /app "$@" 3</filter
"#;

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
    driver: &Path,
    image: File,
    offset: u64,
    entry: &str,
    policy: &Policy,
    args: &[String],
) -> Result<i32> {
    // SAFETY: identity queries have no preconditions. Map these IDs in a
    // fresh user namespace so D-Bus EXTERNAL uses the actual peer identity.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Err("refusing root execution".into());
    }
    let runtime = format!("/run/user/{uid}");
    let network = policy.allows(Permission::Network)?;
    let filter = super::filter::compile(super::filter::Profile::Application { network })?;
    let mut command = super::mount_command(driver)?;
    command.args(["--cap-add", "CAP_SETFCAP"]);
    super::pass_filter(&mut command, filter, "/filter");
    let proxy = policy
        .allows(Permission::Notifications)?
        .then(super::bus::Proxy::start)
        .transpose()?;
    if let Some(bus) = &proxy {
        command.arg("--ro-bind").arg(&bus.socket).arg("/bus");
    }
    let wayland = policy.allows(Permission::Wayland)?;
    if wayland {
        command.args(["--ro-bind", "/etc/fonts", "/etc/fonts"]);
        command
            .arg("--ro-bind")
            .arg(wayland_socket()?)
            .arg("/display");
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
    command
        .args(["/bin/bash", "-ec", LAUNCH, "bundle-mount"])
        .arg(format!("--offset={offset}"))
        .arg(uid.to_string())
        .arg(gid.to_string());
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
    if wayland {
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
            "QT_QUICK_BACKEND",
            "software",
            "--setenv",
            "GDK_BACKEND",
            "wayland",
            "--setenv",
            "LIBGL_ALWAYS_SOFTWARE",
            "1",
        ]);
    }
    command
        .arg("--")
        .arg(format!("/app/{entry}"))
        .args(args)
        .stdin(image);
    let signals = super::supervisor::Signals::install()?;
    let mut child = command.spawn()?;
    let status = signals.wait(&mut child)?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

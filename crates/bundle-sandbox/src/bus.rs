use bundle_core::Result;
use std::{
    io::Read,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::PathBuf,
    process::Child,
    time::Duration,
};

// Keep the control socket open only while the owner lives. The proxy also
// sees EOF on owner death, including SIGKILL.
pub struct Proxy {
    _control: UnixStream,
    child: Child,
    pub socket: PathBuf,
    _dir: tempfile::TempDir,
}

pub(super) fn session_address() -> Result<String> {
    match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        Ok(address) if address.starts_with("unix:") && !address.contains(';') => Ok(address),
        Err(std::env::VarError::NotPresent) => {
            // Never substitute for a malformed explicitly supplied address.
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            let dir = PathBuf::from(format!("/run/user/{uid}"));
            let meta = dir.symlink_metadata()?;
            if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
                return Err("expected a private local D-Bus runtime directory".into());
            }
            let socket = dir.join("bus");
            let meta = socket.symlink_metadata()?;
            if !meta.file_type().is_socket() || meta.uid() != uid {
                return Err("expected a local D-Bus socket owned by the current user".into());
            }
            Ok(format!("unix:path={}", socket.display()))
        }
        _ => Err("a single local D-Bus address is required".into()),
    }
}

impl Proxy {
    pub fn start(notifications: bool, settings: bool) -> Result<Self> {
        if !notifications && !settings {
            return Err("no session bus permission granted".into());
        }
        let address = session_address()?;
        let dir = tempfile::Builder::new().prefix("bundle-bus-").tempdir()?;
        let socket = dir.path().join("bus");
        let (control, peer) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(3)))?;
        let (binary, _) = super::proxy_binary::ProxyBinary::checked()?;
        let mut cmd = binary.command();
        cmd.arg("--fd=0").arg(address).arg(&socket).arg("--filter");
        if notifications {
            for method in [
                "GetCapabilities",
                "GetServerInformation",
                "Notify",
                "CloseNotification",
            ] {
                cmd.arg(format!("--call=org.freedesktop.Notifications=org.freedesktop.Notifications.{method}@/org/freedesktop/Notifications"));
            }
        }
        if settings {
            for method in ["Read", "ReadOne", "ReadAll"] {
                cmd.arg(format!("--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.{method}@/org/freedesktop/portal/desktop"));
            }
            cmd.arg("--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.SettingChanged@/org/freedesktop/portal/desktop");
        }
        let child = cmd.stdin(std::os::fd::OwnedFd::from(peer)).spawn()?;
        drop(cmd);
        let mut proxy = Self {
            child,
            _control: control,
            socket,
            _dir: dir,
        };
        let mut ready = [0u8];
        proxy
            ._control
            .read_exact(&mut ready)
            .map_err(|_| "D-Bus proxy did not become ready")?;
        if ready != [b'x'] || proxy.child.try_wait()?.is_some() {
            return Err("bus proxy exited during startup".into());
        }
        Ok(proxy)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

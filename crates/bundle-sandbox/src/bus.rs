use bundle_core::Result;
use std::{
    io::Read,
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, Command},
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

impl Proxy {
    pub fn start() -> Result<Self> {
        let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")?;
        if !address.starts_with("unix:") || address.contains(';') {
            return Err("a single local D-Bus address is required".into());
        }
        let dir = tempfile::Builder::new().prefix("bundle-bus-").tempdir()?;
        let socket = dir.path().join("bus");
        let (control, peer) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(3)))?;
        let binary = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|p| p.is_absolute())
            .map(|p| p.join("xdg-dbus-proxy"))
            .find(|p| p.is_file())
            .ok_or("xdg-dbus-proxy missing")?;
        let mut cmd = Command::new(binary);
        cmd.env_clear()
            .arg("--fd=0")
            .arg(address)
            .arg(&socket)
            .arg("--filter");
        for method in [
            "GetCapabilities",
            "GetServerInformation",
            "Notify",
            "CloseNotification",
        ] {
            cmd.arg(format!("--call=org.freedesktop.Notifications=org.freedesktop.Notifications.{method}@/org/freedesktop/Notifications"));
        }
        let child = cmd.stdin(std::os::fd::OwnedFd::from(peer)).spawn()?;
        drop(cmd);
        let mut proxy = Self {
            child,
            _control: control,
            socket,
            _dir: dir,
        };
        proxy
            ._control
            .read_exact(&mut [0])
            .map_err(|_| "D-Bus proxy did not become ready")?;
        if proxy.child.try_wait()?.is_some() {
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

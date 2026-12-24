//! Filtered session-bus proxy setup. The stock proxy connects upstream lazily
//! per client: readiness is only local startup metadata, not an authenticated
//! upstream connection or a service availability probe.
use bundle_core::Result;
use bundle_permissions::session_bus::{
    LeaseExclusion, ProxyOutputDir, ProxyOutputSocket, SessionBusProof,
};
use std::{
    cell::RefCell,
    fs::File,
    io::Read,
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::Child,
    time::Duration,
};

use super::proxy_binary::{ProxyBinary, setup_stream, stop_owned_child, waitable_children};

// Keep the control socket open only while the owner lives. The proxy also
// sees EOF on owner death, including SIGKILL. Hold the binary, upstream
// metadata proof and private output endpoint through supervision and the
// bounded stop attempt; if exit is unconfirmed, abandon name cleanup.
pub struct Proxy {
    control: UnixStream,
    child: RefCell<Child>,
    binary: ProxyBinary,
    upstream: SessionBusProof,
    output: ProxyOutputDir,
    socket: Option<ProxyOutputSocket>,
}

fn address(proof: &SessionBusProof) -> String {
    let mut address = proof.canonical_address().to_owned();
    if let Some(guid) = proof.expected_guid() {
        address.push_str(",guid=");
        address.push_str(guid);
    }
    address
}

impl Proxy {
    pub fn start(notifications: bool, settings: bool) -> Result<Self> {
        Self::start_with_exclusion(notifications, settings, None)
    }

    pub(super) fn start_with_exclusion(
        notifications: bool,
        settings: bool,
        exclusion: Option<LeaseExclusion>,
    ) -> Result<Self> {
        if !notifications && !settings {
            return Err("no session bus permission granted".into());
        }
        let upstream = SessionBusProof::open_with_exclusion(exclusion)?;
        let (binary, _) = ProxyBinary::checked_with_exclusion(exclusion)?;
        let output = upstream
            .allocate_proxy_output()
            .map_err(|_| "cannot allocate private session-bus proxy output")?;
        let prepare = || -> Result<_> {
            let (control, peer) = UnixStream::pair()?;
            let control = setup_stream(control)?;
            let peer = setup_stream(peer)?;
            control.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut cmd = binary.command()?;
            cmd.arg("--fd=0")
                .arg(address(&upstream))
                .arg(output.socket_path())
                .arg("--filter");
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
            cmd.stdin(OwnedFd::from(peer))
                .stdout(binary.null_stdio()?)
                .stderr(binary.null_stdio()?);
            binary.seal_command(&mut cmd)?;
            // Complete all configuration and full proofs before spawn. Do not
            // let the proxy or its command choose a fallback upstream path.
            upstream.recheck()?;
            binary.recheck()?;
            output
                .recheck_empty(&upstream)
                .map_err(|_| "private session-bus proxy output changed")?;
            Ok((control, cmd))
        };
        let (control, mut cmd) = match prepare() {
            Ok(prepared) => prepared,
            Err(error) => {
                // The child was definitely never started. Only the empty,
                // still authenticated private directory may be removed.
                output.cleanup_after_exit(&upstream, None);
                return Err(error);
            }
        };
        // A spawn error is treated conservatively: if startup is ambiguous,
        // retain the private output rather than remove an unverified name.
        if let Err(error) = waitable_children() {
            output.cleanup_after_exit(&upstream, None);
            return Err(error.into());
        }
        let child = cmd
            .spawn()
            .map_err(|_| "cannot start filtered session-bus proxy")?;
        drop(cmd);
        let mut proxy = Self {
            control,
            child: RefCell::new(child),
            binary,
            upstream,
            output,
            socket: None,
        };
        let mut ready = [0u8];
        proxy
            .control
            .read_exact(&mut ready)
            .map_err(|_| "D-Bus proxy did not become ready")?;
        if ready != *b"x" {
            return Err("bus proxy returned unexpected startup readiness".into());
        }
        proxy.alive()?;
        proxy.upstream.recheck()?;
        proxy.binary.recheck()?;
        proxy.socket = Some(
            proxy
                .output
                .pin_socket(&proxy.upstream)
                .map_err(|_| "cannot authenticate ready session-bus proxy socket")?,
        );
        proxy.recheck()?;
        Ok(proxy)
    }

    fn alive(&self) -> Result<()> {
        waitable_children()?;
        if self
            .child
            .try_borrow_mut()
            .map_err(|_| "cannot check local session-bus proxy status")?
            .try_wait()
            .map_err(|_| "cannot check local session-bus proxy status")?
            .is_some()
        {
            return Err("local session-bus proxy exited".into());
        }
        Ok(())
    }

    /// Exact O_PATH endpoint for a trusted setup bind; not a host pathname.
    pub fn socket(&self) -> Result<&File> {
        Ok(self
            .socket
            .as_ref()
            .ok_or("proxy endpoint not pinned")?
            .socket())
    }

    /// Full proofs only outside the publisher-policy guard; no connection
    /// probe (the stock proxy connects lazily).
    pub fn recheck(&self) -> Result<()> {
        self.alive()?;
        self.upstream.recheck()?;
        self.binary.recheck()?;
        self.recheck_metadata()
    }

    pub fn recheck_metadata(&self) -> Result<()> {
        self.alive()?;
        self.upstream.recheck_metadata()?;
        self.binary.recheck_metadata()?;
        let socket = self.socket.as_ref().ok_or("proxy endpoint not pinned")?;
        self.output
            .recheck_socket(&self.upstream, socket)
            .map_err(|_| "checked session-bus proxy endpoint changed")?;
        self.alive()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        // Close the control channel first; require a confirmed reaped child
        // before any name cleanup. A kernel-stuck proxy cannot make Drop
        // wait indefinitely. With an ambiguous result preserve the names.
        let _ = self.control.shutdown(Shutdown::Both);
        let exited = stop_owned_child(self.child.get_mut());
        if exited {
            self.output
                .cleanup_after_exit(&self.upstream, self.socket.as_ref());
        }
    }
}

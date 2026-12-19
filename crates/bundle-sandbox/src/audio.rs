//! One local raw PCM connection per granted direction. Only pw-cat speaks
//! PipeWire, outside the sandbox. No graph or device access for clients.
use bundle_core::{Permission, Result};
use bundle_permissions::Policy;
use std::{
    fs, io,
    net::Shutdown,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

const ROOT: &str = "/run/bundle-audio";
const HELPER: &str = "/usr/bin/pw-cat";

pub(super) struct Audio {
    _dir: tempfile::TempDir,
    runtime: PathBuf,
    ports: Vec<Port>,
}

struct Port {
    permission: Permission,
    listener: UnixListener,
    stream: Option<Stream>,
}

struct Stream {
    child: Child,
    peer: UnixStream,
}

impl Audio {
    pub(super) fn prepare(policy: &Policy, command: &mut Command) -> Result<Option<Self>> {
        let playback = policy.allows(Permission::Playback)?;
        let record = policy.allows(Permission::Record)?;
        if !playback && !record {
            return Ok(None);
        }
        let runtime =
            PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR missing")?);
        let meta = fs::symlink_metadata(runtime.join("pipewire-0"))
            .map_err(|e| format!("PipeWire socket unavailable: {e}"))?;
        // SAFETY: geteuid has no preconditions.
        if !runtime.is_absolute()
            || !meta.file_type().is_socket()
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err("expected a local PipeWire socket owned by the current user".into());
        }
        if !Path::new(HELPER).is_file() {
            return Err("pw-cat missing".into());
        }
        let dir = tempfile::Builder::new()
            .prefix("bundle-audio-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&runtime)?;
        let mut ports = Vec::new();
        for (permission, enabled) in [
            (Permission::Playback, playback),
            (Permission::Record, record),
        ] {
            if !enabled {
                continue;
            }
            let listener = UnixListener::bind(dir.path().join(permission.name()))?;
            listener.set_nonblocking(true)?;
            ports.push(Port {
                permission,
                listener,
                stream: None,
            });
        }
        command.arg("--ro-bind").arg(dir.path()).arg(ROOT);
        Ok(Some(Self {
            _dir: dir,
            runtime,
            ports,
        }))
    }

    pub(super) fn expose(&self, command: &mut Command) {
        command.args(["--ro-bind", ROOT, ROOT]);
        for port in &self.ports {
            let name = port.permission.name();
            command.args([
                "--setenv",
                &format!("BUNDLE_AUDIO_{}", name.to_uppercase()),
                &format!("{ROOT}/{name}"),
            ]);
        }
    }

    // Called by the launcher's wait loop. Do not open the microphone until
    // the application connects, or keep capturing after it disconnects.
    pub(super) fn service(&mut self) -> io::Result<()> {
        for port in &mut self.ports {
            if let Some(stream) = &mut port.stream {
                if stream.child.try_wait()?.is_none()
                    && (port.permission == Permission::Playback || !stream.disconnected()?)
                {
                    continue;
                }
                port.stream = None;
            }
            let (peer, _) = match port.listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            };
            port.stream = Some(Stream::start(peer, port.permission, &self.runtime)?);
        }
        Ok(())
    }
}

impl Stream {
    fn start(peer: UnixStream, permission: Permission, runtime: &Path) -> io::Result<Self> {
        let mut cmd = Command::new(HELPER);
        cmd.env_clear()
            .env("XDG_RUNTIME_DIR", runtime)
            .args([
                "--raw",
                "--rate",
                "48000",
                "--channels",
                "2",
                "--format",
                "s16",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let fd = OwnedFd::from(peer.try_clone()?);
        if permission == Permission::Playback {
            cmd.arg("--playback").stdin(fd);
        } else {
            peer.shutdown(Shutdown::Read)?;
            cmd.arg("--record").stdout(fd);
        }
        let parent = std::process::id();
        // SAFETY: only async-signal-safe operations in the forked child.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let child = cmd.arg("-").spawn()?;
        Ok(Self { child, peer })
    }

    fn disconnected(&self) -> io::Result<bool> {
        let mut fd = libc::pollfd {
            fd: self.peer.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one valid pollfd, nonblocking check.
        if unsafe { libc::poll(&mut fd, 1, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd.revents & (libc::POLLHUP | libc::POLLERR) != 0)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

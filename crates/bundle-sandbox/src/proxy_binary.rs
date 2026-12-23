//! Check and launch the same system-provided binary, never a PATH override.
use bundle_core::Result;
use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const PROXY_PATH: &str = "/usr/bin/xdg-dbus-proxy";
const REQUIRED: &str = "xdg-dbus-proxy 0.1.9 or newer required for filtered session bus";

pub(super) struct ProxyBinary(File);

impl ProxyBinary {
    pub(super) fn open() -> Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(PROXY_PATH)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & 0o6022 != 0
            || meta.mode() & 0o111 == 0
        {
            return Err(
                "expected a root-owned, non-writable-by-others, unprivileged executable".into(),
            );
        }
        // A desktop launcher can close stdin/out/err. Do not let Command's
        // stdio redirections replace the executable fd in the child.
        let file = if file.as_raw_fd() < 3 {
            // SAFETY: borrow a live descriptor; a successful call yields a
            // new, independent CLOEXEC descriptor that we own exactly once.
            let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            unsafe { File::from_raw_fd(fd) }
        } else {
            file
        };
        Ok(Self(file))
    }

    pub(super) fn command(&self) -> Command {
        // Linux resolves this magic link before closing CLOEXEC fds on exec.
        // No extra inherited fd or second lookup of the installed path.
        let mut cmd = Command::new(format!("/proc/self/fd/{}", self.0.as_raw_fd()));
        cmd.env_clear();
        cmd
    }

    fn version(&self) -> Result<String> {
        // A version line is short. Do not wait indefinitely for EOF, trust
        // unlimited output, inherit the terminal, or invoke a shell.
        let (rx, tx) = UnixStream::pair()?;
        rx.set_nonblocking(true)?;
        let mut child = self
            .command()
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(OwnedFd::from(tx))
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                other => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = other?;
                    return Err("proxy version probe timed out".into());
                }
            }
        };
        if !status.success() {
            return Err(format!("proxy version probe exited {status}").into());
        }
        let mut buf = Vec::new();
        rx.take(257).read_to_end(&mut buf)?;
        if buf.len() > 256 {
            return Err("oversized proxy version response".into());
        }
        let version = std::str::from_utf8(&buf)?
            .strip_prefix("xdg-dbus-proxy ")
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or("unrecognized proxy version")?;
        let mut components = version.split('.');
        let mut numbers = [0u32; 3];
        for n in &mut numbers {
            let c = components.next().ok_or("incomplete proxy version")?;
            if c.is_empty()
                || !c.bytes().all(|b| b.is_ascii_digit())
                || (c.len() > 1 && c.starts_with('0'))
            {
                return Err("noncanonical proxy version".into());
            }
            *n = c.parse()?;
        }
        if components.next().is_some() {
            return Err("unrecognized proxy version".into());
        }
        if numbers < [0, 1, 9] {
            return Err(format!("found {version}").into());
        }
        Ok(version.to_owned())
    }

    pub(super) fn checked() -> Result<(Self, String)> {
        let try_check = || -> Result<_> {
            let binary = Self::open()?;
            let version = binary.version()?;
            Ok((binary, version))
        };
        try_check().map_err(|e| format!("{REQUIRED} at {PROXY_PATH}: {e}").into())
    }
}

pub fn proxy_version() -> Result<String> {
    ProxyBinary::checked().map(|(_, version)| version)
}

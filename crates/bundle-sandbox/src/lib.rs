//! FUSE runs in a private namespace. Applications require a second sandbox.
mod audio;
mod bus;
mod cups;
mod pcsc;
mod bwrap;
pub use bwrap::{BwrapError, CheckedBwrap, passive_bwrap_metadata};
mod proxy_binary;
mod regional;
mod serial;
pub use proxy_binary::{PROXY_PATH, proxy_version};
mod devices;
pub use devices::{device_candidates, validate_device_paths};

/// Pinned host metadata for one explicit typed serial selection. This is
/// not a grant or a physical hardware identity, and never opens a device
/// node for data. The host management path can recheck it around its short
/// publisher-checked state transaction.
pub struct SerialSelection(serial::Selection);
impl SerialSelection {
    pub fn open(paths: &std::collections::BTreeSet<String>) -> Result<Self> {
        Ok(Self(serial::Selection::open(paths)?))
    }
    pub fn recheck(&self) -> Result<()> {
        Ok(self.0.recheck()?)
    }
    pub fn recheck_metadata(&self) -> Result<()> {
        Ok(self.0.recheck_metadata()?)
    }
}
pub mod explain;
mod filter;
mod fonts;
mod gpu;
mod launch;
mod limits;
mod mount;
mod supervisor;
mod x11;
use bundle_core::Result;
pub use launch::{SerialStdio, launch, launch_checked, launch_checked_with_serial_stdio};
pub use mount::enter_if_helper;
use std::{
    fs::File,
    os::fd::AsRawFd,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub enum FuseKind {
    Erofs,
    Squashfs,
    Dwarfs,
}

impl FuseKind {
    fn key(self) -> &'static str {
        match self {
            Self::Erofs => "erofs",
            Self::Squashfs => "squashfs",
            Self::Dwarfs => "dwarfs",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Erofs => "EROFS",
            Self::Squashfs => "SquashFS",
            Self::Dwarfs => "DwarFS",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "erofs" => Ok(Self::Erofs),
            "squashfs" => Ok(Self::Squashfs),
            "dwarfs" => Ok(Self::Dwarfs),
            _ => Err("unknown isolated FUSE driver".into()),
        }
    }
}
/// Host binary used by both sandbox stages and the readiness report.
pub const BWRAP: &str = "/usr/bin/bwrap";

fn mount_command(bwrap: &CheckedBwrap, driver: &Path) -> Result<Command> {
    let mut command = bwrap.command()?;
    command
        .env_clear()
        .args([
            "--unshare-all",
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--dev-bind",
            "/dev/fuse",
            "/dev/fuse",
            "--symlink",
            "/proc/mounts",
            "/etc/mtab",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/app",
            "--ro-bind",
        ])
        .arg(driver)
        .args(["/driver", "--cap-add", "CAP_SYS_ADMIN"]);
    Ok(command)
}

// Re-exec the already running CLI or trusted embedded loader by descriptor.
// No pathname lookup after a rename and no copying of the appended image.
fn helper(command: &mut Command, mode: &str) -> Result<()> {
    // Keep the helper fd clear of stdin redirection even if the calling
    // desktop session did not supply all of fds 0..2.
    let executable = bwrap::dup_setup(&File::open("/proc/self/exe")?)?;
    command
        .args(["--argv0", mount::HELPER])
        .arg(format!("/proc/self/fd/{}", executable.as_raw_fd()))
        .arg(mode);
    mount::inherit(command, executable);
    Ok(())
}

pub fn check_fuse(
    driver: &Path,
    kind: FuseKind,
    image: File,
    offset: u64,
    size: u64,
    entry: &str,
) -> Result<()> {
    let bwrap = CheckedBwrap::qualify()?;
    let mut command = mount_command(&bwrap, driver)?;
    helper(&mut command, "check")?;
    command
        .arg(kind.key())
        .arg(offset.to_string())
        .arg(size.to_string())
        .arg(entry)
        .stdin(image)
        .stdout(Stdio::null());
    bwrap::seal_exec(&mut command)?;
    bwrap.recheck()?;
    let mut child = command.spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(format!("isolated {} check failed ({status})", kind.name()).into());
            }
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(15) {
            let _ = child.kill();
            child.wait()?;
            return Err(format!("isolated {} check timed out", kind.name()).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

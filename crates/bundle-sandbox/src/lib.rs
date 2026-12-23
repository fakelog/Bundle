//! FUSE runs in a private namespace. Applications require a second sandbox.
mod audio;
mod bus;
mod proxy_binary;
mod regional;
pub use proxy_binary::{PROXY_PATH, proxy_version};
mod devices;
pub use devices::{device_candidates, validate_device_paths};
pub mod explain;
mod filter;
mod fonts;
mod gpu;
mod launch;
mod limits;
mod mount;
mod supervisor;
use bundle_core::Result;
pub use launch::launch;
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

fn mount_command(driver: &Path) -> Command {
    let mut command = Command::new(BWRAP);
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
    command
}

// Re-exec the already running CLI or trusted embedded loader by descriptor.
// No pathname lookup after a rename and no copying of the appended image.
fn helper(command: &mut Command, mode: &str) -> Result<()> {
    let executable = File::open("/proc/self/exe")?;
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
    let mut command = mount_command(driver);
    helper(&mut command, "check")?;
    let mut child = command
        .arg(kind.key())
        .arg(offset.to_string())
        .arg(size.to_string())
        .arg(entry)
        .stdin(image)
        .stdout(Stdio::null())
        .spawn()?;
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

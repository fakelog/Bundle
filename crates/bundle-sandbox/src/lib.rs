//! FUSE runs in a private namespace. Applications require a second sandbox.
mod abi_layout;
mod audio;
mod bus;
mod bwrap;
mod cups;
mod pcsc;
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
mod fuse_driver;
pub use fuse_driver::FuseDriverError;
mod gpu;
mod launch;
mod limits;
mod mount;
mod supervisor;
mod tree_mount;
mod tree_payload;
mod x11;
use bundle_core::Result;
pub use launch::{
    LaunchChecks, SerialStdio, launch, launch_checked, launch_checked_with_serial_stdio,
    launch_tree_checked_with_serial_stdio,
};
pub use mount::enter_if_helper;
use std::{
    fs::File,
    os::fd::AsRawFd,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
pub use tree_payload::TreePreflight;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// Passive, bounded observation of the fixed merged-/usr directory layout.
/// This is not a loader, application-ABI or namespace-readiness test.
pub fn host_abi_layout_status() -> (&'static str, String) {
    abi_layout::passive_status()
}

/// Passive qualification of the fixed system driver selected for this format.
/// Only a bounded executable header, metadata and capabilities are observed;
/// this does not execute the driver or certify its loader, ABI or mounting.
/// The returned path is diagnostic, never launch authority.
pub fn passive_driver_path(
    kind: FuseKind,
) -> std::result::Result<std::path::PathBuf, FuseDriverError> {
    fuse_driver::passive_driver_path(kind)
}

fn mount_command(
    bwrap: &CheckedBwrap,
    driver: &fuse_driver::CheckedFuseDriver<'_>,
    abi: &abi_layout::HostAbiLayout,
) -> Result<Command> {
    let mut command = bwrap.command()?;
    command.env_clear().args([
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
    ]);
    // Preserve the same outer /usr footprint, now pinned by descriptor.
    // Only reproduce recognized host aliases in the fresh outer root.
    abi.outer(&mut command)?;
    command.args([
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
    ]);
    // Exactly the qualified driver inode, never a path resolved again by
    // Bubblewrap. Only a setup duplicate is inherited and consumed.
    let driver_fd = driver.mount_source()?;
    command.args([
        "--ro-bind-fd",
        &driver_fd.as_raw_fd().to_string(),
        "/driver",
        "--cap-add",
        "CAP_SYS_ADMIN",
    ]);
    mount::inherit(&mut command, driver_fd);
    Ok(command)
}

// The explicit small-tree backend does not need a driver, FUSE, an
// additional capability, or a writable host extraction destination.
fn tree_mount_command(
    bwrap: &CheckedBwrap,
    abi: &abi_layout::HostAbiLayout,
    preflight: &TreePreflight<'_>,
    prepared: tree_payload::PreparedTree,
) -> Result<(Command, File)> {
    bwrap.require_tree()?;
    let mut command = bwrap.command()?;
    command.env_clear().args([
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
    ]);
    abi.outer(&mut command)?;
    command.args(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    let metadata = prepared.append(&mut command, preflight)?;
    Ok((command, metadata))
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

pub fn check_fuse(kind: FuseKind, image: File, offset: u64, size: u64, entry: &str) -> Result<()> {
    let bwrap = CheckedBwrap::qualify()?;
    let abi = abi_layout::HostAbiLayout::open()?;
    // This diagnostic route has no live per-digest profile lease.
    let driver = fuse_driver::CheckedFuseDriver::open(kind, None)?;
    let mut command = mount_command(&bwrap, &driver, &abi)?;
    helper(&mut command, "check")?;
    command
        .arg(abi.encode())
        .arg(driver.encode())
        .arg(driver.kind().key())
        .arg(offset.to_string())
        .arg(size.to_string())
        .arg(entry)
        .stdin(image)
        .stdout(Stdio::null());
    bwrap::seal_exec(&mut command)?;
    abi.recheck()?;
    bwrap.recheck()?;
    abi.recheck_metadata()?;
    driver.recheck()?;
    let mut child = command.spawn()?;
    // Keep the original layout and driver pins until the helper has finished
    // checking its independently reopened staged paths (only setup dups were passed).
    drop(command);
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

/// Explicit tree-v1 checker. Requires the original verified anonymous
/// runtime snapshot, not a path or an arbitrary mutable caller file.
/// Independently prove the fully staged read-only payload without
/// executing any application program or preparing a permission profile.
pub fn check_tree(image: File, offset: u64, size: u64, entry: &str) -> Result<()> {
    let preflight = TreePreflight::open(&image, (offset, size), entry)?;
    let bwrap = CheckedBwrap::qualify_tree()?;
    let abi = abi_layout::HostAbiLayout::open()?;
    let prepared = preflight.prepare()?;
    let (mut command, metadata) = tree_mount_command(&bwrap, &abi, &preflight, prepared)?;
    helper(&mut command, "check-tree-v1")?;
    command
        .arg(abi.encode())
        .arg(preflight.entry())
        .stdin(metadata)
        .stdout(Stdio::null());
    tree_payload::check_command_budget(&command)?;
    bwrap::seal_exec(&mut command)?;
    abi.recheck()?;
    bwrap.recheck()?;
    abi.recheck_metadata()?;
    preflight.current(&image)?;
    let mut child = command.spawn()?;
    drop(command);
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(format!("isolated tree-v1 check failed ({status})").into());
            }
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(30) {
            let _ = child.kill();
            child.wait()?;
            return Err("isolated tree-v1 check timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

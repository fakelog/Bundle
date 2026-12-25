//! Runs as the command inside the outer Bubblewrap namespace.
use crate::{
    FuseKind,
    abi_layout::StagedAbiLayout,
    bwrap::{BwrapIdentity, HelperBwrap},
    filter,
    fuse_driver::StagedFuseDriver,
    limits,
};
use bundle_core::Result;
use std::{
    env,
    ffi::{CString, OsStr, OsString},
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{self, Command, Stdio},
    time::{Duration, Instant},
};

pub(super) const STAGED_BWRAP: &str = "/bundle-bwrap";
pub(super) const HELPER: &str = "bundle-mount-init";

pub fn enter_if_helper() -> Result<()> {
    if env::args_os().next().as_deref() != Some(HELPER.as_ref()) {
        return Ok(());
    }
    // SAFETY: identity queries have no preconditions. Bubblewrap is PID 1.
    if process::id() != 2 || unsafe { libc::geteuid() } != 0 {
        return Err("invalid mount helper context".into());
    }
    // Bubblewrap may preserve the descriptor used to execute this helper.
    // The helper needs only stdin (image), stdout and stderr.
    // SAFETY: this freshly execed, single-threaded helper owns no other files.
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let args: Vec<_> = env::args_os().skip(1).collect();
    // Only these supervisor-generated fields are text. The application argv is opaque.
    let code = match args.as_slice() {
        [mode, abi, driver, kind, offset, size, entry] if mode == "check" => {
            // The host's pins are NOT inherited by the helper. Reopen the
            // fixed staged paths before starting the trusted FUSE driver.
            let abi = StagedAbiLayout::open(control_text(abi)?)?;
            let kind = FuseKind::parse(control_text(kind)?)?;
            let driver = StagedFuseDriver::open(kind, control_text(driver)?)?;
            let _mount = Mount::start(
                &driver,
                kind,
                control_text(offset)?.parse()?,
                control_text(size)?.parse()?,
                true,
            )?;
            abi.recheck()?;
            check_entry(control_text(entry)?, true)?;
            0
        }
        [
            mode,
            identity,
            abi,
            driver,
            network,
            devices,
            kind,
            offset,
            size,
            entry,
            rest @ ..,
        ] if mode == "run" => {
            // This control field comes from the host supervisor, before the
            // manifest entry or application arguments. Pin before mounting FUSE.
            let identity = BwrapIdentity::decode(control_text(identity)?)?;
            let bwrap = HelperBwrap::open(&identity)?;
            let abi = StagedAbiLayout::open(control_text(abi)?)?;
            let network = control_text(network)?.parse::<bool>()?;
            let device_plan = control_text(devices)?;
            let access = if device_plan.starts_with("serial-v1;") {
                check_serial_stage(device_plan, network)?;
                filter::DeviceAccess::Serial
            } else {
                if !absent("/run/bundle-serial")? {
                    return Err("unexpected typed serial stage without typed plan".into());
                }
                super::devices::verify_staged(
                    device_plan,
                    std::path::Path::new("/run/bundle-devices"),
                )?
            };
            // Device staging may have taken time after opening the ABI
            // layout. Validate the same staged layout before the driver.
            abi.recheck()?;
            let kind = FuseKind::parse(control_text(kind)?)?;
            let driver = StagedFuseDriver::open(kind, control_text(driver)?)?;
            let _mount = Mount::start(
                &driver,
                kind,
                control_text(offset)?.parse()?,
                control_text(size)?.parse()?,
                false,
            )?;
            abi.recheck()?;
            check_entry(control_text(entry)?, false)?;
            if access == filter::DeviceAccess::Serial {
                // Check again after startup of the trusted host FUSE driver,
                // immediately before passing these paths into the inner sandbox.
                // This is a checkpoint, not a boundary against a malicious driver.
                check_serial_stage(device_plan, network)?;
            }
            run_inner(&bwrap, &abi, rest, network, access)?
        }
        [mode, abi, entry] if mode == "check-tree-v1" => {
            let abi = StagedAbiLayout::open(control_text(abi)?)?;
            abi.recheck()?;
            let tree = super::tree_mount::MountedTree::open(&abi, control_text(entry)?)?;
            abi.recheck()?;
            tree.recheck(&abi)?;
            0
        }
        [mode, identity, abi, network, devices, entry, rest @ ..] if mode == "run-tree-v1" => {
            // The tree mode omits every FUSE driver control field. Verify
            // exactly the same ABI, hardware and inner-sandbox prerequisites.
            let identity = BwrapIdentity::decode(control_text(identity)?)?;
            let bwrap = HelperBwrap::open(&identity)?;
            let abi = StagedAbiLayout::open(control_text(abi)?)?;
            let network = control_text(network)?.parse::<bool>()?;
            let device_plan = control_text(devices)?;
            let access = if device_plan.starts_with("serial-v1;") {
                check_serial_stage(device_plan, network)?;
                filter::DeviceAccess::Serial
            } else {
                if !absent("/run/bundle-serial")? {
                    return Err("unexpected typed serial stage without typed plan".into());
                }
                super::devices::verify_staged(
                    device_plan,
                    std::path::Path::new("/run/bundle-devices"),
                )?
            };
            abi.recheck()?;
            let tree = super::tree_mount::MountedTree::open(&abi, control_text(entry)?)?;
            abi.recheck()?;
            if access == filter::DeviceAccess::Serial {
                check_serial_stage(device_plan, network)?;
            }
            run_tree_inner(&bwrap, &abi, &tree, rest, network, access)?
        }
        _ => return Err("invalid mount helper arguments".into()),
    };
    process::exit(code)
}

fn check_serial_stage(plan: &str, network: bool) -> Result<()> {
    if network || !absent("/run/bundle-devices")? || !absent("/bundle-x11-socket")? {
        return Err(
            "typed serial stage conflicts with another hardware or host-session resource".into(),
        );
    }
    super::serial::verify_staged(plan, std::path::Path::new("/run/bundle-serial"))?;
    Ok(())
}

fn absent(path: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn control_text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "non-UTF-8 mount control argument".into())
}

struct Mount;

impl Mount {
    fn start(
        qualified: &StagedFuseDriver,
        kind: FuseKind,
        offset: u64,
        size: u64,
        check: bool,
    ) -> Result<Self> {
        let options = if check {
            "ro,nosuid,nodev,noexec"
        } else {
            "ro,nosuid,nodev"
        };
        let mut driver = qualified.command()?;
        match kind {
            FuseKind::Erofs => {
                driver
                    .args(["-o", options])
                    .arg(format!("--offset={offset}"));
            }
            FuseKind::Squashfs => {
                driver
                    .arg("-o")
                    .arg(format!("{options},offset={offset},subtype=driver"));
            }
            FuseKind::Dwarfs => {
                let length = fs::metadata("/proc/self/fd/0")?.len();
                if size == 0 || !offset.checked_add(size).is_some_and(|end| end <= length) {
                    return Err("DwarFS image exceeds bundle".into());
                }
                driver.arg("-o").arg(format!(
                    "{options},offset={offset},imagesize={size},workers=2,cachesize=16777216"
                ));
            }
        }
        driver
            .args(["/proc/self/fd/0", "/app"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        limits::restrict(&mut driver, limits::Target::Driver);
        filter::restrict_driver(&mut driver, check)?;
        // Final callback overrides std Command's executable lookup with
        // direct execve of the held staged descriptor, preserving argv0
        // /driver and the existing seccomp/limits/network hooks. No shell.
        qualified.seal_exec(&mut driver)?;
        let mut child = driver.spawn()?;
        drop(driver);
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(format!("isolated {} driver failed ({status})", kind.name()).into());
                }
                break;
            }
            if start.elapsed() >= Duration::from_secs(12) {
                let _ = child.kill();
                child.wait()?;
                return Err(format!("{} driver timed out", kind.name()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let expected = match kind {
            FuseKind::Dwarfs => "fuse.dwarfs",
            _ => "fuse.driver",
        };
        let mounts = fs::read_to_string("/proc/self/mounts")?;
        if !mounts.lines().any(|line| {
            let mut fields = line.split_ascii_whitespace().skip(1);
            matches!(
                (fields.next(), fields.next(), fields.next()),
                (Some("/app"), Some(kind), Some(flags))
                    if kind == expected && options.split(',').all(|flag| flags.split(',').any(|f| f == flag))
            )
        }) {
            return Err(format!("missing or unsafe {} mount", kind.name()).into());
        }
        Ok(Self)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        // SAFETY: this fixed path belongs to the private mount namespace.
        // Namespace destruction also releases the mount on abnormal exit.
        unsafe { libc::umount2(c"/app".as_ptr(), libc::MNT_DETACH) };
    }
}

fn check_entry(entry: &str, probe: bool) -> Result<()> {
    let root = File::open("/app")?;
    let name = CString::new(entry)?;
    // SAFETY: the extensible Linux open_how ABI requires zeroed unused fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS;
    if probe {
        how.flags = (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64;
        how.resolve |= libc::RESOLVE_NO_SYMLINKS;
    } else {
        // Preserve legacy in-tree symlinks without opening a FIFO or device.
        how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    }
    // SAFETY: live directory fd, NUL-terminated name and sized open_how.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: openat2 returned a fresh owned descriptor.
    let mut file = unsafe { File::from_raw_fd(fd as i32) };
    if !file.metadata()?.is_file() {
        return Err("expected regular entry".into());
    }
    if probe {
        file.read_exact(&mut [0])?;
    }
    Ok(())
}

fn run_inner(
    bwrap: &HelperBwrap,
    abi: &StagedAbiLayout,
    args: &[OsString],
    network: bool,
    access: filter::DeviceAccess,
) -> Result<i32> {
    let filter = filter::application(network, access)?;
    let mut command = bwrap.command()?;
    command.arg("--seccomp").arg(filter.as_raw_fd().to_string());
    // Add only exact fixed ABI directory setup dups and known aliases.
    // The command never inherits the retained proof descriptors or a
    // writable host directory; all real targets precede synthetic links.
    abi.inner(&mut command)?;
    command.args(args).stdin(Stdio::null());
    limits::restrict(&mut command, limits::Target::Application);
    inherit(&mut command, filter);
    super::bwrap::seal_exec(&mut command)?;
    abi.recheck()?;
    let status = command.status()?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

fn run_tree_inner(
    bwrap: &HelperBwrap,
    abi: &StagedAbiLayout,
    tree: &super::tree_mount::MountedTree,
    args: &[OsString],
    network: bool,
    access: filter::DeviceAccess,
) -> Result<i32> {
    let filter = filter::application(network, access)?;
    let mut command = bwrap.command()?;
    command.arg("--seccomp").arg(filter.as_raw_fd().to_string());
    abi.inner(&mut command)?;
    // A raw /app bind or a later conflicting target would destroy the
    // verified payload identity. The tree helper alone supplies the final
    // exact read-only bind of its actual held, independently checked root.
    tree.append_inner(abi, &mut command, args)?;
    command.stdin(Stdio::null());
    limits::restrict(&mut command, limits::Target::Application);
    inherit(&mut command, filter);
    super::tree_payload::check_command_budget(&command)?;
    super::bwrap::seal_exec(&mut command)?;
    abi.recheck()?;
    tree.recheck(abi)?;
    let status = command.status()?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

pub(super) fn inherit(command: &mut Command, file: File) {
    // SAFETY: only the child changes its copy of this owned descriptor.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

//! FUSE runs in a private namespace. Applications require a second sandbox.
mod bus;
mod filter;
mod launch;
mod supervisor;
use bundle_core::Result;
pub use launch::launch;
use std::{
    fs::File,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Positional parameters are data. No shell source comes from the package.
// The mount only exists inside the private namespace. Check each path component
// without following links. Read one byte to exercise the FUSE read operation.
const CHECK: &str = r#"
set -euo pipefail
setpriv --no-new-privs --seccomp-filter /driver-filter /driver -o ro,nosuid,nodev,noexec "$1" /proc/self/fd/0 /app
grep -q ' /app fuse\.driver ro,' /proc/mounts
trap 'fusermount3 -u /app' EXIT
IFS=/ read -ra parts <<< "$2"
path=/app
for part in "${parts[@]}"; do
    path="$path/$part"
    [[ ! -L "$path" ]] || exit 1
done
[[ -f "$path" && -s "$path" ]]
head -c 1 -- "$path" >/dev/null
"#;

fn pass_filter(command: &mut Command, filter: File, target: &str) {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    command
        .arg("--ro-bind-data")
        .arg(filter.as_raw_fd().to_string())
        .arg(target);
    // Keep ownership until spawn. Only this fd needs to survive exec into bwrap.
    // SAFETY: fcntl is async-signal-safe and changes only the child's descriptor.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(filter.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn mount_command(driver: &Path) -> Result<Command> {
    let mut command = Command::new("/usr/bin/bwrap");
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
    pass_filter(
        &mut command,
        filter::compile(filter::Profile::Driver)?,
        "/driver-filter",
    );
    Ok(command)
}

pub fn check_fuse(driver: &Path, image: File, offset_arg: &str, entry: &str) -> Result<()> {
    let mut child = mount_command(driver)?
        .args(["/bin/bash", "-ec", CHECK, "bundle-check"])
        .arg(offset_arg)
        .arg(entry)
        .stdin(image)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(format!("isolated EROFS check failed ({status})").into());
            }
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(15) {
            let _ = child.kill();
            child.wait()?;
            return Err("isolated EROFS check timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

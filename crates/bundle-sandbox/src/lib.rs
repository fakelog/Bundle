//! A short-lived namespace for filesystem inspection only. Never run an app here.
use bundle_core::Result;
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
/driver -o ro,nosuid,nodev,noexec "$1" /proc/self/fd/0 /app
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

pub fn check_fuse(driver: &Path, image: File, offset_arg: &str, entry: &str) -> Result<()> {
    let mut child = Command::new("/usr/bin/bwrap")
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
        .args([
            "/driver",
            "--cap-add",
            "CAP_SYS_ADMIN",
            "/bin/bash",
            "-ec",
            CHECK,
            "bundle-check",
        ])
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

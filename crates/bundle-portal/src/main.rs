use bundle_core::Result;
use std::{
    fs::File,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

fn open_regular(path: &Path) -> Result<File> {
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)?;
    if !pin.metadata()?.is_file() {
        return Err("expected a regular .bundle file".into());
    }
    Ok(File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?)
}

fn open_package(path: &Path) -> Result<i32> {
    // SAFETY: identity queries have no preconditions. The UI and app must
    // run in the ordinary user's session, never root or a mixed identity.
    if unsafe { libc::getuid() == 0 || libc::getuid() != libc::geteuid() } {
        return Err("Bundle Portal must run as the local non-root user".into());
    }
    let mut file = open_regular(path)?;
    let package = bundle_runtime::verify_snapshot(&mut file)?;
    if let Some(publisher) = package.publisher.as_ref()
        && bundle_runtime::publisher_status(&package)? == "untrusted"
        && bundle_permissions::publisher_status(&package.manifest.id, None)? == "unsigned_allowed"
    {
        if !bundle_permissions::confirm_publisher(&package.manifest.id, publisher)? {
            return Err("publisher enrollment cancelled; no trust recorded".into());
        }
        bundle_permissions::enroll_publisher_if_absent(&package.manifest.id, publisher)?;
    }
    bundle_runtime::require_trust(&package)?;
    bundle_runtime::run_desktop_expected(&mut file, &package.key())
}

fn main() -> Result<()> {
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "serve" => bundle_permissions::serve_portal(),
        [cmd] if cmd == "--version" => {
            println!("bundle-portal {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [cmd, path] if cmd == "open" => {
            let code = open_package(Path::new(path))?;
            std::process::exit(code)
        }
        _ => Err("usage: bundle-portal open FILE | serve | --version".into()),
    }
}

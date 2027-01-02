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

fn open_package(path: &Path, input: bundle_runtime::PortalOpenInput) -> Result<i32> {
    // SAFETY: identity queries have no preconditions. The UI and app must
    // run in the ordinary user's session, never root or a mixed identity.
    if unsafe { libc::getuid() == 0 || libc::getuid() != libc::geteuid() } {
        return Err("Bundle Portal must run as the local non-root user".into());
    }
    let mut file = open_regular(path)?;
    let package = bundle_runtime::verify_snapshot(&mut file)?;
    let tree = package.filesystem == "tree-v1";
    let portable = if package.manifest.live_file_chooser_shared_network_v1() {
        Some(input.review(&package)?)
    } else {
        None
    };
    if tree && package.publisher.is_none() {
        return Err("tree-v1 execution requires a signed package".into());
    }
    if let Some(publisher) = package.publisher.as_ref()
        && bundle_runtime::publisher_status(&package)? == "untrusted"
        && bundle_permissions::publisher_status(&package.manifest.id, None)? == "unsigned_allowed"
    {
        if !bundle_permissions::confirm_publisher(&package.manifest.id, publisher)? {
            return Err("publisher enrollment cancelled; no trust recorded".into());
        }
        if tree || portable.is_some() {
            // Confirmation concerns the original actual verified build,
            // not whatever currently occupies a pathname. Reverify a fresh
            // sealed snapshot from this same held FD after the dialog and
            // before the no-replace enrollment. No permission UI/grants.
            let reviewed = bundle_runtime::verify_snapshot(&mut file)?;
            if reviewed.filesystem != package.filesystem
                || reviewed.digest != package.digest
                || reviewed.publisher != package.publisher
                || reviewed.manifest.id != package.manifest.id
                || reviewed.offset != package.offset
                || reviewed.size != package.size
            {
                return Err(if portable.is_some() {
                    "portable package changed during publisher confirmation; no trust recorded"
                } else {
                    "tree-v1 package changed during publisher confirmation; no trust recorded"
                }
                .into());
            }
            if let Some(open) = &portable {
                open.recheck(&reviewed)?;
            }
        }
        bundle_permissions::enroll_publisher_if_absent(&package.manifest.id, publisher)?;
    }
    bundle_runtime::require_trust(&package)?;
    bundle_runtime::require_tree_execution(&package)?;
    if let Some(open) = portable {
        open.run(&mut file)
    } else {
        bundle_runtime::run_desktop_expected(&mut file, &package.key())
    }
}

fn main() -> Result<()> {
    let input = std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "open")
        .then(bundle_runtime::PortalOpenInput::capture);
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "serve" => bundle_permissions::serve_portal(),
        [cmd] if cmd == "--version" => {
            println!("bundle-portal {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [cmd, path] if cmd == "open" => {
            let code = open_package(Path::new(path), input.ok_or("missing host open input")?)?;
            std::process::exit(code)
        }
        _ => Err("usage: bundle-portal open FILE | serve | --version".into()),
    }
}

use bundle_core::{Permission, Result};
use bundle_format::Package;
use bundle_fs::FilesystemBackend;
use bundle_fs_dwarfs::Dwarfs;
use bundle_fs_erofs::Erofs;
use bundle_fs_squashfs::Squashfs;
pub use bundle_permissions::{set_publisher, with_existing_publisher_lock};
use bundle_sandbox::FuseKind;
pub use bundle_sandbox::{BWRAP, enter_if_helper};
use std::io::{IsTerminal, Read, Seek};

const BACKENDS: &[&dyn FilesystemBackend] = &[&Erofs, &Squashfs, &Dwarfs];

pub fn filesystem(name: &str) -> Result<&'static dyn FilesystemBackend> {
    BACKENDS
        .iter()
        .copied()
        .find(|backend| backend.name() == name)
        .ok_or("filesystem not registered".into())
}

pub fn driver(filesystem: &str) -> Result<(std::path::PathBuf, FuseKind)> {
    Ok(match filesystem {
        "erofs" => (bundle_fs_erofs::driver_path()?, FuseKind::Erofs),
        "dwarfs" => (bundle_fs_dwarfs::driver_path()?, FuseKind::Dwarfs),
        "squashfs" => (bundle_fs_squashfs::driver_path()?, FuseKind::Squashfs),
        _ => return Err("no runtime for filesystem".into()),
    })
}

pub fn sign(
    source: &mut std::fs::File,
    private: &std::path::Path,
    output: &std::path::Path,
) -> Result<()> {
    bundle_format::sign(source, private, output, BACKENDS)
}

pub fn verify(file: &mut (impl Read + Seek)) -> Result<Package> {
    bundle_format::verify(file, BACKENDS)
}

/// Verify an immutable snapshot without opening permission or publisher state.
pub fn verify_snapshot(file: &mut std::fs::File) -> Result<Package> {
    verify(&mut snapshot::snapshot(file)?)
}

pub fn publisher_status(package: &Package) -> Result<&'static str> {
    bundle_permissions::publisher_status(&package.manifest.id, package.publisher.as_ref())
}

pub fn require_trust(package: &Package) -> Result<()> {
    bundle_permissions::require_publisher(&package.manifest.id, package.publisher.as_ref())
}

pub fn inspect_permissions(
    file: &mut std::fs::File,
) -> Result<(Package, bundle_permissions::PermissionView)> {
    let package = verify(&mut snapshot::snapshot(file)?)?;
    let view = bundle_permissions::PermissionView::open(&package.digest, &package.manifest)?;
    Ok((package, view))
}

/// Open a writable profile. Use inspect_permissions for read-only reporting.
pub fn policy(file: &mut std::fs::File) -> Result<(Package, bundle_permissions::Policy)> {
    policy_pinned(file, None)
}

pub fn policy_pinned(
    file: &mut std::fs::File,
    expected: Option<&str>,
) -> Result<(Package, bundle_permissions::Policy)> {
    let package = verify(&mut snapshot::snapshot(file)?)?;
    if expected.is_some_and(|key| key != package.key()) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
    Ok((package, policy))
}

pub fn run_pinned(
    file: &mut std::fs::File,
    args: &[std::ffi::OsString],
    expected: Option<&str>,
) -> Result<i32> {
    launch(file, Action::Run(args), expected)
}

enum Action<'a> {
    Run(&'a [std::ffi::OsString]),
    Desktop,
    GrantRequired,
    ChooseFile,
    RevokeDocuments,
}

pub fn run_desktop(file: &mut std::fs::File) -> Result<i32> {
    launch(file, Action::Desktop, None)
}

fn desktop_session() -> bool {
    let present = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    present("DBUS_SESSION_BUS_ADDRESS") && (present("WAYLAND_DISPLAY") || present("DISPLAY"))
}

// Only direct execution interprets these switches. CLI and desktop launches
// must never turn forwarded application arguments into permission changes.
fn embedded_action(args: &[std::ffi::OsString], terminal: bool) -> Action<'_> {
    match args {
        [delimiter, rest @ ..] if delimiter == "--" => Action::Run(rest),
        [] if !terminal => Action::Desktop,
        [arg] if arg == "--bundle-choose-file" => Action::ChooseFile,
        [arg] if arg == "--bundle-revoke-documents" => Action::RevokeDocuments,
        [arg] if arg == "--bundle-grant-required" => Action::GrantRequired,
        _ => Action::Run(args),
    }
}

pub fn run_embedded(file: &mut std::fs::File, args: &[std::ffi::OsString]) -> Result<i32> {
    let action = embedded_action(args, std::io::stdin().is_terminal());
    launch(file, action, None)
}

fn launch(file: &mut std::fs::File, action: Action<'_>, expected: Option<&str>) -> Result<i32> {
    let shared = shared::acquire(file)?;
    let package = &shared.package;
    require_trust(package)?;
    if expected.is_some_and(|key| key != package.key()) {
        return Err("desktop package changed".into());
    }
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest)?;
    let args = match action {
        Action::Run(args) => args,
        Action::Desktop => {
            if desktop_session() {
                policy.request_required(
                    &package.manifest,
                    &package.digest,
                    package.publisher.as_ref(),
                )?;
                require_trust(package)?;
            }
            &[]
        }
        Action::GrantRequired => {
            policy.grant_required_defaults()?;
            policy.check_required()?;
            return Ok(0); // Explicit state-only action, never start the application.
        }
        Action::RevokeDocuments => {
            policy.set(Permission::Documents, false)?;
            return Ok(0);
        }
        Action::ChooseFile => {
            policy.set(Permission::Documents, true)?;
            require_trust(package)?;
            &[]
        }
    };
    policy.check_required()?;
    let (driver, kind) = driver(package.filesystem)?;
    bundle_sandbox::launch(
        (&driver, kind),
        shared.image.try_clone()?,
        (package.offset, package.size),
        &package.manifest,
        &policy,
        args,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_argument_free_nonterminal_execution_can_prompt() {
        assert!(matches!(embedded_action(&[], false), Action::Desktop));
        assert!(matches!(embedded_action(&[], true), Action::Run([])));
        for flag in [
            "--bundle-grant-required",
            "--bundle-choose-file",
            "--bundle-revoke-documents",
        ] {
            let args = ["--".into(), flag.into()];
            assert!(matches!(embedded_action(&args, false), Action::Run(a) if a == &args[1..]));
        }
        let literal = vec!["--".into(), "--".into(), "".into()];
        assert!(matches!(embedded_action(&literal, false), Action::Run(a) if a == &literal[1..]));
        assert!(matches!(
            embedded_action(&["--".into()], false),
            Action::Run([])
        ));
        assert!(matches!(
            embedded_action(&["--bundle-grant-required".into()], false),
            Action::GrantRequired
        ));
    }
}

mod profile_backup;
pub use profile_backup::{backup_profile, restore_profile};

mod profile_transfer;
pub use profile_transfer::transfer_profile;

mod shared;
mod snapshot;

pub fn check(file: &mut std::fs::File) -> Result<&'static str> {
    let mut image = snapshot::snapshot(file)?;
    let package = verify(&mut image)?;
    require_trust(&package)?;
    image.rewind()?;
    filesystem(package.filesystem)?.check_entry(
        image,
        package.offset,
        package.size,
        &package.manifest.entrypoint,
    )?;
    Ok(package.filesystem)
}

use bundle_core::Result;
use bundle_format::Package;
use bundle_fs::FilesystemBackend;
use bundle_fs_erofs::Erofs;
use std::io::{Read, Seek};

const BACKENDS: &[&dyn FilesystemBackend] = &[&Erofs];

pub fn verify(file: &mut (impl Read + Seek)) -> Result<Package> {
    bundle_format::verify(file, BACKENDS)
}

pub fn policy(file: &mut std::fs::File) -> Result<(Package, bundle_permissions::Policy)> {
    let package = verify(&mut snapshot::snapshot(file)?)?;
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest.permissions)?;
    Ok((package, policy))
}

pub fn run(file: &mut std::fs::File, args: &[String]) -> Result<i32> {
    run_pinned(file, args, None)
}

pub fn run_pinned(
    file: &mut std::fs::File,
    args: &[String],
    expected: Option<&str>,
) -> Result<i32> {
    let mut image = snapshot::snapshot(file)?;
    let package = verify(&mut image)?;
    if expected.is_some_and(|key| key != package.key()) {
        return Err("desktop package changed".into());
    }
    if package.filesystem != Erofs.name() {
        return Err("no runtime for filesystem".into());
    }
    let policy = bundle_permissions::Policy::open(&package.digest, &package.manifest.permissions)?;
    image.rewind()?;
    bundle_sandbox::launch(
        &bundle_fs_erofs::driver_path()?,
        image,
        package.offset,
        &package.manifest.entry,
        &policy,
        args,
    )
}

mod snapshot;
pub use snapshot::LIMIT as MAX_PACKAGE_SIZE;

pub fn check(file: &mut std::fs::File) -> Result<()> {
    let mut image = snapshot::snapshot(file)?;
    let package = verify(&mut image)?;
    image.rewind()?;
    let backend = BACKENDS
        .iter()
        .find(|b| b.name() == package.filesystem)
        .ok_or("filesystem not registered")?;
    backend.check_entry(image, package.offset, &package.manifest.entry)
}

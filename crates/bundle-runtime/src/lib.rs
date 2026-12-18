use bundle_core::Result;
use bundle_format::Package;
use bundle_fs::FilesystemBackend;
use bundle_fs_erofs::Erofs;
use std::io::{Read, Seek};

const BACKENDS: &[&dyn FilesystemBackend] = &[&Erofs];

pub fn verify(file: &mut (impl Read + Seek)) -> Result<Package> {
    bundle_format::verify(file, BACKENDS)
}

pub fn run(file: &mut std::fs::File) -> Result<()> {
    let _package = verify(&mut snapshot::snapshot(file)?)?;
    Err("launch disabled: sandbox is not implemented".into())
}

mod snapshot;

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

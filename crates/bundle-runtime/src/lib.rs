use bundle_core::Result;
use bundle_format::Package;
use bundle_fs::FilesystemBackend;
use bundle_fs_erofs::Erofs;
use std::io::{Read, Seek};

pub fn verify(file: &mut (impl Read + Seek)) -> Result<Package> {
    let backends: [&dyn FilesystemBackend; 1] = [&Erofs];
    bundle_format::verify(file, &backends)
}

pub fn run(file: &mut (impl Read + Seek)) -> Result<()> {
    let _package = verify(file)?;
    Err("launch disabled: sandbox is not implemented".into())
}

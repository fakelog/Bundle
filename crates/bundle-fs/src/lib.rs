pub mod tree;

use bundle_core::Result;
use std::{io::Read, path::Path};

pub trait FilesystemBackend {
    fn id(&self) -> u16;
    fn name(&self) -> &'static str;
    fn pack(&self, source: &Path, output: &Path) -> Result<()>;
    /// The reader is limited to the image section.
    fn check_image(&self, image: &mut dyn Read, size: u64) -> Result<()>;
    /// Own the image descriptor for the lifetime of the isolated read.
    fn check_entry(
        &self,
        _image: std::fs::File,
        _offset: u64,
        _size: u64,
        _entry: &str,
    ) -> Result<()> {
        Err("isolated reads unsupported by this driver".into())
    }
}

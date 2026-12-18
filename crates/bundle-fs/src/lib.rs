use bundle_core::Result;
use std::{io::Read, path::Path};

pub trait FilesystemBackend {
    fn id(&self) -> u16;
    fn name(&self) -> &'static str;
    fn pack(&self, source: &Path, output: &Path) -> Result<()>;
    /// The reader is limited to the image section.
    fn check_image(&self, image: &mut dyn Read) -> Result<()>;
}

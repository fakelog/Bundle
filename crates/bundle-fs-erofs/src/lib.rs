use bundle_core::Result;
use bundle_fs::FilesystemBackend;
use std::{io::Read, path::Path, process::Command};

pub struct Erofs;
impl FilesystemBackend for Erofs {
    fn id(&self) -> u16 {
        1
    }
    fn name(&self) -> &'static str {
        "erofs"
    }
    fn pack(&self, source: &Path, output: &Path) -> Result<()> {
        if !Command::new("mkfs.erofs")
            .arg(output)
            .arg(source)
            .status()?
            .success()
        {
            return Err("mkfs.erofs failed".into());
        }
        Ok(())
    }
    fn check_image(&self, image: &mut dyn Read) -> Result<()> {
        let mut prefix = [0; 1028];
        image.read_exact(&mut prefix)?;
        if prefix[1024..] != 0xe0f5e1e2u32.to_le_bytes() {
            return Err("missing EROFS magic".into());
        }
        Ok(())
    }
    fn check_entry(&self, image: std::fs::File, offset: u64, entry: &str) -> Result<()> {
        let driver = driver_path()?;
        bundle_sandbox::check_fuse(&driver, image, &format!("--offset={offset}"), entry)
    }
}

pub fn driver_path() -> Result<std::path::PathBuf> {
    let driver = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join("erofsfuse"))
        .find(|p| p.is_file())
        .ok_or("erofsfuse missing")?
        .canonicalize()?;
    Ok(driver)
}

mod reproducible;
use bundle_core::Result;
use bundle_fs::FilesystemBackend;
use std::{io::Read, os::unix::fs::PermissionsExt, path::Path, process::Command};

pub struct Erofs;
impl FilesystemBackend for Erofs {
    fn id(&self) -> u16 {
        1
    }
    fn name(&self) -> &'static str {
        "erofs"
    }
    fn pack(&self, source: &Path, output: &Path) -> Result<()> {
        if !Command::new(pack_tool()?)
            .arg(output)
            .arg(source)
            .status()?
            .success()
        {
            return Err("mkfs.erofs failed".into());
        }
        Ok(())
    }
    fn check_image(&self, image: &mut dyn Read, size: u64) -> Result<()> {
        // erofs-utils v1.9.4, include/erofs_fs.h: erofs_super_block.
        // Only bound the declared device here. Inodes stay in the FUSE process.
        let mut prefix = [0; 1024 + 128];
        image.read_exact(&mut prefix)?;
        let sb = &prefix[1024..];
        if sb[..4] != 0xe0f5e1e2u32.to_le_bytes() {
            return Err("missing EROFS magic".into());
        }
        if !(9..=16).contains(&sb[12]) || 1152 + u64::from(sb[13]) * 16 > size {
            return Err("invalid EROFS superblock geometry".into());
        }
        let features = u32::from_le_bytes(sb[80..84].try_into()?);
        if features & 0x08 != 0 && sb[86..88] != [0; 2] {
            return Err("external EROFS devices unsupported".into());
        }
        let mut blocks = u64::from(u32::from_le_bytes(sb[36..40].try_into()?));
        if features & 0x80 != 0 && sb[112..120] != [0; 8] {
            blocks |= u64::from(u16::from_le_bytes(sb[14..16].try_into()?)) << 32;
        }
        let metadata = u32::from_le_bytes(sb[40..44].try_into()?);
        if blocks.checked_mul(1u64 << sb[12]) != Some(size) || u64::from(metadata) >= blocks {
            return Err("EROFS geometry outside image section".into());
        }
        Ok(())
    }
    fn check_entry(&self, image: std::fs::File, offset: u64, size: u64, entry: &str) -> Result<()> {
        bundle_sandbox::check_fuse(
            bundle_sandbox::FuseKind::Erofs,
            image,
            offset,
            size,
            entry,
        )
    }
}

/// Packing retains its existing absolute PATH directory search. This is
/// distinct from the fixed, qualified system FUSE driver selection.
pub fn pack_tool() -> Result<std::path::PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("mkfs.erofs"))
        .find(|file| {
            file.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| "mkfs.erofs missing from absolute PATH directories".into())
}

/// Passive diagnostic only; execution uses the pinned sandbox driver.
pub fn driver_path() -> Result<std::path::PathBuf> {
    Ok(bundle_sandbox::passive_driver_path(bundle_sandbox::FuseKind::Erofs)?)
}

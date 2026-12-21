use bundle_core::Result;
use bundle_fs::FilesystemBackend;
use std::{
    env, fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Squashfs;

impl FilesystemBackend for Squashfs {
    fn id(&self) -> u16 {
        2
    }
    fn name(&self) -> &'static str {
        "squashfs"
    }
    fn pack(&self, source: &Path, output: &Path) -> Result<()> {
        // Callers supply a private staging path, never an existing package.
        let created = fs::File::create_new(output)?;
        drop(created);
        let result = (|| -> Result<()> {
            let status = Command::new("mksquashfs")
                .arg(source)
                .arg(output)
                .args([
                    "-noappend",
                    "-nopad",
                    "-no-xattrs",
                    "-all-root",
                    "-comp",
                    "zstd",
                    "-processors",
                    "2",
                    "-no-progress",
                    "-quiet",
                ])
                .status()?;
            if !status.success() {
                return Err("mksquashfs failed".into());
            }
            let mut image = fs::File::open(output)?;
            let size = image.metadata()?.len();
            self.check_image(&mut image, size)
        })();
        if result.is_err() {
            let _ = fs::remove_file(output);
        }
        result
    }

    fn check_image(&self, image: &mut dyn Read, size: u64) -> Result<()> {
        // Linux fs/squashfs/squashfs_fs.h, on-disk SquashFS 4 superblock.
        // Metadata after the superblock is handled only by the isolated driver.
        let mut header = [0u8; 96];
        image.read_exact(&mut header)?;
        let word = |at| u16::from_le_bytes(header[at..at + 2].try_into().unwrap());
        let dword = |at| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
        let qword = |at| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
        let block_log = word(22);
        if &header[..4] != b"hsqs"
            || (word(28), word(30)) != (4, 0)
            || !(1..=6).contains(&word(20))
            || !(12..=20).contains(&block_log)
            || dword(12) != 1 << block_log
            || dword(4) == 0
            || word(26) == 0
        {
            return Err("invalid SquashFS superblock geometry".into());
        }
        let used = qword(40);
        if used != size || used <= header.len() as u64 {
            return Err("SquashFS size does not match the bounded image".into());
        }
        let in_bounds = |at| (header.len() as u64..used).contains(&at);
        let index_in_bounds =
            |at: u64| in_bounds(at) && at.checked_add(8).is_some_and(|end| end <= used);
        let inode = qword(64);
        let directory = qword(72);
        let root = qword(32);
        if !index_in_bounds(qword(48))
            || !in_bounds(inode)
            || !in_bounds(directory)
            || inode >= directory
            || root & 0xffff >= 8192
            || !inode
                .checked_add(root >> 16)
                .is_some_and(|at| at < directory)
        {
            return Err("SquashFS metadata lies outside the bounded image".into());
        }
        for at in [56, 80, 88] {
            let offset = qword(at);
            if offset != u64::MAX && !index_in_bounds(offset) {
                return Err("SquashFS lookup table lies outside the bounded image".into());
            }
        }
        if dword(16) != 0 && qword(80) == u64::MAX {
            return Err("SquashFS fragment table is missing".into());
        }
        Ok(())
    }
    fn check_entry(&self, image: fs::File, offset: u64, size: u64, entry: &str) -> Result<()> {
        bundle_sandbox::check_fuse(
            &driver_path()?,
            bundle_sandbox::FuseKind::Squashfs,
            image,
            offset,
            size,
            entry,
        )
    }
}

pub fn driver_path() -> Result<PathBuf> {
    let dedicated = Path::new("/usr/libexec/bundle/squashfuse_ll");
    let path = if dedicated.try_exists()? {
        dedicated.to_owned()
    } else {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|p| p.is_absolute())
            .map(|p| p.join("squashfuse_ll"))
            .find(|p| p.is_file())
            .ok_or("squashfuse_ll missing")?
    }
    .canonicalize()?;
    let metadata = path.metadata()?;
    let mode = metadata.permissions().mode();
    if !metadata.is_file() || mode & 0o111 == 0 || mode & 0o6022 != 0 {
        return Err("unsafe or non-executable squashfuse_ll".into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> [u8; 96] {
        let mut bytes = [0; 96];
        bytes[..4].copy_from_slice(b"hsqs");
        bytes[4..8].copy_from_slice(&3u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        bytes[20..22].copy_from_slice(&6u16.to_le_bytes());
        bytes[22..24].copy_from_slice(&17u16.to_le_bytes());
        bytes[26..28].copy_from_slice(&1u16.to_le_bytes());
        bytes[28..30].copy_from_slice(&4u16.to_le_bytes());
        for (at, n) in [
            (40, 512u64),
            (48, 464),
            (56, u64::MAX),
            (64, 224),
            (72, 320),
            (80, 400),
            (88, u64::MAX),
        ] {
            bytes[at..at + 8].copy_from_slice(&n.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn validates_native_squashfs_bounded_section() {
        assert!(Squashfs.check_image(&mut header().as_slice(), 512).is_ok());
        assert!(Squashfs.check_image(&mut header().as_slice(), 511).is_err());
        assert!(Squashfs.check_image(&mut header().as_slice(), 513).is_err());
        assert!(Squashfs.check_image(&mut &header()[..90], 512).is_err());
        for (at, n) in [
            (40, u64::MAX),
            (48, 511),
            (64, 20),
            (72, 513),
            (80, 513),
            (88, 513),
        ] {
            let mut bytes = header();
            bytes[at..at + 8].copy_from_slice(&n.to_le_bytes());
            assert!(
                Squashfs.check_image(&mut bytes.as_slice(), 512).is_err(),
                "offset {at}"
            );
        }
        let mut bytes = header();
        bytes[22] = 16;
        assert!(Squashfs.check_image(&mut bytes.as_slice(), 512).is_err());
    }
    #[test]
    #[ignore = "requires squashfs-tools in a disposable QEMU/KVM guest"]
    fn packs_with_real_squashfs_tools() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let output = root.path().join("test.squashfs");
        fs::create_dir(&source).unwrap();
        let payload = vec![b'x'; 512 * 1024];
        fs::write(source.join("example"), &payload).unwrap();
        Squashfs.pack(&source, &output).unwrap();
        let packed = fs::read(&output).unwrap();
        assert!(packed.len() < payload.len() / 2);
        assert!(Squashfs.pack(&source, &output).is_err());
        assert_eq!(fs::read(&output).unwrap(), packed);
        let extracted = Command::new("unsquashfs")
            .arg("-cat")
            .arg(output)
            .arg("example")
            .output()
            .unwrap();
        assert!(extracted.status.success());
        assert_eq!(extracted.stdout, payload);
    }
}

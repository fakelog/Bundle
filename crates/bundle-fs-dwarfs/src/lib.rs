use bundle_core::Result;
use bundle_fs::FilesystemBackend;
use std::{
    env,
    fs::File,
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Dwarfs;

impl FilesystemBackend for Dwarfs {
    fn id(&self) -> u16 {
        3
    }
    fn name(&self) -> &'static str {
        "dwarfs"
    }

    fn pack(&self, source: &Path, output: &Path) -> Result<()> {
        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let tmp = tempfile::NamedTempFile::new_in(dir)?;
        let status = Command::new("mkdwarfs")
            .arg("-i")
            .arg(source)
            .arg("-o")
            .arg(tmp.path())
            .args(["--force", "-l", "3"])
            .status()?;
        if !status.success() {
            return Err("mkdwarfs failed".into());
        }
        let mut image = File::open(tmp.path())?;
        let size = image.metadata()?.len();
        self.check_image(&mut image, size)?;
        tmp.persist_noclobber(output)?;
        Ok(())
    }

    fn check_image(&self, image: &mut dyn Read, size: u64) -> Result<()> {
        // Validate the tested v2.5 framing without interpreting filesystem
        // metadata in this process. The trusted reader runs in the FUSE sandbox.
        let mut remaining = size;
        let (mut number, mut schema, mut metadata, mut index) = (0u32, false, false, false);
        while remaining != 0 {
            remaining = remaining.checked_sub(64).ok_or("truncated DwarFS header")?;
            let mut header = [0; 64];
            image.read_exact(&mut header)?;
            if &header[..8] != b"DWARFS\x02\x05"
                || u32::from_le_bytes(header[48..52].try_into()?) != number
            {
                return Err("invalid or unsupported DwarFS section framing".into());
            }
            number = number.checked_add(1).ok_or("too many DwarFS sections")?;
            let size = u64::from_le_bytes(header[56..64].try_into()?);
            remaining = remaining
                .checked_sub(size)
                .ok_or("DwarFS section outside image")?;
            match u16::from_le_bytes(header[52..54].try_into()?) {
                7 if !schema => schema = true,
                8 if !metadata => metadata = true,
                7 | 8 => return Err("duplicate DwarFS metadata section".into()),
                9 if !index && remaining == 0 => index = true,
                9 => return Err("DwarFS section index must be last".into()),
                _ => (),
            }
            if io::copy(&mut image.take(size), &mut io::sink())? != size {
                return Err("truncated DwarFS section data".into());
            }
        }
        if !schema || !metadata {
            return Err("missing DwarFS metadata".into());
        }
        Ok(())
    }

    fn check_entry(&self, image: File, offset: u64, size: u64, entry: &str) -> Result<()> {
        bundle_sandbox::check_fuse(
            &driver_path()?,
            bundle_sandbox::FuseKind::Dwarfs,
            image,
            offset,
            size,
            entry,
        )
    }
}

pub fn driver_path() -> Result<PathBuf> {
    let dedicated = Path::new("/usr/libexec/bundle/dwarfs");
    let path = if dedicated.try_exists()? {
        dedicated.to_owned()
    } else {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|p| p.is_absolute())
            .map(|p| p.join("dwarfs"))
            .find(|p| p.is_file())
            .ok_or("dwarfs driver missing")?
    }
    .canonicalize()?;
    let metadata = path.metadata()?;
    let mode = metadata.permissions().mode();
    if !metadata.is_file() || mode & 0o111 == 0 || mode & 0o6022 != 0 {
        return Err("unsafe or non-executable dwarfs driver".into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(n: u32, kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[..8].copy_from_slice(b"DWARFS\x02\x05");
        bytes[48..52].copy_from_slice(&n.to_le_bytes());
        bytes[52..54].copy_from_slice(&kind.to_le_bytes());
        bytes[56..64].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn bounds_every_section_and_requires_metadata() {
        let valid = [
            section(0, 7, b"schema"),
            section(1, 8, b"metadata"),
            section(2, 9, b"index"),
        ]
        .concat();
        assert!(
            Dwarfs
                .check_image(&mut valid.as_slice(), valid.len() as u64)
                .is_ok()
        );
        assert!(
            Dwarfs
                .check_image(&mut valid.as_slice(), valid.len() as u64 - 1)
                .is_err()
        );
        assert!(
            Dwarfs
                .check_image(&mut &valid[..valid.len() - 1], valid.len() as u64)
                .is_err()
        );
        for (at, replacement) in [(7, 6), (48, 3), (56, 255), (52, 0), (52, 9)] {
            let mut malformed = valid.clone();
            malformed[at] = replacement;
            assert!(
                Dwarfs
                    .check_image(&mut malformed.as_slice(), malformed.len() as u64)
                    .is_err()
            );
        }
    }
}

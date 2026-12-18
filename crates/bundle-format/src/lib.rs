use bundle_core::{Manifest, Result};
use bundle_fs::FilesystemBackend;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom, Write};
const HEADER: &[u8; 12] = b"BUNDLE01\x01\0\x3e\0";
const MAX_JSON: u64 = 65536;
#[derive(Debug)]
pub struct Package {
    pub digest: [u8; 32],
    pub filesystem: &'static str,
    pub manifest: Manifest,
    pub offset: u64,
    pub size: u64,
}

impl Package {
    pub fn key(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn checksum(file: &mut (impl Read + Seek), len: u64) -> Result<[u8; 32]> {
    file.rewind()?;
    let mut hash = Sha256::new();
    if io::copy(&mut file.take(len), &mut hash)? != len {
        return Err("truncated package".into());
    }
    Ok(hash.finalize().into())
}

pub fn verify(
    file: &mut (impl Read + Seek),
    backends: &[&dyn FilesystemBackend],
) -> Result<Package> {
    let end = file.seek(SeekFrom::End(0))?;
    let base = end.checked_sub(64).ok_or("missing footer")?;
    file.seek(SeekFrom::Start(base))?;
    let mut footer = [0; 64];
    file.read_exact(&mut footer)?;
    if &footer[..12] != HEADER || footer[14..16] != [0; 2] || footer[28..32] != [0; 4] {
        return Err("unsupported format, architecture or filesystem".into());
    }
    let id = u16::from_le_bytes(footer[12..14].try_into()?);
    let backend = backends
        .iter()
        .find(|b| b.id() == id)
        .ok_or("unsupported filesystem")?;
    let len = u32::from_le_bytes(footer[16..20].try_into()?) as u64;
    let size = u64::from_le_bytes(footer[20..28].try_into()?);
    let json = base.checked_sub(len).ok_or("manifest out of bounds")?;
    let offset = json.checked_sub(size).ok_or("image out of bounds")?;
    if len > MAX_JSON || offset < 64 || size == 0 {
        return Err("invalid section length".into());
    }
    if checksum(file, end - 32)? != footer[32..] {
        return Err("SHA-256 mismatch".into());
    }
    file.rewind()?;
    let mut elf = [0; 20];
    file.read_exact(&mut elf)?;
    if &elf[..7] != b"\x7fELF\x02\x01\x01" || elf[18..] != [62, 0] {
        return Err("expected x86_64 ELF".into());
    }
    file.seek(SeekFrom::Start(offset))?;
    backend.check_image(&mut file.take(size))?;
    file.seek(SeekFrom::Start(json))?;
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    manifest.validate()?;
    Ok(Package {
        digest: footer[32..].try_into()?,
        filesystem: backend.name(),
        manifest,
        offset,
        size,
    })
}

pub fn assemble(
    out: &mut (impl Read + Write + Seek),
    elf: &mut impl Read,
    image: &mut impl Read,
    manifest: &Manifest,
    backend: &dyn FilesystemBackend,
) -> Result<()> {
    manifest.validate()?;
    let json = serde_json::to_vec(manifest)?;
    io::copy(elf, out)?;
    let size = io::copy(image, out)?;
    out.write_all(&json)?;
    out.write_all(HEADER)?;
    out.write_all(&backend.id().to_le_bytes())?;
    out.write_all(&[0; 2])?;
    out.write_all(&(json.len() as u32).to_le_bytes())?;
    out.write_all(&size.to_le_bytes())?;
    out.write_all(&[0; 4])?;
    let pos = out.stream_position()?;
    let sum = checksum(out, pos)?;
    out.write_all(&sum)?;
    verify(out, &[backend])?;
    Ok(())
}

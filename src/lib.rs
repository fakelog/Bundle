use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom, Write};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HEADER: &[u8; 16] = b"BUNDLE01\x01\0\x3e\0\x01\0\0\0";
const MAX_JSON: u64 = 65536;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub entry: String,
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.id.len() > 255
            || self
                .id
                .split('.')
                .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err("invalid app id".into());
        }
        if self.entry.len() > 4095
            || self.entry.chars().any(char::is_control)
            || self.entry.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err("invalid relative entry path".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Package {
    pub manifest: Manifest,
    pub offset: u64,
    pub size: u64,
}

fn checksum(file: &mut (impl Read + Seek), len: u64) -> Result<[u8; 32]> {
    file.rewind()?;
    let mut hash = Sha256::new();
    if io::copy(&mut file.take(len), &mut hash)? != len {
        return Err("truncated package".into());
    }
    Ok(hash.finalize().into())
}

pub fn verify(file: &mut (impl Read + Seek)) -> Result<Package> {
    let end = file.seek(SeekFrom::End(0))?;
    let base = end.checked_sub(64).ok_or("missing footer")?;
    file.seek(SeekFrom::Start(base))?;
    let mut footer = [0; 64];
    file.read_exact(&mut footer)?;
    if &footer[..16] != HEADER || footer[28..32] != [0; 4] {
        return Err("unsupported format, architecture or filesystem".into());
    }
    let len = u32::from_le_bytes(footer[16..20].try_into()?) as u64;
    let size = u64::from_le_bytes(footer[20..28].try_into()?);
    let json = base.checked_sub(len).ok_or("manifest out of bounds")?;
    let offset = json.checked_sub(size).ok_or("image out of bounds")?;
    if len > MAX_JSON || offset < 64 || size < 1028 {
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
    file.seek(SeekFrom::Start(offset + 1024))?;
    let mut magic = [0; 4];
    file.read_exact(&mut magic)?;
    if magic != 0xe0f5e1e2u32.to_le_bytes() {
        return Err("missing EROFS magic".into());
    }
    file.seek(SeekFrom::Start(json))?;
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    manifest.validate()?;
    Ok(Package {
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
) -> Result<()> {
    manifest.validate()?;
    let json = serde_json::to_vec(manifest)?;
    io::copy(elf, out)?;
    let size = io::copy(image, out)?;
    out.write_all(&json)?;
    out.write_all(HEADER)?;
    out.write_all(&(json.len() as u32).to_le_bytes())?;
    out.write_all(&size.to_le_bytes())?;
    out.write_all(&[0; 4])?;
    let pos = out.stream_position()?;
    let sum = checksum(out, pos)?;
    out.write_all(&sum)?;
    verify(out)?;
    Ok(())
}

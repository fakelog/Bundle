pub mod service;
mod signature;
mod tree_copy;
use bundle_core::{Manifest, Result};
use bundle_fs::{FilesystemBackend, tree};
use sha2::{Digest, Sha256};
pub use signature::publisher;
use std::io::{self, Read, Seek, SeekFrom, Write};
#[doc(hidden)]
pub use tree_copy::{TreeCopyLayout, preflight_tree_copy};
const HEADER: &[u8; 12] = b"BUNDLE01\x01\0\x3e\0";
const SIGNED: &[u8; 12] = b"BUNDLE01\x02\0\x3e\0";
pub const MAX_JSON: u32 = 65536;
// SHA-256 encodes the input length in bits in a 64-bit field.
const MAX_HASH_BYTES: u64 = u64::MAX / 8;
#[derive(Debug)]
pub struct Package {
    pub publisher: Option<[u8; 32]>,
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

fn prefix_hash(file: &mut (impl Read + Seek), len: u64) -> Result<Sha256> {
    file.rewind()?;
    let mut hash = Sha256::new();
    if io::copy(&mut file.take(len), &mut hash)? != len {
        return Err("truncated package".into());
    }
    Ok(hash)
}

fn check_elf_header(elf: &[u8; 20]) -> Result<()> {
    if &elf[..7] != b"\x7fELF\x02\x01\x01" || elf[18..] != [62, 0] {
        return Err("expected x86_64 ELF".into());
    }
    Ok(())
}

// Tree-v1 binds the verified ELF header and exact codec plan/data to the
// same byte stream as the outer package hash. Legacy verification below
// keeps its original order and backend checks.
fn tree_prefix_hash(file: &mut (impl Read + Seek), len: u64) -> Result<Sha256> {
    file.rewind()?;
    let mut elf = [0; 20];
    file.read_exact(&mut elf)?;
    check_elf_header(&elf)?;
    let remaining = len
        .checked_sub(elf.len() as u64)
        .ok_or("missing tree-v1 ELF prefix")?;
    let mut hash = Sha256::new();
    hash.update(elf);
    if io::copy(&mut file.take(remaining), &mut hash)? != remaining {
        return Err("truncated package".into());
    }
    Ok(hash)
}

struct HashReader<'a, R> {
    input: R,
    hash: &'a mut Sha256,
}
impl<R: Read> Read for HashReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

pub fn verify(
    file: &mut (impl Read + Seek),
    backends: &[&dyn FilesystemBackend],
) -> Result<Package> {
    verify_using(file, backends, signature::verify)
}

/// Verify with the same format, checksum, image, manifest and Ed25519 checks
/// as `verify`, but transport public signature inputs through sealed anonymous
/// memory descriptors instead of named temporary files. Requires Linux
/// memfd/procfs support; fails closed without a disk-backed fallback.
pub fn verify_memory_signature(
    file: &mut (impl Read + Seek),
    backends: &[&dyn FilesystemBackend],
) -> Result<Package> {
    verify_using(file, backends, signature::verify_memory)
}

type SignatureVerifier = fn(&Sha256, &[u8], &[u8], &[u8]) -> Result<[u8; 32]>;

// Exact existing footer section arithmetic. Tree copy preflight reuses it
// only for a recognized tree-v1 footer, without conferring any authority.
fn section_geometry(base: u64, signed: bool, len: u32, size: u64) -> Result<(u64, u64)> {
    let json = base
        .checked_sub(if signed { signature::SIZE } else { 0 })
        .ok_or("missing signature block")?
        .checked_sub(u64::from(len))
        .ok_or("manifest out of bounds")?;
    let offset = json.checked_sub(size).ok_or("image out of bounds")?;
    if len > MAX_JSON || offset < 64 || size == 0 {
        return Err("invalid section length".into());
    }
    Ok((json, offset))
}

fn verify_using(
    file: &mut (impl Read + Seek),
    backends: &[&dyn FilesystemBackend],
    verify_signature: SignatureVerifier,
) -> Result<Package> {
    let end = file.seek(SeekFrom::End(0))?;
    let hashed = end.checked_sub(32).ok_or("missing digest")?;
    if hashed > MAX_HASH_BYTES {
        return Err("package exceeds SHA-256 length range".into());
    }
    let base = end.checked_sub(64).ok_or("missing footer")?;
    file.seek(SeekFrom::Start(base))?;
    let mut footer = [0; 64];
    file.read_exact(&mut footer)?;
    let signed = &footer[..12] == SIGNED;
    if (!signed && &footer[..12] != HEADER) || footer[14..16] != [0; 2] || footer[28..32] != [0; 4]
    {
        return Err("unsupported format, architecture or filesystem".into());
    }
    let id = u16::from_le_bytes(footer[12..14].try_into()?);
    let backend = backends
        .iter()
        .find(|b| b.id() == id)
        .ok_or("unsupported filesystem")?;
    let len = u32::from_le_bytes(footer[16..20].try_into()?);
    let size = u64::from_le_bytes(footer[20..28].try_into()?);
    let (json, offset) = section_geometry(base, signed, len, size)?;
    if id == tree::ID {
        // ID4 is only recognized if the caller supplied that backend above.
        // Limit the *actual* exact section geometry before prefix hashing,
        // even for an unsigned build intended for later explicit signing.
        if backend.name() != tree::NAME {
            return Err("inconsistent tree-v1 backend".into());
        }
        tree::check_layout(offset, size, end)?;
    }
    // For tree-v1 hash only the ELF prefix first. Feed the exact same image
    // bytes into both the outer package SHA and the codec's per-file/EOF
    // verification; its retained Plan is necessarily the index just hashed.
    // Never read a second potentially inconsistent index for entry authority.
    let (mut hash, verified_tree) = if id == tree::ID {
        let mut hash = tree_prefix_hash(file, offset)?;
        let verified = {
            let mut section = HashReader {
                input: (&mut *file).take(size),
                hash: &mut hash,
            };
            let verified = tree::check_image(&mut section, size)?;
            if section.input.limit() != 0 {
                return Err("truncated tree-v1 image section".into());
            }
            verified
        };
        (hash, Some(verified))
    } else {
        (prefix_hash(file, json)?, None)
    };
    // Parse exactly the metadata bytes included in the checksum, even if
    // the input pathname is concurrently being updated.
    let mut bytes = vec![0; usize::try_from(len)?];
    file.read_exact(&mut bytes)?;
    hash.update(&bytes);
    let mut key = [0; 44];
    let mut sig = [0; 64];
    if signed {
        file.read_exact(&mut key)?;
        file.read_exact(&mut sig)?;
        hash.update(key);
    }
    let mut checksum = hash.clone();
    if signed {
        checksum.update(sig);
    }
    checksum.update(&footer[..32]);
    if checksum.finalize()[..] != footer[32..] {
        return Err("SHA-256 mismatch".into());
    }
    if id != tree::ID {
        file.rewind()?;
        let mut elf = [0; 20];
        file.read_exact(&mut elf)?;
        check_elf_header(&elf)?;
        file.seek(SeekFrom::Start(offset))?;
        backend.check_image(&mut file.take(size), size)?;
    }
    let publisher = if signed {
        Some(verify_signature(&hash, &footer[..32], &key, &sig)?)
    } else {
        None
    };
    let manifest = parse_manifest(&bytes, true)?;
    if let Some(verified) = verified_tree {
        verified.plan().require_entry(&manifest.entrypoint)?;
    }
    Ok(Package {
        publisher,
        digest: footer[32..].try_into()?,
        filesystem: backend.name(),
        manifest,
        offset,
        size,
    })
}

/// New builds require an explicit version. Legacy decoding is read-only.
pub fn native_manifest(bytes: &[u8]) -> Result<Manifest> {
    parse_manifest(bytes, false)
}

fn parse_manifest(bytes: &[u8], allow_legacy: bool) -> Result<Manifest> {
    // Serde structs also accept positional arrays. Require named fields.
    if bytes.len() > MAX_JSON as usize || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err("expected manifest object up to 65536 bytes".into());
    }
    // Only the exact 0.1.0 shape can omit the manifest version.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Legacy {
        id: String,
        entry: String,
        #[serde(default)]
        permissions: Vec<bundle_core::Permission>,
    }
    let manifest: Manifest = match serde_json::from_slice(bytes) {
        Ok(native) => native,
        Err(error) if allow_legacy => {
            let old: Legacy = serde_json::from_slice(bytes).map_err(|_| error)?;
            Manifest::new(old.id, old.entry, old.permissions)
        }
        Err(error) => return Err(error.into()),
    };
    manifest.validate()?;
    Ok(manifest)
}

struct HashWriter<W> {
    output: W,
    hash: Sha256,
    remaining: u64,
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::other("package exceeds SHA-256 length range"));
        }
        let written = self.output.write(buf)?;
        self.hash.update(&buf[..written]);
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

// Tree-only streaming guard: never write an excess byte. At the exact
// limit read at most one further byte to distinguish EOF from overflow.
// Callers still verify the complete actual output before publication.
fn copy_tree_section(input: &mut impl Read, out: &mut impl Write, limit: u64) -> Result<u64> {
    let copied = io::copy(&mut (&mut *input).take(limit), out)?;
    if copied == limit && io::copy(&mut input.take(1), &mut io::sink())? != 0 {
        return Err("tree-v1 source exceeds section byte bound".into());
    }
    Ok(copied)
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
    let len = u32::try_from(json.len())?;
    if len > MAX_JSON {
        return Err("manifest too large".into());
    }
    let id = backend.id();
    let mut writer = HashWriter {
        output: &mut *out,
        hash: Sha256::new(),
        remaining: MAX_HASH_BYTES,
    };
    let size = if id == tree::ID {
        if backend.name() != tree::NAME {
            return Err("inconsistent tree-v1 backend".into());
        }
        let prefix = copy_tree_section(elf, &mut writer, tree::MAX_PREFIX_BYTES)?;
        let size = copy_tree_section(image, &mut writer, tree::MAX_IMAGE_BYTES)?;
        let total = prefix
            .checked_add(size)
            .and_then(|n| n.checked_add(u64::from(len)))
            .and_then(|n| n.checked_add(64))
            .ok_or("tree-v1 package layout overflow")?;
        tree::check_layout(prefix, size, total)?;
        size
    } else {
        io::copy(elf, &mut writer)?;
        io::copy(image, &mut writer)?
    };
    writer.write_all(&json)?;
    writer.write_all(HEADER)?;
    writer.write_all(&id.to_le_bytes())?;
    writer.write_all(&[0; 2])?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&size.to_le_bytes())?;
    writer.write_all(&[0; 4])?;
    let digest = writer.hash.finalize();
    out.write_all(&digest)?;
    verify(out, &[backend])?;
    Ok(())
}

pub fn sign(
    source: &mut std::fs::File,
    private: &std::path::Path,
    output: &std::path::Path,
    backends: &[&dyn FilesystemBackend],
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let observed = source.metadata()?;
    // Refuse recognized oversized or malformed tree geometry before creating
    // the signing staging file, never treat this observation as verified.
    let tree_layout = preflight_tree_copy(source, &observed)?;
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut out = tempfile::NamedTempFile::new_in(dir)?;
    source.rewind()?;
    if let Some(layout) = &tree_layout {
        // The original unsigned footer must still match the actual staging
        // file before generic verification and any signing mutation.
        layout.copy_bounded(source, out.as_file_mut())?;
    } else {
        io::copy(source, out.as_file_mut())?;
    }
    let package = verify(out.as_file_mut(), backends)?;
    if let Some(layout) = &tree_layout {
        layout.check_verified(&package)?;
    }
    let expected_tree = if package.filesystem == tree::NAME {
        Some(signature::sign_tree(
            out.as_file_mut(),
            &package,
            private,
            tree_layout.as_ref().map(TreeCopyLayout::sampled_footer),
        )?)
    } else {
        signature::sign(out.as_file_mut(), &package, private)?;
        None
    };
    let signed = verify(out.as_file_mut(), backends)?;
    if let Some((digest, publisher)) = expected_tree
        && (signed.filesystem != tree::NAME
            || signed.publisher != Some(publisher)
            || signed.digest != digest
            || signed.offset != package.offset
            || signed.size != package.size)
    {
        return Err("signed copy differs from exact verified tree-v1 signing result".into());
    }
    out.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o700))?;
    out.persist_noclobber(output)?;
    Ok(())
}

#[test]
fn hashes_only_written_bytes_and_rejects_length_overflow() {
    let mut buf = [0; 3];
    let mut writer = HashWriter {
        output: &mut buf[..],
        hash: Sha256::new(),
        remaining: 4,
    };
    assert_eq!(writer.write(b"abcd").unwrap(), 3);
    assert_eq!(writer.remaining, 1);
    assert!(writer.write(b"de").is_err());
    assert_eq!(writer.hash.finalize(), Sha256::digest(b"abc"));
}

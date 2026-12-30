//! Separate, non-executable service-v1 artifact. The desktop Bundle
//! verifier deliberately rejects this prefix and schema. A checked artifact
//! is not an installed service, an approved publisher, or launch authority.
use super::{
    HEADER, HashReader, HashWriter, MAX_HASH_BYTES, MAX_JSON, SIGNED, copy_tree_section,
    section_geometry, signature,
};
use bundle_core::{Result, service::Manifest};
use bundle_fs::tree;
use sha2::{Digest, Sha256};
mod publish;

use std::{
    fs::{File, Permissions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt, PermissionsExt},
    },
    path::Path,
};

pub const PREFIX: [u8; 64] = {
    let mut bytes = [0; 64];
    let magic = *b"BNDLSVC1";
    let mut index = 0;
    while index < magic.len() {
        bytes[index] = magic[index];
        index += 1;
    }
    bytes
};
pub const IMAGE_OFFSET: u64 = PREFIX.len() as u64;
pub const MAX_PACKAGE_BYTES: u64 =
    IMAGE_OFFSET + tree::MAX_IMAGE_BYTES + MAX_JSON as u64 + signature::SIZE + 64;
/// systemd v257 RootDirectory populates these before the read-only remount.
/// Require signed actual directories so it cannot create missing paths or
/// convenience symlinks. They may contain application files.
pub const REQUIRED_BASE_DIRECTORIES: &[&str] = &["usr", "bin", "lib", "sbin", "lib64"];
pub const RESERVED_DIRECTORIES: &[&str] = &[
    "dev",
    "proc",
    "sys",
    "run",
    "tmp",
    "var/tmp",
    "var/lib/bundle-state",
    "etc/bundle-config",
    "home",
    "root",
];
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const INVALID: &str = "invalid service Bundle framing";
const CHANGED: &str = "service Bundle changed while taking immutable snapshot";
const ELF: &str = "service entrypoint must be a static x86_64 ELF executable";

/// Parse actual JSON into the separate typed service manifest. The core
/// decoder requires named objects, exact literal enums and every field.
pub fn native_manifest(bytes: &[u8]) -> Result<Manifest> {
    if bytes.len() > MAX_JSON as usize || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err("expected service manifest JSON object up to 65536 bytes".into());
    }
    let manifest: Manifest = serde_json::from_slice(bytes)?;
    manifest.validate()?;
    Ok(manifest)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Framing {
    len: u64,
    footer: [u8; 64],
    signed: bool,
    manifest_len: u32,
    image_size: u64,
}

impl Framing {
    fn read(file: &mut File, len: u64) -> Result<Self> {
        if !(IMAGE_OFFSET + 64..=MAX_PACKAGE_BYTES).contains(&len) {
            return Err(INVALID.into());
        }
        let mut prefix = [0; PREFIX.len()];
        file.rewind()?;
        file.read_exact(&mut prefix)?;
        if prefix != PREFIX {
            return Err("expected non-executable service Bundle prefix".into());
        }
        let base = len.checked_sub(64).ok_or(INVALID)?;
        file.seek(SeekFrom::Start(base))?;
        let mut footer = [0; 64];
        file.read_exact(&mut footer)?;
        let signed = &footer[..12] == SIGNED;
        if (!signed && &footer[..12] != HEADER)
            || u16::from_le_bytes(footer[12..14].try_into()?) != tree::ID
            || footer[14..16] != [0; 2]
            || footer[28..32] != [0; 4]
        {
            return Err(INVALID.into());
        }
        let manifest_len = u32::from_le_bytes(footer[16..20].try_into()?);
        let image_size = u64::from_le_bytes(footer[20..28].try_into()?);
        let (_, offset) = section_geometry(base, signed, manifest_len, image_size)?;
        if offset != IMAGE_OFFSET {
            return Err(INVALID.into());
        }
        tree::check_layout(offset, image_size, len)?;
        Ok(Self {
            len,
            footer,
            signed,
            manifest_len,
            image_size,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    len: u64,
    dev: u64,
    ino: u64,
    mount: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
    links: u64,
}
const STAMP_MASK: u32 = libc::STATX_TYPE
    | libc::STATX_MODE
    | libc::STATX_INO
    | libc::STATX_MNT_ID
    | libc::STATX_UID
    | libc::STATX_GID
    | libc::STATX_NLINK
    | libc::STATX_SIZE
    | libc::STATX_MTIME
    | libc::STATX_CTIME;

pub fn require_native_filesystem(file: &File) -> Result<()> {
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs writes this record for a live FD on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // Match the existing conservative tree author local-filesystem
    // policy. No FUSE, inactive autofs, pseudo or network filesystem.
    match unsafe { fs.assume_init() }.f_type as u32 {
        0x0000ef53 | 0x58465342 | 0x9123683e | 0xf2f52010 | 0x2fc12fc1 | 0x794c7630
        | 0x01021994 | 0x858458f6 | 0xe0f5e1e2 | 0x73717368 | 0x3434 | 0x3153464a | 0x24051905
        | 0xca451a4e => Ok(()),
        _ => Err("service input/output requires a supported native filesystem".into()),
    }
}

/// Metadata-only classification of an actual descriptor, including O_PATH.
/// Explicit host openers call this BEFORE reopening a selected regular inode
/// for data. It confers no package authenticity or path authority.
#[doc(hidden)]
pub fn require_native_regular_input(file: &File) -> Result<()> {
    require_native_filesystem(file)?;
    if !file.metadata()?.is_file() {
        return Err("expected regular service Bundle input".into());
    }
    Ok(())
}

impl Stamp {
    fn read(file: &File) -> Result<Self> {
        // Repeat the same classification for direct held-file callers.
        require_native_regular_input(file)?;
        let m = file.metadata()?;
        let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: AT_EMPTY_PATH selects this exact held descriptor, no path
        // resolution; a successful statx initializes the supplied record.
        if unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                STAMP_MASK,
                stat.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let stat = unsafe { stat.assume_init() };
        if !m.is_file()
            || stat.stx_mask & STAMP_MASK != STAMP_MASK
            || m.dev() != libc::makedev(stat.stx_dev_major, stat.stx_dev_minor)
            || m.ino() != stat.stx_ino
            || m.mode() != u32::from(stat.stx_mode)
            || m.len() != stat.stx_size
            || m.uid() != stat.stx_uid
            || m.gid() != stat.stx_gid
            || m.nlink() != u64::from(stat.stx_nlink)
            || (m.mtime(), m.mtime_nsec())
                != (stat.stx_mtime.tv_sec, i64::from(stat.stx_mtime.tv_nsec))
            || (m.ctime(), m.ctime_nsec())
                != (stat.stx_ctime.tv_sec, i64::from(stat.stx_ctime.tv_nsec))
        {
            return Err("expected stable native regular service Bundle input".into());
        }
        Ok(Self {
            len: m.len(),
            dev: m.dev(),
            ino: m.ino(),
            mount: stat.stx_mnt_id,
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            links: m.nlink(),
        })
    }
}

fn still_sealed(file: &File, len: u64) -> Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: these fcntl calls query attributes of the held descriptor.
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    let meta = file.metadata()?;
    if seals < 0
        || flags < 0
        || seals & SEALS != SEALS
        || flags & libc::FD_CLOEXEC == 0
        || fd < 3
        || !meta.is_file()
        || meta.nlink() != 0
        || meta.len() != len
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(
            "service verification requires the exact fully sealed private memory file".into(),
        );
    }
    Ok(())
}

fn sealed_copy(source: &mut File) -> Result<(File, Framing)> {
    let stamp = Stamp::read(source)?;
    let framing = Framing::read(source, stamp.len)?;
    // The actual length, prefix, footer and exact section geometry were
    // bounded before any anonymous allocation or full stream copy.
    if Stamp::read(source)? != stamp {
        return Err(CHANGED.into());
    }
    // SAFETY: fixed NUL-terminated name and defined flags; success returns a
    // new owned memory-file descriptor. Never choose a named disk fallback.
    let fd = unsafe {
        libc::memfd_create(
            c"bundle-service-snapshot".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: memfd_create succeeded and returned an owned descriptor.
    let mut snapshot = unsafe { File::from_raw_fd(fd) };
    if fd < 3 {
        // SAFETY: this live descriptor is duplicated above closed stdio
        // slots while retaining CLOEXEC; assignment drops only the old FD.
        let high = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if high < 0 {
            return Err(io::Error::last_os_error().into());
        }
        snapshot = unsafe { File::from_raw_fd(high) };
    }
    snapshot.set_permissions(Permissions::from_mode(0o600))?;
    source.rewind()?;
    if io::copy(&mut (&mut *source).take(stamp.len), &mut snapshot)? != stamp.len
        || source.read(&mut [0; 1])? != 0
        || Stamp::read(source)? != stamp
        || Framing::read(source, stamp.len)? != framing
        || Stamp::read(source)? != stamp
    {
        return Err(CHANGED.into());
    }
    // SAFETY: F_ADD_SEALS takes an integer mask for this newly owned memfd.
    if unsafe { libc::fcntl(snapshot.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    still_sealed(&snapshot, stamp.len)?;
    if Framing::read(&mut snapshot, stamp.len)? != framing {
        return Err(CHANGED.into());
    }
    Ok((snapshot, framing))
}

fn check_reserved(plan: &tree::Plan) -> Result<()> {
    for base in REQUIRED_BASE_DIRECTORIES {
        if !plan
            .entries()
            .iter()
            .any(|e| e.path() == *base && e.is_dir())
        {
            return Err(format!("service tree requires explicit base directory {base}").into());
        }
    }
    for reserved in RESERVED_DIRECTORIES {
        if !plan
            .entries()
            .iter()
            .any(|e| e.path() == *reserved && e.is_dir())
            || plan.entries().iter().any(|e| {
                e.path()
                    .strip_prefix(*reserved)
                    .is_some_and(|tail| tail.starts_with('/'))
            })
        {
            return Err(format!("service tree requires empty directory {reserved}").into());
        }
    }
    Ok(())
}

fn u16_at(bytes: &[u8], index: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes.get(index..index + 2).ok_or(ELF)?.try_into()?,
    ))
}
fn u32_at(bytes: &[u8], index: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes.get(index..index + 4).ok_or(ELF)?.try_into()?,
    ))
}
fn u64_at(bytes: &[u8], index: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes.get(index..index + 8).ok_or(ELF)?.try_into()?,
    ))
}

fn read_range(file: &File, range: &tree::FileRange, relative: u64, bytes: &mut [u8]) -> Result<()> {
    if relative
        .checked_add(bytes.len() as u64)
        .is_none_or(|end| end > range.len())
    {
        return Err("service tree read exceeds verified file range".into());
    }
    let offset = IMAGE_OFFSET
        .checked_add(range.offset())
        .and_then(|n| n.checked_add(relative))
        .ok_or("service tree range overflow")?;
    file.read_exact_at(bytes, offset)?;
    Ok(())
}

/// Inspect the exact verified entry file without executing it. For v1 the
/// deliberately narrow profile admits conventional static ET_EXEC only;
/// static PIE and dynamic relocation/linker metadata are not supported.
fn check_static_entry(file: &File, range: &tree::FileRange) -> Result<()> {
    check_static_elf(range.len(), |relative, bytes| {
        read_range(file, range, relative, bytes)
    })
}

/// Bound matches the installed guard staging and its own admission check.
pub const MAX_SERVICE_GUARD_BYTES: u64 = 32 * 1024 * 1024;

/// Structural check of an ordinary held static guard file, not a path
/// lookup, signature, ownership proof or launch authority. Callers separately
/// authenticate the exact native original FD, stamp, mode, hash and mount.
/// The service image's existing range reader uses the same ELF validator.
pub fn check_static_service_guard(file: &File, len: u64) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != len || !(64..=MAX_SERVICE_GUARD_BYTES).contains(&len) {
        return Err(ELF.into());
    }
    check_static_elf(len, |relative, bytes| {
        if relative
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > len)
        {
            return Err(ELF.into());
        }
        file.read_exact_at(bytes, relative)?;
        Ok(())
    })
}

fn check_static_elf(len: u64, mut read: impl FnMut(u64, &mut [u8]) -> Result<()>) -> Result<()> {
    let mut header = [0; 64];
    read(0, &mut header).map_err(|_| ELF)?;
    if &header[..7] != b"\x7fELF\x02\x01\x01"
        || !matches!(header[7], 0 | 3)
        || header[8] != 0
        || u16_at(&header, 16)? != 2 // ET_EXEC
        || u16_at(&header, 18)? != 62 // EM_X86_64
        || u32_at(&header, 20)? != 1
        || u32_at(&header, 48)? != 0
        || u16_at(&header, 52)? != 64
        || u16_at(&header, 54)? != 56
    {
        return Err(ELF.into());
    }
    let entry = u64_at(&header, 24)?;
    let phoff = u64_at(&header, 32)?;
    let phnum = u64::from(u16_at(&header, 56)?);
    if phoff < 64
        || !(1..=128).contains(&phnum)
        || phoff.checked_add(phnum * 56).is_none_or(|end| end > len)
    {
        return Err(ELF.into());
    }
    let mut exec_entry = false;
    for index in 0..phnum {
        let mut ph = [0; 56];
        read(phoff + index * 56, &mut ph).map_err(|_| ELF)?;
        let kind = u32_at(&ph, 0)?;
        if matches!(kind, 2 | 3) {
            // PT_DYNAMIC / PT_INTERP
            return Err(ELF.into());
        }
        let offset = u64_at(&ph, 8)?;
        let vaddr = u64_at(&ph, 16)?;
        let filesz = u64_at(&ph, 32)?;
        let memsz = u64_at(&ph, 40)?;
        let align = u64_at(&ph, 48)?;
        if offset.checked_add(filesz).is_none_or(|end| end > len) {
            return Err(ELF.into());
        }
        if kind == 1 {
            // PT_LOAD
            if filesz > memsz
                || vaddr.checked_add(memsz).is_none()
                || (align > 1 && (!align.is_power_of_two() || offset % align != vaddr % align))
            {
                return Err(ELF.into());
            }
            if u32_at(&ph, 4)? & 1 != 0
                && (vaddr..vaddr.checked_add(filesz).ok_or(ELF)?).contains(&entry)
            {
                exec_entry = true;
            }
        }
    }
    if !exec_entry {
        return Err(ELF.into());
    }
    Ok(())
}

/// Metadata of one exact fully verified service artifact. Private fields
/// prevent constructing a purported result from an arbitrary manifest/Plan.
#[derive(Debug)]
pub struct ServicePackage {
    manifest: Manifest,
    manifest_bytes: Vec<u8>,
    digest: [u8; 32],
    publisher: Option<[u8; 32]>,
    size: u64,
    plan: tree::Plan,
}
impl ServicePackage {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn key(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn publisher(&self) -> Option<&[u8; 32]> {
        self.publisher.as_ref()
    }
    pub fn offset(&self) -> u64 {
        IMAGE_OFFSET
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn plan(&self) -> &tree::Plan {
        &self.plan
    }
}

fn verify_held(snapshot: &mut File, framing: Framing) -> Result<ServicePackage> {
    still_sealed(snapshot, framing.len)?;
    if Framing::read(snapshot, framing.len)? != framing {
        return Err(CHANGED.into());
    }
    snapshot.rewind()?;
    let mut actual_prefix = [0; PREFIX.len()];
    snapshot.read_exact(&mut actual_prefix)?;
    if actual_prefix != PREFIX {
        return Err(INVALID.into());
    }
    let mut hash = Sha256::new();
    hash.update(actual_prefix);
    let verified = {
        // Same exact tree image bytes feed both outer digest and the
        // canonical codec. Retain the Plan from that exact verified stream.
        let mut section = HashReader {
            input: (&mut *snapshot).take(framing.image_size),
            hash: &mut hash,
        };
        let verified = tree::check_image(&mut section, framing.image_size)?;
        if section.input.limit() != 0 {
            return Err(INVALID.into());
        }
        verified
    };
    let mut bytes = vec![0; framing.manifest_len as usize];
    snapshot.read_exact(&mut bytes)?;
    hash.update(&bytes);
    let mut key = [0; 44];
    let mut sig = [0; 64];
    if framing.signed {
        snapshot.read_exact(&mut key)?;
        snapshot.read_exact(&mut sig)?;
        hash.update(key);
    }
    let mut footer = [0; 64];
    snapshot.read_exact(&mut footer)?;
    if footer != framing.footer || snapshot.read(&mut [0; 1])? != 0 {
        return Err(INVALID.into());
    }
    let mut checksum = hash.clone();
    if framing.signed {
        checksum.update(sig);
    }
    checksum.update(&footer[..32]);
    if checksum.finalize()[..] != footer[32..] {
        return Err("service Bundle SHA-256 mismatch".into());
    }
    // Same fixed OpenSSL verifier/signature domain as the desktop format,
    // but always use sealed anonymous public signature inputs, even for an
    // unprivileged verifier. No caller TMPDIR or disk fallback.
    let publisher = if framing.signed {
        Some(signature::verify_memory(&hash, &footer[..32], &key, &sig)?)
    } else {
        None
    };
    let manifest = native_manifest(&bytes)?;
    if serde_json::to_vec(&manifest)? != bytes {
        return Err("service package manifest is not canonical JSON".into());
    }
    let plan = verified.into_plan();
    check_reserved(&plan)?;
    let entry = plan.require_entry(&manifest.entrypoint)?;
    check_static_entry(snapshot, entry.file().ok_or(ELF)?)?;
    still_sealed(snapshot, framing.len)?;
    Ok(ServicePackage {
        manifest,
        manifest_bytes: bytes,
        digest: footer[32..].try_into()?,
        publisher,
        size: framing.image_size,
        plan,
    })
}

/// Owns the original fully sealed anonymous package image and the exact
/// checked metadata. No mutable handle, authority to launch, path reopen or
/// alternative image is exposed. Unsigned snapshots support safe structural
/// inspection/signing only; a manager must independently require and trust
/// the exact publisher and apply its own root authorization.
pub struct VerifiedServiceSnapshot {
    file: File,
    framing: Framing,
    package: ServicePackage,
}
impl VerifiedServiceSnapshot {
    pub fn load(source: &mut File) -> Result<Self> {
        let (mut file, framing) = sealed_copy(source)?;
        let package = verify_held(&mut file, framing)?;
        Ok(Self {
            file,
            framing,
            package,
        })
    }

    pub fn package(&self) -> &ServicePackage {
        &self.package
    }

    /// Require a cryptographically verified signer, not administrator trust.
    pub fn require_signed(&self) -> Result<&[u8; 32]> {
        self.package
            .publisher()
            .ok_or_else(|| "service Bundle must be signed".into())
    }

    pub fn len(&self) -> u64 {
        self.framing.len
    }

    pub fn is_empty(&self) -> bool {
        self.framing.len == 0
    }

    /// Copy exactly the immutable verified artifact; no source path reread.
    pub fn copy_bundle(&self, out: &mut impl Write) -> Result<()> {
        still_sealed(&self.file, self.framing.len)?;
        let mut buffer = [0; 64 * 1024];
        let mut offset = 0u64;
        while offset < self.framing.len {
            let count = (self.framing.len - offset).min(buffer.len() as u64) as usize;
            self.file.read_exact_at(&mut buffer[..count], offset)?;
            out.write_all(&buffer[..count])?;
            offset += count as u64;
        }
        still_sealed(&self.file, self.framing.len)
    }

    /// Copy one exact canonical regular file described by this retained
    /// Plan. Directory or unknown paths fail without opening any host path.
    /// Caller must publish only after all staging writes and checks succeed.
    pub fn copy_file(&self, path: &str, out: &mut impl Write) -> Result<()> {
        still_sealed(&self.file, self.framing.len)?;
        let plan = self.package.plan();
        let index = plan
            .entries()
            .binary_search_by(|entry| entry.path().as_bytes().cmp(path.as_bytes()))
            .map_err(|_| "unknown service tree file")?;
        let range = plan.entries()[index]
            .file()
            .ok_or("expected regular service tree file")?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        let mut offset = 0u64;
        while offset < range.len() {
            let count = (range.len() - offset).min(buffer.len() as u64) as usize;
            read_range(&self.file, range, offset, &mut buffer[..count])?;
            hash.update(&buffer[..count]);
            out.write_all(&buffer[..count])?;
            offset += count as u64;
        }
        let digest: [u8; 32] = hash.finalize().into();
        if &digest != range.digest() {
            return Err("verified service tree file changed".into());
        }
        still_sealed(&self.file, self.framing.len)
    }
}

/// All service verification paths use the exact immutable snapshot and the
/// memory-only signature verifier. This is the explicit service counterpart
/// of the existing desktop verifier.
pub fn verify(source: &mut File) -> Result<VerifiedServiceSnapshot> {
    VerifiedServiceSnapshot::load(source)
}

/// Write a canonical unsigned service artifact into an empty regular
/// staging file. Final immutable verification is mandatory before success.
pub fn assemble(out: &mut File, image: &mut impl Read, manifest: &Manifest) -> Result<()> {
    manifest.validate()?;
    let meta = out.metadata()?;
    if !meta.is_file() || meta.len() != 0 || meta.mode() & 0o111 != 0 {
        return Err("expected empty non-executable regular service staging file".into());
    }
    let json = serde_json::to_vec(manifest)?;
    let len = u32::try_from(json.len())?;
    if len > MAX_JSON {
        return Err("service manifest too large".into());
    }
    out.rewind()?;
    let mut writer = HashWriter {
        output: &mut *out,
        hash: Sha256::new(),
        remaining: MAX_HASH_BYTES,
    };
    writer.write_all(&PREFIX)?;
    let size = copy_tree_section(image, &mut writer, tree::MAX_IMAGE_BYTES)?;
    let total = IMAGE_OFFSET
        .checked_add(size)
        .and_then(|n| n.checked_add(u64::from(len)))
        .and_then(|n| n.checked_add(64))
        .ok_or(INVALID)?;
    tree::check_layout(IMAGE_OFFSET, size, total)?;
    writer.write_all(&json)?;
    writer.write_all(HEADER)?;
    writer.write_all(&tree::ID.to_le_bytes())?;
    writer.write_all(&[0; 2])?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&size.to_le_bytes())?;
    writer.write_all(&[0; 4])?;
    let digest: [u8; 32] = writer.hash.finalize().into();
    out.write_all(&digest)?;
    let actual = verify(out)?;
    if actual.package().digest() != &digest
        || actual.package().publisher().is_some()
        || actual.package().size() != size
        || actual.package().manifest() != manifest
        || actual.package().manifest_bytes() != json.as_slice()
        || actual.len() != total
    {
        return Err("assembled service differs from intended artifact".into());
    }
    Ok(())
}

/// Authoring only; root verification above never calls this path. Sign the
/// exact unsigned immutable snapshot with the existing signature domain,
/// reverify the actual signed stage, and publish non-executable without
/// replacing any destination.
pub fn sign(source: &mut File, private: &Path, output: &Path) -> Result<()> {
    require_author()?;
    let unsigned = verify(source)?;
    if unsigned.package().publisher().is_some() {
        return Err("service Bundle is already signed".into());
    }
    let mut stage = publish::DataStage::new(output)?;
    unsigned.copy_bundle(stage.file_mut())?;
    let before = unsigned.package();
    let (digest, publisher) = signature::sign_checked_tree(
        stage.file_mut(),
        *before.digest(),
        before.offset(),
        before.size(),
        private,
        Some(&unsigned.framing.footer),
    )?;
    let expected_stage = stage.current()?;
    let actual = verify(stage.file_mut())?;
    let package = actual.package();
    if package.digest() != &digest
        || package.publisher() != Some(&publisher)
        || package.manifest_bytes() != before.manifest_bytes()
        || package.offset() != before.offset()
        || package.size() != before.size()
        || package.plan() != before.plan()
        || stage.current()? != expected_stage
    {
        return Err("signed service differs from exact verified unsigned artifact".into());
    }
    stage.publish(expected_stage)?;
    Ok(())
}

/// Privileged verification is separate from authoring. Reject elevated or
/// mismatched real/effective/saved identities before any signing temp/key
/// path operations, and in the CLI before pack/sign path acquisition.
pub fn require_author() -> Result<()> {
    let (mut uid, mut euid, mut suid) = (0, 0, 0);
    let (mut gid, mut egid, mut sgid) = (0, 0, 0);
    // SAFETY: all pointers refer to writable ID values.
    if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
        || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if uid == 0 || uid != euid || uid != suid || gid != egid || gid != sgid {
        return Err("service authoring must run as an ordinary non-root user".into());
    }
    Ok(())
}

//! Static capability check of the exact held loader ELF, not a signature,
//! origin, kernel/ABI compatibility or runtime-readiness check.
use bundle_core::Result;
use bundle_fs::tree;
use std::{
    fs::{File, Metadata},
    os::unix::fs::{FileExt, MetadataExt},
};

const INVALID: &str = "tree-v1 loader capability not confirmed in a bounded ELF64 program note";
const ELF_HEADER: usize = 64;
const PH_SIZE: usize = 56;
const MAX_PH: usize = 128;
const MAX_NOTE_BYTES: usize = 256 * 1024;
const MAX_NOTES: usize = 4096;
const NOTE_OWNER: &[u8] = b"BundleTree\0";
const NOTE_TYPE: u32 = 0x42544e31;
const NOTE_VALUE: &[u8] = b"BNDL-TREE-V1-001";
// Exact recognized footer headers of the current x86-64 Bundle v1/v2
// containers (bundle-format HEADER/SIGNED). This is only a conservative
// refusal to use an already packaged artifact as a standalone loader,
// not verification of that package or a substitute for the format parser.
const BUNDLE_V1: &[u8; 12] = b"BUNDLE01\x01\0\x3e\0";
const BUNDLE_V2: &[u8; 12] = b"BUNDLE01\x02\0\x3e\0";
const BUNDLE_FOOTER: u64 = 64;

#[derive(Eq, PartialEq)]
struct Stamp {
    len: u64,
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl Stamp {
    fn new(meta: Metadata) -> Result<Self> {
        if !meta.is_file() || meta.len() < ELF_HEADER as u64 || meta.len() > tree::MAX_PREFIX_BYTES
        {
            return Err(INVALID.into());
        }
        Ok(Self {
            len: meta.len(),
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            links: meta.nlink(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}
fn le16(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at.checked_add(2).ok_or(INVALID)?)
            .ok_or(INVALID)?
            .try_into()?,
    ))
}
fn le32(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at.checked_add(4).ok_or(INVALID)?)
            .ok_or(INVALID)?
            .try_into()?,
    ))
}
fn le64(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at.checked_add(8).ok_or(INVALID)?)
            .ok_or(INVALID)?
            .try_into()?,
    ))
}
fn end(at: u64, len: u64, limit: u64) -> Result<u64> {
    let end = at.checked_add(len).ok_or(INVALID)?;
    if end > limit {
        return Err(INVALID.into());
    }
    Ok(end)
}
fn aligned(value: usize, alignment: usize) -> Result<usize> {
    let mask = alignment.checked_sub(1).ok_or(INVALID)?;
    Ok(value.checked_add(mask).ok_or(INVALID)? & !mask)
}
fn notes(bytes: &[u8], alignment: usize, count: &mut usize, matches: &mut usize) -> Result<()> {
    let mut cursor = 0usize;
    // ELF notes have a 12-byte header and padded name/descriptor records.
    // For ordinary Linux notes use four-byte alignment, and support
    // eight-byte-aligned ELF64 note segments explicitly. The segment
    // itself is aligned, so all these relative offsets are exact.
    // Never search section names or arbitrary bytes.
    while cursor < bytes.len() {
        *count = (*count).checked_add(1).ok_or(INVALID)?;
        if *count > MAX_NOTES {
            return Err(INVALID.into());
        }
        let header_end = cursor.checked_add(12).ok_or(INVALID)?;
        let header = bytes.get(cursor..header_end).ok_or(INVALID)?;
        let namesz = usize::try_from(le32(header, 0)?)?;
        let descsz = usize::try_from(le32(header, 4)?)?;
        let kind = le32(header, 8)?;
        let name_end = header_end.checked_add(namesz).ok_or(INVALID)?;
        let desc_start = aligned(name_end, alignment)?;
        let desc_end = desc_start.checked_add(descsz).ok_or(INVALID)?;
        let next = aligned(desc_end, alignment)?;
        let name = bytes.get(header_end..name_end).ok_or(INVALID)?;
        let desc = bytes.get(desc_start..desc_end).ok_or(INVALID)?;
        let padding1 = bytes.get(name_end..desc_start).ok_or(INVALID)?;
        let padding2 = bytes.get(desc_end..next).ok_or(INVALID)?;
        if name == NOTE_OWNER {
            if kind != NOTE_TYPE
                || desc != NOTE_VALUE
                || padding1.iter().chain(padding2).any(|byte| *byte != 0)
            {
                return Err(INVALID.into());
            }
            *matches = (*matches).checked_add(1).ok_or(INVALID)?;
            if *matches != 1 {
                return Err(INVALID.into());
            }
        }
        cursor = next;
    }
    if cursor != bytes.len() {
        return Err(INVALID.into());
    }
    Ok(())
}

/// Check a held standalone regular ELF64 little-endian x86-64 runtime prefix.
/// The same trusted sibling release must still be supplied by the caller;
/// finding the exact note does not authenticate the loader or prove it
/// runs. All reads are positional and bounded, including error paths, so
/// the caller's existing offset is never moved. The caller must retain
/// this exact descriptor, and separately bind the assembled prefix bytes.
pub fn check_loader_capability(loader: &mut File) -> Result<()> {
    let saved = Stamp::new(loader.metadata()?)?;
    // Recognized supported Bundle framing at the exact trailing footer
    // means this is not a standalone sibling loader. Refuse even if
    // other footer geometry or signature bytes are invalid.
    let mut tail = [0u8; BUNDLE_FOOTER as usize];
    loader.read_exact_at(
        &mut tail,
        saved.len.checked_sub(BUNDLE_FOOTER).ok_or(INVALID)?,
    )?;
    if &tail[..12] == BUNDLE_V1 || &tail[..12] == BUNDLE_V2 {
        return Err("tree-v1 requires a standalone loader, not an assembled Bundle".into());
    }
    let mut header = [0u8; ELF_HEADER];
    loader.read_exact_at(&mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[4] != 2
        || header[5] != 1
        || header[6] != 1
        || !matches!(le16(&header, 16)?, 2 | 3)
        || le16(&header, 18)? != 62
        || le32(&header, 20)? != 1
        || usize::from(le16(&header, 52)?) != ELF_HEADER
        || usize::from(le16(&header, 54)?) != PH_SIZE
    {
        return Err(INVALID.into());
    }
    let entry = le64(&header, 24)?;
    let table = le64(&header, 32)?;
    let count = usize::from(le16(&header, 56)?);
    if table < ELF_HEADER as u64 || table % 8 != 0 || !(1..=MAX_PH).contains(&count) {
        return Err(INVALID.into());
    }
    let table_len = count.checked_mul(PH_SIZE).ok_or(INVALID)?;
    let table_end = end(table, table_len as u64, saved.len)?;
    let mut programs = vec![0; table_len];
    loader.read_exact_at(&mut programs, table)?;
    let mut ranges = Vec::new();
    let mut executable = false;
    let mut total = 0usize;
    for ph in programs.as_chunks::<PH_SIZE>().0 {
        let kind = le32(ph, 0)?;
        let flags = le32(ph, 4)?;
        let off = le64(ph, 8)?;
        let addr = le64(ph, 16)?;
        let size = le64(ph, 32)?;
        let mem = le64(ph, 40)?;
        let align = le64(ph, 48)?;
        if align > 1 && !align.is_power_of_two() {
            return Err(INVALID.into());
        }
        let stop = end(off, size, saved.len)?;
        if kind == 1 {
            // PT_LOAD: the declared entry must lie in executable file bytes.
            if size > mem || (align > 1 && off % align != addr % align) {
                return Err(INVALID.into());
            }
            addr.checked_add(mem).ok_or(INVALID)?;
            if flags & 1 != 0
                && size > 0
                && entry >= addr
                && entry < addr.checked_add(size).ok_or(INVALID)?
            {
                executable = true;
            }
        } else if kind == 4 {
            // PT_NOTE
            if size == 0
                || off % 4 != 0
                || !matches!(align, 0 | 1 | 2 | 4 | 8)
                || off < ELF_HEADER as u64
                || (off < table_end && stop > table)
                || ranges.iter().any(|(a, b, _)| off < *b && stop > *a)
            {
                return Err(INVALID.into());
            }
            let note_alignment = if align == 8 { 8 } else { 4 };
            if off % note_alignment as u64 != 0 {
                return Err(INVALID.into());
            }
            total = total.checked_add(usize::try_from(size)?).ok_or(INVALID)?;
            if total > MAX_NOTE_BYTES {
                return Err(INVALID.into());
            }
            ranges.push((off, stop, note_alignment));
        }
    }
    if !executable || ranges.is_empty() {
        return Err(INVALID.into());
    }
    let (mut number, mut found) = (0usize, 0usize);
    for (start, stop, alignment) in ranges {
        let mut bytes = vec![0; usize::try_from(stop - start)?];
        loader.read_exact_at(&mut bytes, start)?;
        notes(&bytes, alignment, &mut number, &mut found)?;
    }
    if found != 1 || Stamp::new(loader.metadata()?)? != saved {
        return Err(INVALID.into());
    }
    Ok(())
}

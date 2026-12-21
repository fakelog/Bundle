use std::io::{self, Read, Seek, SeekFrom};

#[derive(Debug, PartialEq, Eq)]
pub struct Payload {
    pub offset: u64,
    pub len: u64,
}

const ELF_HEADER: u64 = 64;
const SECTION_HEADER: u64 = 64;
const SUPERBLOCK: u64 = 96;
const SHT_NOBITS: u32 = 8;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn end_within(offset: u64, size: u64, limit: u64) -> io::Result<u64> {
    offset
        .checked_add(size)
        .filter(|&end| end <= limit)
        .ok_or_else(|| invalid("AppImage extent exceeds input"))
}

/// Locate the bounded SquashFS span; this does not validate the filesystem tree.
/// Like the upstream Type 2 runtime, derive the offset from the ELF section
/// table and last section rather than scanning the input for SquashFS magic.
pub fn locate<R: Read + Seek>(input: &mut R) -> io::Result<Payload> {
    let file_len = input.seek(SeekFrom::End(0))?;
    input.seek(SeekFrom::Start(0))?;
    let mut header = [0; ELF_HEADER as usize];
    input.read_exact(&mut header)?;
    if &header[..7] != b"\x7fELF\x02\x01\x01"
        || &header[8..11] != b"AI\x02"
        || !matches!(u16_at(&header, 16), 2 | 3)
        || u16_at(&header, 18) != 62
        || u32_at(&header, 20) != 1
        || u16_at(&header, 52) as u64 != ELF_HEADER
    {
        return Err(invalid("expected x86-64 little-endian Type 2 AppImage"));
    }

    let section_start = u64_at(&header, 40);
    let section_count = u64::from(u16_at(&header, 60));
    if section_start < ELF_HEADER
        || u64::from(u16_at(&header, 58)) != SECTION_HEADER
        || !(2..0xff00).contains(&section_count)
    {
        return Err(invalid("unsupported AppImage ELF section table"));
    }
    let table_end = end_within(section_start, section_count * SECTION_HEADER, file_len)?;
    let mut last_offset = table_end;
    let mut max_section_end = table_end;
    input.seek(SeekFrom::Start(section_start))?;
    for index in 0..section_count {
        let mut entry = [0; SECTION_HEADER as usize];
        input.read_exact(&mut entry)?;
        let kind = u32_at(&entry, 4);
        if index == 0 {
            if kind != 0 {
                return Err(invalid("invalid first ELF section"));
            }
            continue;
        }
        if kind == SHT_NOBITS {
            if index + 1 == section_count {
                return Err(invalid("unsupported AppImage final ELF section"));
            }
            continue;
        }
        let end = end_within(u64_at(&entry, 24), u64_at(&entry, 32), file_len)?;
        max_section_end = max_section_end.max(end);
        if index + 1 == section_count {
            last_offset = last_offset.max(end);
        }
    }
    if max_section_end > last_offset {
        return Err(invalid("ELF section overlaps AppImage payload"));
    }

    end_within(last_offset, SUPERBLOCK, file_len)?;
    input.seek(SeekFrom::Start(last_offset))?;
    let mut superblock = [0; SUPERBLOCK as usize];
    input.read_exact(&mut superblock)?;
    if &superblock[..4] != b"hsqs" || (u16_at(&superblock, 28), u16_at(&superblock, 30)) != (4, 0) {
        return Err(invalid("expected SquashFS 4.0 after AppImage ELF runtime"));
    }
    let len = u64_at(&superblock, 40);
    if len < SUPERBLOCK {
        return Err(invalid("invalid SquashFS length"));
    }
    end_within(last_offset, len, file_len)?;
    Ok(Payload {
        offset: last_offset,
        len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn image() -> Vec<u8> {
        let mut bytes = vec![0; 512];
        bytes[..12].copy_from_slice(b"\x7fELF\x02\x01\x01\0AI\x02\0");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
        bytes[132..136].copy_from_slice(&1u32.to_le_bytes());
        bytes[152..160].copy_from_slice(&224u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&32u64.to_le_bytes());
        bytes[256..260].copy_from_slice(b"hsqs");
        bytes[268..272].copy_from_slice(&131_072u32.to_le_bytes());
        bytes[278..280].copy_from_slice(&17u16.to_le_bytes());
        bytes[284..286].copy_from_slice(&4u16.to_le_bytes());
        bytes[296..304].copy_from_slice(&96u64.to_le_bytes());
        bytes
    }

    #[test]
    fn locates_payload_without_scanning_or_counting_padding() {
        assert_eq!(
            locate(&mut Cursor::new(image())).unwrap(),
            Payload {
                offset: 256,
                len: 96
            }
        );
        let mut bytes = image();
        bytes.copy_within(256..352, 192);
        bytes[152..160].copy_from_slice(&180u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            locate(&mut Cursor::new(bytes)).unwrap(),
            Payload {
                offset: 192,
                len: 96
            }
        );
    }

    #[test]
    fn rejects_unsupported_or_malformed_images() {
        let mut bytes = image();
        bytes[10] = 1;
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        let mut bytes = image();
        bytes[18] = 183;
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        let mut bytes = image();
        bytes[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        let mut bytes = image();
        bytes[152..160].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        let mut bytes = image();
        bytes[256] = 0;
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        let mut bytes = image();
        bytes[296..304].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        assert!(locate(&mut Cursor::new(&image()[..300])).is_err());
    }
}

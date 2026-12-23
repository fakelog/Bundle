mod unpack;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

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
    let inode_count = u32_at(&superblock, 4) as usize;
    if !(1..=MAX_ENTRIES).contains(&inode_count) {
        return Err(invalid(
            "SquashFS inode count exceeds the import limit or is invalid",
        ));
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

const MAX_IMAGE: u64 = 1024 * 1024 * 1024;
const MAX_UNPACKED: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 32_768;

fn decoder() -> bundle_core::Result<PathBuf> {
    for directory in env::split_paths(&env::var_os("PATH").unwrap_or_default()) {
        if !directory.is_absolute() {
            continue;
        }
        let path = directory.join("unsquashfs");
        if path.is_file() {
            let path = path.canonicalize()?;
            let mode = path.metadata()?.permissions().mode();
            if mode & 0o111 == 0 || mode & 0o6022 != 0 {
                return Err("unsafe or non-executable unsquashfs".into());
            }
            return Ok(path);
        }
    }
    Err("install squashfs-tools (unsquashfs) to import AppImage".into())
}

pub enum Launch<'a> {
    Detect(&'a str),
    Explicit(Box<bundle_core::Manifest>),
}

pub fn convert(
    source: &Path,
    launch: Launch<'_>,
    output: &Path,
    backend: &dyn bundle_fs::FilesystemBackend,
) -> bundle_core::Result<()> {
    match &launch {
        Launch::Detect(id) => bundle_core::validate_id(id)?,
        Launch::Explicit(manifest) => manifest.validate()?,
    }
    if output.symlink_metadata().is_ok() {
        return Err("output already exists".into());
    }

    // Inspect the pinned input before opening it for data. O_PATH does not
    // open a device or wait on a FIFO, and reopening by descriptor avoids a
    // path replacement race between the type check and the data open.
    let pinned = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(source)?;
    if !pinned.metadata()?.is_file() {
        return Err("AppImage input must be a regular file".into());
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    let payload = locate(&mut file)?;
    if payload.len > MAX_IMAGE {
        return Err("compressed AppImage payload exceeds the 1 GiB import limit".into());
    }

    let decoder = decoder()?;
    let stage = tempfile::tempdir()?;
    let image = stage.path().join("input.squashfs");
    let mut staged = File::create_new(&image)?;
    file.seek(SeekFrom::Start(payload.offset))?;
    if io::copy(&mut file.take(payload.len), &mut staged)? != payload.len {
        return Err("AppImage changed while being read".into());
    }
    drop(staged);
    let root = stage.path().join("root");
    fs::create_dir(&root)?;

    // The decoder sees only the staged payload and read-only host tools.
    // It writes into a capped tmpfs, never the caller's filesystem. The
    // fixed shell program does not interpolate a path or any AppImage data.
    let mut child = Command::new("/usr/bin/timeout")
        .env_clear()
        .args(["--signal=KILL", "90s", "/usr/bin/prlimit", "--as=1610612736",
               "--cpu=75", "--nofile=128", "--", "/usr/bin/bwrap",
               "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
               "--cap-drop", "ALL", "--clearenv", "--setenv", "LC_ALL", "C",
               "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
               "--ro-bind-try", "/usr/lib64", "/usr/lib64",
               "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
               "--dev", "/dev", "--size", "1073741824", "--tmpfs", "/work",
               "--ro-bind"])
        .arg(&decoder)
        .args(["/decoder", "--ro-bind"])
        .arg(&image)
        .args(["/input", "--chdir", "/work", "--remount-ro", "/", "--", "/usr/bin/sh", "-ec",
               "umask 077; /decoder -processors 1 -no-progress -no-xattrs -strict-errors -quiet -d /work/tree /input >&2; exec /usr/bin/tar --format=gnu --sort=name -C /work/tree -cf - ."])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let archive = child.stdout.take().expect("piped archive from extractor");
    let extracted = unpack::unpack(archive, &root, MAX_UNPACKED, MAX_ENTRIES);
    if extracted.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    if let Err(error) = extracted {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return Err(
                "isolated SquashFS extraction failed or produced an incomplete archive".into(),
            );
        }
        return Err(error.into());
    }
    if !status.success() {
        return Err("isolated SquashFS extraction failed".into());
    }
    let manifest = match launch {
        Launch::Detect(id) => {
            let manifest = crate::appdir::import_appimage(&root, id)?;
            eprintln!(
                "AppImage entrypoint: {}; no publisher trust or permissions imported",
                manifest.entrypoint
            );
            manifest
        }
        Launch::Explicit(mut manifest) => {
            crate::appdir::require_appimage_elf(&root, &mut manifest)?;
            eprintln!(
                "AppImage entrypoint: {}; using the supplied Native Bundle manifest",
                manifest.entrypoint
            );
            *manifest
        }
    };
    crate::pack_with(&root, manifest, output, backend, None)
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
        bytes[260..264].copy_from_slice(&2u32.to_le_bytes());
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
        bytes[260..264].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        let mut bytes = image();
        bytes[296..304].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(locate(&mut Cursor::new(bytes)).is_err());
        assert!(locate(&mut Cursor::new(&image()[..300])).is_err());
    }
}

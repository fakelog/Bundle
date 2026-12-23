use std::{
    collections::VecDeque,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Component, Path, PathBuf},
};

use super::invalid;

const BLOCK: usize = 512;
const MAX_TEXT: u64 = 4096;

fn text(field: &[u8]) -> io::Result<&str> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| invalid("non-UTF-8 archive path"))
}

fn number(field: &[u8]) -> io::Result<u64> {
    let value = text(field)?.trim_matches(' ');
    u64::from_str_radix(value, 8).map_err(|_| invalid("invalid tar number"))
}

fn relative(name: &str) -> io::Result<PathBuf> {
    if name.starts_with('/') || name.len() > MAX_TEXT as usize {
        return Err(invalid("absolute or oversized archive path"));
    }
    let mut path = PathBuf::new();
    for part in name.split('/') {
        match part {
            "" | "." => (),
            ".." => return Err(invalid("archive path escapes its root")),
            name if name.len() <= 255 && !name.chars().any(char::is_control) => path.push(name),
            _ => return Err(invalid("unsupported archive path component")),
        }
    }
    if path.components().count() > 64 {
        return Err(invalid("archive path is too deep"));
    }
    Ok(path)
}

fn parents(root: &Path, path: &Path) -> io::Result<()> {
    let mut current = root.to_path_buf();
    for part in path.parent().unwrap_or(Path::new("")).components() {
        current.push(part);
        if !fs::symlink_metadata(&current)?.is_dir() {
            return Err(invalid("archive path parent is not a real directory"));
        }
    }
    Ok(())
}

fn pad(input: &mut impl Read, size: u64) -> io::Result<()> {
    let bytes = ((BLOCK as u64 - (size % BLOCK as u64)) % BLOCK as u64) as usize;
    input.read_exact(&mut [0; BLOCK][..bytes])
}

fn check_link(path: &Path, target: &str) -> io::Result<()> {
    if target.is_empty() || target.len() > MAX_TEXT as usize || target.chars().any(char::is_control)
    {
        return Err(invalid("invalid archive symlink"));
    }
    let mut depth = path.components().count() - 1;
    for component in Path::new(target).components() {
        match component {
            Component::CurDir => (),
            Component::Normal(_) => depth += 1,
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return Err(invalid("archive symlink escapes its root")),
        }
    }
    Ok(())
}

fn components(path: &Path) -> io::Result<VecDeque<OsString>> {
    path.components()
        .filter_map(|component| match component {
            Component::CurDir => None,
            Component::Normal(name) => Some(Ok(name.to_owned())),
            Component::ParentDir => Some(Ok("..".into())),
            _ => Some(Err(invalid("archive symlink escapes its root"))),
        })
        .collect()
}

fn resolve_link(root: &Path, path: &Path) -> io::Result<()> {
    let mut pending = components(path)?;
    let mut current = PathBuf::new();
    let mut hops = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            if !current.pop() {
                return Err(invalid("archive symlink escapes its root"));
            }
            continue;
        }
        current.push(part);
        let candidate = root.join(&current);
        let meta = candidate
            .symlink_metadata()
            .map_err(|_| invalid("unresolved archive symlink"))?;
        if meta.is_symlink() {
            hops += 1;
            if hops > 40 {
                return Err(invalid("archive symlink chain is too long"));
            }
            let mut target = components(&candidate.read_link()?)?;
            target.append(&mut pending);
            pending = target;
            current.pop();
        } else if !pending.is_empty() && !meta.is_dir() {
            return Err(invalid("archive symlink traverses a non-directory"));
        }
    }
    Ok(())
}

/// Consume only the ordinary GNU/ustar subset emitted by our extractor.
/// Never follow a symlink while creating entries; the root is a private TempDir.
pub(super) fn unpack(
    mut input: impl Read,
    root: &Path,
    max_bytes: u64,
    max_entries: usize,
) -> io::Result<()> {
    let root = root.canonicalize()?;
    let mut entries = 0usize;
    let mut total = 0u64;
    let mut long_name = None::<String>;
    let mut long_link = None::<String>;
    let mut symlinks = Vec::new();
    let mut saw_root = false;
    loop {
        let mut header = [0; BLOCK];
        input.read_exact(&mut header)?;
        if header.iter().all(|&b| b == 0) {
            input.read_exact(&mut header)?;
            if header.iter().any(|&b| b != 0) || long_name.is_some() || long_link.is_some() {
                return Err(invalid("invalid tar end marker"));
            }
            // GNU tar rounds its final record up to 10 KiB. Drain it so the
            // child can exit, but never accept an unbounded trailing stream.
            let mut trailer = Vec::new();
            input.take(10_241).read_to_end(&mut trailer)?;
            if trailer.len() > 10_240 || trailer.iter().any(|&b| b != 0) {
                return Err(invalid("unexpected bytes after archive"));
            }
            break;
        }

        entries += 1;
        if entries > max_entries {
            return Err(invalid("archive entry limit exceeded"));
        }
        let expected = number(&header[148..156])?;
        header[148..156].fill(b' ');
        if expected != header.iter().map(|&byte| u64::from(byte)).sum::<u64>() {
            return Err(invalid("invalid tar header checksum"));
        }
        let gnu = &header[257..265] == b"ustar  \0";
        let posix = &header[257..263] == b"ustar\0";
        if !gnu && !posix {
            return Err(invalid("unsupported tar header"));
        }
        let size = number(&header[124..136])?;
        let kind = header[156];
        if gnu && matches!(kind, b'L' | b'K') {
            let field = if kind == b'L' {
                &mut long_name
            } else {
                &mut long_link
            };
            if size == 0 || size > MAX_TEXT || field.is_some() {
                return Err(invalid("invalid GNU tar long field"));
            }
            let mut value = vec![0; size as usize];
            input.read_exact(&mut value)?;
            if value.last() != Some(&0) || value[..value.len() - 1].contains(&0) {
                return Err(invalid("invalid GNU tar long field termination"));
            }
            *field = Some(text(&value)?.into());
            pad(&mut input, size)?;
            continue;
        }

        // GNU may truncate its redundant 100-byte placeholder in the middle
        // of a UTF-8 code point. Decode only the field that names the entry.
        let name = match long_name.take() {
            Some(name) => name,
            None => {
                let short = text(&header[..100])?;
                let prefix = if posix { text(&header[345..500])? } else { "" };
                if prefix.is_empty() {
                    short.to_owned()
                } else {
                    format!("{prefix}/{short}")
                }
            }
        };
        let path = relative(&name)?;
        let link = match long_link.take() {
            Some(target) if matches!(kind, b'1' | b'2') => target,
            Some(_) => return Err(invalid("long link target on non-link archive entry")),
            None => text(&header[157..257])?.to_owned(),
        };
        if path.as_os_str().is_empty() {
            if kind != b'5' || size != 0 || saw_root {
                return Err(invalid("invalid archive root entry"));
            }
            saw_root = true;
            continue;
        }
        parents(&root, &path)?;
        let dest = root.join(&path);
        if !matches!(kind, b'0' | 0) && size != 0 {
            return Err(invalid("unexpected data on non-file archive entry"));
        }
        match kind {
            b'0' | 0 => {
                total = end_bytes(total, size, max_bytes)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)?;
                if io::copy(&mut input.by_ref().take(size), &mut file)? != size {
                    return Err(invalid("truncated archive member"));
                }
                let mode = (number(&header[100..108])? as u32 & 0o755) | 0o600;
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            b'5' => fs::create_dir(&dest)?,
            b'2' => {
                check_link(&path, &link)?;
                symlink(&link, &dest)?;
                symlinks.push(path);
            }
            b'1' => {
                let source = relative(&link)?;
                parents(&root, &source)?;
                let source = root.join(source);
                if !fs::symlink_metadata(&source)?.is_file() {
                    return Err(invalid("archive hard link does not target a staged file"));
                }
                fs::hard_link(source, dest)?;
            }
            _ => return Err(invalid("unsupported archive entry type")),
        }
        pad(&mut input, size)?;
    }

    for link in symlinks {
        resolve_link(&root, &link)?;
    }
    Ok(())
}

fn end_bytes(total: u64, size: u64, limit: u64) -> io::Result<u64> {
    total
        .checked_add(size)
        .filter(|&n| n <= limit)
        .ok_or_else(|| invalid("archive unpacked size limit exceeded"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn entry(archive: &mut Vec<u8>, name: &str, kind: u8, body: &[u8], link: &str) {
        let mut h = [0; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000755\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        h[148..156].fill(b' ');
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..265].copy_from_slice(b"ustar  \0");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        archive.extend(h);
        archive.extend(body);
        archive.resize(archive.len().next_multiple_of(512), 0);
    }

    fn run(archive: &mut Vec<u8>, root: &Path, bytes: u64, count: usize) -> io::Result<()> {
        archive.resize(archive.len() + 1024, 0);
        unpack(archive.as_slice(), root, bytes, count)
    }

    #[test]
    fn stages_regular_files_and_internal_links() {
        let root = tempfile::tempdir().unwrap();
        let mut tar = Vec::new();
        entry(&mut tar, "./", b'5', b"", "");
        entry(&mut tar, "./bin/", b'5', b"", "");
        entry(&mut tar, "./bin/demo", b'0', b"safe", "");
        entry(&mut tar, "./AppRun", b'2', b"", "bin/demo");
        entry(&mut tar, "./bin/alias", b'1', b"", "./bin/demo");
        run(&mut tar, root.path(), 16, 8).unwrap();
        assert_eq!(fs::read(root.path().join("AppRun")).unwrap(), b"safe");
        assert_eq!(fs::read(root.path().join("bin/alias")).unwrap(), b"safe");
    }

    #[test]
    fn stages_gnu_long_utf8_name_and_link_target() {
        let source = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        // GNU names start with "./": byte 100 splits the first Cyrillic
        // letter, both for the stored file name and for the symlink target.
        let name = format!("{}пример.txt", "a".repeat(97));
        let target = format!("./{name}");
        let file = source.path().join(&name);
        fs::write(&file, b"example").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o751)).unwrap();
        symlink(&target, source.path().join("alias")).unwrap();
        // Use the same tar binary and format as the importer, on passive data.
        let archive = std::process::Command::new("/usr/bin/tar")
            .args(["--format=gnu", "--sort=name", "-cf", "-", "."])
            .current_dir(source.path())
            .output()
            .unwrap();
        assert!(
            archive.status.success(),
            "{}",
            String::from_utf8_lossy(&archive.stderr)
        );
        unpack(&archive.stdout[..], dest.path(), 64, 16).unwrap();
        let staged = dest.path().join(&name);
        assert_eq!(fs::read(&staged).unwrap(), b"example");
        assert_eq!(
            fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
            0o751
        );
        assert_eq!(
            fs::read_link(dest.path().join("alias")).unwrap(),
            Path::new(&target)
        );
    }

    #[test]
    fn rejects_cyclic_links_and_link_parents_without_writing_through_them() {
        let root = tempfile::tempdir().unwrap();
        let mut cycle = Vec::new();
        entry(&mut cycle, "a", b'2', b"", "b");
        entry(&mut cycle, "b", b'2', b"", "a");
        assert!(run(&mut cycle, root.path(), 20, 8).is_err());
        let root = tempfile::tempdir().unwrap();
        let mut redirect = Vec::new();
        entry(&mut redirect, "data", b'5', b"", "");
        entry(&mut redirect, "alias", b'2', b"", "data");
        entry(&mut redirect, "alias/new", b'0', b"data", "");
        assert!(run(&mut redirect, root.path(), 20, 8).is_err());
        assert!(!root.path().join("data/new").exists());
    }

    #[test]
    fn rejects_unsupported_entries_and_enforces_budgets() {
        for (name, kind, data, link, cap, limit) in [
            ("../escape", b'0', &b"x"[..], "", 10, 5),
            ("/abs", b'0', &b"x"[..], "", 10, 5),
            ("dev", b'3', &b""[..], "", 10, 5),
            ("outside", b'2', &b""[..], "../outside", 10, 5),
            ("file", b'0', &b"abcd"[..], "", 3, 5),
            ("file", b'0', &b"a"[..], "", 3, 0),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut tar = Vec::new();
            entry(&mut tar, name, kind, data, link);
            assert!(run(&mut tar, root.path(), cap, limit).is_err(), "{name}");
        }
    }
}

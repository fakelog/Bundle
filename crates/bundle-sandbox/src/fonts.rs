//! Immutable, per-launch copies. Only the grant-gated launch path calls this
//! module: inspection, explain and default launches do not enumerate the home.
use bundle_core::Result;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata},
    io::{self, Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt},
        },
    },
    path::Path,
    process::Command,
};

const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 4096;
const MAX_FONTS: usize = 256;
const MAX_FILE: u64 = 32 << 20;
const MAX_BYTES: u64 = 128 << 20;
const STAGE: &str = "/bundle-font-stage";
const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const DOWN: u64 = libc::RESOLVE_BENEATH
    | libc::RESOLVE_NO_SYMLINKS
    | libc::RESOLVE_NO_MAGICLINKS
    | libc::RESOLVE_NO_XDEV;

struct Font {
    file: File,
    ext: &'static str,
    digest: [u8; 32],
    len: u64,
}

#[derive(Default)]
struct Scan {
    entries: usize,
    bytes: u64,
    fonts: Vec<Font>,
}

pub(super) struct Snapshot {
    target: String,
    cache: String,
    config: File,
    fonts: Vec<Font>,
}

fn invalid() -> io::Error {
    io::Error::other("user font snapshot unavailable")
}

fn opened(fd: libc::c_long) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the calling syscall returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

fn pin(parent: RawFd, name: &OsStr, flags: i32, resolve: u64) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: the extensible Linux open_how ABI requires zeroed unused fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (PIN | flags) as u64;
    how.resolve = resolve;
    // SAFETY: name and how remain live for the duration of the call.
    opened(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent,
            name.as_ptr(),
            &how,
            size_of_val(&how),
        )
    })
}

fn handle(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn trusted(m: &Metadata, uid: u32) -> bool {
    m.uid() == uid && m.nlink() != 0 && m.mode() & 0o022 == 0
}

fn unchanged(a: &Metadata, b: &Metadata) -> io::Result<()> {
    if a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.nlink() == b.nlink()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

// A font root may not exist. During enumeration, however, ENOENT is a
// change to a listed name, not a missing optional root.
fn excluded(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EXDEV | libc::ELOOP))
}

fn extension(name: &OsStr) -> Option<&'static str> {
    let ext = Path::new(name).extension()?.as_bytes();
    ["ttf", "otf", "ttc", "otc"]
        .into_iter()
        .find(|s| ext.eq_ignore_ascii_case(s.as_bytes()))
}

/// Just a bounded container signature/directory-size check. Never ask a
/// host font engine to interpret the font, faces, tables or embedded names.
fn plausible(h: &[u8; 12], len: u64, ext: &str) -> bool {
    if matches!(ext, "ttc" | "otc") {
        if &h[..4] != b"ttcf" || !matches!(&h[4..8], [0, 1, 0, 0] | [0, 2, 0, 0]) {
            return false;
        }
        let n = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
        let trailer = if h[5] == 2 { 12 } else { 0 };
        n > 0 && 12 + 4 * u64::from(n) + trailer + 12 <= len
    } else {
        let n = u16::from_be_bytes([h[4], h[5]]);
        (&h[..4] == b"OTTO" || h[..4] == [0, 1, 0, 0]) && n > 0 && 12 + 16 * u64::from(n) <= len
    }
}

fn memfd() -> io::Result<File> {
    // SAFETY: fixed non-sensitive name and supported Linux memfd flags.
    let file = opened(unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"bundle-font-data".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    })?;
    if file.as_raw_fd() >= 3 {
        return Ok(file);
    }
    // Keep setup data separate from stdio even when inherited stdio is closed.
    // SAFETY: fcntl duplicates a live descriptor.
    opened(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) }.into())
}

fn seal(file: &mut File) -> io::Result<()> {
    let flags = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: file is a fresh sealable memfd without writable mappings.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, flags) } == -1 {
        return Err(io::Error::last_os_error());
    }
    file.rewind()
}

impl Scan {
    /// Walk only the two fixed roots. Check each intermediate directory's
    /// ownership and mode, not just the two end points.
    fn root(&mut self, dir: &File, path: &[&str], uid: u32) -> io::Result<()> {
        let Some((name, rest)) = path.split_first() else {
            return self.walk(dir, 0, uid);
        };
        let before = dir.metadata()?;
        let next = match pin(dir.as_raw_fd(), OsStr::new(name), libc::O_DIRECTORY, DOWN) {
            Ok(f) => f,
            Err(e)
                if excluded(&e)
                    || matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) =>
            {
                return unchanged(&before, &dir.metadata()?);
            }
            Err(e) => return Err(e),
        };
        let m = next.metadata()?;
        if m.is_dir() && trusted(&m, uid) {
            self.root(&next, rest, uid)?;
            unchanged(&m, &next.metadata()?)?;
        }
        unchanged(&before, &dir.metadata()?)
    }

    fn walk(&mut self, dir: &File, depth: usize, uid: u32) -> io::Result<()> {
        let before = dir.metadata()?;
        let mut names = Vec::new();
        // Open the directory by its pin. Never use DirEntry::path() or open
        // descendants through procfs; openat2 below enforces every transition.
        for entry in fs::read_dir(handle(dir))? {
            let name = entry?.file_name();
            self.entries += 1;
            if self.entries > MAX_ENTRIES {
                return Err(invalid());
            }
            if !name.as_bytes().starts_with(b".") {
                names.push(name);
            }
        }
        names.sort_unstable();
        for name in names {
            let f = match pin(dir.as_raw_fd(), &name, 0, DOWN) {
                Ok(f) => f,
                Err(e) if excluded(&e) => continue,
                Err(e) => return Err(e),
            };
            let m = f.metadata()?;
            if !trusted(&m, uid) {
                continue;
            }
            if m.is_dir() {
                if depth == MAX_DEPTH {
                    return Err(invalid());
                }
                self.walk(&f, depth + 1, uid)?;
                unchanged(&m, &f.metadata()?)?;
            } else if m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o111 == 0
                && let Some(ext) = extension(&name)
            {
                self.copy(&f, &m, ext)?;
            }
        }
        unchanged(&before, &dir.metadata()?)
    }

    fn copy(&mut self, pin: &File, before: &Metadata, ext: &'static str) -> io::Result<()> {
        let len = before.len();
        if len < 12 {
            return Ok(());
        }
        // The pathname is generated solely from an owned O_PATH fd. Opening
        // the original directory entry again would allow inode substitution.
        let mut src = File::open(handle(pin))?;
        unchanged(before, &src.metadata()?)?;
        let mut header = [0; 12];
        src.read_exact_at(&mut header, 0)?;
        if !plausible(&header, len, ext) {
            return unchanged(before, &src.metadata()?);
        }
        if len > MAX_FILE || self.fonts.len() >= MAX_FONTS || self.bytes + len > MAX_BYTES {
            return Err(invalid());
        }
        let mut dest = memfd()?;
        let mut hash = Sha256::new();
        let mut remaining = len;
        let mut buf = [0; 16 * 1024];
        while remaining != 0 {
            let n = remaining.min(buf.len() as u64) as usize;
            src.read_exact(&mut buf[..n])?;
            dest.write_all(&buf[..n])?;
            hash.update(&buf[..n]);
            remaining -= n as u64;
        }
        if src.read(&mut buf[..1])? != 0 {
            return Err(invalid());
        }
        let mut end_header = [0; 12];
        src.read_exact_at(&mut end_header, 0)?;
        unchanged(before, &src.metadata()?)?;
        if header != end_header {
            return Err(invalid());
        }
        seal(&mut dest)?;
        dest.read_exact_at(&mut end_header, 0)?;
        if dest.metadata()?.len() != len || end_header != header {
            return Err(invalid());
        }
        self.fonts.push(Font {
            file: dest,
            ext,
            digest: hash.finalize().into(),
            len,
        });
        self.bytes += len;
        Ok(())
    }
}

impl Snapshot {
    pub(super) fn prepare(uid: u32, system_config: bool) -> Result<Option<Self>> {
        let home = bundle_permissions::account_home(uid)?;
        let pin = pin(
            libc::AT_FDCWD,
            home.as_os_str(),
            libc::O_DIRECTORY,
            libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
        )?;
        let before = pin.metadata()?;
        if uid == 0
            || !before.is_dir()
            || !trusted(&before, uid)
            || fs::read_link(handle(&pin))? != home
        {
            return Err(invalid().into());
        }
        let mut scan = Scan::default();
        scan.root(&pin, &[".local", "share", "fonts"], uid)?;
        scan.root(&pin, &[".fonts"], uid)?;
        unchanged(&before, &pin.metadata()?)?;
        if fs::read_link(handle(&pin))? != home {
            return Err(invalid().into());
        }
        if scan.fonts.is_empty() {
            return Ok(None);
        }

        // Stable across renames, directory traversal order and duplicate
        // aliases: the view and its names depend only on the content set.
        scan.fonts
            .sort_unstable_by_key(|f| (f.digest, f.ext, f.len));
        scan.fonts.dedup_by_key(|f| (f.digest, f.ext, f.len));
        let mut hash = Sha256::new();
        hash.update(b"Bundle user fonts v1\0");
        for f in &scan.fonts {
            hash.update(f.ext.as_bytes()); // each supported extension is 3 ASCII bytes
            hash.update(f.len.to_be_bytes());
            hash.update(f.digest);
        }
        let target = format!("/run/user/{uid}/bundle-user-fonts/{:x}", hash.finalize());
        let cache = format!("/run/user/{uid}/bundle-font-cache");
        let include = if system_config {
            r#"<include ignore_missing="yes">/etc/fonts/fonts.conf</include>"#
        } else {
            ""
        };
        // Only constants, a decimal uid and a hexadecimal digest enter XML.
        // Place our runtime-only cache first, before included cache entries.
        let xml = format!(
            r#"<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <cachedir>{cache}</cachedir>
  {include}
  <dir>/usr/share/fonts</dir>
  <dir>/home/app/data/fonts</dir>
  <dir>{target}/files</dir>
</fontconfig>
"#
        );
        let mut config = memfd()?;
        config.write_all(xml.as_bytes())?;
        seal(&mut config)?;
        Ok(Some(Self {
            target,
            cache,
            config,
            fonts: scan.fonts,
        }))
    }

    pub(super) fn outer(self, command: &mut Command) -> InnerView {
        command.args(["--dir", STAGE, "--dir", &format!("{STAGE}/files")]);
        let data = |command: &mut Command, file: File, dest: String| {
            command
                .args(["--perms", "0444", "--ro-bind-data"])
                .arg(file.as_raw_fd().to_string())
                .arg(dest);
            // The parent retains CLOEXEC. Only the forked setup bwrap gets
            // these already sealed copies; its data options consume their fds.
            super::mount::inherit(command, file);
        };
        for (i, f) in self.fonts.into_iter().enumerate() {
            data(command, f.file, format!("{STAGE}/files/f{i:04}.{}", f.ext));
        }
        data(command, self.config, format!("{STAGE}/fonts.conf"));
        InnerView {
            target: self.target,
            cache: self.cache,
        }
    }
}

pub(super) struct InnerView {
    target: String,
    cache: String,
}

impl InnerView {
    pub(super) fn bind(&self, command: &mut Command) {
        command.args([
            "--perms",
            "0700",
            "--dir",
            &self.cache,
            "--ro-bind",
            STAGE,
            &self.target,
            "--setenv",
            "FONTCONFIG_FILE",
            &format!("{}/fonts.conf", self.target),
        ]);
    }
}

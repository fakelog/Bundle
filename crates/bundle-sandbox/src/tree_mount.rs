//! Independent verification of the *actual* tree-v1 namespace stage.
//! No data writes here, no archive extraction, no driver or host path
//! lookup. Called only by the freshly execed outer helper.
use crate::{
    abi_layout::StagedAbiLayout,
    bwrap, mount,
    tree_payload::{self, TMPFS_BYTES},
};
use bundle_core::Result;
use bundle_fs::tree::{self, Entry, Plan};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, OsString},
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::FileExt},
    },
    process::Command,
};
const INVALID: &str = "tree-v1 staged filesystem not confirmed";
const MAX_MOUNTS: usize = 8192;
const MAX_DIRENT_BYTES: usize = 128 * 1024;
const MASK: u32 = libc::STATX_TYPE
    | libc::STATX_MODE
    | libc::STATX_INO
    | libc::STATX_UID
    | libc::STATX_GID
    | libc::STATX_SIZE
    | libc::STATX_NLINK
    | libc::STATX_MTIME
    | libc::STATX_CTIME
    | libc::STATX_MNT_ID;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    mount: u64,
    dev: (u32, u32),
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    len: u64,
    links: u32,
    mtime: (i64, u32),
    ctime: (i64, u32),
}
impl Stamp {
    fn read(parent: i32, name: &CStr, flags: i32) -> Result<Self> {
        let mut raw = MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: live FD or AT_FDCWD, terminated fixed name and statx buffer.
        if unsafe { libc::statx(parent, name.as_ptr(), flags, MASK, raw.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let m = unsafe { raw.assume_init() };
        if m.stx_mask & MASK != MASK {
            return Err(INVALID.into());
        }
        Ok(Self {
            mount: m.stx_mnt_id,
            dev: (m.stx_dev_major, m.stx_dev_minor),
            ino: m.stx_ino,
            mode: u32::from(m.stx_mode),
            uid: m.stx_uid,
            gid: m.stx_gid,
            len: m.stx_size,
            links: m.stx_nlink,
            mtime: (m.stx_mtime.tv_sec, m.stx_mtime.tv_nsec),
            ctime: (m.stx_ctime.tv_sec, m.stx_ctime.tv_nsec),
        })
    }
    fn fd(file: &File) -> Result<Self> {
        Self::read(
            file.as_raw_fd(),
            c"",
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    }
    fn at(dir: &File, name: &CStr) -> Result<Self> {
        Self::read(
            dir.as_raw_fd(),
            name,
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        )
    }
    fn root_named() -> Result<Self> {
        Self::read(
            libc::AT_FDCWD,
            c"/app",
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        )
    }
    fn directory(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }
    fn require(self, root: Self, entry: &Entry) -> Result<()> {
        if self.mount != root.mount
            || self.dev != root.dev
            || self.uid != root.uid
            || self.gid != root.gid
            || self.mode & 0o7777 != entry.mode()
        {
            return Err(INVALID.into());
        }
        if let Some(file) = entry.file() {
            if self.mode & libc::S_IFMT != libc::S_IFREG
                || self.links != 1
                || self.len != file.len()
            {
                return Err(INVALID.into());
            }
        } else if !self.directory() || self.links < 2 {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

fn number(raw: &[u8]) -> Result<u64> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return Err(INVALID.into());
    }
    Ok(std::str::from_utf8(raw)?.parse()?)
}
fn mount_dev(raw: &[u8]) -> Result<(u32, u32)> {
    let split = raw.iter().position(|v| *v == b':').ok_or(INVALID)?;
    let minor = raw.get(split + 1..).ok_or(INVALID)?;
    Ok((
        u32::try_from(number(&raw[..split])?)?,
        u32::try_from(number(minor)?)?,
    ))
}
fn exact_option(raw: &[u8], option: &[u8]) -> bool {
    raw.split(|b| *b == b',')
        .filter(|item| *item == option)
        .count()
        == 1
}
fn any_option(raw: &[u8], option: &[u8]) -> bool {
    raw.split(|b| *b == b',').any(|item| item == option)
}

/// Check the current namespace, not the original host's mount table. Only
/// one actual /app mount, whole tmpfs root (not a subtree), and no child
/// mounts or other mount aliases of the same tmpfs device are permitted.
fn mounts(abi: &StagedAbiLayout, root: Stamp) -> Result<()> {
    let bytes = abi.mountinfo()?;
    let mut ids = BTreeSet::new();
    let mut seen = 0usize;
    if bytes.is_empty() || !bytes.ends_with(b"\n") {
        return Err(INVALID.into());
    }
    for line in bytes[..bytes.len() - 1].split(|byte| *byte == b'\n') {
        if line.is_empty() || line.len() > 64 * 1024 || ids.len() >= MAX_MOUNTS {
            return Err(INVALID.into());
        }
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').take(513).collect();
        if fields.len() < 10 || fields.len() > 512 || fields.iter().any(|field| field.is_empty()) {
            return Err(INVALID.into());
        }
        let sep = fields[6..]
            .iter()
            .position(|field| *field == b"-")
            .ok_or(INVALID)?
            + 6;
        if fields.len() != sep + 4 {
            return Err(INVALID.into());
        }
        let id = number(fields[0])?;
        let parent = number(fields[1])?;
        if id == 0 || parent == 0 || !ids.insert(id) {
            return Err(INVALID.into());
        }
        let dev = mount_dev(fields[2])?;
        let point = fields[4];
        if point.starts_with(b"/app/") || (dev == root.dev && point != b"/app") {
            return Err(INVALID.into());
        }
        if point != b"/app" {
            continue;
        }
        seen += 1;
        let options = fields[5];
        if seen != 1
            || id != root.mount
            || dev != root.dev
            || fields[3] != b"/"
            || sep != 6
            || fields[sep + 1] != b"tmpfs"
            || !exact_option(options, b"ro")
            || !exact_option(options, b"nosuid")
            || !exact_option(options, b"nodev")
            || any_option(options, b"rw")
            || any_option(options, b"noexec")
            || any_option(options, b"suid")
            || any_option(options, b"dev")
        {
            return Err(INVALID.into());
        }
    }
    if seen != 1 {
        return Err(INVALID.into());
    }
    Ok(())
}
fn check_root(abi: &StagedAbiLayout, file: &File, saved: Stamp) -> Result<()> {
    // SAFETY: helper has mapped uid/gid 0 and the real staged /app FD.
    let ownership = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
    if ownership != (0, 0)
        || !saved.directory()
        || saved.mode & 0o7777 != 0o755
        || (saved.uid, saved.gid) != ownership
        || saved.links < 2
        || Stamp::fd(file)? != saved
        || Stamp::root_named()? != saved
    {
        return Err(INVALID.into());
    }
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    let mut vfs = MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0
        || unsafe { libc::fstatvfs(file.as_raw_fd(), vfs.as_mut_ptr()) } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let fs = unsafe { fs.assume_init() };
    let vfs = unsafe { vfs.assume_init() };
    // Both fields are unsigned, but their widths vary by libc and ABI.
    let capacity = u128::from(vfs.f_blocks)
        .checked_mul(u128::from(vfs.f_frsize))
        .ok_or(INVALID)?;
    if fs.f_type as libc::c_long != libc::TMPFS_MAGIC
        || capacity == 0
        || capacity > u128::from(TMPFS_BYTES)
        || vfs.f_flag & libc::ST_RDONLY == 0
        || vfs.f_flag & libc::ST_NOSUID == 0
    {
        return Err(INVALID.into());
    }
    mounts(abi, saved)?;
    if Stamp::fd(file)? != saved || Stamp::root_named()? != saved {
        return Err(INVALID.into());
    }
    Ok(())
}

fn open_app() -> Result<File> {
    // One fixed literal under the fresh outer root, not a path selected
    // from the package or caller environment. The mount crossing is
    // intentional and authenticated by check_root before any tree walk.
    let fd = unsafe {
        libc::open(
            c"/app".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn child(dir: &File, name: &CStr, directory: bool) -> Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 }) as u64;
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS
        | libc::RESOLVE_NO_XDEV;
    // The native read-only mount/no-alias proof precedes data opens; named
    // statx already classified this single leaf, and the opened FD must
    // match it exactly. Never open a symlink or follow a nested mount.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

/// Bounded getdents64 on the actual readable directory FD. No /proc fd
/// path reopen or unsafe dirent cast, and d_type/ino are not authority.
fn names(dir: &File) -> Result<BTreeSet<String>> {
    if unsafe { libc::lseek(dir.as_raw_fd(), 0, libc::SEEK_SET) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut total = 0usize;
    let mut count = 0usize;
    let mut buffer = [0u8; 8192];
    let mut children = BTreeSet::new();
    let (mut dot, mut dotdot) = (false, false);
    loop {
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                buffer.as_mut_ptr(),
                buffer.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if n == 0 {
            break;
        }
        let n = usize::try_from(n)?;
        if n > buffer.len() {
            return Err(INVALID.into());
        }
        total = total.checked_add(n).ok_or(INVALID)?;
        if total > MAX_DIRENT_BYTES {
            return Err(INVALID.into());
        }
        let mut cursor = 0usize;
        while cursor < n {
            count = count.checked_add(1).ok_or(INVALID)?;
            if count > tree::MAX_ENTRIES + 2 {
                return Err(INVALID.into());
            }
            let end = cursor.checked_add(19).ok_or(INVALID)?;
            let header = buffer
                .get(cursor..end)
                .filter(|_| end <= n)
                .ok_or(INVALID)?;
            let reclen = usize::from(u16::from_ne_bytes(header[16..18].try_into()?));
            let end_record = cursor.checked_add(reclen).ok_or(INVALID)?;
            if reclen < 20 || reclen % 8 != 0 || end_record > n {
                return Err(INVALID.into());
            }
            let name = buffer.get(end..end_record).ok_or(INVALID)?;
            let nul = name.iter().position(|b| *b == 0).ok_or(INVALID)?;
            let raw = &name[..nul];
            cursor = end_record;
            match raw {
                b"." if !dot => {
                    dot = true;
                }
                b".." if !dotdot => {
                    dotdot = true;
                }
                b"." | b".." => return Err(INVALID.into()),
                _ => {
                    let name = std::str::from_utf8(raw)?;
                    if name.contains('/')
                        || tree::validate_path(name).is_err()
                        || !children.insert(name.to_owned())
                    {
                        return Err(INVALID.into());
                    }
                }
            }
        }
    }
    if !dot || !dotdot {
        return Err(INVALID.into());
    }
    Ok(children)
}
fn same_names(dir: &File, expected: &BTreeSet<&str>) -> Result<()> {
    let seen = names(dir)?;
    if !seen.iter().map(String::as_str).eq(expected.iter().copied()) {
        return Err(INVALID.into());
    }
    Ok(())
}
fn read_hash(file: &File, range: &tree::FileRange) -> Result<()> {
    let mut bytes = [0u8; 64 * 1024];
    let mut pos = 0u64;
    let mut hash = Sha256::new();
    while pos < range.len() {
        let count = usize::try_from((range.len() - pos).min(bytes.len() as u64))?;
        file.read_exact_at(&mut bytes[..count], pos)?;
        hash.update(&bytes[..count]);
        pos = pos.checked_add(count as u64).ok_or(INVALID)?;
    }
    let mut tail = [0; 1];
    let actual: [u8; 32] = hash.finalize().into();
    if file.read_at(&mut tail, pos)? != 0 || &actual != range.digest() {
        return Err(INVALID.into());
    }
    Ok(())
}

/// Walk only the finite canonical plan, proving exact actual enumeration
/// and each stamped node. Directory size is filesystem metadata, not an
/// archived length; regular files have exact logical lengths and nlink=1.
/// Tmpfs directories' link counts are exactly two plus direct subdirs.
fn verify_dir(
    dir: &File,
    path: &str,
    saved: Stamp,
    root: Stamp,
    plan: &Plan,
    seen: &mut usize,
) -> Result<()> {
    if Stamp::fd(dir)? != saved || !saved.directory() {
        return Err(INVALID.into());
    }
    let expected: Vec<(&Entry, &str)> = plan
        .entries()
        .iter()
        .filter_map(|entry| {
            let (parent, leaf) = entry.path().rsplit_once('/').unwrap_or(("", entry.path()));
            (parent == path).then_some((entry, leaf))
        })
        .collect();
    let expected_names: BTreeSet<&str> = expected.iter().map(|(_, name)| *name).collect();
    let subdirs = expected.iter().filter(|(entry, _)| entry.is_dir()).count();
    if saved.links != u32::try_from(2usize.checked_add(subdirs).ok_or(INVALID)?)? {
        return Err(INVALID.into());
    }
    same_names(dir, &expected_names)?;
    for (entry, leaf) in expected {
        *seen = (*seen).checked_add(1).ok_or(INVALID)?;
        if *seen > tree::MAX_ENTRIES {
            return Err(INVALID.into());
        }
        let name = CString::new(leaf)?;
        let named = Stamp::at(dir, &name)?;
        named.require(root, entry)?;
        let file = child(dir, &name, entry.is_dir())?;
        if Stamp::fd(&file)? != named {
            return Err(INVALID.into());
        }
        if let Some(range) = entry.file() {
            read_hash(&file, range)?;
        } else {
            verify_dir(&file, entry.path(), named, root, plan, seen)?;
        }
        if Stamp::fd(&file)? != named || Stamp::at(dir, &name)? != named {
            return Err(INVALID.into());
        }
    }
    same_names(dir, &expected_names)?;
    if Stamp::fd(dir)? != saved {
        return Err(INVALID.into());
    }
    Ok(())
}

/// A fully verified actual read-only staged tmpfs tree. The original root
/// FD stays live across the inner Bubblewrap construction/spawn, never a
/// second raw source-path selection.
pub(super) struct MountedTree {
    root: File,
    stamp: Stamp,
    entry: String,
}
impl MountedTree {
    pub(super) fn open(abi: &StagedAbiLayout, entry: &str) -> Result<Self> {
        let plan = tree_payload::helper_plan(entry)?;
        let root = open_app()?;
        let stamp = Stamp::fd(&root)?;
        check_root(abi, &root, stamp)?;
        let mut seen = 0;
        verify_dir(&root, "", stamp, stamp, &plan, &mut seen)?;
        if seen != plan.entries().len() {
            return Err(INVALID.into());
        }
        check_root(abi, &root, stamp)?;
        Ok(Self {
            root,
            stamp,
            entry: entry.to_owned(),
        })
    }
    pub(super) fn recheck(&self, abi: &StagedAbiLayout) -> Result<()> {
        check_root(abi, &self.root, self.stamp)
    }
    pub(super) fn append_inner(
        &self,
        abi: &StagedAbiLayout,
        command: &mut Command,
        args: &[OsString],
    ) -> Result<()> {
        let delimiter = inner_delimiter(args, &self.entry)?;
        self.recheck(abi)?;
        command.args(&args[..delimiter]);
        // Final mount operation before the exact separator/entry. No other
        // inner setup argument is allowed to alias or write under /app.
        let pin = bwrap::dup_setup(&self.root)?;
        if Stamp::fd(&pin)? != self.stamp {
            return Err(INVALID.into());
        }
        command.args(["--ro-bind-fd", &pin.as_raw_fd().to_string(), "/app"]);
        mount::inherit(command, pin);
        command.args(&args[delimiter..]);
        self.recheck(abi)
    }
}

fn safe_external_path(path: &OsString) -> bool {
    let raw = path.as_os_str().as_bytes();
    if !raw.starts_with(b"/") || raw == b"/" || raw == b"/app" || raw.starts_with(b"/app/") {
        return false;
    }
    raw[1..].split(|byte| *byte == b'/').all(|component| {
        !component.is_empty() && component != b"." && component != b".." && !component.contains(&0)
    })
}
fn safe_bind_path(path: &OsString) -> bool {
    let raw = path.as_os_str().as_bytes();
    safe_external_path(path)
        && raw != b"/proc"
        && !raw.starts_with(b"/proc/")
        && raw != b"/dev/fd"
        && !raw.starts_with(b"/dev/fd/")
        && !matches!(raw, b"/dev/stdin" | b"/dev/stdout" | b"/dev/stderr")
}
fn eq(word: &OsString, text: &str) -> bool {
    word.as_os_str() == std::ffi::OsStr::new(text)
}
fn decimal_id(word: &OsString) -> Result<u32> {
    let raw = word.to_str().ok_or(INVALID)?;
    let value = raw.parse::<u32>()?;
    if value.to_string() != raw {
        return Err(INVALID.into());
    }
    Ok(value)
}

/// Validate the trusted supervisor's existing inner setup grammar for the
/// tree mode. Do not treat a value equal to "--" as an option delimiter.
/// Reject future unknown mount operations until explicitly reviewed. All
/// old FUSE helper arguments remain untouched.
fn inner_delimiter(args: &[OsString], entry: &str) -> Result<usize> {
    let prefix = [
        (0, "--unshare-user"),
        (1, "--disable-userns"),
        (2, "--uid"),
        (4, "--gid"),
        (6, "--unshare-pid"),
        (7, "--unshare-ipc"),
        (8, "--unshare-uts"),
        (9, "--die-with-parent"),
        (10, "--new-session"),
        (11, "--cap-drop"),
        (12, "ALL"),
        (13, "--clearenv"),
    ];
    for (index, value) in prefix {
        if args.get(index).is_none_or(|word| !eq(word, value)) {
            return Err(INVALID.into());
        }
    }
    if decimal_id(&args[3])? == 0 {
        return Err(INVALID.into());
    }
    decimal_id(&args[5])?;
    let mut index = 14;
    let mut pending_perms = false;
    while let Some(arg) = args.get(index) {
        let option = arg.to_str().ok_or(INVALID)?;
        if pending_perms && option != "--dir" {
            return Err(INVALID.into());
        }
        pending_perms = false;
        match option {
            "--" => {
                let expected = format!("/app/{entry}");
                if args.get(index + 1).is_none_or(|word| !eq(word, &expected)) {
                    return Err(INVALID.into());
                }
                return Ok(index);
            }
            "--dir" | "--tmpfs" | "--proc" | "--dev" => {
                if args
                    .get(index + 1)
                    .is_none_or(|word| !safe_external_path(word))
                {
                    return Err(INVALID.into());
                }
                index += 2;
            }
            "--bind" | "--ro-bind" | "--ro-bind-try" | "--dev-bind" => {
                if args.get(index + 1).is_none_or(|word| !safe_bind_path(word))
                    || args.get(index + 2).is_none_or(|word| !safe_bind_path(word))
                {
                    return Err(INVALID.into());
                }
                index += 3;
            }
            "--symlink" => {
                // The supervisor only generates fixed ABI/private-HOME/GPU
                // aliases. Their destination cannot overlap /app/root.
                let source = args.get(index + 1).ok_or(INVALID)?;
                let dest = args.get(index + 2).ok_or(INVALID)?;
                if source.is_empty()
                    || !safe_external_path(dest)
                    || (source.as_os_str().as_bytes().starts_with(b"/")
                        && !safe_external_path(source))
                {
                    return Err(INVALID.into());
                }
                // Relative links in this existing grammar are only the
                // known private HOME aliases, never user payload links.
                let source_raw = source.as_os_str().as_bytes();
                let dest_raw = dest.as_os_str().as_bytes();
                if source_raw.starts_with(b"/") {
                    // A GPU's synthetic subsystem pathname is the only
                    // absolute link emitted by the existing resource setup.
                    if !source_raw.starts_with(b"/sys/bus/")
                        || !dest_raw.starts_with(b"/sys/")
                        || !dest_raw.ends_with(b"/subsystem")
                        || !safe_bind_path(source)
                    {
                        return Err(INVALID.into());
                    }
                } else if !matches!(
                    (source_raw, dest_raw),
                    (b"config", b"/home/app/.config")
                        | (b"cache", b"/home/app/.cache")
                        | (b"../data", b"/home/app/.local/share")
                        | (b"../data/.bundle-xdg-state-v1", b"/home/app/.local/state")
                ) {
                    return Err(INVALID.into());
                }
                index += 3;
            }
            "--perms" => {
                if args.get(index + 1).is_none_or(|word| !eq(word, "0700")) {
                    return Err(INVALID.into());
                }
                pending_perms = true;
                index += 2;
            }
            "--setenv" => {
                // Key/value are opaque argument *values*, never options.
                if args.get(index + 2).is_none() {
                    return Err(INVALID.into());
                }
                index += 3;
            }
            "--hostname" => {
                if args.get(index + 1).is_none() {
                    return Err(INVALID.into());
                }
                index += 2;
            }
            "--chdir" => {
                if args.get(index + 1).is_none_or(|word| !eq(word, "/app")) {
                    return Err(INVALID.into());
                }
                index += 2;
            }
            _ => return Err("unsupported tree-v1 inner sandbox setup operation".into()),
        }
    }
    Err(INVALID.into())
}

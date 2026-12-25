//! Descriptor-only source traversal/metadata authority. No path in errors,
//! raw path reopening of source data or filesystem extraction.
use super::{PackError as E, PackResult as Result};
use bundle_fs::tree;
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};

const ID_MASK: u32 = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
const STAMP_MASK: u32 = ID_MASK
    | libc::STATX_MODE
    | libc::STATX_NLINK
    | libc::STATX_UID
    | libc::STATX_GID
    | libc::STATX_SIZE
    | libc::STATX_CTIME
    | libc::STATX_MTIME;
const NO_ALIAS: u64 = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
const BELOW: u64 = NO_ALIAS | libc::RESOLVE_BENEATH;
const SAME_MOUNT: u64 = BELOW | libc::RESOLVE_NO_XDEV;
const PROC: u32 = 0x00009fa0;

fn stat(parent: RawFd, name: &CStr, flags: i32, mask: u32) -> Result<libc::statx> {
    let mut raw = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: the descriptor, terminated name and writable output are live.
    if unsafe {
        libc::statx(
            parent,
            name.as_ptr(),
            flags | libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            mask,
            raw.as_mut_ptr(),
        )
    } != 0
    {
        return Err(E::Native);
    }
    let raw = unsafe { raw.assume_init() };
    if raw.stx_mask & mask != mask {
        return Err(E::Native);
    }
    Ok(raw)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Identity {
    pub(super) dev: (u32, u32),
    pub(super) ino: u64,
    pub(super) mount: u64,
    pub(super) kind: u32,
}
impl Identity {
    fn from_raw(raw: &libc::statx) -> Self {
        Self {
            dev: (raw.stx_dev_major, raw.stx_dev_minor),
            ino: raw.stx_ino,
            mount: raw.stx_mnt_id,
            kind: u32::from(raw.stx_mode) & libc::S_IFMT,
        }
    }
    pub(super) fn fd(file: &File) -> Result<Self> {
        Ok(Self::from_raw(&stat(
            file.as_raw_fd(),
            c"",
            libc::AT_EMPTY_PATH,
            ID_MASK,
        )?))
    }
    fn named(parent: &File, name: &CStr) -> Result<Self> {
        Ok(Self::from_raw(&stat(parent.as_raw_fd(), name, 0, ID_MASK)?))
    }
    // Ignore mount ID here ONLY to exclude aliases of a source inode
    // when checking output ancestry and duplicate source objects.
    pub(super) fn inode(self) -> ((u32, u32), u64) {
        (self.dev, self.ino)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    pub(super) id: Identity,
    pub(super) mode: u32,
    pub(super) uid: u32,
    gid: u32,
    pub(super) links: u32,
    pub(super) bytes: u64,
    modified: (i64, u32),
    changed: (i64, u32),
}
impl Stamp {
    fn from_raw(raw: &libc::statx) -> Self {
        Self {
            id: Identity::from_raw(raw),
            mode: u32::from(raw.stx_mode),
            uid: raw.stx_uid,
            gid: raw.stx_gid,
            links: raw.stx_nlink,
            bytes: raw.stx_size,
            modified: (raw.stx_mtime.tv_sec, raw.stx_mtime.tv_nsec),
            changed: (raw.stx_ctime.tv_sec, raw.stx_ctime.tv_nsec),
        }
    }
    pub(super) fn fd(file: &File) -> Result<Self> {
        Ok(Self::from_raw(&stat(
            file.as_raw_fd(),
            c"",
            libc::AT_EMPTY_PATH,
            STAMP_MASK,
        )?))
    }
    pub(super) fn named(parent: &File, name: &CStr) -> Result<Self> {
        Ok(Self::from_raw(&stat(
            parent.as_raw_fd(),
            name,
            0,
            STAMP_MASK,
        )?))
    }
    pub(super) fn check(self, file: &File) -> Result<()> {
        if Self::fd(file)? != self {
            return Err(E::Changed);
        }
        Ok(())
    }
    pub(super) fn check_named(self, parent: &File, name: &CStr, file: &File) -> Result<()> {
        self.check(file)?;
        if Self::named(parent, name)? != self {
            return Err(E::Changed);
        }
        self.check(file)
    }
    pub(super) fn same_directory_authority(self, after: Self) -> bool {
        self.is_dir()
            && after.is_dir()
            && self.id == after.id
            && self.mode == after.mode
            && self.uid == after.uid
            && self.gid == after.gid
    }
    pub(super) fn same_regular_authority(self, after: Self) -> bool {
        self.id.kind == libc::S_IFREG
            && self.id == after.id
            && self.links == 1
            && after.links == 1
            && self.uid == after.uid
            && self.gid == after.gid
    }
    pub(super) fn after_mode(self, after: Self, expected: u32) -> bool {
        after.mode & 0o7777 == expected
            && Self {
                mode: after.mode,
                changed: after.changed,
                ..self
            } == after
    }
    pub(super) fn after_rename(self, after: Self) -> bool {
        Self {
            changed: after.changed,
            ..self
        } == after
    }
    pub(super) fn after_unlink(self, after: Self) -> bool {
        self.links == 1
            && after.links == 0
            && Self {
                links: after.links,
                changed: after.changed,
                ..self
            } == after
    }
    pub(super) fn is_dir(self) -> bool {
        self.id.kind == libc::S_IFDIR
    }
    pub(super) fn source_entry(self, root: Identity) -> Result<()> {
        if self.id.mount != root.mount
            || self.mode & (libc::S_ISUID | libc::S_ISGID) != 0
            || !(self.is_dir() || self.id.kind == libc::S_IFREG && self.links == 1)
        {
            return Err(E::UnsupportedEntry);
        }
        Ok(())
    }
}

fn fs_type(file: &File) -> Result<u32> {
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: successful fstatfs initializes the record for this live FD.
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(E::Native);
    }
    Ok(unsafe { raw.assume_init() }.f_type as u32)
}

pub(super) fn overlay(file: &File) -> Result<bool> {
    Ok(fs_type(file)? == 0x794c7630)
}

fn native(file: &File) -> Result<()> {
    // Conservative local Linux data filesystems, including build containers
    // and explicit RAM staging. No FUSE, autofs, pseudo or network FS.
    match fs_type(file)? {
        0x0000ef53 | // ext2/3/4
        0x58465342 | // XFS
        0x9123683e | // Btrfs
        0xf2f52010 | // F2FS
        0x2fc12fc1 | // ZFS
        0x794c7630 | // overlayfs
        0x01021994 | // tmpfs
        0x858458f6 | // ramfs
        0xe0f5e1e2 | // EROFS
        0x73717368 | // SquashFS
        0x3434 | // NILFS
        0x3153464a | // JFS
        0x24051905 | // UBIFS
        0xca451a4e => Ok(()), // bcachefs
        _ => Err(E::Native),
    }
}

fn open_at(parent: RawFd, name: &CStr, flags: i32, mode: u32, resolve: u64) -> io::Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.mode = u64::from(mode);
    how.resolve = resolve;
    // SAFETY: valid open_how layout and live descriptor or AT_FDCWD.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent,
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

fn path_name(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| E::Path)
}

pub(super) fn leaf(name: &[u8]) -> Result<CString> {
    if name.is_empty()
        || name.len() > tree::MAX_COMPONENT_BYTES
        || name == b"."
        || name == b".."
        || name.contains(&b'/')
    {
        return Err(E::Path);
    }
    CString::new(name).map_err(|_| E::Path)
}

struct Edge {
    name: CString,
    file: File,
    id: Identity,
}

// Pin every actual component from the namespace root. Explicitly selected
// source/output roots may be on a local mounted filesystem; traversal below
// the source root is separately no-xdev and never follows an alias.
pub(super) struct Route {
    slash: File,
    slash_id: Identity,
    cwd: Option<Identity>,
    edges: Vec<Edge>,
}
impl Route {
    pub(super) fn open(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(E::Path);
        }
        let cwd = if path.is_absolute() {
            None
        } else {
            Some(Identity::from_raw(&stat(libc::AT_FDCWD, c".", 0, ID_MASK)?))
        };
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir().map_err(|_| E::Path)?.join(path)
        };
        // Do not lexically discard .. after an unexamined (possibly
        // symlink) component. This explicit authoring route forbids it.
        if !absolute.is_absolute()
            || absolute
                .components()
                .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        {
            return Err(E::Path);
        }
        // Bound the selected external route independently of image paths.
        if absolute.as_os_str().as_bytes().len() > 4096 || absolute.components().count() > 128 {
            return Err(E::Bounds);
        }
        let slash = open_at(
            libc::AT_FDCWD,
            c"/",
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
            NO_ALIAS,
        )
        .map_err(|_| E::Native)?;
        native(&slash)?;
        let slash_id = Identity::fd(&slash)?;
        let mut route = Self {
            slash,
            slash_id,
            cwd,
            edges: Vec::new(),
        };
        for part in absolute.components().skip(1) {
            let Component::Normal(name) = part else {
                return Err(E::Path);
            };
            let name = leaf(name.as_bytes())?;
            let parent = route.end();
            let id = Identity::named(parent, &name)?;
            if id.kind != libc::S_IFDIR {
                return Err(E::Path);
            }
            let fd = open_at(
                parent.as_raw_fd(),
                &name,
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
                BELOW,
            )
            .map_err(|_| E::Native)?;
            if Identity::fd(&fd)? != id || Identity::named(parent, &name)? != id {
                return Err(E::Changed);
            }
            native(&fd)?;
            route.edges.push(Edge { name, file: fd, id });
        }
        // The actual original spelling (including a relative selection)
        // must reach the very same held root, without symlink resolution.
        let selected = open_at(
            libc::AT_FDCWD,
            &path_name(path)?,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
            NO_ALIAS,
        )
        .map_err(|_| E::Path)?;
        if Identity::fd(&selected)? != route.end_id() {
            return Err(E::Changed);
        }
        route.current()?;
        Ok(route)
    }
    pub(super) fn end(&self) -> &File {
        self.edges
            .last()
            .map(|edge| &edge.file)
            .unwrap_or(&self.slash)
    }
    pub(super) fn end_id(&self) -> Identity {
        self.edges
            .last()
            .map(|edge| edge.id)
            .unwrap_or(self.slash_id)
    }
    pub(super) fn identities(&self) -> impl Iterator<Item = Identity> + '_ {
        std::iter::once(self.slash_id).chain(self.edges.iter().map(|edge| edge.id))
    }
    pub(super) fn current(&self) -> Result<()> {
        if Identity::fd(&self.slash)? != self.slash_id
            || Identity::from_raw(&stat(libc::AT_FDCWD, c"/", 0, ID_MASK)?) != self.slash_id
            || self.cwd.is_some_and(|id| {
                stat(libc::AT_FDCWD, c".", 0, ID_MASK)
                    .map(|raw| Identity::from_raw(&raw))
                    .ok()
                    != Some(id)
            })
        {
            return Err(E::Changed);
        }
        let mut parent = &self.slash;
        for edge in &self.edges {
            if Identity::fd(&edge.file)? != edge.id
                || Identity::named(parent, &edge.name)? != edge.id
            {
                return Err(E::Changed);
            }
            parent = &edge.file;
        }
        Ok(())
    }
}

// Only metadata-classify a leaf. O_PATH + NOFOLLOW never activates a
// hostile device, FIFO or symlink substituted before this classification.
pub(super) fn pin_source(parent: &File, name: &CStr, root: Identity) -> Result<(File, Stamp)> {
    let expected = Stamp::named(parent, name)?;
    expected.source_entry(root)?;
    let pin = open_at(
        parent.as_raw_fd(),
        name,
        libc::O_PATH | libc::O_NOFOLLOW,
        0,
        SAME_MOUNT,
    )
    .map_err(|_| E::UnsupportedEntry)?;
    expected.check_named(parent, name, &pin)?;
    native(&pin)?;
    Ok((pin, expected))
}

pub(super) fn directory_reader(dir: &File, stamp: Stamp) -> Result<File> {
    stamp.check(dir)?;
    if !stamp.is_dir() {
        return Err(E::UnsupportedEntry);
    }
    let reader = open_at(
        dir.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NOATIME,
        0,
        SAME_MOUNT,
    )
    .map_err(|_| E::Source)?;
    stamp.check(&reader)?;
    stamp.check(dir)?;
    Ok(reader)
}

pub(super) fn security_metadata(file: &File, stamp: Stamp) -> Result<()> {
    stamp.check(file)?;
    let absent = |name: &CStr| -> Result<()> {
        // Length-only check: no xattr value or arbitrary xattr inventory.
        // Only ENODATA is a reliable absence observation. Unsupported or
        // denied security metadata reads are deliberately not accepted.
        if unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) } >= 0
        {
            return Err(E::SecurityMetadata);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err(E::SecurityMetadata);
        }
        Ok(())
    };
    absent(c"security.capability")?;
    absent(c"system.posix_acl_access")?;
    if stamp.is_dir() {
        absent(c"system.posix_acl_default")?;
    }
    stamp.check(file)
}

// Dedicated bounded directory enumeration through a new OFD of the already
// pinned inode. Linux dirent64 is variable-length; d_type is not authority.
pub(super) fn names(
    dir: &File,
    stamp: Stamp,
    limit: usize,
    prefix_bytes: usize,
    mut path_budget: usize,
) -> Result<Vec<String>> {
    let reader = directory_reader(dir, stamp)?;
    security_metadata(&reader, stamp)?;
    let mut names = BTreeSet::new();
    let mut dots = BTreeSet::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                reader.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(E::Source);
        }
        if n == 0 {
            break;
        }
        let end = usize::try_from(n).map_err(|_| E::Source)?;
        if end > buf.len() {
            return Err(E::Source);
        }
        let mut offset = 0;
        while offset < end {
            if end - offset < 20 {
                return Err(E::Source);
            }
            let len = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
            if len < 20 || len > end - offset {
                return Err(E::Source);
            }
            let bytes = &buf[offset + 19..offset + len];
            let zero = bytes.iter().position(|b| *b == 0).ok_or(E::Source)?;
            let name = &bytes[..zero];
            if name == b"." || name == b".." {
                if !dots.insert(name.len()) {
                    return Err(E::Changed);
                }
            } else {
                if names.len() >= limit {
                    return Err(E::Bounds);
                }
                let path_bytes = prefix_bytes
                    .checked_add((prefix_bytes != 0) as usize)
                    .and_then(|n| n.checked_add(name.len()))
                    .ok_or(E::Bounds)?;
                if path_bytes > tree::MAX_PATH_BYTES || path_bytes > path_budget {
                    return Err(E::Bounds);
                }
                path_budget -= path_bytes;
                leaf(name)?;
                let name = std::str::from_utf8(name).map_err(|_| E::Path)?;
                tree::validate_path(name)?;
                if !names.insert(name.to_owned()) {
                    return Err(E::Changed);
                }
            }
            offset += len;
        }
    }
    security_metadata(&reader, stamp)?;
    stamp.check(dir)?;
    Ok(names.into_iter().collect())
}

// An authenticated kernel procfd route is used only to reopen an already
// classified exact regular inode. Never reopen a source-controlled pathname.
pub(super) struct ProcFd {
    root: File,
    root_id: Identity,
    pid: CString,
    process: File,
    process_id: Identity,
    fd_dir: File,
    fd_id: Identity,
}
impl ProcFd {
    pub(super) fn open() -> Result<Self> {
        let root = open_at(
            libc::AT_FDCWD,
            c"/proc",
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
            NO_ALIAS,
        )
        .map_err(|_| E::Native)?;
        let root_id = Identity::fd(&root)?;
        if fs_type(&root)? != PROC || root_id.kind != libc::S_IFDIR {
            return Err(E::Native);
        }
        let pid = CString::new(unsafe { libc::getpid() }.to_string()).map_err(|_| E::Native)?;
        Self::self_link(&root, root_id, &pid)?;
        let process = open_at(
            root.as_raw_fd(),
            &pid,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
            SAME_MOUNT,
        )
        .map_err(|_| E::Native)?;
        let process_id = Identity::fd(&process)?;
        let fd_dir = open_at(
            process.as_raw_fd(),
            c"fd",
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
            SAME_MOUNT,
        )
        .map_err(|_| E::Native)?;
        let fd_id = Identity::fd(&fd_dir)?;
        let this = Self {
            root,
            root_id,
            pid,
            process,
            process_id,
            fd_dir,
            fd_id,
        };
        this.current()?;
        Ok(this)
    }
    fn self_link(root: &File, root_id: Identity, pid: &CStr) -> Result<()> {
        let original = Identity::named(root, c"self")?;
        if original.kind != libc::S_IFLNK
            || original.mount != root_id.mount
            || original.dev != root_id.dev
        {
            return Err(E::Native);
        }
        let pin = open_at(
            root.as_raw_fd(),
            c"self",
            libc::O_PATH | libc::O_NOFOLLOW,
            0,
            SAME_MOUNT,
        )
        .map_err(|_| E::Native)?;
        if Identity::fd(&pin)? != original || Identity::named(root, c"self")? != original {
            return Err(E::Changed);
        }
        let mut text = [0u8; 64];
        // Read the symlink object itself, not a substituted pathname.
        let n = unsafe {
            libc::readlinkat(
                pin.as_raw_fd(),
                c"".as_ptr(),
                text.as_mut_ptr().cast(),
                text.len(),
            )
        };
        if n < 0
            || usize::try_from(n)
                .ok()
                .filter(|n| *n < text.len())
                .map(|n| &text[..n])
                != Some(pid.to_bytes())
            || Identity::fd(&pin)? != original
            || Identity::named(root, c"self")? != original
        {
            return Err(E::Native);
        }
        Ok(())
    }
    fn current(&self) -> Result<()> {
        Self::self_link(&self.root, self.root_id, &self.pid)?;
        for (file, id) in [
            (&self.root, self.root_id),
            (&self.process, self.process_id),
            (&self.fd_dir, self.fd_id),
        ] {
            if id.mount != self.root_id.mount
                || id.dev != self.root_id.dev
                || id.kind != libc::S_IFDIR
                || Identity::fd(file)? != id
                || fs_type(file)? != PROC
            {
                return Err(E::Native);
            }
        }
        if Identity::named(&self.root, &self.pid)? != self.process_id
            || Identity::named(&self.process, c"fd")? != self.fd_id
        {
            return Err(E::Changed);
        }
        Ok(())
    }
    pub(super) fn regular_reader(&self, pin: &File, stamp: Stamp) -> Result<File> {
        stamp.check(pin)?;
        if stamp.id.kind != libc::S_IFREG {
            return Err(E::UnsupportedEntry);
        }
        self.current()?;
        let name = CString::new(pin.as_raw_fd().to_string()).map_err(|_| E::Native)?;
        let link = Identity::named(&self.fd_dir, &name)?;
        if link.kind != libc::S_IFLNK
            || link.mount != self.fd_id.mount
            || link.dev != self.fd_id.dev
        {
            return Err(E::Native);
        }
        let link_pin = open_at(
            self.fd_dir.as_raw_fd(),
            &name,
            libc::O_PATH | libc::O_NOFOLLOW,
            0,
            SAME_MOUNT,
        )
        .map_err(|_| E::Native)?;
        if Identity::fd(&link_pin)? != link || Identity::named(&self.fd_dir, &name)? != link {
            return Err(E::Changed);
        }
        // SAFETY: this is the verified kernel fd magiclink of our live
        // retained O_PATH pin. No source pathname is used to open data.
        let raw = unsafe {
            libc::openat(
                self.fd_dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK
                    | libc::O_NOCTTY
                    | libc::O_NOATIME,
            )
        };
        if raw < 0 {
            return Err(E::Source);
        }
        let file = unsafe { File::from_raw_fd(raw) };
        stamp.check(&file)?;
        stamp.check(pin)?;
        if Identity::fd(&link_pin)? != link || Identity::named(&self.fd_dir, &name)? != link {
            return Err(E::Changed);
        }
        self.current()?;
        security_metadata(&file, stamp)?;
        Ok(file)
    }
}

pub(super) fn create_output(parent: &Route, name: &CStr) -> Result<(File, Stamp)> {
    parent.current()?;
    // No truncation, re-use, hard-link follow or existing output aliases.
    let file = open_at(
        parent.end().as_raw_fd(),
        name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0o600,
        SAME_MOUNT,
    )
    .map_err(|_| E::Output)?;
    let initial = Stamp::fd(&file)?;
    let owner = unsafe { libc::geteuid() };
    if initial.id.kind != libc::S_IFREG
        || initial.id.mount != parent.end_id().mount
        || initial.links != 1
        || initial.uid != owner
        || initial.bytes != 0
        || initial.mode & 0o7777 & !0o600 != 0
    {
        return Err(E::Changed);
    }
    initial.check_named(parent.end(), name, &file)?;
    parent.current()?;
    if initial.mode & 0o7777 != 0o600 {
        // A restrictive umask may remove owner bits. Only the exclusively
        // created verified output inode can be changed, never an old leaf.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(E::Output);
        }
    }
    let ready = Stamp::fd(&file)?;
    if !initial.after_mode(ready, 0o600) {
        return Err(E::Changed);
    }
    ready.check_named(parent.end(), name, &file)?;
    security_metadata(&file, ready)?;
    ready.check_named(parent.end(), name, &file)?;
    parent.current()?;
    Ok((file, ready))
}

// For the final authored-package publication, retain the actual directory
// synchronization FD before creating any staging inode. A group/world
// writable non-sticky external parent would permit another ordinary user to
// substitute named staging entries between metadata checks.
pub(super) fn destination_parent(route: &Route) -> Result<(File, Stamp)> {
    route.current()?;
    let stamp = Stamp::fd(route.end())?;
    if !stamp.is_dir()
        || stamp.uid != 0 && stamp.uid != unsafe { libc::geteuid() }
        || stamp.mode & 0o022 != 0 && stamp.mode & libc::S_ISVTX == 0
    {
        return Err(E::ParentPolicy);
    }
    let sync = open_at(
        route.end().as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
        SAME_MOUNT,
    )
    .map_err(|_| E::Output)?;
    check_destination_parent(route, &sync, stamp)?;
    Ok((sync, stamp))
}

pub(super) fn check_destination_parent(route: &Route, sync: &File, witness: Stamp) -> Result<()> {
    route.current()?;
    if !witness.same_directory_authority(Stamp::fd(route.end())?)
        || !witness.same_directory_authority(Stamp::fd(sync)?)
    {
        return Err(E::Changed);
    }
    route.current()
}

pub(super) fn absent(route: &Route, name: &CStr) -> Result<()> {
    route.current()?;
    let mut raw = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: exact retained parent and one non-followed named leaf.
    if unsafe {
        libc::statx(
            route.end().as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            ID_MASK,
            raw.as_mut_ptr(),
        )
    } == 0
        || io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
    {
        return Err(E::Output);
    }
    route.current()
}

pub(super) fn random_stage(prefix: &str) -> Result<CString> {
    let mut random = [0u8; 16];
    // No fallback to predictable names; one bounded kernel randomness query.
    if unsafe { libc::syscall(libc::SYS_getrandom, random.as_mut_ptr(), random.len(), 0) }
        != random.len() as libc::c_long
    {
        return Err(E::Output);
    }
    leaf(format!("{prefix}{:032x}", u128::from_be_bytes(random)).as_bytes())
}

pub(super) fn unlink_image(
    route: &Route,
    name: &CStr,
    file: &File,
    expected: Stamp,
) -> Result<Stamp> {
    route.current()?;
    expected.check_named(route.end(), name, file)?;
    // The caller retains the verified FD. No retries or rollback after an
    // attempted unlink. Same-UID rename races cannot be kernel unlink CAS.
    if unsafe { libc::unlinkat(route.end().as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(E::CleanupUnknown);
    }
    let confirm = || -> Result<Stamp> {
        let after = Stamp::fd(file)?;
        if !expected.after_unlink(after) {
            return Err(E::Changed);
        }
        absent(route, name)?;
        after.check(file)?;
        Ok(after)
    };
    confirm().map_err(|_| E::CleanupUnknown)
}

pub(super) fn publish_noreplace(
    route: &Route,
    stage: &CStr,
    destination: &CStr,
    file: &File,
    expected: Stamp,
) -> Result<Stamp> {
    route.current()?;
    absent(route, destination)?;
    expected.check_named(route.end(), stage, file)?;
    // Single exact same-parent no-replace namespace publication. After
    // an attempted rename, no caller should remove or retry either name.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            route.end().as_raw_fd(),
            stage.as_ptr(),
            route.end().as_raw_fd(),
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(E::PublicationUnknown);
    }
    let confirm = || -> Result<Stamp> {
        let after = Stamp::fd(file)?;
        if !expected.after_rename(after) {
            return Err(E::Changed);
        }
        after.check_named(route.end(), destination, file)?;
        absent(route, stage)?;
        route.current()?;
        Ok(after)
    };
    confirm().map_err(|_| E::PublicationUnknown)
}

//! Strict descriptor-relative native witnesses. No openat2 fallback:
//! systemd v257 RestrictSUIDSGID intentionally rejects openat2, so use one
//! literal single-component O_PATH/openat walker from the held root.
use crate::{Fault, Result};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd, RawFd},
};

const MASK: u32 = libc::STATX_BASIC_STATS | libc::STATX_MNT_ID;
pub const PROC: u32 = 0x9fa0;
pub const SYSFS: u32 = 0x62656572;
pub const CGROUP2: u32 = 0x63677270;
pub const TMPFS: u32 = 0x01021994;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    pub mount: u64,
    pub dev: (u32, u32),
    pub inode: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub len: u64,
    pub rdev: (u32, u32),
    mtime: (i64, u32),
    ctime: (i64, u32),
}

impl Stamp {
    pub fn kind(self) -> u32 {
        self.mode & libc::S_IFMT
    }
    pub fn perm(self) -> u32 {
        self.mode & 0o7777
    }
    pub fn dir(self) -> bool {
        self.kind() == libc::S_IFDIR
    }
    pub fn regular(self) -> bool {
        self.kind() == libc::S_IFREG
    }
    pub fn authority(self, other: Self) -> bool {
        self.mount == other.mount
            && self.dev == other.dev
            && self.inode == other.inode
            && self.mode == other.mode
            && self.uid == other.uid
            && self.gid == other.gid
            && self.rdev == other.rdev
    }
    pub fn fd(file: &File) -> Result<Self> {
        stamp(file.as_raw_fd(), c"", libc::AT_EMPTY_PATH)
    }
    pub fn at(parent: &File, name: &CStr) -> Result<Self> {
        stamp(parent.as_raw_fd(), name, 0)
    }
}

fn stamp(fd: RawFd, name: &CStr, flags: i32) -> Result<Stamp> {
    let mut raw = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: known live FD/path, correct initialized statx record.
    if unsafe {
        libc::statx(
            fd,
            name.as_ptr(),
            flags | libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            MASK,
            raw.as_mut_ptr(),
        )
    } != 0
    {
        return Err(Fault::Native);
    }
    let s = unsafe { raw.assume_init() };
    if s.stx_mask & MASK != MASK {
        return Err(Fault::Native);
    }
    Ok(Stamp {
        mount: s.stx_mnt_id,
        dev: (s.stx_dev_major, s.stx_dev_minor),
        inode: s.stx_ino,
        mode: u32::from(s.stx_mode),
        uid: s.stx_uid,
        gid: s.stx_gid,
        links: s.stx_nlink,
        len: s.stx_size,
        rdev: (s.stx_rdev_major, s.stx_rdev_minor),
        mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
        ctime: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
    })
}

pub fn named_absolute(name: &CStr) -> Result<Stamp> {
    // Only for the fixed literal initial /proc and /proc/<pid>/fd witnesses.
    stamp(libc::AT_FDCWD, name, 0)
}

fn open_raw(fd: RawFd, name: &CStr, flags: i32) -> Result<File> {
    // SAFETY: all callers use non-creation flags, live FD and one literal
    // component (or explicitly fixed absolute root/proc initial route).
    let n = unsafe { libc::openat(fd, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if n < 0 {
        return Err(Fault::Native);
    }
    if n < 3 {
        unsafe { libc::close(n) };
        return Err(Fault::Descriptors);
    }
    Ok(unsafe { File::from_raw_fd(n) })
}

pub fn root() -> Result<File> {
    let root = open_raw(
        libc::AT_FDCWD,
        c"/",
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    if !Stamp::fd(&root)?.authority(named_absolute(c"/")?) {
        return Err(Fault::Native);
    }
    Ok(root)
}

/// Only deliberate initial /proc/self/fd magic traversal; must immediately
/// authenticate procfs and exact numeric self FD directory before use.
pub fn initial_fd_dir() -> Result<File> {
    open_raw(
        libc::AT_FDCWD,
        c"/proc/self/fd",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}

pub fn fs_kind(file: &File) -> Result<u32> {
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(Fault::Native);
    }
    Ok(unsafe { info.assume_init() }.f_type as u32)
}

pub fn native_data(file: &File) -> Result<()> {
    // Same conservative local filesystem class as Service Bundle sources.
    match fs_kind(file)? {
        0xef53 | 0x58465342 | 0x9123683e | 0xf2f52010 | 0x2fc12fc1 | 0x794c7630 | TMPFS
        | 0x858458f6 | 0xe0f5e1e2 | 0x73717368 | 0x3434 | 0x3153464a | 0x24051905 | 0xca451a4e => {
            Ok(())
        }
        _ => Err(Fault::Native),
    }
}

/// Exactly the persistent local filesystem family admitted by the S2
/// installed store. At boot a transient/overlay/read-only image cannot
/// stand in for the originally approved persistent code/state/config.
pub fn persistent_data(file: &File) -> Result<()> {
    match fs_kind(file)? {
        0xef53 | 0x58465342 | 0x9123683e | 0xf2f52010 | 0x2fc12fc1 | 0x3434 | 0x3153464a
        | 0x24051905 | 0xca451a4e => Ok(()),
        _ => Err(Fault::Native),
    }
}

pub struct Vfs {
    pub ro: bool,
    pub nodev: bool,
    pub nosuid: bool,
    pub noexec: bool,
}
pub fn vfs(file: &File) -> Result<Vfs> {
    let mut raw = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(Fault::Mounts);
    }
    let f = unsafe { raw.assume_init() }.f_flag;
    Ok(Vfs {
        ro: f & libc::ST_RDONLY != 0,
        nodev: f & libc::ST_NODEV != 0,
        nosuid: f & libc::ST_NOSUID != 0,
        noexec: f & libc::ST_NOEXEC != 0,
    })
}

fn component(name: &CStr) -> Result<()> {
    let b = name.to_bytes();
    if b.is_empty() || b.len() > 255 || b.contains(&b'/') || b == b"." || b == b".." {
        return Err(Fault::Native);
    }
    Ok(())
}

pub fn pin(parent: &File, name: &CStr) -> Result<File> {
    component(name)?;
    let before = Stamp::at(parent, name)?;
    let file = open_raw(parent.as_raw_fd(), name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let held = Stamp::fd(&file)?;
    if !before.authority(held) || !held.authority(Stamp::at(parent, name)?) {
        return Err(Fault::Native);
    }
    Ok(file)
}

pub fn dir(parent: &File, name: &CStr) -> Result<File> {
    let file = pin(parent, name)?;
    if !Stamp::fd(&file)?.dir() {
        return Err(Fault::Native);
    }
    Ok(file)
}

// Only the v2 fixed optional sysfs masks use this absence lane. An
// existing inode (including a symlink), EACCES, ELOOP, ENOTDIR, or any
// other failure is not absence. No automount or symlink is followed.
fn sysfs_component_at(parent: &File, name: &CStr, mount: u64) -> Result<Option<Stamp>> {
    component(name)?;
    let mut raw = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: actual retained directory, one literal component and an
    // initialized local output record; metadata only.
    let rc = unsafe {
        libc::statx(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            MASK,
            raw.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(Fault::Mounts)
        };
    }
    let raw = unsafe { raw.assume_init() };
    Ok(Some(sysfs_component_stamp(&raw, mount)?))
}

fn sysfs_component_stamp(s: &libc::statx, mount: u64) -> Result<Stamp> {
    // Classify a successful name without opening it first. The genuine
    // VFS statx result reports automount attributes and the mount ID.
    let automount = libc::STATX_ATTR_AUTOMOUNT as u64;
    let no_automount = s.stx_attributes_mask & automount != 0 && s.stx_attributes & automount == 0;
    if s.stx_mask & MASK != MASK
        || !no_automount
        || s.stx_mnt_id != mount
        || u32::from(s.stx_mode) & libc::S_IFMT != libc::S_IFDIR
        || s.stx_uid != 0
        || s.stx_gid != 0
        || s.stx_mode & 0o022 != 0
    {
        return Err(Fault::Mounts);
    }
    Ok(Stamp {
        mount: s.stx_mnt_id,
        dev: (s.stx_dev_major, s.stx_dev_minor),
        inode: s.stx_ino,
        mode: u32::from(s.stx_mode),
        uid: s.stx_uid,
        gid: s.stx_gid,
        links: s.stx_nlink,
        len: s.stx_size,
        rdev: (s.stx_rdev_major, s.stx_rdev_minor),
        mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
        ctime: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
    })
}

fn sysfs_directory(file: &File, mount: u64) -> Result<Stamp> {
    let stamp = Stamp::fd(file)?;
    let flags = vfs(file)?;
    if !stamp.dir()
        || stamp.mount != mount
        || stamp.uid != 0
        || stamp.gid != 0
        || stamp.perm() & 0o022 != 0
        || fs_kind(file)? != SYSFS
        || !flags.ro
        || !flags.nodev
        || !flags.nosuid
        || !flags.noexec
    {
        return Err(Fault::Mounts);
    }
    Ok(stamp)
}

/// Prove absence of a fixed optional v2 mask target (or an exact
/// missing ancestor) beneath the already qualified genuine RO sysfs.
/// Every existing parent is held, classified on the original same
/// sysfs mount, and reselected by the same literal component. A present
/// target without its exact mask is never accepted. No device or
/// sysfs file contents, symlinks, directory inventory or automounts.
#[derive(Debug, Eq, PartialEq)]
pub struct SysfsAbsence {
    // Exact original first absent literal and all existing named/held
    // ancestor stamps, including the original qualified sysfs root.
    missing_at: usize,
    parents: Vec<Stamp>,
}
pub fn sysfs_literal_absent(base: &File, parts: &[&CStr], mount: u64) -> Result<SysfsAbsence> {
    if parts.is_empty() {
        return Err(Fault::Mounts);
    }
    let base_stamp = sysfs_directory(base, mount)?;
    let mut chain: Vec<(&CStr, File, Stamp)> = Vec::new();
    for (i, &name) in parts.iter().enumerate() {
        let parent = chain.last().map(|(_, f, _)| f).unwrap_or(base);
        let before = sysfs_directory(parent, mount)?;
        let Some(named) = sysfs_component_at(parent, name, mount)? else {
            if sysfs_directory(base, mount)? != base_stamp {
                return Err(Fault::Mounts);
            }
            let mut ancestor = base;
            let mut parents = vec![base_stamp];
            for (component, file, expected) in &chain {
                if sysfs_directory(file, mount)? != *expected
                    || sysfs_component_at(ancestor, component, mount)? != Some(*expected)
                {
                    return Err(Fault::Mounts);
                }
                parents.push(*expected);
                ancestor = file;
            }
            if sysfs_directory(parent, mount)? != before
                || sysfs_component_at(parent, name, mount)?.is_some()
                || sysfs_directory(parent, mount)? != before
            {
                return Err(Fault::Mounts);
            }
            return Ok(SysfsAbsence {
                missing_at: i,
                parents,
            });
        };
        if i + 1 == parts.len() {
            return Err(Fault::Mounts);
        }
        // The named successful metadata was a same-mount genuine
        // non-automount directory before this O_PATH classification.
        let child = dir(parent, name)?;
        let child_stamp = sysfs_directory(&child, mount)?;
        if child_stamp != named
            || sysfs_component_at(parent, name, mount)? != Some(child_stamp)
            || sysfs_directory(parent, mount)? != before
        {
            return Err(Fault::Mounts);
        }
        chain.push((name, child, child_stamp));
    }
    Err(Fault::Mounts)
}

/// O_PATH qualification before any data open, then exact same regular
/// named and held identity. The parent is already proven read-only host
/// authority or a genuine kernel API directory; no source path traversal.
pub fn regular(parent: &File, name: &CStr, same_mount: bool) -> Result<File> {
    regular_impl(parent, name, same_mount, false)
}

/// Immutable signed entry or trusted guard: full metadata stamp must
/// compare across both O_PATH and actual RO data descriptors.
pub fn regular_immutable(parent: &File, name: &CStr, same_mount: bool) -> Result<File> {
    regular_impl(parent, name, same_mount, true)
}

fn regular_impl(parent: &File, name: &CStr, same_mount: bool, exact: bool) -> Result<File> {
    let pinned = pin(parent, name)?;
    let before = Stamp::fd(&pinned)?;
    let parent_stamp = Stamp::fd(parent)?;
    if !before.regular() || (same_mount && before.mount != parent_stamp.mount) {
        return Err(Fault::Native);
    }
    let file = open_raw(
        parent.as_raw_fd(),
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    let actual = Stamp::fd(&file)?;
    let named = Stamp::at(parent, name)?;
    let retained = Stamp::fd(&pinned)?;
    if (exact && (before != actual || actual != named || actual != retained))
        || (!exact
            && (!before.authority(actual)
                || !actual.authority(named)
                || !actual.authority(retained)))
    {
        return Err(Fault::Native);
    }
    Ok(file)
}

/// Same-mount directory walk using exact literal components. Optional mode
/// binds every intermediate root-owned signed tree directory.
pub fn walk_dir(base: &File, relative: &str, mount: u64, signed_root: bool) -> Result<File> {
    if relative.is_empty() {
        return Err(Fault::Native);
    }
    let mut current: Option<File> = None;
    for value in relative.split('/') {
        let name = CString::new(value).map_err(|_| Fault::Native)?;
        let parent = current.as_ref().unwrap_or(base);
        let next = dir(parent, &name)?;
        let actual = Stamp::fd(&next)?;
        if actual.mount != mount
            || (signed_root && (actual.uid != 0 || actual.gid != 0 || actual.perm() != 0o555))
        {
            return Err(Fault::Native);
        }
        current = Some(next);
    }
    current.ok_or(Fault::Native)
}

/// Mount observation path walker: known exact names only, no symlinks.
/// Crossing a mount only here is intentional; caller compares the actual
/// mount ID, filesystem, flags, type and expected ownership.
pub fn walk_pin(base: &File, absolute: &str) -> Result<File> {
    let relative = absolute.strip_prefix('/').ok_or(Fault::Mounts)?;
    if relative.is_empty() {
        return Err(Fault::Mounts);
    }
    let mut current: Option<File> = None;
    let mut iter = relative.split('/').peekable();
    while let Some(value) = iter.next() {
        let name = CString::new(value).map_err(|_| Fault::Mounts)?;
        let parent = current.as_ref().unwrap_or(base);
        current = Some(if iter.peek().is_some() {
            dir(parent, &name)?
        } else {
            pin(parent, &name)?
        });
    }
    current.ok_or(Fault::Mounts)
}

/// Follow only the genuine numeric proc process's own exe magic link.
/// Caller first validates proc, process and the symlink's mount/type.
pub fn self_exe(process: &File, proc_mount: u64) -> Result<File> {
    let before = Stamp::at(process, c"exe")?;
    if before.kind() != libc::S_IFLNK || before.mount != proc_mount {
        return Err(Fault::Proc);
    }
    // Explicit proc-self executable proof; never a general path resolver.
    let actual = open_raw(process.as_raw_fd(), c"exe", libc::O_PATH)?;
    // open_raw does not add O_NOFOLLOW; this one verified magic link is
    // the intentional exception. All other data walkers prohibit links.
    if !before.authority(Stamp::at(process, c"exe")?) || !Stamp::fd(&actual)?.regular() {
        return Err(Fault::Proc);
    }
    Ok(actual)
}

pub fn readlink(parent: RawFd, name: &CStr) -> Result<Vec<u8>> {
    let mut buf = [0u8; 4096];
    let n = unsafe { libc::readlinkat(parent, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 || n as usize >= buf.len() {
        return Err(Fault::Native);
    }
    Ok(buf[..n as usize].to_vec())
}
pub fn read_text(file: &mut File, bound: usize) -> Result<String> {
    let mut bytes = Vec::new();
    file.take((bound + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Fault::Native)?;
    if bytes.len() > bound || bytes.contains(&0) {
        return Err(Fault::Native);
    }
    String::from_utf8(bytes).map_err(|_| Fault::Native)
}

/// Direct directory enumeration on this very FD, not fs::read_dir which
/// opens another FD. The initial descriptor inventory excludes only itself.
pub fn names(reader: &File, limit: usize) -> Result<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let count = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                reader.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if count < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Fault::Native);
        }
        if count == 0 {
            break;
        }
        let end = usize::try_from(count).map_err(|_| Fault::Native)?;
        if end > buf.len() {
            return Err(Fault::Native);
        }
        let mut pos = 0;
        while pos < end {
            if end - pos < 20 {
                return Err(Fault::Native);
            }
            let len = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            if len < 20 || len > end - pos {
                return Err(Fault::Native);
            }
            let slot = &buf[pos + 19..pos + len];
            let stop = slot.iter().position(|&b| b == 0).ok_or(Fault::Native)?;
            let name = &slot[..stop];
            if name != b"." && name != b".." {
                if name.is_empty()
                    || name.len() > 255
                    || name.contains(&b'/')
                    || names.len() >= limit
                    || names.iter().any(|n: &Vec<u8>| n.as_slice() == name)
                {
                    return Err(Fault::Native);
                }
                names.push(name.to_vec());
            }
            pos += len;
        }
    }
    names.sort();
    Ok(names)
}

/// Readable pin of this exact already held directory, never a path
/// traversal. O_PATH cannot query its security xattrs.
pub fn read_directory(directory: &File) -> Result<File> {
    let expected = Stamp::fd(directory)?;
    if !expected.dir() {
        return Err(Fault::Native);
    }
    let reader = open_raw(
        directory.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    if !Stamp::fd(&reader)?.authority(expected) || !Stamp::fd(directory)?.authority(expected) {
        return Err(Fault::Native);
    }
    Ok(reader)
}

/// Require the absence of privileges and access/default POSIX ACLs; an
/// unsupported/denied xattr observation is not proof of absence.
pub fn no_directory_security_metadata(file: &File) -> Result<()> {
    if !Stamp::fd(file)?.dir() {
        return Err(Fault::Native);
    }
    for attr in [
        c"security.capability",
        c"system.posix_acl_access",
        c"system.posix_acl_default",
    ] {
        // SAFETY: bounded, length-only query of an actual readable held dir.
        if unsafe { libc::fgetxattr(file.as_raw_fd(), attr.as_ptr(), std::ptr::null_mut(), 0) } >= 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            return Err(Fault::Mounts);
        }
    }
    Ok(())
}

pub fn directory_names(directory: &File, limit: usize) -> Result<Vec<Vec<u8>>> {
    let expected = Stamp::fd(directory)?;
    let reader = read_directory(directory)?;
    let result = names(&reader, limit)?;
    if !Stamp::fd(&reader)?.authority(expected) || !Stamp::fd(directory)?.authority(expected) {
        return Err(Fault::Native);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_optional_sysfs_ancestor_statx_requires_exact_nonautomount_directory() {
        fn valid() -> libc::statx {
            let mut s: libc::statx = unsafe { std::mem::zeroed() };
            s.stx_mask = MASK;
            s.stx_attributes_mask = libc::STATX_ATTR_AUTOMOUNT as u64;
            s.stx_mnt_id = 42;
            s.stx_mode = (libc::S_IFDIR | 0o755) as u16;
            s.stx_ino = 1;
            s
        }
        let expected = sysfs_component_stamp(&valid(), 42).unwrap();
        assert!(expected.dir());
        assert_eq!(expected.mount, 42);
        let invalid: [fn(&mut libc::statx); 7] = [
            |s| s.stx_mask &= !libc::STATX_MNT_ID,
            |s| s.stx_attributes_mask = 0,
            |s| s.stx_attributes = libc::STATX_ATTR_AUTOMOUNT as u64,
            |s| s.stx_mnt_id = 43,
            |s| s.stx_mode = (libc::S_IFLNK | 0o777) as u16,
            |s| s.stx_uid = 1,
            |s| s.stx_mode |= 0o022,
        ];
        for change in invalid {
            let mut s = valid();
            change(&mut s);
            assert!(sysfs_component_stamp(&s, 42).is_err());
        }
    }
}

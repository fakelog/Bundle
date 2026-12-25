//! Author-only signed data publication. Hold the native destination route,
//! exact exclusive stage, and sync FD; never publish via a raw path reopen,
//! replace an existing name, or retry/clean up an ambiguous rename.
use super::{Result, STAMP_MASK, Stamp, require_native_filesystem};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

const CHANGED: &str = "service signing destination or stage changed";
const UNKNOWN: &str = "signed service publication not confirmed; inspect destination before retry";
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
const SAME_MOUNT: u64 = SAFE | libc::RESOLVE_NO_XDEV;
const DIR_MASK: u32 = libc::STATX_TYPE
    | libc::STATX_MODE
    | libc::STATX_INO
    | libc::STATX_MNT_ID
    | libc::STATX_UID
    | libc::STATX_GID;

fn statx(parent: RawFd, name: &CStr, flags: i32, mask: u32) -> io::Result<libc::statx> {
    let mut raw = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: live parent (or AT_FDCWD), terminated name, writable record.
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
        return Err(io::Error::last_os_error());
    }
    let raw = unsafe { raw.assume_init() };
    if raw.stx_mask & mask != mask {
        return Err(io::Error::other(CHANGED));
    }
    Ok(raw)
}

fn open_at(parent: RawFd, name: &CStr, flags: i32, mode: u32, resolve: u64) -> Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.mode = u64::from(mode);
    how.resolve = resolve;
    // SAFETY: valid Linux openat2 UAPI record and live descriptor/name.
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
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Directory {
    dev: u64,
    ino: u64,
    mount: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl Directory {
    fn from_stat(raw: libc::statx) -> Result<Self> {
        let mode = u32::from(raw.stx_mode);
        if mode & libc::S_IFMT != libc::S_IFDIR {
            return Err("service signing destination requires actual directories".into());
        }
        Ok(Self {
            dev: libc::makedev(raw.stx_dev_major, raw.stx_dev_minor),
            ino: raw.stx_ino,
            mount: raw.stx_mnt_id,
            mode,
            uid: raw.stx_uid,
            gid: raw.stx_gid,
        })
    }
    fn held(file: &File) -> Result<Self> {
        require_native_filesystem(file)?;
        Self::from_stat(statx(file.as_raw_fd(), c"", libc::AT_EMPTY_PATH, DIR_MASK)?)
    }
    fn named(parent: RawFd, name: &CStr) -> Result<Self> {
        Self::from_stat(statx(parent, name, 0, DIR_MASK)?)
    }
}

struct Edge {
    name: CString,
    file: File,
    observed: Directory,
}
struct Route {
    anchor_name: &'static CStr,
    anchor: File,
    anchor_id: Directory,
    edges: Vec<Edge>,
    sync: File,
}
impl Route {
    fn end(&self) -> &File {
        self.edges
            .last()
            .map(|edge| &edge.file)
            .unwrap_or(&self.anchor)
    }
    fn end_id(&self) -> Directory {
        self.edges
            .last()
            .map(|edge| edge.observed)
            .unwrap_or(self.anchor_id)
    }
    fn new(output: &Path) -> Result<(Self, CString)> {
        let raw = output.as_os_str().as_bytes();
        if raw.is_empty() || raw.len() > 4095 || raw.contains(&0) {
            return Err("invalid explicit service signing destination".into());
        }
        let (anchor_name, relative) = if let Some(rest) = raw.strip_prefix(b"/") {
            (c"/", rest)
        } else {
            (c".", raw.strip_prefix(b"./").unwrap_or(raw))
        };
        let mut components: Vec<CString> = relative
            .split(|&b| b == b'/')
            .map(|part| {
                if part.is_empty() || part.len() > 255 || part == b"." || part == b".." {
                    return Err("invalid explicit service signing destination".into());
                }
                Ok(CString::new(part)?)
            })
            .collect::<Result<_>>()?;
        if components.len() > 128 {
            return Err("service signing destination route too deep".into());
        }
        let destination = components
            .pop()
            .ok_or("missing service signing destination")?;
        let anchor = open_at(
            libc::AT_FDCWD,
            anchor_name,
            libc::O_PATH | libc::O_DIRECTORY,
            0,
            libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
        )?;
        let anchor_id = Directory::held(&anchor)?;
        if Directory::named(libc::AT_FDCWD, anchor_name)? != anchor_id {
            return Err(CHANGED.into());
        }
        let mut edges: Vec<Edge> = Vec::new();
        for name in components {
            let parent = edges.last().map(|edge| &edge.file).unwrap_or(&anchor);
            let observed = Directory::named(parent.as_raw_fd(), &name)?;
            let file = open_at(
                parent.as_raw_fd(),
                &name,
                libc::O_PATH | libc::O_DIRECTORY,
                0,
                SAFE,
            )?;
            if Directory::held(&file)? != observed
                || Directory::named(parent.as_raw_fd(), &name)? != observed
            {
                return Err(CHANGED.into());
            }
            edges.push(Edge {
                name,
                file,
                observed,
            });
        }
        let parent = edges.last().map(|edge| &edge.file).unwrap_or(&anchor);
        let observed = edges.last().map(|edge| edge.observed).unwrap_or(anchor_id);
        // Only root/current-user owned parent; untrusted shared-writable
        // directory requires sticky protection of this author's inode.
        let uid = unsafe { libc::geteuid() };
        if (observed.uid != uid && observed.uid != 0)
            || (observed.mode & 0o022 != 0 && observed.mode & libc::S_ISVTX == 0)
        {
            return Err("service signing destination parent is not protected".into());
        }
        let sync = open_at(
            parent.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
            SAME_MOUNT,
        )?;
        let route = Self {
            anchor_name,
            anchor,
            anchor_id,
            edges,
            sync,
        };
        route.current()?;
        route.absent(&destination)?;
        Ok((route, destination))
    }
    fn current(&self) -> Result<()> {
        if Directory::held(&self.anchor)? != self.anchor_id
            || Directory::named(libc::AT_FDCWD, self.anchor_name)? != self.anchor_id
        {
            return Err(CHANGED.into());
        }
        let mut parent = &self.anchor;
        for edge in &self.edges {
            if Directory::held(&edge.file)? != edge.observed
                || Directory::named(parent.as_raw_fd(), &edge.name)? != edge.observed
            {
                return Err(CHANGED.into());
            }
            parent = &edge.file;
        }
        if Directory::held(&self.sync)? != self.end_id() {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn absent(&self, name: &CStr) -> Result<()> {
        self.current()?;
        match statx(self.end().as_raw_fd(), name, 0, DIR_MASK) {
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => self.current(),
            _ => Err("service signing destination or stage already exists or is unsafe".into()),
        }
    }
}

fn named_stamp(parent: &File, name: &CStr) -> Result<Stamp> {
    let raw = statx(parent.as_raw_fd(), name, 0, STAMP_MASK)?;
    if u32::from(raw.stx_mode) & libc::S_IFMT != libc::S_IFREG {
        return Err(CHANGED.into());
    }
    Ok(Stamp {
        len: raw.stx_size,
        dev: libc::makedev(raw.stx_dev_major, raw.stx_dev_minor),
        ino: raw.stx_ino,
        mount: raw.stx_mnt_id,
        mode: u32::from(raw.stx_mode),
        uid: raw.stx_uid,
        gid: raw.stx_gid,
        mtime: (raw.stx_mtime.tv_sec, i64::from(raw.stx_mtime.tv_nsec)),
        ctime: (raw.stx_ctime.tv_sec, i64::from(raw.stx_ctime.tv_nsec)),
        links: u64::from(raw.stx_nlink),
    })
}

fn no_security_metadata(file: &File) -> Result<()> {
    for name in [c"security.capability", c"system.posix_acl_access"] {
        // SAFETY: length-only observation of the named security metadata.
        if unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) } >= 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            return Err("service signing cannot prove staging security metadata absent".into());
        }
    }
    Ok(())
}

/// A private stage tied to the original held destination parent. No
/// pathname-based Drop unlink: a failed stage may remain private.
pub(super) struct DataStage {
    route: Route,
    name: CString,
    destination: CString,
    file: File,
    initial: Stamp,
}
impl DataStage {
    pub(super) fn new(output: &Path) -> Result<Self> {
        let (route, destination) = Route::new(output)?;
        let mut random = [0; 16];
        // SAFETY: valid bounded buffer; no predictable random fallback.
        if unsafe { libc::syscall(libc::SYS_getrandom, random.as_mut_ptr(), random.len(), 0) }
            != random.len() as libc::c_long
        {
            return Err("cannot create private service signing stage name".into());
        }
        let name = CString::new(format!(
            ".bundle-service-sign-{:032x}",
            u128::from_be_bytes(random)
        ))?;
        if name == destination {
            return Err(CHANGED.into());
        }
        route.absent(&name)?;
        let file = open_at(
            route.end().as_raw_fd(),
            &name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o600,
            SAME_MOUNT,
        )?;
        let initial = Stamp::read(&file)?;
        if initial.len != 0
            || initial.links != 1
            || initial.mount != route.end_id().mount
            || initial.uid != unsafe { libc::geteuid() }
            || initial.mode & 0o7777 & !0o600 != 0
            || named_stamp(route.end(), &name)? != initial
        {
            return Err(CHANGED.into());
        }
        route.current()?;
        if initial.mode & 0o7777 != 0o600 {
            // SAFETY: this is our just-created exclusive verified FD only.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        let ready = Stamp::read(&file)?;
        if (Stamp {
            mode: ready.mode,
            ctime: ready.ctime,
            ..initial
        }) != ready
            || ready.mode & 0o7777 != 0o600
        {
            return Err(CHANGED.into());
        }
        let stage = Self {
            route,
            name,
            destination,
            file,
            initial: ready,
        };
        stage.current()?;
        Ok(stage)
    }
    pub(super) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
    pub(super) fn current(&self) -> Result<Stamp> {
        self.route.current()?;
        let actual = Stamp::read(&self.file)?;
        let initial = self.initial;
        if actual.dev != initial.dev
            || actual.ino != initial.ino
            || actual.mount != initial.mount
            || actual.uid != initial.uid
            || actual.gid != initial.gid
            || actual.links != 1
            || actual.mode & 0o7777 != 0o600
            || named_stamp(self.route.end(), &self.name)? != actual
        {
            return Err(CHANGED.into());
        }
        no_security_metadata(&self.file)?;
        if Stamp::read(&self.file)? != actual
            || named_stamp(self.route.end(), &self.name)? != actual
        {
            return Err(CHANGED.into());
        }
        self.route.current()?;
        Ok(actual)
    }
    pub(super) fn publish(self, expected: Stamp) -> Result<()> {
        if self.current()? != expected {
            return Err(CHANGED.into());
        }
        self.file.sync_all()?;
        self.route.absent(&self.destination)?;
        if self.current()? != expected {
            return Err(CHANGED.into());
        }
        // SAFETY: one no-replace attempt in the exact held native parent.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.route.end().as_raw_fd(),
                self.name.as_ptr(),
                self.route.end().as_raw_fd(),
                self.destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(UNKNOWN.into());
        }
        let confirm = (|| -> Result<()> {
            self.route.current()?;
            let after = Stamp::read(&self.file)?;
            if (Stamp {
                ctime: after.ctime,
                ..expected
            }) != after
                || named_stamp(self.route.end(), &self.destination)? != after
            {
                return Err(CHANGED.into());
            }
            self.route.absent(&self.name)?;
            self.route.sync.sync_all()?;
            self.route.current()?;
            self.route.absent(&self.name)?;
            if Stamp::read(&self.file)? != after
                || named_stamp(self.route.end(), &self.destination)? != after
            {
                return Err(CHANGED.into());
            }
            Ok(())
        })();
        confirm.map_err(|_| UNKNOWN.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn stage_name_substitution_cannot_publish() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("signed.bundle");
        let stage = DataStage::new(&output).unwrap();
        let expected = stage.current().unwrap();
        let stage_path = dir.path().join(stage.name.to_str().unwrap());
        let removed = dir.path().join("original-stage");
        fs::rename(&stage_path, &removed).unwrap();
        fs::write(&stage_path, b"other inode").unwrap();
        assert!(stage.publish(expected).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read(&stage_path).unwrap(), b"other inode");
        assert!(removed.exists());
    }

    #[test]
    fn destination_parent_substitution_cannot_publish() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        fs::create_dir(&parent).unwrap();
        let output = parent.join("signed.bundle");
        let stage = DataStage::new(&output).unwrap();
        let expected = stage.current().unwrap();
        let moved = dir.path().join("original-parent");
        fs::rename(&parent, &moved).unwrap();
        fs::create_dir(&parent).unwrap();
        assert!(stage.publish(expected).is_err());
        assert!(!output.exists());
        assert!(!moved.join("signed.bundle").exists());
    }
}

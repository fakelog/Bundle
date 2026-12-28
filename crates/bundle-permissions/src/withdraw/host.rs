//! Host-side, profile-bound observation and reduction of document rights.
//! No runtime leases, implicit grants or fallbacks to a legacy recipient.
use super::profile::{Chain, Guard, LockResult, NativeDocumentChain};
use crate::{
    DocumentBinding, document_markers,
    system_profile::{DirStamp, FileStamp, checked_lock_stamp, reopen_launch_regular},
};
use bundle_core::Result;
use std::{
    ffi::CString,
    fs::{File, Permissions},
    io::ErrorKind,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::PermissionsExt,
    },
};

fn strict_open(dir: &File, leaf: &CString, flags: i32, mode: u32) -> Result<File> {
    // SAFETY: leaf is one internal constant lock name, never caller input.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            leaf.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

pub(super) enum RowGuard {
    Legacy(Guard),
    Bound {
        file: Option<File>,
        leaf: CString,
        exclusive: bool,
    },
}
impl RowGuard {
    pub(super) fn acquire(
        chain: &Chain,
        host: Option<&NativeDocumentChain>,
        name: &'static str,
        write: bool,
        touched: &mut bool,
    ) -> LockResult<Self> {
        let Some(host) = host else {
            return Guard::acquire(chain, name, write, touched).map(Self::Legacy);
        };
        Self::prepare_bound(chain, host, name, write, touched)?.lock_bound(host, write)
    }

    fn prepare_bound(
        chain: &Chain,
        host: &NativeDocumentChain,
        name: &'static str,
        write: bool,
        touched: &mut bool,
    ) -> LockResult<Self> {
        let mut open = || -> Result<Self> {
            if !std::ptr::eq(host.chain(), chain) {
                return Err("unrelated document profile".into());
            }
            if !matches!(
                name,
                "permission-choices.lock"
                    | "documents.lock"
                    | "documents-write-picker.lock"
                    | "documents-write.lock"
                    | "document-folders.lock"
                    | "document-folders-write.lock"
            ) {
                return Err("invalid document management lock".into());
            }
            host.held_current()?;
            let leaf = CString::new(name)?;
            let file = if let Some(dir) = host.profile_fd() {
                let stamp = DirStamp::read_profile_route(dir)?;
                let uid = unsafe { libc::geteuid() };
                let file = match FileStamp::at(dir, &leaf)? {
                    Some(mark) => {
                        mark.launch_empty_marker(uid, stamp.id.mount, true)?;
                        let pin = strict_open(dir, &leaf, libc::O_PATH, 0)?;
                        if checked_lock_stamp(&pin, uid, stamp.id.mount)? != mark
                            || FileStamp::at(dir, &leaf)? != Some(mark)
                        {
                            return Err("document lock changed".into());
                        }
                        Some(reopen_launch_regular(
                            &pin,
                            mark,
                            if write { libc::O_RDWR } else { libc::O_RDONLY },
                            stamp.id,
                        )?)
                    }
                    None if write => {
                        host.held_current()?;
                        let f = strict_open(
                            dir,
                            &leaf,
                            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CREAT | libc::O_EXCL,
                            0o600,
                        )?;
                        *touched = true;
                        f.set_permissions(Permissions::from_mode(0o600))?;
                        let mark = checked_lock_stamp(&f, uid, stamp.id.mount)?;
                        if FileStamp::at(dir, &leaf)? != Some(mark) {
                            return Err("new document lock changed".into());
                        }
                        f.sync_all()?;
                        dir.sync_all()?;
                        Some(f)
                    }
                    None => None,
                };
                file
            } else {
                None
            };
            if write && file.is_none() {
                return Err("missing document profile".into());
            }
            Ok(Self::Bound {
                file,
                leaf,
                exclusive: write,
            })
        };
        open().map_err(|_| "unknown")
    }

    fn lock_bound(self, host: &NativeDocumentChain, write: bool) -> LockResult<Self> {
        self.current(host.chain(), Some(host))?;
        if let Some(f) = self.held_file() {
            let result = if write {
                f.try_lock()
            } else {
                f.try_lock_shared()
            };
            result.map_err(|e| {
                if matches!(e, std::fs::TryLockError::WouldBlock) {
                    "busy"
                } else {
                    "unknown"
                }
            })?;
        }
        self.current(host.chain(), Some(host))?;
        Ok(self)
    }
    pub(super) fn held_file(&self) -> Option<&File> {
        match self {
            Self::Legacy(g) => g.held_file(),
            Self::Bound { file, .. } => file.as_ref(),
        }
    }
    pub(super) fn current(
        &self,
        chain: &Chain,
        host: Option<&NativeDocumentChain>,
    ) -> LockResult<()> {
        match (self, host) {
            (Self::Legacy(g), None) => g.current(chain),
            (Self::Bound { file, leaf, .. }, Some(h)) if std::ptr::eq(h.chain(), chain) => {
                let check = || -> Result<()> {
                    h.held_current()?;
                    if let Some(dir) = h.profile_fd() {
                        let mount = DirStamp::read_profile_route(dir)?.id.mount;
                        let stamp = file
                            .as_ref()
                            .map(|f| checked_lock_stamp(f, unsafe { libc::geteuid() }, mount))
                            .transpose()?;
                        if FileStamp::at(dir, leaf)? != stamp {
                            return Err("document lock changed".into());
                        }
                    } else if file.is_some() {
                        return Err("document profile changed".into());
                    }
                    h.held_current()
                };
                check().map_err(|_| "changed")
            }
            _ => Err("changed"),
        }
    }
}

pub(super) fn strict_marker(
    host: &NativeDocumentChain,
    binding: &DocumentBinding,
    name: &str,
) -> Result<bool> {
    if !binding.is_profile_v2() || !binding.contains_marker(name) {
        return Err("unbound document marker".into());
    }
    host.held_current()?;
    let result = host
        .profile_fd()
        .map(|dir| document_markers::observe_at(dir, name))
        .transpose()?
        .unwrap_or(false);
    host.held_current()?;
    Ok(result)
}

pub(super) fn disable(
    host: &NativeDocumentChain,
    guard: &RowGuard,
    binding: &DocumentBinding,
    name: &str,
    touched: &mut bool,
) -> Result<()> {
    // A local reduction must hold the exclusive lock of the exact scope.
    // The writable chooser flag belongs to the write scope, not another
    // recipient or a shared observation guard.
    let scope = if name == binding.choosing_marker()? {
        Some(crate::DocumentScope::Write)
    } else {
        crate::DocumentScope::ALL
            .into_iter()
            .find(|scope| binding.for_scope(*scope).is_ok_and(|r| r.marker() == name))
    };
    let scope = scope.ok_or("unbound document marker")?;
    if !binding.is_profile_v2()
        || !matches!(guard, RowGuard::Bound { leaf, exclusive: true, .. } if leaf.as_c_str() == scope.lock_leaf())
    {
        return Err("document marker and lock scope differ".into());
    }
    guard
        .current(host.chain(), Some(host))
        .map_err(|_| "document lock changed")?;
    let dir = host.profile_fd().ok_or("missing document profile")?;
    let leaf = CString::new(name)?;
    // A malformed leaf can still be reduced by exact name, never followed.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) } == 0 {
        *touched = true;
    } else {
        let e = std::io::Error::last_os_error();
        if e.kind() != ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    dir.sync_all()?;
    if strict_marker(host, binding, name)? {
        return Err("document marker still present".into());
    }
    guard
        .current(host.chain(), Some(host))
        .map_err(|_| "document lock changed".into())
}

/// A noncreating, nonblocking strict scope witness. Host only.
pub(crate) struct HostReadGuard(RowGuard);
pub(crate) struct PreparedHostReadGuard(RowGuard);

impl PreparedHostReadGuard {
    pub(crate) fn lock(
        self,
        host: &NativeDocumentChain,
    ) -> std::result::Result<HostReadGuard, &'static str> {
        self.0.lock_bound(host, false).map(HostReadGuard)
    }
}

impl NativeDocumentChain {
    pub(crate) fn prepare_read_guard(
        &self,
        name: &'static str,
    ) -> std::result::Result<PreparedHostReadGuard, &'static str> {
        RowGuard::prepare_bound(self.chain(), self, name, false, &mut false)
            .map(PreparedHostReadGuard)
    }
    pub(crate) fn read_guard(
        &self,
        name: &'static str,
    ) -> std::result::Result<HostReadGuard, &'static str> {
        self.prepare_read_guard(name)?.lock(self)
    }
}
impl HostReadGuard {
    pub(crate) fn current(
        &self,
        host: &NativeDocumentChain,
    ) -> std::result::Result<(), &'static str> {
        self.0.current(host.chain(), Some(host))
    }
}

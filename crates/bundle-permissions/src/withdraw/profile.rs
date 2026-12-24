//! Host-management only. An fd-relative chain avoids following replaced names
//! while acting on a build. This is not a snapshot/data lock and does not
//! stop running apps. Neither inspection nor final confirmation creates files.
use crate::{Policy, check_private, protected_paths as pins};
use bundle_core::Result;
use std::{
    ffi::{CString, OsStr},
    fs::{self, File},
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

pub(super) fn at(f: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

fn same(a: &File, b: &File) -> Result<bool> {
    Ok(pins::inode(a)? == pins::inode(b)? && pins::mount(a)? == pins::mount(b)?)
}

fn child(dir: Option<&File>, name: &str, create: bool, touched: &mut bool) -> Result<Option<File>> {
    let Some(parent) = dir else {
        return Ok(None);
    };
    let pin = match pins::pin_directory(parent, OsStr::new(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound && create => {
            let parent_path = at(parent);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(parent_path.join(name))?;
            *touched = true;
            let f = pins::pin_directory(parent, OsStr::new(name))?;
            File::open(parent_path)?.sync_all()?;
            f
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_private(Path::new(name), pin.metadata()?)?;
    Ok(Some(File::open(at(&pin))?))
}

fn linked(dir: Option<&File>, name: &str, expected: Option<&File>) -> Result<()> {
    let now = child(dir, name, false, &mut false)?;
    match (now.as_ref(), expected) {
        (Some(a), Some(b)) if same(a, b)? => Ok(()),
        (None, None) => Ok(()),
        _ => Err("consent directory changed".into()),
    }
}

pub(super) struct Chain {
    state_path: PathBuf,
    state_location: pins::Protection,
    state: Option<File>,
    root: Option<File>,
    pub(super) profile: Option<File>,
    key: String,
}

impl Chain {
    pub(super) fn inspect(key: &str) -> Result<Self> {
        let state_path = Policy::state_home()?;
        let state_location = pins::Protection::resolve_consent_state(&state_path)?;
        let state = state_location.selected_directory()?;
        let root = child(state.as_ref(), "bundle", false, &mut false)?;
        let profile = child(root.as_ref(), key, false, &mut false)?;
        let chain = Self {
            state_path,
            state_location,
            state,
            root,
            profile,
            key: key.to_owned(),
        };
        chain.current()?;
        Ok(chain)
    }

    /// The new exact document-entry lane requires native protected storage.
    /// The caller authenticates procfs before this descriptor-based walk.
    /// Keep the legacy withdrawal inspector and its contract unchanged.
    pub(super) fn inspect_native(key: &str) -> Result<Self> {
        let state_path = Policy::state_home()?;
        let state_location = pins::Protection::resolve_consent_state(&state_path)?;
        state_location.native_consent_authority()?;
        let state = state_location.selected_directory()?;
        let root = child(state.as_ref(), "bundle", false, &mut false)?;
        let profile = child(root.as_ref(), key, false, &mut false)?;
        let chain = Self {
            state_path,
            state_location,
            state,
            root,
            profile,
            key: key.to_owned(),
        };
        chain.native_current()?;
        Ok(chain)
    }

    pub(super) fn native_current(&self) -> Result<()> {
        // Resolve the actual current configured route again (the initial
        // missing anchor may have been provisioned by an explicit apply).
        let location = pins::Protection::resolve_consent_state(&self.state_path)?;
        location.native_consent_authority()?;
        for held in [&self.state, &self.root, &self.profile]
            .into_iter()
            .flatten()
        {
            crate::system_profile::DirStamp::read(held)?;
        }
        self.current()?;
        location.native_consent_authority()
    }

    pub(super) fn current(&self) -> Result<()> {
        if let Some(expected) = &self.state {
            let dir = pins::Protection::resolve_consent_state(&self.state_path)?
                .selected_directory()?
                .ok_or("state home disappeared")?;
            if !same(expected, &dir)? {
                return Err("state home changed".into());
            }
        } else {
            if self.state_location.selected_directory()?.is_some() {
                return Err("state home appeared".into());
            }
        }
        linked(self.state.as_ref(), "bundle", self.root.as_ref())?;
        linked(self.root.as_ref(), &self.key, self.profile.as_ref())
    }

    // Additional exact native profile witness for the auxiliary required
    // revision writer. The existing Chain/Guard were acquired by this
    // management operation; use only held descriptors and named statx
    // checks here, not another open of the digest directory.
    pub(super) fn revision_current(&self) -> Result<()> {
        use crate::system_profile::DirStamp;
        let state = self.state.as_ref().ok_or("missing held state home")?;
        let root = self.root.as_ref().ok_or("missing held profile parent")?;
        let profile = self.profile.as_ref().ok_or("missing held profile")?;
        // SAFETY: geteuid has no arguments.
        let uid = unsafe { libc::geteuid() };
        let a = DirStamp::read(state)?.require(uid, false, None)?;
        let b = DirStamp::read(root)?.require(uid, true, Some(a.id.mount))?;
        let c = DirStamp::read(profile)?.require(uid, true, Some(b.id.mount))?;
        let path = CString::new(self.state_path.as_os_str().as_bytes())?;
        let key = CString::new(self.key.as_bytes())?;
        if a.id == b.id
            || a.id == c.id
            || b.id == c.id
            || DirStamp::at(state, &path)? != Some(a)
            || DirStamp::at(state, c"bundle")? != Some(b)
            || DirStamp::at(root, &key)? != Some(c)
        {
            return Err("required revision profile authority changed".into());
        }
        Ok(())
    }

    pub(super) fn sync_revision_parent(&self) -> Result<()> {
        self.revision_current()?;
        self.root
            .as_ref()
            .ok_or("missing held profile parent")?
            .sync_all()?;
        self.revision_current()
    }

    pub(super) fn provision(&mut self, touched: &mut bool) -> Result<()> {
        self.current()?;
        if self.state.is_none() {
            self.state = Some(self.state_location.create_state_directory(touched)?);
            self.current()?;
        }
        if self.root.is_none() {
            self.root = child(self.state.as_ref(), "bundle", true, touched)?;
            self.current()?;
        }
        if self.profile.is_none() {
            self.profile = child(self.root.as_ref(), &self.key, true, touched)?;
        }
        self.current()
    }
}

pub(super) struct Guard {
    file: Option<File>,
    name: &'static str,
}
pub(super) type LockResult<T> = std::result::Result<T, &'static str>;

fn valid(f: &File) -> Result<bool> {
    let m = f.metadata()?;
    // SAFETY: geteuid takes no arguments.
    Ok(m.is_file()
        && m.nlink() == 1
        && m.uid() == unsafe { libc::geteuid() }
        && m.mode() & 0o077 == 0)
}

fn lockfile(
    profile: Option<&File>,
    name: &str,
    create: bool,
    touched: &mut bool,
) -> Result<Option<File>> {
    let Some(profile) = profile else {
        return Ok(None);
    };
    let file = match pins::pin_child(profile, OsStr::new(name)) {
        Ok(pin) => {
            if !valid(&pin)? {
                return Err("invalid lock".into());
            }
            File::open(at(&pin))?
        }
        Err(e) if e.kind() == ErrorKind::NotFound && create => {
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(at(profile).join(name))?;
            *touched = true;
            profile.sync_all()?;
            file
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !valid(&file)? {
        return Err("invalid lock".into());
    }
    Ok(Some(file))
}

impl Guard {
    pub(super) fn acquire(
        c: &Chain,
        name: &'static str,
        write: bool,
        touched: &mut bool,
    ) -> LockResult<Self> {
        c.current().map_err(|_| "changed")?;
        let file = lockfile(c.profile.as_ref(), name, write, touched).map_err(|_| "unknown")?;
        if let Some(file) = &file {
            let result = if write {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            result.map_err(|err| {
                if matches!(err, fs::TryLockError::WouldBlock) {
                    "busy"
                } else {
                    "unknown"
                }
            })?;
        } else if write {
            return Err("unknown");
        }
        let guard = Self { file, name };
        guard.current(c)?;
        Ok(guard)
    }
    /// Borrow the already-held choice lock for an additional typed metadata
    /// proof; never open a second profile directory or transfer authority.
    pub(super) fn held_file(&self) -> Option<&File> {
        self.file.as_ref()
    }
    pub(super) fn current(&self, c: &Chain) -> LockResult<()> {
        c.current().map_err(|_| "changed")?;
        let now =
            lockfile(c.profile.as_ref(), self.name, false, &mut false).map_err(|_| "unknown")?;
        match (&self.file, now.as_ref()) {
            (None, None) => Ok(()),
            (Some(a), Some(b)) if same(a, b).unwrap_or(false) => Ok(()),
            _ => Err("changed"),
        }
    }
}

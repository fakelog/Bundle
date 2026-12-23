//! Existing profile anchors shared by explicit offline data operations. Opening
//! an anchor never provisions a digest, data directory, or registry entry.
use crate::{
    profile_transfer::{fd_path, pin_child},
    shared::has_live_reader,
};
use bundle_core::Result;
use bundle_format::Package;
use bundle_permissions::Policy;
use std::{
    ffi::OsStr,
    fs::{self, File, Metadata, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

pub(super) fn nonroot() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err("manage application data as the target non-root user".into());
    }
    Ok(())
}

pub(super) fn private(m: &Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && private(a) && private(b)
}

pub(super) struct Profile {
    pub(super) file: File,
    state: File,
    state_path: PathBuf,
    parent: File,
    key: String,
}

impl Profile {
    pub(super) fn open(p: &Package) -> Result<Option<Self>> {
        let Some(path) = Policy::existing_profile(&p.digest)
            .map_err(|_| "profile location unavailable or not private")?
        else {
            return Ok(None);
        };
        // State home may itself be on a different volume or selected through
        // a symlink. After that chosen base, enforce no symlink/mount crossings
        // for both the private Bundle directory and the exact digest component.
        let state_path = path
            .parent()
            .and_then(|p| p.parent())
            .ok_or("missing state directory")?
            .to_path_buf();
        let state = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(state_path.canonicalize()?)?;
        let parent = directory(&state, "bundle")?.ok_or("profile parent disappeared")?;
        let key = p.key();
        let file = directory(&parent, &key)?.ok_or("profile disappeared")?;
        let profile = Self {
            file,
            state,
            state_path,
            parent,
            key,
        };
        profile.current()?;
        Ok(Some(profile))
    }

    pub(super) fn lock(p: &Package) -> Result<Option<Self>> {
        let Some(profile) = Self::open(p)? else {
            return Ok(None);
        };
        profile
            .file
            .try_lock()
            .map_err(|e| format!("profile busy or unavailable: {e}"))?;
        profile.ready()?;
        Ok(Some(profile))
    }

    pub(super) fn profiles_path(&self) -> PathBuf {
        self.state_path.join("bundle")
    }

    pub(super) fn current(&self) -> Result<()> {
        let a = self.state.metadata()?;
        let b = fs::metadata(&self.state_path)?;
        if !b.is_dir() || a.dev() != b.dev() || a.ino() != b.ino() {
            return Err("state directory identity changed; inspect again".into());
        }
        linked(&self.state, "bundle", &self.parent)?;
        linked(&self.parent, &self.key, &self.file)?;
        Ok(())
    }

    pub(super) fn ready(&self) -> Result<()> {
        self.current()?;
        if has_live_reader(&self.file)? {
            return Err("application is running; close it before changing its data".into());
        }
        Ok(())
    }
}

// O_PATH first: never open a special file and never traverse another mount.
// Reopening the pinned directory produces a descriptor usable for fsync.
pub(super) fn directory(parent: &File, name: &str) -> Result<Option<File>> {
    let pin = match pin_child(parent, OsStr::new(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !private(&pin.metadata()?) {
        return Err("expected a private directory owned by the target user".into());
    }
    Ok(Some(File::open(fd_path(&pin))?))
}

pub(super) fn linked(parent: &File, name: &str, expected: &File) -> Result<()> {
    let now = pin_child(parent, OsStr::new(name))?;
    if !same(&now.metadata()?, &expected.metadata()?) {
        return Err("profile directory identity changed; inspect again".into());
    }
    Ok(())
}

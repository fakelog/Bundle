//! Strict fd-relative local marker and lock primitives for the opt-in
//! document profile. They never follow a caller-supplied path or open the
//! digest directory a second time. Historical v1 writers are unchanged.
use crate::{
    Policy,
    system_profile::{DirStamp, FileStamp, Identity, checked_lock_stamp},
};
use bundle_core::Result;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
};

const CHANGED: &str = "document profile marker or lock changed";

#[derive(Debug)]
pub(super) struct MarkerPublicationUnconfirmed;

impl std::fmt::Display for MarkerPublicationUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("document marker publication not confirmed; inspect saved rights")
    }
}
impl std::error::Error for MarkerPublicationUnconfirmed {}

fn uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn leaf(name: &str) -> Result<CString> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.=".contains(&b))
    {
        return Err("invalid native profile leaf".into());
    }
    Ok(CString::new(name)?)
}

fn profile(policy: &Policy) -> Result<(&File, DirStamp)> {
    policy.validate_document_root()?;
    let dir = policy.profile.as_deref().ok_or(CHANGED)?;
    let stamp = DirStamp::read_profile_route(dir)?.launch_private(uid(), None)?;
    Ok((dir, stamp))
}

fn open_leaf(dir: &File, stamp: DirStamp, name: &CString, flags: i32, mode: u32) -> Result<File> {
    // SAFETY: fully initialized open_how and a single literal component of
    // the held private directory. Never cross mounts even in a rename race.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful openat2 returned an independently owned FD.
    let file = unsafe { File::from_raw_fd(fd as _) };
    if !matches!(Identity::read(&file), Ok(id) if !id.same_inode(stamp.id)) {
        std::mem::forget(file);
        return Err(CHANGED.into());
    }
    Ok(file)
}

// O_EXCL creation may have been masked down by an unusual umask. Only
// the exact newly owned native zero-byte inode is eligible for fchmod or
// conservative cleanup; never modify or remove a preexisting lock.
fn exclusive_stamp(dir: &File, parent: DirStamp, name: &CString, file: &File) -> Result<FileStamp> {
    let stamp = FileStamp::read(file)?;
    let metadata = file.metadata()?;
    if stamp.id.kind != libc::S_IFREG
        || stamp.id.mount != parent.id.mount
        || stamp.id.same_inode(parent.id)
        || stamp.uid != uid()
        || stamp.links != 1
        || metadata.len() != 0
        || metadata.mode() & 0o7777 & !0o600 != 0
        || FileStamp::at(dir, name)? != Some(stamp)
        || FileStamp::read(file)? != stamp
    {
        return Err(CHANGED.into());
    }
    Ok(stamp)
}

fn prepare_exclusive(
    policy: &Policy,
    dir: &File,
    parent: DirStamp,
    name: &CString,
    file: &File,
) -> Result<()> {
    let result = (|| -> Result<()> {
        policy.validate_document_root()?;
        let before = exclusive_stamp(dir, parent, name, file)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let after = exclusive_stamp(dir, parent, name, file)?;
        if before.id != after.id {
            return Err(CHANGED.into());
        }
        after.launch_empty_marker(uid(), parent.id.mount, true)?;
        policy.validate_document_root()
    })();
    if result.is_err() {
        // Do not strand a mode-000 marker in the ordinary recoverable umask
        // case. Cleanup only while the original root and exact inode are
        // still confirmed. Never guess after an ambiguous identity change.
        if policy.validate_document_root().is_ok()
            && exclusive_stamp(dir, parent, name, file).is_ok()
        {
            // SAFETY: held directory and exact single exclusive leaf.
            let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
    result
}

/// Pin only this binding's exact native marker, before reading it as an
/// existing selected receipt. No open or close of a possible lease alias.
pub(super) fn pin_marker(policy: &Policy, name: &str) -> Result<Option<File>> {
    if !policy.document_binding.contains_marker(name) {
        return Err("marker does not belong to this document profile".into());
    }
    let (dir, parent) = profile(policy)?;
    let leaf = leaf(name)?;
    let result = if let Some(mark) = FileStamp::at(dir, &leaf)? {
        mark.launch_empty_marker(uid(), parent.id.mount, true)?;
        if mark.id.same_inode(parent.id) {
            return Err(CHANGED.into());
        }
        let pin = open_leaf(dir, parent, &leaf, libc::O_PATH, 0)?;
        if FileStamp::read(&pin)? != mark || FileStamp::at(dir, &leaf)? != Some(mark) {
            return Err(CHANGED.into());
        }
        Some(pin)
    } else {
        if FileStamp::at(dir, &leaf)?.is_some() {
            return Err(CHANGED.into());
        }
        None
    };
    policy.validate_document_root()?;
    Ok(result)
}

/// One exact observed (or newly published) local marker. Absence is also
/// a witness. The held pin and its original stamp prevent accepting a
/// different valid empty inode at any subsequent confirmation boundary.
pub(super) struct MarkerWitness {
    name: String,
    stamp: Option<FileStamp>,
    pin: Option<File>,
}

impl MarkerWitness {
    pub(super) fn capture(policy: &Policy, name: &str) -> Result<Self> {
        let pin = pin_marker(policy, name)?;
        let stamp = pin.as_ref().map(FileStamp::read).transpose()?;
        let witness = Self {
            name: name.to_owned(),
            stamp,
            pin,
        };
        witness.validate(policy)?;
        Ok(witness)
    }

    pub(super) fn enabled(&self) -> bool {
        self.stamp.is_some()
    }

    pub(super) fn validate(&self, policy: &Policy) -> Result<()> {
        if !policy.document_binding.contains_marker(&self.name) {
            return Err(CHANGED.into());
        }
        let (dir, parent) = profile(policy)?;
        let name = leaf(&self.name)?;
        if FileStamp::at(dir, &name)? != self.stamp {
            return Err(CHANGED.into());
        }
        match (self.stamp, self.pin.as_ref()) {
            (Some(stamp), Some(pin)) => {
                stamp.launch_empty_marker(uid(), parent.id.mount, true)?;
                if stamp.id.same_inode(parent.id) || FileStamp::read(pin)? != stamp {
                    return Err(CHANGED.into());
                }
            }
            (None, None) => {}
            _ => return Err(CHANGED.into()),
        }
        policy.validate_document_root()
    }

    /// Caller holds the exact scope lock, and the short publisher guard
    /// when publishing grant authority (not a non-authorizing chooser token).
    /// Once the exclusive open is attempted, every error is uncertain.
    /// The returned original writable descriptor is the durability proof.
    pub(super) fn publish(&self, policy: &Policy) -> Result<Self> {
        self.validate(policy)?;
        if self.enabled() {
            return Err(CHANGED.into());
        }
        let (dir, parent) = profile(policy)?;
        let name = leaf(&self.name)?;
        let result = (|| -> Result<Self> {
            let file = open_leaf(
                dir,
                parent,
                &name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )?;
            prepare_exclusive(policy, dir, parent, &name, &file)?;
            let witness = Self {
                name: self.name.clone(),
                stamp: Some(FileStamp::read(&file)?),
                pin: Some(file),
            };
            witness.validate(policy)?;
            Ok(witness)
        })();
        result.map_err(|_| MarkerPublicationUnconfirmed.into())
    }

    /// Duplicate only this exact already classified regular marker pin.
    pub(super) fn clone_pin(&self, policy: &Policy) -> Result<File> {
        self.validate(policy)?;
        Ok(self.pin.as_ref().ok_or(CHANGED)?.try_clone()?)
    }

    /// Remove only the originally observed marker if it is still current.
    /// As with other fd-relative account-owned metadata, a malicious same-UID
    /// namespace rename concurrent with unlink cannot be made kernel-atomic.
    pub(super) fn remove(&self, policy: &Policy) -> Result<()> {
        self.validate(policy)?;
        if self.enabled() {
            change(policy, &self.name, false)?;
        }
        Ok(())
    }

    /// Fsync the original confirmed marker (not a re-open by name) and
    /// original held profile. This only runs outside publisher custody.
    pub(super) fn sync_published(&self, policy: &Policy) -> Result<()> {
        let confirmed = (|| -> Result<()> {
            self.validate(policy)?;
            self.pin.as_ref().ok_or(CHANGED)?.sync_all()?;
            self.validate(policy)?;
            let (dir, _) = profile(policy)?;
            dir.sync_all()?;
            self.validate(policy)
        })();
        confirmed.map_err(|_| MarkerPublicationUnconfirmed.into())
    }
}

/// Observe an exact private zero-byte marker of the held profile's mount.
/// An invalid present leaf is not absence and never grants access.
pub(super) fn observe_at(dir: &File, name: &str) -> Result<bool> {
    let name = leaf(name)?;
    let mount = DirStamp::read_profile_route(dir)?.id.mount;
    let sample = FileStamp::at(dir, &name)?;
    if let Some(stamp) = sample {
        stamp.launch_empty_marker(uid(), mount, true)?;
    }
    if FileStamp::at(dir, &name)? != sample {
        return Err(CHANGED.into());
    }
    Ok(sample.is_some())
}

pub(super) fn observe(policy: &Policy, name: &str) -> Result<bool> {
    if !policy.document_binding.contains_marker(name) {
        return Err("marker does not belong to this document profile".into());
    }
    let (dir, _) = profile(policy)?;
    let saved = observe_at(dir, name)?;
    policy.validate_document_root()?;
    Ok(saved)
}

/// A short marker mutation under the existing document lock. The caller
/// handles durability outside the publisher guard. Errors after attempted
/// publication must not be treated as permission to roll back remote grants.
pub(super) fn change(policy: &Policy, name: &str, grant: bool) -> Result<()> {
    if !policy.document_binding.contains_marker(name) {
        return Err("marker does not belong to this document profile".into());
    }
    let (dir, stamp) = profile(policy)?;
    let leaf = leaf(name)?;
    if grant {
        if observe_at(dir, name)? {
            return policy.validate_document_root();
        }
        if let Some(existing) = FileStamp::at(dir, &leaf)? {
            existing.launch_empty_marker(uid(), stamp.id.mount, true)?;
            return Err(CHANGED.into());
        }
        // O_EXCL: no truncation/reuse of a competing writer's marker.
        let file = open_leaf(
            dir,
            stamp,
            &leaf,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        );
        // Even an ambiguous creation failure must not be followed by a blind
        // remote rollback that assumes the local marker was never visible.
        let file = file.map_err(|_| MarkerPublicationUnconfirmed)?;
        prepare_exclusive(policy, dir, stamp, &leaf, &file)
            .map_err(|_| MarkerPublicationUnconfirmed)?;
        let confirmed = (|| -> Result<()> {
            let actual = FileStamp::read(&file)?;
            actual.launch_empty_marker(uid(), stamp.id.mount, true)?;
            if FileStamp::at(dir, &leaf)? != Some(actual) || !observe_at(dir, name)? {
                return Err(CHANGED.into());
            }
            policy.validate_document_root()
        })();
        confirmed.map_err(|_| MarkerPublicationUnconfirmed.into())
    } else {
        // A reduction may unlink this exact leaf even if a historical
        // present marker is malformed. Never follow it or unlink a directory.
        // SAFETY: held directory FD and one NUL-terminated component.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        if FileStamp::at(dir, &leaf)?.is_some() {
            return Err(CHANGED.into());
        }
        policy.validate_document_root()
    }
}

pub(super) fn sync(policy: &Policy, name: &str, enabled: bool) -> Result<()> {
    if !policy.document_binding.contains_marker(name) {
        return Err("marker does not belong to this document profile".into());
    }
    let confirm = || -> Result<()> {
        let (dir, _) = profile(policy)?;
        let stamp = DirStamp::read_profile_route(dir)?;
        let leaf = leaf(name)?;
        let mark = FileStamp::at(dir, &leaf)?;
        if enabled != mark.is_some() || observe_at(dir, name)? != enabled {
            return Err(CHANGED.into());
        }
        if let Some(mark) = mark {
            let pin = open_leaf(dir, stamp, &leaf, libc::O_PATH, 0)?;
            mark.launch_empty_marker(uid(), stamp.id.mount, true)?;
            if FileStamp::read(&pin)? != mark || FileStamp::at(dir, &leaf)? != Some(mark) {
                return Err(CHANGED.into());
            }
            let file = policy.reopen_native_choice(&pin, mark, libc::O_RDONLY)?;
            file.sync_all()?;
            if FileStamp::read(&file)? != mark || FileStamp::at(dir, &leaf)? != Some(mark) {
                return Err(CHANGED.into());
            }
        }
        dir.sync_all()?;
        if FileStamp::at(dir, &leaf)? != mark || observe_at(dir, name)? != enabled {
            return Err(CHANGED.into());
        }
        policy.validate_document_root()
    };
    confirm().map_err(|_| MarkerPublicationUnconfirmed.into())
}

pub(super) fn lock_file(policy: &Policy, name: &str) -> Result<File> {
    let (dir, stamp) = profile(policy)?;
    let name = leaf(name)?;
    let file = match FileStamp::at(dir, &name)? {
        Some(mark) => {
            mark.launch_regular(uid(), stamp.id.mount, 0)?;
            if mark.id.same_inode(stamp.id) {
                return Err(CHANGED.into());
            }
            let pin = open_leaf(dir, stamp, &name, libc::O_PATH, 0)?;
            if checked_lock_stamp(&pin, uid(), stamp.id.mount)? != mark
                || FileStamp::at(dir, &name)? != Some(mark)
            {
                return Err(CHANGED.into());
            }
            policy.reopen_native_choice(&pin, mark, libc::O_RDWR)?
        }
        None => {
            let file = open_leaf(
                dir,
                stamp,
                &name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
                0o600,
            )?;
            prepare_exclusive(policy, dir, stamp, &name, &file)?;
            file
        }
    };
    let held = checked_lock_stamp(&file, uid(), stamp.id.mount)?;
    if FileStamp::at(dir, &name)? != Some(held) {
        return Err(CHANGED.into());
    }
    policy.validate_document_root()?;
    Ok(file)
}

pub(super) fn validate_lock(policy: &Policy, name: &str, file: &File) -> Result<()> {
    let (dir, stamp) = profile(policy)?;
    let name = leaf(name)?;
    let held = checked_lock_stamp(file, uid(), stamp.id.mount)?;
    if FileStamp::at(dir, &name)? != Some(held) {
        return Err(CHANGED.into());
    }
    policy.validate_document_root()
}

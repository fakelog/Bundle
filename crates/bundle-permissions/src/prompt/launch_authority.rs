//! Local authority held across staging of an actual launch. Never duplicate
//! the digest directory FD: closing any such FD drops process-owned leases.
use super::{Policy, PublisherStamp, SystemProfile};
use crate::{
    digest_key,
    profile_route::{Route, components},
    system_profile::{
        DirStamp, FileStamp, Identity, reopen_launch_regular, require_launch_mkdir_mode,
    },
};
use bundle_core::{Permission, Result};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    ops::Deref,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, PermissionsExt},
    },
    sync::Arc,
};

const CHANGED: &str = "launch authority changed; reopen the application";
const CHOICES: &CStr = c"permission-choices.lock";
const PUBLISHERS: &CStr = c"publishers";

fn uid() -> u32 {
    // SAFETY: geteuid requires no arguments.
    unsafe { libc::geteuid() }
}

// One literal component relative to an already authenticated directory.
// For existing regular files only O_PATH is used here. No open-by-name
// for data after a previous lstat, even if a concurrent writer renames it.
fn child(dir: &File, name: &CStr, flags: i32, mode: u32) -> io::Result<File> {
    // SAFETY: zero reserved fields of this kernel record.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: live FD, terminated component and initialized record.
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
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat2 returned an independently owned FD.
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

// At all child call sites we also checked the named entry BEFORE opening.
// If the name raced to a bind alias of the digest, even dropping an O_PATH
// descriptor could release a process-owned record lock. Avoid such closes.
fn disjoint(file: File, leased: Identity) -> Result<File> {
    match Identity::read(&file) {
        Ok(id) if !id.same_inode(leased) => Ok(file),
        _ => {
            // Only the ambiguous descriptor survives until process exit.
            std::mem::forget(file);
            Err(CHANGED.into())
        }
    }
}

pub(super) struct Profile {
    user: u32,
    digest: DirStamp,
    parent: Option<DirStamp>,
    route: Option<Route>,
    canonical: Option<Route>,
    native_local: bool,
}

impl Profile {
    pub(super) fn read(policy: &Policy) -> Result<Self> {
        let user = uid();
        let held = policy
            .profile
            .as_deref()
            .ok_or("missing held launch profile")?;
        let stamp = DirStamp::read_launch(held)?;
        let native_local = policy.profile_contract.requires_native_local();
        let (digest, parent, route, canonical) = if native_local && policy.system.is_none() {
            policy.validate_document_root()?;
            let digest = stamp.launch_private(user, None)?;
            let root = policy.profile_parent.as_deref().ok_or(CHANGED)?;
            let parent =
                DirStamp::read_profile_route(root)?.launch_private(user, Some(digest.id.mount))?;
            (digest, Some(parent), None, None)
        } else if let Some(system) = &policy.system {
            if !std::ptr::eq(held, system.profile().as_ref()) {
                return Err(CHANGED.into());
            }
            system.revalidate_metadata()?;
            (stamp.require(user, true, None)?, None, None, None)
        } else {
            let digest = stamp.launch_private(user, None)?;
            let parent = policy.profile_parent.as_deref().ok_or(CHANGED)?;
            let parent_mark =
                DirStamp::read_launch(parent)?.launch_private(user, Some(digest.id.mount))?;
            if parent_mark.id.same_inode(digest.id) {
                return Err(CHANGED.into());
            }
            let configured = Policy::state_home()?.join("bundle");
            let base = policy.base.parent().ok_or(CHANGED)?;
            if policy.base.file_name().and_then(|name| name.to_str())
                != Some(digest_key(&policy.digest).as_str())
            {
                return Err(CHANGED.into());
            }
            let route = Route::capture(&configured, parent, parent_mark, digest.id)?;
            let canonical = if components(base)? != components(&configured)? {
                Some(Route::capture(base, parent, parent_mark, digest.id)?)
            } else {
                None
            };
            (digest, Some(parent_mark), Some(route), canonical)
        };
        let profile = Self {
            user,
            digest,
            parent,
            route,
            canonical,
            native_local,
        };
        profile.validate(policy)?;
        Ok(profile)
    }

    // Metadata only on native held descriptors and their literal immediate
    // children. No fresh ancestry opens or raw HOME lookups under publisher.
    pub(super) fn validate(&self, policy: &Policy) -> Result<()> {
        let held = policy.profile.as_deref().ok_or(CHANGED)?;
        if uid() != self.user
            || DirStamp::read_launch(held)? != self.digest
            || self.native_local != policy.profile_contract.requires_native_local()
        {
            return Err(CHANGED.into());
        }
        if self.native_local {
            return policy.validate_document_root();
        }
        match (&policy.system, self.parent, &self.route) {
            (Some(system), None, None) if std::ptr::eq(held, system.profile().as_ref()) => {
                system.revalidate_metadata()?
            }
            (None, Some(mark), Some(route)) => {
                let root = policy.profile_parent.as_deref().ok_or(CHANGED)?;
                let configured = Policy::state_home()?.join("bundle");
                route.validate(&configured, root, mark)?;
                let base = policy.base.parent().ok_or(CHANGED)?;
                if let Some(canonical) = &self.canonical {
                    canonical.validate(base, root, mark)?;
                } else if components(base)? != components(&configured)? {
                    return Err(CHANGED.into());
                }
                if DirStamp::at(root, &CString::new(digest_key(&policy.digest))?)?
                    != Some(self.digest)
                {
                    return Err(CHANGED.into());
                }
            }
            _ => return Err(CHANGED.into()),
        }
        Ok(())
    }
}

pub(super) fn check_prompt(policy: &Policy, lock: &File) -> Result<()> {
    let profile = policy.profile.as_deref().ok_or(CHANGED)?;
    let dir = DirStamp::read_launch(profile)?;
    let stamp = FileStamp::read(lock)?.launch_regular(uid(), dir.id.mount, 0)?;
    if FileStamp::at(profile, c"permission-prompt.lock")? != Some(stamp)
        || FileStamp::read(lock)? != stamp
    {
        return Err(CHANGED.into());
    }
    policy.validate_lock("permission-prompt.lock", lock)
}

pub(super) fn check_selection_marker(
    policy: &Policy,
    scope: Permission,
    strict: bool,
) -> Result<()> {
    let dir = policy.profile.as_deref().ok_or(CHANGED)?;
    let recipient = policy.document_binding.for_permission(scope)?;
    let name = recipient.marker_leaf();
    let mount = DirStamp::read_launch(dir)?.id.mount;
    let stamp = FileStamp::at(dir, name)?.ok_or("selected document access is disabled")?;
    stamp.launch_empty_marker(
        uid(),
        mount,
        strict || policy.document_binding.is_profile_v2(),
    )?;
    if let Some(system) = &policy.system
        && !system.marker(recipient.marker())?
    {
        return Err(CHANGED.into());
    }
    if FileStamp::at(dir, name)? != Some(stamp) {
        return Err(CHANGED.into());
    }
    Ok(())
}

enum ChoiceFd {
    Owned(File),
    // Same open-file description retained from the original prompt, not
    // another open/dup. Release its flock when the launch guard is dropped.
    FromConsent(Arc<super::native_request::Choices>),
}
impl Deref for ChoiceFd {
    type Target = File;
    fn deref(&self) -> &File {
        match self {
            Self::Owned(f) => f,
            Self::FromConsent(c) => c.file(),
        }
    }
}
impl Drop for ChoiceFd {
    fn drop(&mut self) {
        if let Self::FromConsent(c) = self {
            let _ = c.file().unlock();
        }
    }
}
pub(super) struct ChoicesGuard {
    name: &'static CStr,
    file: ChoiceFd,
    stamp: FileStamp,
    profile: Arc<Profile>,
}

impl ChoicesGuard {
    pub(super) fn acquire(policy: &Policy, profile: Arc<Profile>) -> Result<Self> {
        Self::lock(policy, profile, CHOICES, false)
    }

    pub(super) fn acquire_for_consent(
        policy: &Policy,
        profile: Arc<Profile>,
        once: Option<&super::OnceConsent<'_>>,
    ) -> Result<Self> {
        let Some(token) = once.filter(|_| policy.profile_contract.requires_native_local()) else {
            return Self::acquire(policy, profile);
        };
        let native = token.native.as_ref().ok_or(CHANGED)?;
        profile.validate(policy)?;
        native.choices.current(policy)?;
        native
            .choices
            .file()
            .try_lock()
            .map_err(|_| "permission choices busy; reopen the package")?;
        let guard = Self {
            name: CHOICES,
            file: ChoiceFd::FromConsent(Arc::clone(&native.choices)),
            stamp: native.choices.original(),
            profile,
        };
        guard.validate(policy)?;
        token.validate_native_choices(policy)?;
        Ok(guard)
    }
    /// One actual recipient guard per declared portal scope, selected or
    /// aggregate (including disabled). Acquire in h/f/w order without wait.
    pub(super) fn acquire_recipient(
        policy: &Policy,
        profile: Arc<Profile>,
        scope: Permission,
    ) -> Result<Self> {
        let name = crate::DocumentScope::from_permission(scope)
            .map_err(|_| "expected selected document or folder permission")?
            .lock_leaf();
        if policy.document_binding.is_no_documents() {
            return Err("document recipient unavailable".into());
        }
        Self::lock(policy, profile, name, true)
    }

    fn lock(
        policy: &Policy,
        profile: Arc<Profile>,
        name: &'static CStr,
        nonblocking: bool,
    ) -> Result<Self> {
        profile.validate(policy)?;
        let dir = policy.profile.as_deref().ok_or(CHANGED)?;
        let validate_stamp =
            |s: FileStamp| s.launch_regular(profile.user, profile.digest.id.mount, 0);
        let existing = |stamp: FileStamp| -> Result<File> {
            validate_stamp(stamp)?;
            let pin = disjoint(child(dir, name, libc::O_PATH, 0)?, profile.digest.id)?;
            if FileStamp::read(&pin)? != stamp || FileStamp::at(dir, name)? != Some(stamp) {
                return Err(CHANGED.into());
            }
            reopen_launch_regular(&pin, stamp, libc::O_RDWR, profile.digest.id)
        };
        let file = match FileStamp::at(dir, name)? {
            Some(stamp) => existing(stamp)?,
            None => match child(
                dir,
                name,
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NONBLOCK,
                0o600,
            ) {
                Ok(file) => {
                    let original = validate_stamp(FileStamp::read(&file)?)?;
                    if FileStamp::at(dir, name)? != Some(original) {
                        return Err(CHANGED.into());
                    }
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    let current = validate_stamp(FileStamp::read(&file)?)?;
                    if current.id != original.id || FileStamp::at(dir, name)? != Some(current) {
                        return Err(CHANGED.into());
                    }
                    file
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    existing(FileStamp::at(dir, name)?.ok_or(CHANGED)?)?
                }
                Err(e) => return Err(e.into()),
            },
        };
        let stamp = validate_stamp(FileStamp::read(&file)?)?;
        let guard = Self {
            name,
            file: ChoiceFd::Owned(file),
            stamp,
            profile,
        };
        guard.validate(policy)?;
        // Choices are acquired only after consent; never wait on a
        // recipient while holding choices (order shared by revocation).
        if nonblocking {
            guard
                .file
                .try_lock()
                .map_err(|_| "document permissions busy; reopen the application")?;
        } else {
            guard.file.lock()?;
        }
        guard.validate(policy)?;
        Ok(guard)
    }

    pub(super) fn file(&self) -> &File {
        &self.file
    }

    pub(super) fn validate(&self, policy: &Policy) -> Result<()> {
        self.profile.validate(policy)?;
        let dir = policy.profile.as_deref().ok_or(CHANGED)?;
        if FileStamp::at(dir, self.name)? != Some(self.stamp)
            || FileStamp::read(&self.file)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        policy.validate_lock(self.name.to_str()?, &self.file)
    }
}

impl Deref for ChoicesGuard {
    type Target = File;
    fn deref(&self) -> &Self::Target {
        &self.file
    }
}

pub(crate) struct Ordinary {
    profile: Arc<Profile>,
    // This FD has a dedicated open-file description and is not used as the
    // flock. Each short transaction takes a fresh descriptor for the SAME
    // named directory; dropping its guard really releases that flock.
    dir: File,
    dir_stamp: DirStamp,
    name: CString,
    pin: Option<(File, FileStamp)>,
    key: Option<[u8; 32]>,
}

fn publisher_dir(root: &File, profile: &Profile, expected: DirStamp, flags: i32) -> Result<File> {
    let parent = profile.parent.ok_or(CHANGED)?;
    expected.launch_private(profile.user, Some(parent.id.mount))?;
    if expected.id.same_inode(profile.digest.id)
        || expected.id.same_inode(parent.id)
        || DirStamp::at(root, PUBLISHERS)? != Some(expected)
    {
        return Err(CHANGED.into());
    }
    let dir = disjoint(
        child(root, PUBLISHERS, flags | libc::O_DIRECTORY, 0)?,
        profile.digest.id,
    )?;
    if DirStamp::read_launch(&dir)? != expected || DirStamp::at(root, PUBLISHERS)? != Some(expected)
    {
        return Err(CHANGED.into());
    }
    Ok(dir)
}

impl Ordinary {
    /// A profile-v2 prompt/chooser retains the very same native publisher
    /// directory and exact key pin through user input. Build that witness
    /// outside the short global guard and never resolve another XDG root.
    pub(super) fn capture_bound(policy: &Policy, key: Option<&[u8; 32]>) -> Result<Self> {
        if !policy.profile_contract.requires_native_local() || policy.system.is_some() {
            return Err(CHANGED.into());
        }
        policy.revalidate_document_root()?;
        Self::capture(policy, Arc::new(Profile::read(policy)?), key)
    }

    /// Obtain the exact lock of this original witness before a mutation.
    /// No recapture of a different directory followed by validation of an
    /// older stamp. The long native proof stays outside the acquired lock.
    pub(super) fn bound_guard(&self, policy: &Policy, key: Option<&[u8; 32]>) -> Result<File> {
        policy.revalidate_document_root()?;
        let guard = self.guard(policy)?;
        self.validate_bound(policy, key)?;
        Ok(guard)
    }

    /// The same pinned publisher is validated *under its own* short lock.
    pub(super) fn validate_bound(&self, policy: &Policy, key: Option<&[u8; 32]>) -> Result<()> {
        if !self.profile.native_local || self.key.as_ref() != key || policy.system.is_some() {
            return Err(CHANGED.into());
        }
        self.validate(policy, &[])
    }

    fn capture(policy: &Policy, profile: Arc<Profile>, key: Option<&[u8; 32]>) -> Result<Self> {
        bundle_core::validate_id(&policy.app_id)?;
        profile.validate(policy)?;
        let root = policy.profile_parent.as_deref().ok_or(CHANGED)?;
        if DirStamp::at(root, PUBLISHERS)?.is_none() && key.is_none() {
            // No atomic mkdir-with-FD API: cannot prove a freshly named
            // pathname remains our inode for a later chmod. Reject a
            // restrictive umask BEFORE mkdir, rather than strand mode 000.
            require_launch_mkdir_mode(profile.digest.id)?;
            profile.validate(policy)?;
            // Existing management lock infrastructure, no trust record.
            // SAFETY: pinned private root and literal single component.
            if unsafe { libc::mkdirat(root.as_raw_fd(), PUBLISHERS.as_ptr(), 0o700) } != 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::AlreadyExists {
                    return Err(e.into());
                }
            }
        }
        let dir_stamp =
            DirStamp::at(root, PUBLISHERS)?.ok_or("verified publisher directory unavailable")?;
        let dir = publisher_dir(root, &profile, dir_stamp, libc::O_PATH)?;
        let mut this = Self {
            profile,
            dir,
            dir_stamp,
            name: CString::new(policy.app_id.as_bytes())?,
            pin: None,
            key: key.copied(),
        };
        let initial = FileStamp::at(&this.dir, &this.name)?;
        match (initial, key) {
            (None, None) => {}
            (Some(stamp), Some(_)) => {
                let stamp = stamp.launch_regular(this.profile.user, dir_stamp.id.mount, 32)?;
                let pin = disjoint(
                    child(&this.dir, &this.name, libc::O_PATH, 0)?,
                    this.profile.digest.id,
                )?;
                if FileStamp::read(&pin)? != stamp
                    || FileStamp::at(&this.dir, &this.name)? != Some(stamp)
                {
                    return Err(CHANGED.into());
                }
                this.pin = Some((
                    reopen_launch_regular(&pin, stamp, libc::O_RDONLY, this.profile.digest.id)?,
                    stamp,
                ));
            }
            _ => return Err("publisher is no longer trusted for this launch".into()),
        }
        // Pinning/authenticating procfs was done before the global guard;
        // only the exact still-linked pin and its 32 bytes are trusted here.
        let _guard = this.guard(policy)?;
        this.validate(policy, &[])?;
        Ok(this)
    }

    fn validate_dir(&self, policy: &Policy) -> Result<()> {
        self.profile.validate(policy)?;
        let root = policy.profile_parent.as_deref().ok_or(CHANGED)?;
        if DirStamp::at(root, PUBLISHERS)? != Some(self.dir_stamp)
            || DirStamp::read_launch(&self.dir)? != self.dir_stamp
            || self.name.as_bytes() != policy.app_id.as_bytes()
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn guard(&self, policy: &Policy) -> Result<File> {
        self.validate_dir(policy)?;
        let root = policy.profile_parent.as_deref().ok_or(CHANGED)?;
        let lock = publisher_dir(
            root,
            &self.profile,
            self.dir_stamp,
            libc::O_RDONLY | libc::O_NONBLOCK,
        )?;
        lock.try_lock_shared()
            .map_err(|_| "publisher policy busy; reopen the application")?;
        self.validate_dir(policy)?;
        Ok(lock)
    }

    fn validate(&self, policy: &Policy, previous: &[&PublisherStamp]) -> Result<()> {
        let stamp = self.pin.as_ref().map(|(_, stamp)| *stamp);
        if FileStamp::at(&self.dir, &self.name)? != stamp {
            return Err(CHANGED.into());
        }
        if let (Some((pin, expected)), Some(key)) = (&self.pin, &self.key) {
            let mut actual = [0; 32];
            if FileStamp::read(pin)? != *expected {
                return Err(CHANGED.into());
            }
            pin.read_exact_at(&mut actual, 0)?;
            if &actual != key || FileStamp::read(pin)? != *expected {
                return Err(CHANGED.into());
            }
        } else if self.pin.is_some() || self.key.is_some() {
            return Err(CHANGED.into());
        }
        for prior in previous {
            match (prior, stamp) {
                (PublisherStamp::Ordinary(None), None) if !self.profile.native_local => {}
                (PublisherStamp::Ordinary(Some(fd)), Some(s))
                    if !self.profile.native_local && FileStamp::read(fd)? == s => {}
                (PublisherStamp::ProfileBound(original), _)
                    if self.profile.native_local
                        && original.dir_stamp == self.dir_stamp
                        && original.name == self.name
                        && original.key == self.key
                        && original.pin.as_ref().map(|(_, mark)| *mark) == stamp =>
                {
                    original.validate_bound(policy, self.key.as_ref())?;
                }
                _ => return Err("publisher changed after consent or selection".into()),
            }
        }
        if FileStamp::at(&self.dir, &self.name)? != stamp {
            return Err(CHANGED.into());
        }
        self.validate_dir(policy)
    }
}

enum Authority {
    Ordinary(Arc<Ordinary>),
    System(Arc<SystemProfile>),
}

pub(super) struct LaunchPublisher(Authority);

impl LaunchPublisher {
    pub(super) fn capture(
        policy: &Policy,
        profile: Arc<Profile>,
        key: Option<&[u8; 32]>,
    ) -> Result<Self> {
        let authority = if let Some(system) = &policy.system {
            if !key.is_some_and(|key| system.publisher_matches(&policy.app_id, key)) {
                return Err(
                    "verified publisher does not match the canonical system profile".into(),
                );
            }
            // Always outside the short publisher lock for the full proof.
            system.revalidate()?;
            let _guard = system.try_publisher_guard()?;
            Authority::System(Arc::clone(system))
        } else {
            let ordinary =
                if policy.profile_contract.requires_native_local() && policy.document_runtime {
                    let original = policy
                        .runtime_publisher
                        .as_ref()
                        .ok_or("missing pre-lease publisher witness")?;
                    original.validate_bound(policy, key)?;
                    Arc::clone(original)
                } else {
                    Arc::new(Ordinary::capture(policy, profile, key)?)
                };
            Authority::Ordinary(ordinary)
        };
        Ok(Self(authority))
    }

    pub(super) fn with_current<T>(
        &self,
        policy: &Policy,
        key: Option<&[u8; 32]>,
        previous: &[&PublisherStamp],
        action: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        match (&self.0, &policy.system) {
            (Authority::Ordinary(authority), None) if key == authority.key.as_ref() => {
                let _guard = authority.guard(policy)?;
                authority.validate(policy, previous)?;
                action()
            }
            (Authority::System(expected), Some(system))
                if Arc::ptr_eq(expected, system)
                    && key.is_some_and(|key| system.publisher_matches(&policy.app_id, key)) =>
            {
                for prior in previous {
                    match prior {
                        PublisherStamp::System(s) if Arc::ptr_eq(s, system) => {}
                        _ => return Err("canonical publisher changed after consent".into()),
                    }
                }
                system.revalidate()?; // account, passwd and maps BEFORE taking the global lock
                let _guard = system.try_publisher_guard()?;
                action()
            }
            _ => Err("launch publisher policy or verified signer changed".into()),
        }
    }
}

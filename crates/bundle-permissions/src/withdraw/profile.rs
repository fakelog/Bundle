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
        Self::inspect_native_at(key, Policy::state_home()?)
    }

    // Profile-v2 callers first prove and resolve the configured state's
    // existing native route. Reuse the symlink-free canonical Chain here.
    fn inspect_native_at(key: &str, state_path: PathBuf) -> Result<Self> {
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

/// Internal profile-v2 host lane. There is no callable manifest or CLI entry
/// until all document operations are wired to this proof. Passive inspection
/// requires a real native bundle root; a missing digest profile is allowed.
pub(crate) struct NativeDocumentChain {
    chain: Chain,
    proof: crate::document_root::DocumentRootProof,
}

impl NativeDocumentChain {
    pub(super) fn inspect(
        digest: &[u8; 32],
        provision_missing: bool,
        touched: &mut bool,
    ) -> Result<Self> {
        Self::inspect_inner(digest, provision_missing, provision_missing, touched)
    }

    fn inspect_inner(
        digest: &[u8; 32],
        provision_missing: bool,
        allow_existing_alias: bool,
        touched: &mut bool,
    ) -> Result<Self> {
        use crate::{
            digest_key,
            document_root::DocumentRootProof,
            profile_route::Route,
            system_profile::{DirStamp, Proc, User},
        };
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        proc.revalidate_proc()?;
        let configured = Policy::state_home()?;
        let route = match Route::open_existing(&configured, user, None) {
            Ok(route) => route,
            Err(e) if provision_missing => {
                // Only literal missing directories may be created. A malformed
                // or unsupported *existing* route must never be repaired.
                let Some(literal) = provision_literal_state(&configured, user, touched)? else {
                    return Err(e);
                };
                let route = Route::open_existing(&configured, user, None)?;
                if route.resolved_state()?.as_os_str() != configured.as_os_str()
                    || DirStamp::read_profile_route(&literal)? != route.endpoint().1
                {
                    return Err("new state directory changed".into());
                }
                route.validate_existing()?;
                route
            }
            Err(e) => return Err(e),
        };
        let canonical = route.resolved_state()?.to_owned();
        let key = digest_key(digest);
        route.validate_existing()?;
        let mut chain = Chain::inspect_native_at(&key, canonical.clone())?;
        // The canonical literal chain must have opened the same actual
        // state-home inode and mount as the independent configured route.
        let check_chain = |chain: &Chain| -> Result<()> {
            route.validate_existing()?;
            let (_, state_stamp) = route.endpoint();
            let state = chain
                .state
                .as_ref()
                .ok_or("missing existing document state")?;
            if DirStamp::read_profile_route(state)? != state_stamp {
                return Err("document state route changed".into());
            }
            if let Some(root) = &chain.root {
                let stamp = DirStamp::read_profile_route(root)?
                    .launch_private(user.uid, Some(state_stamp.id.mount))?;
                if stamp.id.same_inode(state_stamp.id)
                    || DirStamp::at(state, c"bundle")? != Some(stamp)
                {
                    return Err("document root authority changed".into());
                }
                if let Some(profile) = &chain.profile {
                    let mark = DirStamp::read_profile_route(profile)?
                        .launch_private(user.uid, Some(stamp.id.mount))?;
                    if mark.id.same_inode(stamp.id)
                        || mark.id.same_inode(state_stamp.id)
                        || DirStamp::at(root, &CString::new(key.as_bytes())?)? != Some(mark)
                    {
                        return Err("document profile authority changed".into());
                    }
                }
            }
            route.validate_existing()
        };
        check_chain(&chain)?;
        if provision_missing && (chain.root.is_none() || chain.profile.is_none()) {
            // Do not guess a new directory below an alias. Recovery can
            // explicitly target the canonical existing state home.
            if !allow_existing_alias && configured.as_os_str() != canonical.as_os_str() {
                return Err("use the canonical existing state path for document reduction".into());
            }
            // No portal call before actual native root authority exists.
            proc.revalidate_proc()?;
            proc.full_maps()?;
            route.validate_existing()?;
            chain.provision(touched)?;
            check_chain(&chain)?;
        }
        let root = chain
            .root
            .as_ref()
            .ok_or("document profile root unavailable")?;
        let proof = DocumentRootProof::from_existing(
            user,
            route,
            root,
            chain.profile.as_ref(),
            digest,
            proc,
        )?;
        let result = Self { chain, proof };
        result.current()?;
        Ok(result)
    }

    /// After the caller checks the original authority and absent digest,
    /// create only that digest on this held root. No fresh XDG selection,
    /// no EEXIST fallback. The caller syncs the parent outside any short
    /// publisher guard.
    fn bind_missing_profile(&mut self) -> Result<bool> {
        use crate::system_profile::{DirStamp, open_at, route_directory_at};
        self.held_current()?;
        if self.chain.profile.is_some() {
            return Ok(false);
        }
        let root = self.root_fd()?;
        let name = CString::new(self.chain.key.as_bytes())?;
        if DirStamp::at(root, &name)?.is_some() {
            return Err("native digest profile appeared".into());
        }
        self.held_current()?;
        // SAFETY: original checked native root and literal digest leaf.
        if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Do not accept EEXIST or reopen a newly selected state path.
        let pinned = route_directory_at(root.as_raw_fd(), &name, None)?;
        let root_mark = DirStamp::read_profile_route(root)?;
        let mark = DirStamp::read_profile_route(&pinned)?
            .launch_private(unsafe { libc::geteuid() }, Some(root_mark.id.mount))?;
        if mark.id.same_inode(root_mark.id) || DirStamp::at(root, &name)? != Some(mark) {
            return Err("native digest profile changed".into());
        }
        let profile = open_at(
            pinned.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        if DirStamp::read_profile_route(&profile)? != mark {
            return Err("native digest profile changed".into());
        }
        let root = self.chain.root.as_ref().ok_or("missing held native root")?;
        self.proof.bind_created_profile(root, &profile)?;
        self.chain.profile = Some(profile);
        self.held_current()?;
        Ok(true)
    }

    pub(crate) fn into_host_policy(
        mut self,
        digest: &[u8; 32],
        manifest: &bundle_core::Manifest,
    ) -> Result<Policy> {
        self.proof.identity(digest)?;
        if self.bind_missing_profile()? {
            self.root_fd()?.sync_all()?;
            self.held_current()?;
        }
        let Self { chain, proof } = self;
        let Chain { root, profile, .. } = chain;
        let acquired = crate::OrdinaryProfile {
            root: std::sync::Arc::new(root.ok_or("missing held native root")?),
            profile: std::sync::Arc::new(profile.ok_or("missing held native profile")?),
            document_root: Some(proof),
        };
        Policy::open_acquired_inner(digest, manifest, acquired, false)
    }

    /// Tree execution needs an already-trusted signer in the actual native
    /// state root *before* creating any digest directory. A legacy-path pin
    /// observation is not this authority; missing root/pin fails closed.
    pub(crate) fn acquire_trusted_tree_ordinary(
        digest: &[u8; 32],
        app: &str,
        publisher: &[u8; 32],
    ) -> Result<crate::OrdinaryProfile> {
        use crate::audit::{AuditError, NativePublisherPin};
        let mut opened = Self::passive(digest)?;
        let pin =
            NativePublisherPin::prepare_on(opened.root_fd()?, opened.profile_fd(), app, &|| {
                opened.held_current().map_err(|_| AuditError::Changed)
            })?;
        let sample = |opened: &Self| -> Result<()> {
            if pin
                .sample_on(opened.root_fd()?, &|| {
                    opened.held_current().map_err(|_| AuditError::Changed)
                })?
                .as_deref()
                != Some(publisher.as_slice())
            {
                return Err("tree-v1 requires the exact trusted native publisher".into());
            }
            Ok(())
        };
        sample(&opened)?;
        let guard = pin.prepare_lock(opened.root_fd()?, &|| {
            opened.held_current().map_err(|_| AuditError::Changed)
        })?;
        guard
            .try_lock_shared()
            .map_err(|_| "native publisher busy")?;
        let check_lock = |opened: &Self| -> Result<()> {
            pin.validate_lock(&guard, opened.root_fd()?, &|| {
                opened.held_current().map_err(|_| AuditError::Changed)
            })?;
            sample(opened)
        };
        check_lock(&opened)?;
        let created = opened.bind_missing_profile()?;
        check_lock(&opened)?;
        // No parent sync, full route walk, or proc scan under the short
        // publisher guard. Revalidate the same native authority afterward.
        drop(guard);
        if created {
            opened.root_fd()?.sync_all()?;
        }
        opened.current()?;
        sample(&opened)?;
        opened.into_ordinary()
    }

    pub(crate) fn provision_reduction(digest: &[u8; 32]) -> Result<Self> {
        let mut touched = false;
        Self::inspect(digest, true, &mut touched)
    }

    // Used only BEFORE ordinary runtime snapshot acquisition, or by a
    // managing Policy with no lease. All host path reopens are finished before
    // returning the original profile/root FDs and lease-safe witnesses.
    /// Recovery observes only an existing profile; no new policy state.
    pub(crate) fn recovery_policy(
        digest: &[u8; 32],
        manifest: &bundle_core::Manifest,
    ) -> Result<Policy> {
        let existing = Self::inspect_inner(digest, false, false, &mut false)?.into_ordinary()?;
        Policy::open_acquired_inner(digest, manifest, existing, false)
    }

    pub(super) fn acquire_ordinary(
        digest: &[u8; 32],
        allow_existing_alias: bool,
    ) -> Result<crate::OrdinaryProfile> {
        let opened = Self::inspect_inner(digest, true, allow_existing_alias, &mut false)?;
        opened.into_ordinary()
    }

    fn into_ordinary(self) -> Result<crate::OrdinaryProfile> {
        self.current()?;
        let Self { chain, proof } = self;
        let Chain { root, profile, .. } = chain;
        let root = root.ok_or("document profile root unavailable")?;
        let profile = profile.ok_or("document profile unavailable")?;
        let proof = proof.into_lease_safe(&root, &profile)?;
        Ok(crate::OrdinaryProfile {
            profile: std::sync::Arc::new(profile),
            root: std::sync::Arc::new(root),
            document_root: Some(proof),
        })
    }

    pub(super) fn chain(&self) -> &Chain {
        &self.chain
    }

    pub(crate) fn proof(&self) -> &crate::document_root::DocumentRootProof {
        &self.proof
    }

    pub(crate) fn root_fd(&self) -> Result<&File> {
        self.chain
            .root
            .as_ref()
            .ok_or_else(|| "document profile root unavailable".into())
    }

    pub(crate) fn profile_fd(&self) -> Option<&File> {
        self.chain.profile.as_ref()
    }

    pub(crate) fn passive(digest: &[u8; 32]) -> Result<Self> {
        Self::inspect(digest, false, &mut false)
    }

    // Short, fd-relative validation, including the original configured
    // spelling. No fallback, canonicalization, directory open or new
    // selection from the current environment.
    pub(crate) fn held_current(&self) -> Result<()> {
        if Policy::state_home()?.as_os_str() != self.proof.configured_state()?.as_os_str() {
            return Err("document profile selection changed".into());
        }
        self.proof.validate(self.root_fd()?, self.profile_fd())
    }

    pub(super) fn current(&self) -> Result<()> {
        self.held_current()?;
        let root = self
            .chain
            .root
            .as_ref()
            .ok_or("document profile root unavailable")?;
        self.proof.validate(root, self.chain.profile.as_ref())?;
        self.chain.native_current()?;
        self.proof.revalidate(root, self.chain.profile.as_ref())
    }
}

/// Explicit reduction/positive acquisition only. A missing configured state
/// home can be provisioned below a protected, literal native path. This walk
/// never follows symlinks or accepts EEXIST as a successful creation.
/// A still-named native parent is checked before and after each mkdir;
/// mkdir success alone is not proof against a same-UID rename race.
/// No recipient is derived until the normal full Route proof succeeds.
fn provision_literal_state(
    path: &Path,
    user: crate::system_profile::User,
    touched: &mut bool,
) -> Result<Option<File>> {
    use crate::system_profile::{DirStamp, open_at, route_directory_at};
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > 4096 || !bytes.starts_with(b"/") {
        return Ok(None);
    }
    let mut names = Vec::new();
    for part in bytes[1..].split(|v| *v == b'/') {
        if part.is_empty()
            || part == b"."
            || part == b".."
            || part.len() > 255
            || names.len() >= 128
        {
            return Ok(None);
        }
        names.push(CString::new(part)?);
    }
    let root = route_directory_at(libc::AT_FDCWD, c"/", None)?;
    let start = DirStamp::read_profile_route(&root)?.require_route_ancestor(user.uid)?;
    let mut dirs = vec![(root, start)];
    let mut created = false;
    let validate = |dirs: &[(File, DirStamp)]| -> Result<()> {
        if crate::system_profile::User::read()? != user
            || Policy::state_home()?.as_os_str() != path.as_os_str()
            || DirStamp::at(&dirs[0].0, c"/")? != Some(dirs[0].1)
        {
            return Err("state route changed".into());
        }
        for (i, (dir, stamp)) in dirs.iter().enumerate() {
            if DirStamp::read_profile_route(dir)?.require_route_ancestor(user.uid)? != *stamp
                || (i > 0 && DirStamp::at(&dirs[i - 1].0, &names[i - 1])? != Some(*stamp))
            {
                return Err("literal state ancestor changed".into());
            }
        }
        Ok(())
    };
    for name in &names {
        validate(&dirs)?;
        let (parent, parent_stamp) = dirs.last().ok_or("missing state parent")?;
        let seen = DirStamp::at(parent, name)?;
        let fresh = seen.is_none();
        if fresh {
            validate(&dirs)?;
            if DirStamp::at(parent, name)?.is_some() {
                return Err("state directory appeared".into());
            }
            // SAFETY: one validated, NUL-terminated component and held native parent.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            *touched = true;
            created = true;
        } else if seen.is_some_and(|m| m.id.kind != libc::S_IFDIR) {
            return Ok(None);
        }
        let child = route_directory_at(parent.as_raw_fd(), name, None)?;
        let mark = DirStamp::read_profile_route(&child)?.require_route_ancestor(user.uid)?;
        if fresh {
            mark.launch_private(user.uid, Some(parent_stamp.id.mount))?;
            validate(&dirs)?;
            // O_PATH cannot fsync. Open only the retained parent's own
            // directory, fd-relative, never a proc pathname.
            let sync = open_at(
                parent.as_raw_fd(),
                c".",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )?;
            if DirStamp::read_profile_route(&sync)? != *parent_stamp {
                return Err("state parent changed".into());
            }
            sync.sync_all()?;
        } else if seen != Some(mark) {
            return Err("state ancestor changed".into());
        }
        if DirStamp::at(parent, name)? != Some(mark) {
            return Err("state ancestor changed".into());
        }
        dirs.push((child, mark));
    }
    validate(&dirs)?;
    Ok(if created {
        dirs.pop().map(|(dir, _)| dir)
    } else {
        None
    })
}

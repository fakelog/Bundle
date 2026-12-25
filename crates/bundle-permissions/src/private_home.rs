//! Exact private storage pins for acquired profile-v2 launches, or the
//! legacy opted-in xdg-v1 layout. Never open the leased digest directory
//! again. Only the fixed pinned data/config/cache children are mount sources;
//! the XDG state subdirectory and aliases remain a separate manifest opt-in.
use crate::{
    Directory, Policy, digest_key,
    protected_paths::pin_directory,
    system_profile::{DirStamp, User, open_at},
};
use bundle_core::Result;
use std::{
    ffi::{CStr, CString, OsStr},
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
    sync::Arc,
};

const STATE: &CStr = c".bundle-xdg-state-v1";
const UNSAFE: &str =
    "private storage requires distinct native private profile and storage directories";
const CHANGED: &str = "profile or pinned private storage directory changed";
const DURABILITY: &str = "private storage directory durability was not confirmed; launch refused";

type Inode = (u64, u64);

// DirStamp also checks the actual filesystem kind of a held descriptor.
// Separately retain a mount-qualified statx witness, with a mount-independent
// inode comparison for detecting a bind alias of the held POSIX lease.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Location {
    inode: Inode,
    mount: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl Location {
    fn at(parent: RawFd, name: &CStr, flags: i32) -> io::Result<Self> {
        let mask = libc::STATX_TYPE
            | libc::STATX_MODE
            | libc::STATX_INO
            | libc::STATX_UID
            | libc::STATX_GID
            | libc::STATX_MNT_ID;
        let mut s = MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: metadata only; the live parent FD, NUL-terminated name and
        // writable result remain valid for the syscall. No directory open.
        if unsafe {
            libc::statx(
                parent,
                name.as_ptr(),
                flags | libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
                mask,
                s.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let s = unsafe { s.assume_init() };
        if s.stx_mask & mask != mask {
            return Err(io::Error::other(UNSAFE));
        }
        Ok(Self {
            inode: (libc::makedev(s.stx_dev_major, s.stx_dev_minor), s.stx_ino),
            mount: s.stx_mnt_id,
            mode: u32::from(s.stx_mode),
            uid: s.stx_uid,
            gid: s.stx_gid,
        })
    }
    fn path(path: &Path) -> Result<Self> {
        Ok(Self::at(
            libc::AT_FDCWD,
            &CString::new(path.as_os_str().as_bytes())?,
            0,
        )?)
    }
    fn fd(file: &File) -> Result<Self> {
        Ok(Self::at(file.as_raw_fd(), c"", libc::AT_EMPTY_PATH)?)
    }
    fn named(parent: &File, name: &CStr) -> Result<Option<Self>> {
        match Self::at(parent.as_raw_fd(), name, 0) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn is_dir(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }
    fn require(self, uid: u32, mount: Option<u64>) -> Result<Self> {
        if !self.is_dir()
            || self.uid != uid
            || self.mode & 0o7777 != 0o700
            || mount.is_some_and(|m| m != self.mount)
        {
            return Err(UNSAFE.into());
        }
        Ok(self)
    }
    // The already acquired v2 profile/root may be owner-only without being
    // writable; the *children* below still require their exact 0700 mode.
    fn require_profile(self, uid: u32, mount: Option<u64>) -> Result<Self> {
        if !self.is_dir()
            || self.uid != uid
            || self.mode & 0o7077 != 0
            || mount.is_some_and(|m| m != self.mount)
        {
            return Err(UNSAFE.into());
        }
        Ok(self)
    }
}

fn literal(policy: &Policy) -> &Path {
    policy
        .system
        .as_ref()
        .map(|s| s.base())
        .unwrap_or(&policy.base)
}

/// The existing system verifier checks its canonical native chain. Before
/// calling it in this lane, rule out a stable same-inode bind alias of the
/// currently leased profile among the names that verifier will reopen.
fn route_preflight(policy: &Policy, leased: Inode) -> Result<()> {
    let path = literal(policy);
    if !path.is_absolute()
        || path.as_os_str().as_bytes().len() > 4096
        || path.components().count() > 128
    {
        return Err(UNSAFE.into());
    }
    for ancestor in path.ancestors().skip(1) {
        let s = Location::path(ancestor)?;
        if !s.is_dir() || s.inode == leased {
            return Err(CHANGED.into());
        }
    }
    if policy.system.is_some() {
        for path in [Path::new("/etc"), Path::new("/proc")] {
            let s = Location::path(path)?;
            if !s.is_dir() || s.inode == leased {
                return Err(CHANGED.into());
            }
        }
    }
    Ok(())
}

/// Do this before the launch's required-consent recheck as well: canonical
/// system consent verification may reopen native ancestors, but not a
/// stable bind alias of this already held digest.
pub(crate) fn preflight(policy: &Policy) -> Result<()> {
    if policy.profile_contract.requires_native_local() {
        return policy.validate_document_root();
    }
    let profile = policy.profile.as_deref().ok_or(UNSAFE)?;
    let leased = Location::fd(profile)?.require(User::read()?.uid, None)?;
    route_preflight(policy, leased.inode)
}

// Borrow the existing authority, never open ".." or derive a parent path
// from the profile. The system proof holds its actual canonical Bundle root.
fn held_v2_root(policy: &Policy) -> Result<&File> {
    if let Some(system) = &policy.system {
        if !Arc::ptr_eq(policy.profile.as_ref().ok_or(UNSAFE)?, system.profile()) {
            return Err(CHANGED.into());
        }
        Ok(system.document_profile_parent())
    } else {
        policy
            .profile_parent
            .as_deref()
            .ok_or_else(|| UNSAFE.into())
    }
}

fn native_stamp(file: &File, strict: bool) -> Result<DirStamp> {
    if strict {
        DirStamp::read_profile_route(file)
    } else {
        DirStamp::read(file)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ProfileWitness {
    native_local: bool,
    user: User,
    profile: Location,
    profile_stamp: DirStamp,
    root: Location,
    root_stamp: DirStamp,
}
impl ProfileWitness {
    fn read(policy: &Policy, profile: &File) -> Result<Self> {
        if policy.profile_contract.requires_native_local() {
            return Self::read_v2(policy, profile);
        }
        let user = User::read()?;
        let held = Location::fd(profile)?.require(user.uid, None)?;
        let profile_stamp = DirStamp::read(profile)?.require(user.uid, true, Some(held.mount))?;
        route_preflight(policy, held.inode)?;
        let path = literal(policy);
        let digest = digest_key(&policy.digest);
        let leaf = CString::new(digest.as_bytes())?;
        if path.file_name().map(|n| n.as_bytes()) != Some(digest.as_bytes()) {
            return Err(CHANGED.into());
        }
        let parent_path = path.parent().ok_or(UNSAFE)?;
        let root = Location::path(parent_path)?.require(user.uid, Some(held.mount))?;
        let root_stamp = DirStamp::at(profile, c"..")?.ok_or(CHANGED)?.require(
            user.uid,
            true,
            Some(held.mount),
        )?;
        if root.inode == held.inode
            || Location::at(profile.as_raw_fd(), c"..", 0)? != root
            || Location::path(path)? != held
        {
            return Err(CHANGED.into());
        }
        if let Some(system) = &policy.system {
            // The existing canonical proof owns the native root chain and
            // original lease File. No path-returning directory() helper:
            // that would acquire another descriptor by a mutable child name.
            if !Arc::ptr_eq(policy.profile.as_ref().ok_or(UNSAFE)?, system.profile()) {
                return Err(CHANGED.into());
            }
        } else {
            let parent = policy.profile_parent.as_deref().ok_or(UNSAFE)?;
            if Location::fd(parent)? != root
                || DirStamp::read(parent)?.require(user.uid, true, Some(held.mount))? != root_stamp
                || Location::named(parent, &leaf)? != Some(held)
                || DirStamp::at(parent, &leaf)? != Some(profile_stamp)
            {
                return Err(CHANGED.into());
            }
        }
        // The same existing authority check used for required decisions,
        // including canonical system metadata when applicable.
        policy.validate_held_profile(profile)?;
        if Location::fd(profile)? != held
            || Location::path(path)? != held
            || DirStamp::read(profile)? != profile_stamp
            || Location::path(parent_path)? != root
            || Location::at(profile.as_raw_fd(), c"..", 0)? != root
            || DirStamp::at(profile, c"..")? != Some(root_stamp)
            || User::read()? != user
        {
            return Err(CHANGED.into());
        }
        Ok(Self {
            native_local: false,
            user,
            profile: held,
            profile_stamp,
            root,
            root_stamp,
        })
    }

    // Short v2 witness: validate only the original profile/root and their
    // protected named edges. No literal path, route preflight, extra profile
    // descriptor, or environment-derived parent supplies mount authority.
    fn read_v2(policy: &Policy, profile: &File) -> Result<Self> {
        if !policy.document_runtime
            || !policy
                .profile
                .as_deref()
                .is_some_and(|held| std::ptr::eq(held, profile))
        {
            return Err(CHANGED.into());
        }
        policy.validate_document_root()?;
        let parent = held_v2_root(policy)?;
        let user = User::read()?;
        let held = Location::fd(profile)?.require_profile(user.uid, None)?;
        let root = Location::fd(parent)?.require_profile(user.uid, Some(held.mount))?;
        let profile_stamp =
            DirStamp::read_profile_route(profile)?.launch_private(user.uid, Some(held.mount))?;
        let root_stamp =
            DirStamp::read_profile_route(parent)?.launch_private(user.uid, Some(held.mount))?;
        if held.inode == root.inode {
            return Err(CHANGED.into());
        }
        policy.validate_document_root()?;
        if User::read()? != user
            || Location::fd(profile)? != held
            || Location::fd(parent)? != root
            || DirStamp::read_profile_route(profile)? != profile_stamp
            || DirStamp::read_profile_route(parent)? != root_stamp
        {
            return Err(CHANGED.into());
        }
        Ok(Self {
            native_local: true,
            user,
            profile: held,
            profile_stamp,
            root,
            root_stamp,
        })
    }

    fn check(self, policy: &Policy, profile: &File) -> Result<()> {
        if Self::read(policy, profile)? != self {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

struct Pin {
    file: File,
    location: Location,
    stamp: DirStamp,
    strict_native: bool,
}

// First observe the result by descriptor without closing anything. A
// raced or unclassifiable descriptor might denote the POSIX lease inode:
// retain that single FD until process exit and abort, never silently release
// the caller's lease. A stable alias is rejected before any open.
fn distinct_open(file: File, leased: Inode) -> Result<(File, Location)> {
    match Location::fd(&file) {
        Ok(mark) if mark.inode != leased => Ok((file, mark)),
        _ => {
            std::mem::forget(file);
            Err(CHANGED.into())
        }
    }
}

impl Pin {
    fn acquire(
        parent: &File,
        name: &CStr,
        witness: ProfileWitness,
        forbidden: &[Inode],
    ) -> Result<Self> {
        let existing = Location::named(parent, name)?;
        let stamp = DirStamp::at(parent, name)?;
        if existing.is_some() != stamp.is_some() {
            return Err(CHANGED.into());
        }
        if existing.is_none() {
            // Only genuine absence is eligible for creation; never chmod,
            // repair, replace, unlink, or follow an existing leaf.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
        }
        let mount = Some(witness.profile.mount);
        let uid = witness.user.uid;
        let before = Location::named(parent, name)?
            .ok_or(CHANGED)?
            .require(uid, mount)?;
        let stamp_before = DirStamp::at(parent, name)?
            .ok_or(CHANGED)?
            .require(uid, true, mount)?;
        if existing.is_some_and(|s| s != before)
            || stamp.is_some_and(|s| s != stamp_before)
            || forbidden.contains(&before.inode)
            || before.inode == witness.profile.inode
            || Location::named(parent, name)? != Some(before)
        {
            return Err(CHANGED.into());
        }
        // Existing audited openat2 O_PATH/NO_SYMLINKS/NO_MAGICLINKS/
        // NO_XDEV single-directory pin; never use a host pathname.
        let (file, after) = distinct_open(
            pin_directory(parent, OsStr::from_bytes(name.to_bytes()))?,
            witness.profile.inode,
        )?;
        let stamp = native_stamp(&file, witness.native_local)?.require(uid, true, mount)?;
        if after != before || stamp != stamp_before || forbidden.contains(&after.inode) {
            return Err(CHANGED.into());
        }
        let pin = Self {
            file,
            location: before,
            stamp,
            strict_native: witness.native_local,
        };
        pin.check(parent, name)?;
        Ok(pin)
    }

    fn check(&self, parent: &File, name: &CStr) -> Result<()> {
        if Location::fd(&self.file)? != self.location
            || native_stamp(&self.file, self.strict_native)? != self.stamp
            || Location::named(parent, name)? != Some(self.location)
            || DirStamp::at(parent, name)? != Some(self.stamp)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn sync(&self, parent: &File, name: &CStr, leased: Inode) -> Result<()> {
        self.check(parent, name)?;
        // Open only "." on the exact pinned, proven distinct child, not its
        // mutable name and never the digest inode or a duplicate of its FD.
        let (file, location) = distinct_open(
            open_at(
                self.file.as_raw_fd(),
                c".",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )?,
            leased,
        )?;
        if location != self.location || native_stamp(&file, self.strict_native)? != self.stamp {
            return Err(CHANGED.into());
        }
        file.sync_all().map_err(|_| DURABILITY)?;
        if Location::fd(&file)? != self.location
            || native_stamp(&file, self.strict_native)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        self.check(parent, name)
    }
}

/// Pins for the three fixed per-digest writable directories. XDG aliases
/// are separately opt-in, not implicit in profile-v2. No public constructor,
/// raw host path, policy-root or permission-profile FD escapes.
/// Borrow the original profile File and policy for the entire launch.
pub struct PrivateHome<'p> {
    policy: &'p Policy,
    profile: &'p File,
    witness: ProfileWitness,
    data: Pin,
    config: Pin,
    cache: Pin,
    state: Option<Pin>,
    xdg_v1: bool,
}

impl<'p> PrivateHome<'p> {
    pub(crate) fn prepare(policy: &'p Policy, xdg_aliases: bool) -> Result<Self> {
        let profile = policy.profile.as_deref().ok_or(UNSAFE)?;
        let leased = Location::fd(profile)?.inode;
        if policy.profile_contract.requires_native_local() {
            if !policy.document_runtime {
                return Err(UNSAFE.into());
            }
            policy.revalidate_document_root()?;
        } else {
            if !xdg_aliases {
                return Err(UNSAFE.into());
            }
            route_preflight(policy, leased)?;
        }
        policy.revalidate_system_profile()?;
        let witness = ProfileWitness::read(policy, profile)?;
        if witness.profile.inode != leased {
            return Err(CHANGED.into());
        }

        // Each parent remains pinned and the actual child proved to belong
        // to the same native mount. Reject all dev/ino aliases even when an
        // alternate mount ID could make the paths look distinct.
        let mut forbidden = vec![witness.profile.inode, witness.root.inode];
        let data = Pin::acquire(profile, c"data", witness, &forbidden)?;
        forbidden.push(data.location.inode);
        witness.check(policy, profile)?;
        let config = Pin::acquire(profile, c"config", witness, &forbidden)?;
        forbidden.push(config.location.inode);
        witness.check(policy, profile)?;
        let cache = Pin::acquire(profile, c"cache", witness, &forbidden)?;
        forbidden.push(cache.location.inode);
        witness.check(policy, profile)?;
        data.check(profile, c"data")?;
        let state = if xdg_aliases {
            Some(Pin::acquire(&data.file, STATE, witness, &forbidden)?)
        } else {
            None
        };
        let result = Self {
            policy,
            profile,
            witness,
            data,
            config,
            cache,
            state,
            xdg_v1: xdg_aliases,
        };
        result.recheck_metadata()?;

        // Persist the directory tree bottom-up, also covering EEXIST races
        // or an earlier interrupted creation. Never reopen the profile. V2
        // syncs the original held File and its actual protected parent;
        // legacy keeps the existing durability helper.
        if let Some(state) = &result.state {
            state.sync(&result.data.file, STATE, leased)?;
        }
        result.data.sync(profile, c"data", leased)?;
        result.config.sync(profile, c"config", leased)?;
        result.cache.sync(profile, c"cache", leased)?;
        result.recheck_metadata()?;
        if witness.native_local {
            result.sync_v2_profile()?;
        } else {
            policy
                .sync_required_directory(profile)
                .map_err(|_| DURABILITY)?;
        }
        result.recheck()?;
        Ok(result)
    }

    // Durability after the exact children, through the original held profile
    // and its actual protected parent. The parent data-capable reopen is
    // fd-relative, disjoint from the held lease, and classified immediately.
    fn sync_v2_profile(&self) -> Result<()> {
        self.witness.check(self.policy, self.profile)?;
        self.profile.sync_all().map_err(|_| DURABILITY)?;
        self.witness.check(self.policy, self.profile)?;
        let parent = held_v2_root(self.policy)?;
        let (file, location) = distinct_open(
            open_at(
                parent.as_raw_fd(),
                c".",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )?,
            self.witness.profile.inode,
        )?;
        if location != self.witness.root
            || DirStamp::read_profile_route(&file)? != self.witness.root_stamp
        {
            return Err(CHANGED.into());
        }
        file.sync_all().map_err(|_| DURABILITY)?;
        if Location::fd(&file)? != self.witness.root
            || DirStamp::read_profile_route(&file)? != self.witness.root_stamp
        {
            return Err(CHANGED.into());
        }
        self.witness.check(self.policy, self.profile)
    }

    pub fn xdg_v1(&self) -> bool {
        self.xdg_v1
    }

    pub fn directory(&self, which: Directory) -> &File {
        match which {
            Directory::Data => &self.data.file,
            Directory::Config => &self.config.file,
            Directory::Cache => &self.cache.file,
        }
    }

    /// Full admission outside the publisher guard. No creation, fsync, or
    /// source-name reopening. Canonical system account/key checks may read
    /// their existing bounded records only in this outer phase.
    pub fn recheck(&self) -> Result<()> {
        self.recheck_metadata()?;
        if self.witness.native_local {
            self.policy.revalidate_document_root()?;
        }
        self.policy.revalidate_system_profile()?;
        self.recheck_metadata()
    }

    /// Short final check over the held native pins and exact named metadata.
    /// No file contents, directory creation, durability I/O, or extra digest
    /// descriptor. No slow work is required from the sandbox's publisher lock.
    pub fn recheck_metadata(&self) -> Result<()> {
        self.witness.check(self.policy, self.profile)?;
        self.data.check(self.profile, c"data")?;
        self.config.check(self.profile, c"config")?;
        self.cache.check(self.profile, c"cache")?;
        if self.xdg_v1 != self.state.is_some() {
            return Err(CHANGED.into());
        }
        let all = [
            self.witness.profile.inode,
            self.witness.root.inode,
            self.data.location.inode,
            self.config.location.inode,
            self.cache.location.inode,
        ];
        if let Some(state) = &self.state {
            state.check(&self.data.file, STATE)?;
            if all.contains(&state.location.inode) {
                return Err(CHANGED.into());
            }
        }
        for (i, inode) in all.iter().enumerate() {
            if all[..i].contains(inode) {
                return Err(CHANGED.into());
            }
        }
        self.witness.check(self.policy, self.profile)
    }
}

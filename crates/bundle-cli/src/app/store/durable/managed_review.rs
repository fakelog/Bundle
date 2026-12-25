//! Existing-only custody for a reviewed required permission reduction.
//! Distinct from the passive Store view and activation authority: no new
//! names, no registry rewrite, no sync, and no package hashing in this layer.
use super::{
    Ancestors, CHANGED, DirStamp, Edge, FileStamp, MountStamp, REGISTRY, RegistryWitness,
    StoreIdentity, open_at, reopen_repair,
};
use crate::app::store::{MAX_REGISTRY, Registry, Revision, Store, data_home, parse_registry};
use bundle_core::Result;
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    mem::MaybeUninit,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Component, PathBuf},
    sync::Arc,
};

// The fd-relative route could otherwise exceed the usual whole-path limit
// and retain an unbounded chain of descriptors from an environment value.
const MAX_CONFIGURED_PATH_BYTES: usize = 4095;
const MAX_ROUTE_COMPONENTS: usize = 128;

/// A real ordinary account only, including saved credentials. Reject before
/// attempting any Store route, registry read or shared lock.
pub(in crate::app::store) fn account() -> Result<(u32, u32)> {
    let (mut uid, mut euid, mut suid) = (0, 0, 0);
    let (mut gid, mut egid, mut sgid) = (0, 0, 0);
    // SAFETY: each output pointer is distinct, initialized, and writable.
    if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
        || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
        || uid == 0
        || uid != euid
        || uid != suid
        || gid != egid
        || gid != sgid
    {
        return Err(CHANGED.into());
    }
    Ok((uid, gid))
}

pub(super) fn native(file: &File) -> Result<()> {
    let mut info = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: live held FD, fstatfs initializes on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Same conservative local Linux filesystem family as strict tree
    // authoring: no FUSE, autofs, proc/pseudo or network filesystem.
    match unsafe { info.assume_init() }.f_type as u32 {
        0x0000ef53 | 0x58465342 | 0x9123683e | 0xf2f52010 | 0x2fc12fc1 | 0x794c7630
        | 0x01021994 | 0x858458f6 | 0xe0f5e1e2 | 0x73717368 | 0x3434 | 0x3153464a | 0x24051905
        | 0xca451a4e => Ok(()),
        _ => Err(CHANGED.into()),
    }
}

/// Inspect and pin just one literal directory on an already held native
/// parent. No data FD or traversal into the next component until type,
/// actual mount and supported fs have been qualified. O_PATH avoids opening
/// an actual filesystem data stream (including an untriggered autofs mount).
pub(super) fn pin_directory(
    parent: &File,
    name: &CStr,
    private: bool,
) -> Result<Option<(File, DirStamp, MountStamp)>> {
    native(parent)?;
    let Some(location) = MountStamp::named(parent, name)? else {
        if DirStamp::named(parent, name)?.is_some() {
            return Err(CHANGED.into());
        }
        return Ok(None);
    };
    if location.kind != libc::S_IFDIR {
        return Err(CHANGED.into());
    }
    let mark = DirStamp::named(parent, name)?.ok_or(CHANGED)?;
    let mark = if private {
        let mark = mark.private()?;
        if mark.mode & 0o7077 != 0 {
            return Err(CHANGED.into());
        }
        mark
    } else {
        mark
    };
    let file = open_at(parent, name, libc::O_PATH | libc::O_DIRECTORY, 0)?;
    if DirStamp::read(&file)? != mark || MountStamp::read(&file)? != location {
        return Err(CHANGED.into());
    }
    native(&file)?;
    check_directory(parent, name, &file, mark, location)?;
    Ok(Some((file, mark, location)))
}
fn check_directory(
    parent: &File,
    name: &CStr,
    file: &File,
    mark: DirStamp,
    location: MountStamp,
) -> Result<()> {
    if DirStamp::read(file)? != mark
        || DirStamp::named(parent, name)? != Some(mark)
        || MountStamp::read(file)? != location
        || MountStamp::named(parent, name)? != Some(location)
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

/// Same RegistryWitness as durable activation, but first authenticate the
/// actual regular 0600 name (single link, current user, same actual mount)
/// before reading anything. Never follow an unauthenticated /proc link.
pub(in crate::app::store) struct ManagedRegistry {
    witness: RegistryWitness,
    location: Option<MountStamp>,
}
impl ManagedRegistry {
    pub(in crate::app::store) fn capture(root: &File) -> Result<(Registry, Self)> {
        let (uid, _) = account()?;
        native(root)?;
        let mount = MountStamp::read(root)?;
        let Some(mark) = FileStamp::named(root, REGISTRY)? else {
            let value = Self {
                witness: RegistryWitness { present: None },
                location: None,
            };
            value.check(root)?;
            return Ok((parse_registry(None)?, value));
        };
        let location = MountStamp::named(root, REGISTRY)?.ok_or(CHANGED)?;
        if mark.mode != (libc::S_IFREG | 0o600)
            || mark.uid != uid
            || mark.links != 1
            || mark.bytes > MAX_REGISTRY
            || location.kind != libc::S_IFREG
            || !location.on(mount)
        {
            return Err(CHANGED.into());
        }
        let pin = open_at(root, REGISTRY, libc::O_PATH, 0)?;
        mark.check(root, REGISTRY, &pin)?;
        if MountStamp::read(&pin)? != location
            || MountStamp::named(root, REGISTRY)? != Some(location)
        {
            return Err(CHANGED.into());
        }
        native(&pin)?;
        let file = reopen_repair(&pin, mark, location)?;
        mark.check(root, REGISTRY, &file)?;
        if MountStamp::read(&file)? != location
            || MountStamp::named(root, REGISTRY)? != Some(location)
        {
            return Err(CHANGED.into());
        }
        let bytes = RegistryWitness::bytes(root, &file, mark)?;
        let registry = parse_registry(Some(&bytes))?;
        let value = Self {
            witness: RegistryWitness {
                present: Some((file, mark, bytes)),
            },
            location: Some(location),
        };
        value.full(root)?;
        Ok((registry, value))
    }
    fn check(&self, root: &File) -> Result<()> {
        self.witness.check(root)?;
        let mount = MountStamp::read(root)?;
        match (&self.witness.present, self.location) {
            (Some((file, _, _)), Some(location))
                if location.on(mount)
                    && MountStamp::read(file)? == location
                    && MountStamp::named(root, REGISTRY)? == Some(location) =>
            {
                ()
            }
            (None, None) if MountStamp::named(root, REGISTRY)?.is_none() => (),
            _ => return Err(CHANGED.into()),
        }
        self.witness.check(root)
    }
    fn full(&self, root: &File) -> Result<()> {
        self.check(root)?;
        self.witness.full(root)?;
        self.check(root)
    }
    fn bind(&self, hash: &mut Sha256) -> Result<()> {
        // An absent registry cannot describe an installed active revision.
        let mark = self.witness.mark().ok_or(CHANGED)?;
        let raw = self.witness.raw_bytes().ok_or(CHANGED)?;
        file_stamp(hash, mark);
        mount_stamp(hash, self.location.ok_or(CHANGED)?);
        hash.update(Sha256::digest(raw));
        Ok(())
    }
}

/// Actual literal route from the current `/`, with every intermediate
/// directory held O_PATH. No string canonicalization, aliased or replacement
/// parent read, provisioning, or raw path reopen. Lexically normalize only
/// repeated separators/`.`; reject parent components and genuine symlinks.
pub(in crate::app::store) struct ManagedRoute {
    configured: PathBuf,
    canonical_data: PathBuf,
    ancestors: Ancestors,
    ancestor_mounts: Vec<MountStamp>,
    root: File,
    root_mark: DirStamp,
    root_mount: MountStamp,
    account: (u32, u32),
}
impl ManagedRoute {
    fn capture() -> Result<Option<Self>> {
        let account = account()?;
        let configured = data_home()?;
        if !configured.is_absolute()
            || configured.as_os_str().as_bytes().len() > MAX_CONFIGURED_PATH_BYTES
        {
            return Err(CHANGED.into());
        }
        let mut canonical_data = PathBuf::new();
        let mut component_count = 0;
        for component in configured.components() {
            match component {
                Component::RootDir => canonical_data.push(component.as_os_str()),
                Component::Normal(_) => {
                    component_count += 1;
                    if component_count > MAX_ROUTE_COMPONENTS {
                        return Err(CHANGED.into());
                    }
                    canonical_data.push(component.as_os_str());
                }
                Component::CurDir => (),
                _ => return Err(CHANGED.into()),
            }
        }
        // Only literal `/` is opened by path. All subsequent names are single
        // fd-relative components and every actual mount is qualified first.
        let slash = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open("/")?;
        native(&slash)?;
        let slash_mark = DirStamp::read(&slash)?;
        let slash_mount = MountStamp::read(&slash)?;
        if MountStamp::stat(
            libc::AT_FDCWD,
            c"/",
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        )? != slash_mount
        {
            return Err(CHANGED.into());
        }
        let mut ancestors = Ancestors {
            slash,
            slash_mark,
            edges: Vec::new(),
        };
        let mut ancestor_mounts = vec![slash_mount];
        for component in canonical_data.components().skip(1) {
            let Component::Normal(name) = component else {
                return Err(CHANGED.into());
            };
            let name = CString::new(name.as_bytes())?;
            let parent = ancestors.end();
            let Some((file, mark, mount)) = pin_directory(parent, &name, false)? else {
                return Ok(None);
            };
            ancestors.edges.push(Edge { name, file, mark });
            ancestor_mounts.push(mount);
        }
        let Some((root, root_mark, root_mount)) =
            pin_directory(ancestors.end(), c"bundle-store", true)?
        else {
            return Ok(None);
        };
        let route = Self {
            configured,
            canonical_data,
            ancestors,
            ancestor_mounts,
            root,
            root_mark,
            root_mount,
            account,
        };
        route.check(&route.root)?;
        Ok(Some(route))
    }
    fn check(&self, root: &File) -> Result<()> {
        if account()? != self.account
            || data_home()?.as_os_str() != self.configured.as_os_str()
            || self.ancestor_mounts.len() != self.ancestors.edges.len() + 1
        {
            return Err(CHANGED.into());
        }
        self.ancestors.check()?;
        let mut mounts = self.ancestor_mounts.iter();
        let first = *mounts.next().ok_or(CHANGED)?;
        let mut parent = &self.ancestors.slash;
        if MountStamp::read(parent)? != first
            || MountStamp::stat(
                libc::AT_FDCWD,
                c"/",
                libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            )? != first
        {
            return Err(CHANGED.into());
        }
        for (edge, expected) in self.ancestors.edges.iter().zip(mounts) {
            check_directory(parent, &edge.name, &edge.file, edge.mark, *expected)?;
            parent = &edge.file;
        }
        check_directory(
            parent,
            c"bundle-store",
            &self.root,
            self.root_mark,
            self.root_mount,
        )?;
        if DirStamp::read(root)? != self.root_mark || MountStamp::read(root)? != self.root_mount {
            return Err(CHANGED.into());
        }
        self.ancestors.check()
    }
    fn reopen_root(&self) -> Result<File> {
        self.check(&self.root)?;
        // Open `.` on the already-qualified exact native O_PATH directory.
        // Never open a named/reconstructed data path to obtain the flock.
        let file = open_at(&self.root, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        self.check(&file)?;
        Ok(file)
    }
}

/// A dedicated existing-only shared reader, independent of the old passive
/// Store path. On later phases compare original root+route BEFORE flock and
/// read only the original retained registry FD, never reopen a replacement.
pub(in crate::app::store) fn with_managed_read<T>(
    expected: Option<&ManagedStoreWitness>,
    read: impl FnOnce(Option<(&Store, ManagedRoute, Option<ManagedRegistry>)>) -> Result<T>,
) -> Result<T> {
    let Some(route) = ManagedRoute::capture()? else {
        return read(None);
    };
    if let Some(expected) = expected {
        expected.route.check(&route.root)?;
    }
    let directory = route.reopen_root()?;
    if let Some(expected) = expected {
        expected.route.check(&directory)?;
    }
    directory.try_lock_shared()?;
    route.check(&directory)?;
    if let Some(expected) = expected {
        expected.route.check(&directory)?;
        expected.registry.check(&directory)?;
    }
    let (registry, witness) = if let Some(expected) = expected {
        // Consume only the original retained registry FD and exact raw bytes.
        // Even replacement between the metadata precheck and this full check
        // cannot cause a new registry data reopen or a new selected target.
        expected.registry.full(&directory)?;
        (parse_registry(expected.registry.witness.raw_bytes())?, None)
    } else {
        let (registry, witness) = ManagedRegistry::capture(&directory)?;
        (registry, Some(witness))
    };
    route.check(&directory)?;
    if let Some(expected) = expected {
        expected.route.check(&directory)?;
        expected.registry.check(&directory)?;
    }
    let root = route.canonical_data.join("bundle-store");
    let store = Store {
        objects: root.join("objects"),
        configured: route.configured.clone(),
        root,
        directory: Arc::new(directory),
        registry,
        mutation: None,
        poisoned: Cell::new(false),
    };
    read(Some((&store, route, witness)))
}

/// No flock is retained by this witness: all ancestor/root/objects pins are
/// independent O_PATH descriptors. Only the active read's Store owns flock.
pub(in crate::app::store) struct ManagedStoreWitness {
    route: ManagedRoute,
    objects: File,
    objects_mark: DirStamp,
    objects_mount: MountStamp,
    registry: ManagedRegistry,
}
impl ManagedStoreWitness {
    pub(in crate::app::store) fn capture(
        store: &Store,
        objects: &File,
        route: ManagedRoute,
        registry: ManagedRegistry,
    ) -> Result<Self> {
        route.check(&store.directory)?;
        native(objects)?;
        let objects_mark = DirStamp::read(objects)?.private()?;
        let objects_mount = MountStamp::read(objects)?;
        let value = Self {
            route,
            objects: objects.try_clone()?,
            objects_mark,
            objects_mount,
            registry,
        };
        value.full(store)?;
        Ok(value)
    }
    /// Short exact held/named metadata only, suitable for every local step.
    /// The literal route was walked through native nonfollowing components,
    /// not canonicalized or rebuilt through an unchecked alias.
    pub(in crate::app::store) fn check(&self, store: &Store) -> Result<()> {
        if store.configured.as_os_str() != self.route.configured.as_os_str()
            || store.root.as_os_str() != self.route.canonical_data.join("bundle-store").as_os_str()
        {
            return Err(CHANGED.into());
        }
        self.route.check(&store.directory)?;
        check_directory(
            &store.directory,
            c"objects",
            &self.objects,
            self.objects_mark,
            self.objects_mount,
        )?;
        self.registry.check(&store.directory)?;
        check_directory(
            &store.directory,
            c"objects",
            &self.objects,
            self.objects_mark,
            self.objects_mount,
        )?;
        self.route.check(&store.directory)
    }
    pub(in crate::app::store) fn check_original(
        &self,
        identity: &StoreIdentity,
        store: &Store,
    ) -> Result<()> {
        identity.check(&store.configured, &store.root, &store.directory)?;
        if MountStamp::read(&identity.root)? != self.route.root_mount {
            return Err(CHANGED.into());
        }
        self.check(store)
    }
    pub(in crate::app::store) fn full(&self, store: &Store) -> Result<()> {
        self.check(store)?;
        self.registry.full(&store.directory)?;
        self.check(store)
    }
    /// Context is private: bind actual Store route, registry exact raw bytes
    /// and inode stamps, active revision, account and one declared scope. The
    /// core folds this digest into its own exact native marker/revision token.
    /// This is conservative freshness, not a secret or monotonic generation.
    pub(in crate::app::store) fn context(
        &self,
        id: &str,
        revision: &Revision,
        scope: &str,
        leaf: (FileStamp, MountStamp),
    ) -> Result<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(b"Bundle.ManagedRequired.StoreContext.v1\0");
        hash.update(1u32.to_be_bytes());
        hash.update(self.route.account.0.to_be_bytes());
        hash.update(self.route.account.1.to_be_bytes());
        frame(&mut hash, self.route.configured.as_os_str().as_bytes());
        frame(&mut hash, self.route.canonical_data.as_os_str().as_bytes());
        hash.update((self.route.ancestor_mounts.len() as u64).to_be_bytes());
        for (stamp, mount) in std::iter::once(self.route.ancestors.slash_mark)
            .chain(self.route.ancestors.edges.iter().map(|e| e.mark))
            .zip(&self.route.ancestor_mounts)
        {
            dir_stamp(&mut hash, stamp);
            mount_stamp(&mut hash, *mount);
        }
        dir_stamp(&mut hash, self.route.root_mark);
        mount_stamp(&mut hash, self.route.root_mount);
        dir_stamp(&mut hash, self.objects_mark);
        mount_stamp(&mut hash, self.objects_mount);
        self.registry.bind(&mut hash)?;
        file_stamp(&mut hash, leaf.0);
        mount_stamp(&mut hash, leaf.1);
        frame(&mut hash, id.as_bytes());
        frame(&mut hash, revision.digest.as_bytes());
        if let Some(publisher) = &revision.publisher {
            hash.update([1]);
            frame(&mut hash, publisher.as_bytes());
        } else {
            hash.update([0]);
        }
        frame(&mut hash, scope.as_bytes());
        Ok(hash.finalize().into())
    }
}
fn frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}
fn dir_stamp(hash: &mut Sha256, mark: DirStamp) {
    hash.update(mark.dev.to_be_bytes());
    hash.update(mark.ino.to_be_bytes());
    hash.update(mark.mode.to_be_bytes());
    hash.update(mark.uid.to_be_bytes());
    hash.update(mark.gid.to_be_bytes());
}
fn mount_stamp(hash: &mut Sha256, mark: MountStamp) {
    hash.update(mark.mount.to_be_bytes());
    hash.update(mark.device.0.to_be_bytes());
    hash.update(mark.device.1.to_be_bytes());
    hash.update(mark.inode.to_be_bytes());
    hash.update(mark.kind.to_be_bytes());
}
fn file_stamp(hash: &mut Sha256, mark: FileStamp) {
    hash.update(mark.dev.to_be_bytes());
    hash.update(mark.ino.to_be_bytes());
    hash.update(mark.mode.to_be_bytes());
    hash.update(mark.uid.to_be_bytes());
    hash.update(mark.gid.to_be_bytes());
    hash.update(mark.links.to_be_bytes());
    hash.update(mark.bytes.to_be_bytes());
    hash.update(mark.mtime.0.to_be_bytes());
    hash.update(mark.mtime.1.to_be_bytes());
    hash.update(mark.ctime.0.to_be_bytes());
    hash.update(mark.ctime.1.to_be_bytes());
}

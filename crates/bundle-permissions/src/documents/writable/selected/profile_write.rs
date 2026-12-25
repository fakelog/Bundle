//! An explicit host SaveFile operation for a profile-bound writable recipient.
//! This flow never registers the recipient as a FileChooser client. The caller
//! owns the per-profile picker/scope locks; no global publisher lock spans the
//! chooser, inventory, source validation, or local marker publication.
use super::{copy_source::media::LocalHomeProof, *};
use crate::{
    Policy,
    document_recipient::{DocumentRecipient, DocumentScope},
};

const WHO: &str = "profile-bound writable selection unavailable or changed; inspect this profile's writable grants before retrying";

struct Source {
    user: User,
    proc: Proc,
    local_home: LocalHomeProof,
    home: HomePins,
    parents: Vec<(OsString, File)>,
    stamps: Vec<DirStamp>,
    excluded: [Exclusion; 2],
    root: RootWitness,
    path: PathBuf,
    leaf: OsString,
    // An existing file, or exactly its parent in the reserved-name case.
    export: File,
    target: Option<SourceMark>,
}

// Host administration and live launch must not share this selection API.
// In particular a detached filesystem worker must never own the original
// profile Arc (the POSIX snapshot record may outlive its companion image).
// This witness is derived from the already acquired, distinct root and
// metadata for its named digest child. It owns neither a profile descriptor
// nor a borrowed raw FD.
#[derive(Clone)]
struct RootWitness {
    path: PathBuf,
    root: Arc<File>,
    key: CString,
    root_stamp: DirStamp,
    profile_stamp: DirStamp,
    profile_location: Location,
}
impl RootWitness {
    fn check(&self, user: User) -> Result<()> {
        let root = &*self.root;
        if DirStamp::read_profile_route(root)?.launch_private(user.uid, None)? != self.root_stamp
            || Location::path(&self.path)? != Location::fd(root)?
            || Location::at(root.as_raw_fd(), &self.key, 0)? != self.profile_location
            || DirStamp::at(root, &self.key)? != Some(self.profile_stamp)
            || self.root_stamp.id.same_inode(self.profile_stamp.id)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.root, &other.root)
            && self.path == other.path
            && self.key == other.key
            && self.root_stamp == other.root_stamp
            && self.profile_stamp == other.profile_stamp
            && self.profile_location == other.profile_location
    }
}

/// Created only from an explicit ordinary host-administration Policy.
/// The Policy owns the original profile. This borrow is never sent to a
/// background task; even a timed-out chooser has no way to prolong its FD.
pub(crate) struct HostWritableProfile<'a> {
    policy: &'a Policy,
    user: User,
    witness: RootWitness,
    // Forbid sending the original Policy borrow to any blocking worker,
    // even if a future host caller happens to own a 'static Policy.
    _caller_only: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl<'a> HostWritableProfile<'a> {
    pub(crate) fn new(policy: &'a Policy) -> Result<Self> {
        if !policy.host_administration
            || policy.system.is_some()
            || !policy.document_binding.is_profile_v2()
        {
            return Err(
                "profile-v2 SaveFile administration requires an ordinary host policy".into(),
            );
        }
        policy.revalidate_document_root()?;
        let profile = policy.profile.as_deref().ok_or(CHANGED)?;
        let root = policy.profile_parent.as_ref().ok_or(CHANGED)?;
        let user = User::read()?;
        let root_stamp = DirStamp::read_profile_route(root)?.launch_private(user.uid, None)?;
        let profile_stamp = DirStamp::read_profile_route(profile)?
            .launch_private(user.uid, Some(root_stamp.id.mount))?;
        let witness = RootWitness {
            path: policy.base.parent().ok_or(CHANGED)?.to_owned(),
            root: Arc::clone(root),
            key: CString::new(crate::digest_key(&policy.digest))?,
            root_stamp,
            profile_stamp,
            profile_location: Location::fd(profile)?,
        };
        let host = Self {
            policy,
            user,
            witness,
            _caller_only: std::marker::PhantomData,
        };
        host.check()?;
        Ok(host)
    }
    fn check(&self) -> Result<()> {
        if !self.policy.host_administration
            || self.policy.system.is_some()
            || !self.policy.document_binding.is_profile_v2()
            || User::read()? != self.user
        {
            return Err(CHANGED.into());
        }
        // Compare the actual original profile, not just a named child.
        // Keep this check on the caller side of every bounded worker.
        self.policy.validate_document_root()?;
        let profile = self.policy.profile.as_deref().ok_or(CHANGED)?;
        if self
            .policy
            .profile_parent
            .as_ref()
            .is_none_or(|root| !Arc::ptr_eq(root, &self.witness.root))
            || Location::fd(profile)? != self.witness.profile_location
            || DirStamp::read_profile_route(profile)? != self.witness.profile_stamp
        {
            return Err(CHANGED.into());
        }
        self.witness.check(self.user)
    }
    fn bind(&self, recipient: &DocumentRecipient) -> Result<()> {
        let expected = self
            .policy
            .document_binding
            .for_scope(DocumentScope::Write)?;
        if recipient.permission() != DocumentScope::Write.permission()
            || recipient.digest() != expected.digest()
            || recipient.id() != expected.id()
            || recipient.marker() != expected.marker()
            || !recipient.is_profile_v2()
            || !DocumentScope::Write.valid_profile_v2_recipient(recipient.id())
        {
            return Err(INVALID.into());
        }
        self.check()
    }
}

/// An ordinary explicit host source selection. Unlike LeaseExclusion this
/// is not permission to enter a live-launch path. The copied negative inode
/// witness excludes the actual digest child without owning its descriptor;
/// only the caller's original Policy can approve a remote mutation.
#[derive(Clone)]
pub(crate) struct HostSourceWitness {
    witness: RootWitness,
    user: User,
    read_id: String,
    folder_id: String,
}
impl HostSourceWitness {
    pub(crate) fn new(policy: &Policy) -> Result<Self> {
        if policy.document_runtime || !policy.host_administration || policy.system.is_some() {
            return Err("ordinary host source selection requires an explicit host policy".into());
        }
        let host = HostWritableProfile::new(policy)?;
        let read = policy.document_binding.for_scope(DocumentScope::Read)?;
        let folder = policy.document_binding.for_scope(DocumentScope::Folder)?;
        if !read.is_profile_v2()
            || !folder.is_profile_v2()
            || !DocumentScope::Read.valid_profile_v2_recipient(read.id())
            || !DocumentScope::Folder.valid_profile_v2_recipient(folder.id())
        {
            return Err(INVALID.into());
        }
        host.check()?;
        Ok(Self {
            witness: host.witness.clone(),
            user: host.user,
            read_id: read.id().to_owned(),
            folder_id: folder.id().to_owned(),
        })
    }
    pub(crate) fn check(&self, path: &Path, ctx: bus::Context) -> Result<()> {
        if ctx != bus::Context::profile_v2_host()
            || ctx.lease_inode().is_some()
            || User::read()? != self.user
            || path.as_os_str() != self.witness.path.as_os_str()
        {
            return Err(CHANGED.into());
        }
        self.witness.check(self.user)
    }
    pub(crate) fn bind(&self, scope: DocumentScope, app: &str) -> Result<()> {
        let expected = match scope {
            DocumentScope::Read => &self.read_id,
            DocumentScope::Folder => &self.folder_id,
            _ => return Err(INVALID.into()),
        };
        if app != expected || !scope.valid_profile_v2_recipient(app) {
            return Err(CHANGED.into());
        }
        self.check(&self.witness.path, bus::Context::profile_v2_host())
    }
    pub(crate) fn protected_inode(&self) -> Inode {
        self.witness.profile_location.inode
    }
    pub(crate) fn check_protected_root(&self, proof: &Protection) -> Result<()> {
        proof.still_current()?;
        let (path, anchor, missing) = proof.literal_witness();
        if path != self.witness.path
            || !missing.is_empty()
            || Location::fd(anchor)? != Location::fd(&self.witness.root)?
            || DirStamp::read_profile_route(anchor)? != self.witness.root_stamp
        {
            return Err(CHANGED.into());
        }
        self.witness.check(self.user)
    }
    pub(crate) fn proc(&self) -> Result<Proc> {
        self.check(&self.witness.path, bus::Context::profile_v2_host())?;
        // A native proc proof with the copied negative actual profile
        // identity. Not a session-bus lease token or an opened digest FD.
        Proc::open_for_launch(self.witness.profile_stamp.id)
    }
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.user == other.user
            && self.read_id == other.read_id
            && self.folder_id == other.folder_id
            && self.witness.same(&other.witness)
    }
}

fn native_dir(file: &File, uid: u32, mount: Option<u64>) -> Result<DirStamp> {
    DirStamp::read_profile_route(file)?.require(uid, false, mount)
}

pub(super) fn native_leaf(file: &File) -> Result<()> {
    if matches!(
        fs_kind(file)?,
        FUSE_MAGIC | 0x0187 /* autofs */ | 0x9fa0 /* proc */
    ) {
        return Err(INVALID.into());
    }
    Ok(())
}

pub(super) fn disjoint(file: File, profile: Inode) -> Result<File> {
    match Location::fd(&file) {
        Ok(location) if location.inode != profile => Ok(file),
        _ => {
            // Never close an ambiguous lease inode in the process holding it.
            std::mem::forget(file);
            Err(CHANGED.into())
        }
    }
}

fn export_pin(proc: &Proc, pin: &File, path: &Path, profile: Inode) -> Result<File> {
    let before = Location::fd(pin)?;
    if before.inode == profile {
        return Err(INVALID.into());
    }
    let dir = proc.fd_dir()?;
    let n = CString::new(pin.as_raw_fd().to_string())?;
    let link = proc.link(&dir, &n)?;
    let link_id = require_proc(&link, Some(proc.mount_id()), libc::S_IFLNK)?;
    if read_link(&link)? != path.as_os_str().as_bytes() {
        return Err(CHANGED.into());
    }
    proc.verify_fd_target(&dir, &link, pin, path.as_os_str().as_bytes())?;
    // Follow only the authenticated numeric kernel link to this still-held FD.
    let actual = disjoint(open_at(dir.as_raw_fd(), &n, libc::O_PATH)?, profile)?;
    let now = proc.link(&dir, &n)?;
    if Location::fd(&actual)? != before
        || Location::fd(pin)? != before
        || require_proc(&now, Some(proc.mount_id()), libc::S_IFLNK)? != link_id
        || read_link(&now)? != path.as_os_str().as_bytes()
        || read_link(&link)? != path.as_os_str().as_bytes()
    {
        return Err(CHANGED.into());
    }
    proc.verify_fd_target(&dir, &link, pin, path.as_os_str().as_bytes())?;
    proc.verify_named_anchors()?;
    Ok(actual)
}

fn absent(parent: &File, name: &CStr) -> Result<()> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // AT_SYMLINK_NOFOLLOW: an existing dangling link is not an available name.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err.into());
    }
    Err("choose a currently absent file name".into())
}

impl Source {
    fn open(path: PathBuf, root: RootWitness, reserve: bool) -> Result<Self> {
        validate_path(&path)?;
        if path.components().count() > 128 {
            return Err(INVALID.into());
        }
        let user = User::read()?;
        root.check(user)?;
        let inode = root.profile_location.inode;
        let proc = Proc::open_for_launch(root.profile_stamp.id)?;
        proc.full_maps()?;
        // Same strict native protected-root/source rules as the live
        // profile-v2 chooser. This is a negative actual host profile inode,
        // not a fabricated live LeaseExclusion or a detached digest FD.
        let excluded = [
            Exclusion::read_mode(&root.path, Some(inode))?,
            Exclusion::read_mode(&managed_data_home()?.join("bundle-store"), Some(inode))?,
        ];
        if !excluded[0].missing.is_empty()
            || excluded[0].stamp != Location::fd(&root.root)?
            || excluded[0].real.as_os_str() != root.path.as_os_str()
        {
            return Err(CHANGED.into());
        }
        for e in &excluded {
            e.check_path(&path)?;
        }
        let local_home = LocalHomeProof::open(user, inode)?;
        let home =
            HomePins::open_literal(user, inode, &excluded, true, local_home.path().to_owned())?;
        for (dir, stamp) in &home.dirs {
            if DirStamp::read_profile_route(dir)? != *stamp {
                return Err(CHANGED.into());
            }
        }
        let relative = path.strip_prefix(&home.home).map_err(|_| INVALID)?;
        let mut parts = components(relative.as_os_str().as_bytes(), true)?;
        let leaf = parts.pop().ok_or(INVALID)?;
        let (home_dir, home_stamp) = home.end();
        local_home.check_home(home_dir)?;
        let mut parents: Vec<(OsString, File)> = Vec::new();
        let mut stamps = Vec::new();
        for name in parts {
            let parent = parents.last().map_or(home_dir, |p| &p.1);
            let pin = guarded_dir(
                parent,
                &CString::new(name.as_os_str().as_bytes())?,
                false,
                inode,
                &excluded,
            )?;
            let stamp = native_dir(&pin, user.uid, Some(home_stamp.id.mount))?;
            parents.push((name, pin));
            stamps.push(stamp);
        }
        let parent = parents.last().map_or(home_dir, |p| &p.1);
        for e in &excluded {
            e.excludes(home_dir, &parents, &leaf, &path)?;
        }
        let (export, target) = if reserve {
            fd_access(parent, libc::W_OK | libc::X_OK)?;
            absent(parent, &CString::new(leaf.as_os_str().as_bytes())?)?;
            (
                export_pin(&proc, parent, path.parent().ok_or(INVALID)?, inode)?,
                None,
            )
        } else {
            let pin = open_leaf(parent, &leaf, inode)?;
            native_leaf(&pin)?;
            let mark = SourceMark::read(&pin, user)?;
            if mark.identity.mount != home_stamp.id.mount {
                return Err(INVALID.into());
            }
            fd_access(&pin, libc::R_OK | libc::W_OK)?;
            (export_pin(&proc, &pin, &path, inode)?, Some(mark))
        };
        let source = Self {
            user,
            proc,
            local_home,
            home,
            parents,
            stamps,
            excluded,
            root,
            path,
            leaf,
            export,
            target,
        };
        source.check(true)?;
        Ok(source)
    }

    // Metadata-only equality of each held and named edge. The path returned
    // by the picker is never reopened as data. A missing name is a condition
    // at AddNamedFull, not the promise of exclusive creation in the future.
    fn check(&self, absent_now: bool) -> Result<()> {
        if User::read()? != self.user
            || self.local_home.path().as_os_str() != self.home.home.as_os_str()
            || managed_data_home()?.join("bundle-store").as_os_str()
                != self.excluded[1].configured.as_os_str()
            || Location::fd(&self.root.root)? != self.excluded[0].stamp
        {
            return Err(CHANGED.into());
        }
        self.root.check(self.user)?;
        self.excluded[0].check_current()?;
        self.excluded[1].check_current()?;
        self.local_home.check()?;
        self.proc.revalidate_proc()?;
        self.proc.full_maps()?;
        let home = self.home.end();
        self.local_home.check_home(&home.0)?;
        let profile = self.root.profile_location.inode;
        for (i, (file, mark)) in self.home.dirs.iter().enumerate() {
            let named = if i == 0 {
                Location::path(Path::new("/"))?
            } else {
                Location::at(
                    self.home.dirs[i - 1].0.as_raw_fd(),
                    &self.home.names[i - 1],
                    0,
                )?
            };
            if named != Location::fd(file)?
                || named.inode == profile
                || DirStamp::read_profile_route(file)? != *mark
            {
                return Err(CHANGED.into());
            }
        }
        let mut parent = &home.0;
        for ((name, file), mark) in self.parents.iter().zip(&self.stamps) {
            let n = CString::new(name.as_os_str().as_bytes())?;
            if Location::at(parent.as_raw_fd(), &n, 0)? != Location::fd(file)?
                || native_dir(file, self.user.uid, Some(home.1.id.mount))? != *mark
                || Location::fd(file)?.inode == profile
            {
                return Err(CHANGED.into());
            }
            parent = file;
        }
        for e in &self.excluded {
            e.excludes(&home.0, &self.parents, &self.leaf, &self.path)?;
        }
        let name = CString::new(self.leaf.as_os_str().as_bytes())?;
        let original = Location::fd(&self.export)?;
        let expected_path = if let Some(mark) = self.target {
            native_leaf(&self.export)?;
            if Location::at(parent.as_raw_fd(), &name, 0)? != original
                || SourceMark::read(&self.export, self.user)? != mark
                || mark.identity.mount != home.1.id.mount
            {
                return Err(CHANGED.into());
            }
            fd_access(&self.export, libc::R_OK | libc::W_OK)?;
            self.path.as_path()
        } else {
            if original != Location::fd(parent)? {
                return Err(CHANGED.into());
            }
            fd_access(&self.export, libc::W_OK | libc::X_OK)?;
            if absent_now {
                absent(parent, &name)?;
            }
            self.path.parent().ok_or(INVALID)?
        };
        let fds = self.proc.fd_dir()?;
        let path = self
            .proc
            .link(&fds, &CString::new(self.export.as_raw_fd().to_string())?)?;
        if read_link(&path)? != expected_path.as_os_str().as_bytes() || original.inode == profile {
            return Err(CHANGED.into());
        }
        self.proc.verify_named_anchors()?;
        self.local_home.check()?;
        self.local_home.check_home(&home.0)?;
        self.root.check(self.user)
    }
}

pub(crate) struct ProfileWritableSelection {
    source: Arc<Source>,
    epoch: Arc<PickerEpoch>,
    recipient: String,
}

pub(crate) fn select_writable_profile_v2(
    label: &str,
    host: &HostWritableProfile<'_>,
    recipient: &DocumentRecipient,
    reserve: bool,
) -> Result<ProfileWritableSelection> {
    host.bind(recipient)?;
    let protected = host.witness.profile_location.inode;
    let (path, epoch) = bus::run(
        Duration::from_secs(300),
        picker_kind(
            label,
            None,
            protected,
            reserve,
            bus::Context::profile_v2_host(),
        ),
    )?;
    host.bind(recipient)?;
    let witness = host.witness.clone();
    let source = Arc::new(bus::run(
        PROBE,
        filesystem(move || Source::open(path, witness, reserve)),
    )?);
    host.bind(recipient)?;
    if epoch.uid != source.user.uid
        || epoch.ctx != bus::Context::profile_v2_host()
        || !source.root.same(&host.witness)
    {
        return Err(CHANGED.into());
    }
    Ok(ProfileWritableSelection {
        source,
        epoch,
        recipient: recipient.id().to_owned(),
    })
}

// Each returned row is unambiguous only in one authenticated epoch/inventory.
// A timed-out Add/Revoke may already have succeeded. Never infer an ID, retry
// a mutation, compensate an ambiguous response, or revoke a pre-existing ID.
pub(crate) fn add_writable_profile_v2(
    first: bool,
    host: &HostWritableProfile<'_>,
    recipient: &DocumentRecipient,
    selected: ProfileWritableSelection,
    current_policy: impl Fn() -> Result<()>,
    authorize: impl Fn() -> Result<File>,
) -> Result<(String, Option<String>)> {
    let app = recipient.id();
    host.bind(recipient)?;
    let source = &selected.source;
    if app != selected.recipient
        || selected.epoch.ctx != bus::Context::profile_v2_host()
        || !source.root.same(&host.witness)
    {
        return Err(INVALID.into());
    }
    let current = || -> Result<()> {
        host.bind(recipient)?;
        current_policy()?;
        host.bind(recipient)
    };
    let reserve = source.target.is_none();
    let name = safe_basename(&source.path)?.to_owned();
    let deadline = std::time::Instant::now() + PROBE;
    let budget = || -> Result<Duration> {
        deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or_else(|| WHO.into())
    };
    let validate = |pre| {
        current()?;
        let copy = Arc::clone(source);
        bus::run(budget()?, filesystem(move || copy.check(pre)))?;
        current()
    };
    // Keep local checks in the calling context: each bus::run owns a
    // temporary runtime; do not nest it inside another async executor.
    validate(true)?;
    let session = || Session::open(&selected.epoch);
    let mount_snapshot = || -> Result<File> {
        current()?;
        let pin = bus::run(budget()?, async {
            let s = session().await?;
            current()?;
            let advertised = s.mount().await?;
            current()?;
            let path = PathBuf::from(format!("/run/user/{}/doc", source.user.uid));
            if advertised.strip_suffix(&[0]) != Some(path.as_os_str().as_bytes()) {
                return Err(CHANGED.into());
            }
            let excluded = source.root.profile_location.inode;
            let pin = filesystem(move || mount_root(&path, excluded)).await?;
            s.full().await?;
            Ok(pin)
        })?;
        current()?;
        Ok(pin)
    };
    let original_mount = mount_snapshot()?;
    let unchanged_mount = || -> Result<()> {
        if Location::fd(&mount_snapshot()?)? != Location::fd(&original_mount)? {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    let snapshot = || -> Result<Inventory> {
        current()?;
        let out = bus::run(budget()?, async {
            let s = session().await?;
            s.full().await?;
            current()?;
            let listed = s.list(app).await?;
            current()?;
            let mut out = BTreeMap::new();
            for (id, path) in &listed {
                current()?;
                let entry = s.info(app, id, path).await?;
                current()?;
                out.insert(id.clone(), entry);
            }
            if s.list(app).await? != listed {
                return Err(CHANGED.into());
            }
            current()?;
            s.full().await?;
            Ok(out)
        })?;
        current()?;
        Ok(out)
    };
    let mut expected = snapshot()?;
    if first {
        for (id, entry) in expected.clone() {
            if snapshot()? != expected {
                return Err(WHO.into());
            }
            validate(true)?;
            unchanged_mount()?;
            bus::run(budget()?, async {
                let s = session().await?;
                current()?;
                {
                    let _guard = authorize()?;
                    selected.epoch.proof.recheck_held_metadata()?;
                    budget()?;
                    s.revoke_call(app, &id, &entry.rights).await?;
                }
                current()?;
                s.full().await
            })
            .map_err(|_| WHO)?;
            expected.remove(&id);
            if snapshot()? != expected {
                return Err(WHO.into());
            }
        }
    } else if !expected.values().all(rw) {
        return Err(WHO.into());
    }
    validate(true)?;
    if snapshot()? != expected {
        return Err(WHO.into());
    }
    unchanged_mount()?;
    let id = bus::run(budget()?, async {
        let s = session().await?;
        let rights = Selection::WritableFile.rights();
        let source_check = Arc::clone(source);
        filesystem(move || source_check.check(true)).await?;
        current()?;
        let id = {
            let _guard = authorize()?;
            selected.epoch.proof.recheck_held_metadata()?;
            budget()?;
            let reply = if reserve {
                let n = CString::new(name.as_bytes())?.into_bytes_with_nul();
                let args = (Fd::from(&source.export), n, 3u32, app, rights);
                tokio::time::timeout(
                    SHORT,
                    bus::call(
                        &s.conn,
                        &s.epoch.documents_owner,
                        DOC_PATH,
                        DOCUMENTS,
                        "AddNamedFull",
                        &args,
                    ),
                )
                .await??
            } else {
                let args = (vec![Fd::from(&source.export)], 3u32, app, rights);
                tokio::time::timeout(
                    SHORT,
                    bus::call(
                        &s.conn,
                        &s.epoch.documents_owner,
                        DOC_PATH,
                        DOCUMENTS,
                        "AddFull",
                        &args,
                    ),
                )
                .await??
            };
            let body = reply.body();
            if body.len() > 64 * 1024 {
                return Err(CHANGED.into());
            }
            body.validate()?;
            if reserve {
                let (id, _): (String, Results) = body.deserialize()?;
                id
            } else {
                let (ids, _): (Vec<String>, Results) = body.deserialize()?;
                let [id]: [String; 1] = ids.try_into().map_err(|_| invalid())?;
                id
            }
        };
        if !printable_id(&id) {
            return Err(CHANGED.into());
        }
        current()?;
        s.full().await?;
        Ok(id)
    })
    .map_err(|_| WHO)?;
    validate(false).map_err(|_| WHO)?;
    let after = snapshot().map_err(|_| WHO)?;
    let mut confirmed = expected;
    let record = Entry {
        host: source.path.as_os_str().as_bytes().to_vec(),
        rights: vec!["read".to_owned(), "write".to_owned()],
    };
    if let Some(prior) = confirmed.insert(id.clone(), record.clone())
        && prior != record
    {
        return Err(WHO.into());
    }
    if after != confirmed {
        return Err(WHO.into());
    }
    // Confirm the genuine mounted per-recipient view. Save As reserves a
    // basename, not a current leaf inode, so never require opening that name.
    bus::run(budget()?, async {
        let s = session().await?;
        let advertised = s.mount().await?;
        let uid = source.user.uid;
        if advertised.strip_suffix(&[0]) != Some(format!("/run/user/{uid}/doc").as_bytes()) {
            return Err(CHANGED.into());
        }
        let leased = source.root.profile_location.inode;
        let mount = PathBuf::from(format!("/run/user/{uid}/doc"));
        let app = app.to_owned();
        let view = filesystem(move || recipient_view_profile(&mount, &app, Some(leased))).await?;
        if Location::fd(&view)?.mount != Location::fd(&original_mount)?.mount {
            return Err(CHANGED.into());
        }
        s.full().await
    })
    .map_err(|_| WHO)?;
    validate(false).map_err(|_| WHO)?;
    unchanged_mount().map_err(|_| WHO)?;
    if snapshot().map_err(|_| WHO)? != confirmed {
        return Err(WHO.into());
    }
    Ok((id, reserve.then_some(name)))
}

// Secure descriptor handling for routes used even while an application launch
// holds the digest POSIX lease. Never let an error drop a newly opened FD
// until the held inode is known to differ from the lease, including bind aliases.
pub(super) fn checked_at(
    parent: &File,
    name: &CStr,
    kind: u32,
    flags: i32,
    cross: bool,
    inode: Option<Inode>,
) -> Result<File> {
    let before = Location::at(parent.as_raw_fd(), name, 0)?;
    if before.kind != kind || inode.is_some_and(|i| before.inode == i) {
        return Err(CHANGED.into());
    }
    let f = crate::protected_paths::lease_disjoint(down(parent, name, flags, cross)?, inode)?;
    if Location::fd(&f)? != before || Location::at(parent.as_raw_fd(), name, 0)? != before {
        return Err(CHANGED.into());
    }
    Ok(f)
}

fn worker_mounts(root: &File, leased: Option<Inode>) -> Result<Vec<u8>> {
    let proc = checked_at(
        root,
        c"proc",
        libc::S_IFDIR,
        PIN | libc::O_DIRECTORY,
        true,
        leased,
    )?;
    let proc_mount = require_proc(&proc, None, libc::S_IFDIR)?.mount;
    let link = checked_at(&proc, c"thread-self", libc::S_IFLNK, PIN, false, leased)?;
    let lid = require_proc(&link, Some(proc_mount), libc::S_IFLNK)?;
    let bytes = read_link(&link)?;
    let parts: Vec<_> = bytes.split(|&b| b == b'/').collect();
    let [pid, task, tid] = parts.as_slice() else {
        return Err(CHANGED.into());
    };
    let number = |s: &[u8]| {
        !s.is_empty() && s.len() <= 10 && s[0] != b'0' && s.iter().all(u8::is_ascii_digit)
    };
    if !number(pid) || *task != b"task" || !number(tid) {
        return Err(CHANGED.into());
    }
    let process = checked_at(
        &proc,
        &CString::new(*pid)?,
        libc::S_IFDIR,
        PIN | libc::O_DIRECTORY,
        false,
        leased,
    )?;
    require_proc(&process, Some(proc_mount), libc::S_IFDIR)?;
    let tasks = checked_at(
        &process,
        c"task",
        libc::S_IFDIR,
        PIN | libc::O_DIRECTORY,
        false,
        leased,
    )?;
    require_proc(&tasks, Some(proc_mount), libc::S_IFDIR)?;
    let worker = checked_at(
        &tasks,
        &CString::new(*tid)?,
        libc::S_IFDIR,
        PIN | libc::O_DIRECTORY,
        false,
        leased,
    )?;
    require_proc(&worker, Some(proc_mount), libc::S_IFDIR)?;
    let info = checked_at(
        &worker,
        c"mountinfo",
        libc::S_IFREG,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        false,
        leased,
    )?;
    require_proc(&info, Some(proc_mount), libc::S_IFREG)?;
    let mut data = Vec::new();
    info.take(MAX_MOUNTINFO + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_MOUNTINFO
        || !data.ends_with(b"\n")
        || read_link(&link)? != bytes
        || require_proc(&link, Some(proc_mount), libc::S_IFLNK)? != lid
        || Location::at(proc.as_raw_fd(), c"thread-self", 0)? != Location::fd(&link)?
    {
        return Err(CHANGED.into());
    }
    Ok(data)
}

// Native route pins stay alive through confirmation of the by-app/recipient
// chain. Identity-only comparison is insufficient: permissions and UID can
// change in place after the original check.
struct NativeMount {
    user: User,
    root: File,
    run: File,
    users: File,
    runtime: File,
    doc: File,
    names: CString,
    native: [DirStamp; 4],
    doc_mark: Location,
    path: PathBuf,
    protected: Option<Inode>,
}
fn require_portal_dir(file: &File, uid: u32, mount: u64) -> Result<Location> {
    let mark = Location::fd(file)?;
    let meta = file.metadata()?;
    if mark.kind != libc::S_IFDIR
        || mark.mount != mount
        || fs_kind(file)? != FUSE_MAGIC
        || !meta.is_dir()
        || meta.uid() != uid
        || meta.nlink() == 0
    {
        return Err(CHANGED.into());
    }
    Ok(mark)
}
impl NativeMount {
    fn open(path: &Path, leased: Option<Inode>) -> Result<Self> {
        let user = User::read()?;
        let expected = PathBuf::from(format!("/run/user/{}/doc", user.uid));
        if expected.as_os_str() != path.as_os_str() {
            return Err(CHANGED.into());
        }
        let rbefore = Location::path(Path::new("/"))?;
        if leased.is_some_and(|i| rbefore.inode == i) || rbefore.kind != libc::S_IFDIR {
            return Err(CHANGED.into());
        }
        let root =
            crate::protected_paths::lease_disjoint(directory(libc::AT_FDCWD, c"/")?, leased)?;
        if Location::fd(&root)? != rbefore {
            return Err(CHANGED.into());
        }
        let r = native_dir(&root, 0, None)?;
        let run = checked_at(
            &root,
            c"run",
            libc::S_IFDIR,
            PIN | libc::O_DIRECTORY,
            true,
            leased,
        )?;
        let ru = native_dir(&run, 0, None)?;
        let users = checked_at(
            &run,
            c"user",
            libc::S_IFDIR,
            PIN | libc::O_DIRECTORY,
            false,
            leased,
        )?;
        let us = native_dir(&users, 0, Some(ru.id.mount))?;
        let names = CString::new(user.uid.to_string())?;
        let runtime = checked_at(
            &users,
            &names,
            libc::S_IFDIR,
            PIN | libc::O_DIRECTORY,
            true,
            leased,
        )?;
        let rt = DirStamp::read_profile_route(&runtime)?.require(user.uid, true, None)?;
        let doc = checked_at(
            &runtime,
            c"doc",
            libc::S_IFDIR,
            PIN | libc::O_DIRECTORY,
            true,
            leased,
        )?;
        let loc = Location::fd(&doc)?;
        if loc.mount == rt.id.mount {
            return Err(CHANGED.into());
        }
        require_portal_dir(&doc, user.uid, loc.mount)?;
        let native = Self {
            user,
            root,
            run,
            users,
            runtime,
            doc,
            names,
            native: [r, ru, us, rt],
            doc_mark: loc,
            path: expected,
            protected: leased,
        };
        native.check()?;
        Ok(native)
    }
    fn check(&self) -> Result<()> {
        let loc = self.doc_mark;
        let info = worker_mounts(&self.root, self.protected)?;
        let mid = loc.mount.to_string();
        let dev = format!("{}:{}", libc::major(loc.inode.0), libc::minor(loc.inode.0));
        let mut matching = 0;
        for line in info.split(|&b| b == b'\n') {
            let f: Vec<_> = line.split(|&b| b == b' ').collect();
            if f.first() != Some(&mid.as_bytes()) {
                continue;
            }
            let sep = f.iter().position(|s| *s == b"-").ok_or(CHANGED)?;
            if sep < 6
                || f.len() <= sep + 3
                || f[2] != dev.as_bytes()
                || f[3] != b"/"
                || f[4] != self.path.as_os_str().as_bytes()
                || f[sep + 1] != b"fuse.portal"
                || f[sep + 2] != b"portal"
            {
                return Err(CHANGED.into());
            }
            matching += 1;
        }
        let [r, ru, us, rt] = self.native;
        if matching != 1
            || User::read()? != self.user
            || native_dir(&self.root, 0, None)? != r
            || native_dir(&self.run, 0, None)? != ru
            || native_dir(&self.users, 0, Some(ru.id.mount))? != us
            || DirStamp::read_profile_route(&self.runtime)?.require(self.user.uid, true, None)?
                != rt
            || Location::path(Path::new("/"))? != Location::fd(&self.root)?
            || DirStamp::at(&self.root, c"run")? != Some(ru)
            || DirStamp::at(&self.run, c"user")? != Some(us)
            || DirStamp::at(&self.users, &self.names)? != Some(rt)
            || Location::at(self.runtime.as_raw_fd(), c"doc", 0)? != loc
            || require_portal_dir(&self.doc, self.user.uid, loc.mount)? != loc
            || loc.mount == rt.id.mount
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

pub(in crate::documents::writable) fn mount_root(path: &Path, leased: Inode) -> Result<File> {
    mount_root_profile(path, Some(leased))
}
pub(in crate::documents::writable) fn mount_root_profile(
    path: &Path,
    leased: Option<Inode>,
) -> Result<File> {
    Ok(NativeMount::open(path, leased)?.doc)
}

pub(in crate::documents::writable) fn recipient_view(
    mount: &Path,
    app: &str,
    leased: Inode,
) -> Result<File> {
    recipient_view_profile(mount, app, Some(leased))
}
pub(in crate::documents::writable) fn recipient_view_profile(
    mount: &Path,
    app: &str,
    leased: Option<Inode>,
) -> Result<File> {
    if !DocumentScope::ALL
        .into_iter()
        .any(|scope| scope.valid_profile_v2_recipient(app))
    {
        return Err(INVALID.into());
    }
    let root = NativeMount::open(mount, leased)?;
    let by = checked_at(
        &root.doc,
        c"by-app",
        libc::S_IFDIR,
        PIN | libc::O_DIRECTORY,
        false,
        leased,
    )?;
    let uid = root.user.uid;
    let mount = root.doc_mark.mount;
    let by_mark = require_portal_dir(&by, uid, mount)?;
    let name = CString::new(app)?;
    let view = checked_at(
        &by,
        &name,
        libc::S_IFDIR,
        PIN | libc::O_DIRECTORY,
        false,
        leased,
    )?;
    let view_mark = require_portal_dir(&view, uid, mount)?;
    // Reaffirm the entire native route before returning either virtual
    // directory. No stale by-app inode or changed child can become a mount.
    root.check()?;
    if require_portal_dir(&by, uid, mount)? != by_mark
        || require_portal_dir(&view, uid, mount)? != view_mark
        || Location::at(root.doc.as_raw_fd(), c"by-app", 0)? != by_mark
        || Location::at(by.as_raw_fd(), &name, 0)? != view_mark
    {
        return Err(CHANGED.into());
    }
    Ok(view)
}

//! Per-user store. The registry is the only activation authority. Installed
//! bytes are verified before publication and kept separate from runtime profiles.
pub(crate) mod deploy;
mod durable;
pub(super) mod gc_plan;
pub(super) mod repair;
pub(super) mod rollback_review;
pub(crate) use durable::{DurableRevision, RevisionCheck, StoreIdentity};

use bundle_core::{Result, validate_id};
use bundle_format::Package;
use durable::{Authority, DirStamp, FileStamp, RegistryWitness, Stage};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};

// Bound local metadata, not packages: real applications can be very large.
const MAX_REGISTRY: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub digest: String,
    pub publisher: Option<String>,
}
impl Revision {
    pub fn from_package(p: &Package) -> Self {
        Self {
            digest: p.key(),
            publisher: p.publisher.as_ref().map(super::super::fingerprint),
        }
    }
    fn validate(&self) -> Result<()> {
        if !is_digest(&self.digest) || self.publisher.as_ref().is_some_and(|s| !is_digest(s)) {
            return Err("invalid revision in app registry".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub active: Revision,
    pub previous: Option<Revision>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    version: u32,
    #[serde(deserialize_with = "unique_apps")]
    apps: BTreeMap<String, Entry>,
}

fn unique_apps<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<BTreeMap<String, Entry>, D::Error> {
    struct Visitor;
    impl<'de> de::Visitor<'de> for Visitor {
        type Value = BTreeMap<String, Entry>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("registry app object with unique IDs")
        }
        fn visit_map<A: de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut apps = BTreeMap::new();
            while let Some((id, entry)) = map.next_entry()? {
                if apps.insert(id, entry).is_some() {
                    return Err(de::Error::custom("duplicate application ID in registry"));
                }
            }
            Ok(apps)
        }
    }
    input.deserialize_map(Visitor)
}

pub fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_private(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    // SAFETY: geteuid() takes no arguments.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "expected a private user-owned directory: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}
pub(super) use bundle_runtime::managed_data_home as data_home;

fn plain_read(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_PATH)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular file",
        ));
    }
    File::open(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

fn registry_bytes(root: &Path) -> Result<Option<Vec<u8>>> {
    let mut f = match plain_read(&root.join("registry.json")) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = vec![];
    (&mut f).take(MAX_REGISTRY + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REGISTRY {
        return Err("registry too large".into());
    }
    Ok(Some(bytes))
}

fn parse_registry(bytes: Option<&[u8]>) -> Result<Registry> {
    let Some(bytes) = bytes else {
        return Ok(Registry {
            version: 1,
            apps: BTreeMap::new(),
        });
    };
    let registry: Registry = serde_json::from_slice(bytes)?;
    if registry.version != 1 {
        return Err("unsupported app registry version".into());
    }
    for (id, entry) in &registry.apps {
        validate_id(id)?;
        entry.active.validate()?;
        if let Some(previous) = &entry.previous {
            previous.validate()?;
            if previous.publisher != entry.active.publisher
                || previous.digest == entry.active.digest
            {
                return Err("inconsistent registration history".into());
            }
        }
    }
    Ok(registry)
}

fn read_registry(root: &Path) -> Result<Registry> {
    parse_registry(registry_bytes(root)?.as_deref())
}

pub fn audit() -> Result<Value> {
    let root = data_home()?.join("bundle-store");
    match check_private(&root) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(json!({"schema": 1, "apps": []}));
        }
        Err(e) => return Err(e.into()),
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&root)?;
    directory.lock_shared()?;
    let registry = read_registry(&root)?;
    let objects = root.join("objects");
    let condition = match check_private(&objects) {
        Ok(()) => "ok",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
        Err(_) => "unreadable",
    };
    let apps: Vec<_> = registry
        .apps
        .iter()
        .map(|(id, e)| {
            json!({"id": id, "active": audit_revision(id, &e.active, &objects, condition),
            "previous": e.previous.as_ref().map(|r| audit_revision(id, r, &objects, condition))})
        })
        .collect();
    Ok(json!({"schema": 1, "apps": apps}))
}

fn audit_revision(id: &str, revision: &Revision, root: &Path, tree: &'static str) -> Value {
    let (integrity, trust) = if tree == "ok" {
        match plain_read(&root.join(&revision.digest)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => ("missing", "not_checked"),
            Err(e)
                if e.kind() == io::ErrorKind::InvalidData
                    || e.raw_os_error() == Some(libc::ELOOP) =>
            {
                ("invalid", "not_checked")
            }
            Err(_) => ("unreadable", "not_checked"),
            Ok(mut f) => match bundle_runtime::verify(&mut f) {
                Ok(p) if p.manifest.id == id && Revision::from_package(&p) == *revision => (
                    "ok",
                    bundle_runtime::publisher_status(&p).unwrap_or("unavailable"),
                ),
                Ok(_) => ("invalid", "not_checked"),
                // A failed verifier can also mean a missing host dependency.
                // Do not assert damage nor trust without sufficient evidence.
                Err(_) => ("verification_failed", "not_checked"),
            },
        }
    } else {
        (tree, "not_checked")
    };
    json!({"digest":revision.digest,"integrity":integrity,"trust":trust})
}

struct Mutation {
    authority: Authority,
    registry: RegistryWitness,
}

/// Staged registry transaction. Exact root OFD, old registry stamp, relevant
/// verified object FDs and any new serialized bytes remain private here.
pub(crate) struct PreparedActivation {
    directory: Arc<File>,
    old: Option<FileStamp>,
    next: Registry,
    staged: Option<(Stage, FileStamp, Vec<u8>)>,
    revisions: Vec<DurableRevision>,
}

pub struct Store {
    configured: PathBuf,
    root: PathBuf,
    objects: PathBuf,
    directory: Arc<File>, // owns the original flock until the Store is dropped
    registry: Registry,
    mutation: Option<Mutation>,
    // Never continue to mutation/GC once publication has been attempted but
    // the exact visible/durable state could not be confirmed.
    poisoned: Cell<bool>,
}
impl Store {
    pub fn open() -> Result<Self> {
        Self::open_expected(None)
    }

    /// Reopen the exact existing root from the plan's read phase. A
    /// disappeared/replaced previously observed root must not be recreated.
    pub(crate) fn open_expected(expected: Option<&StoreIdentity>) -> Result<Self> {
        Self::open_mutation(expected, expected.is_none())
    }

    /// Existing-app actions never provision missing object storage.
    pub(super) fn open_existing() -> Result<Self> {
        Self::open_mutation(None, false)
    }

    fn open_mutation(expected: Option<&StoreIdentity>, allow_provision: bool) -> Result<Self> {
        let configured = data_home()?;
        let (root, directory, authority) =
            Authority::acquire(configured.clone(), expected, allow_provision).map_err(|e| {
                format!("store directory authority unavailable before activation: {e}")
            })?;
        let (registry, witness) = RegistryWitness::capture(&directory)?;
        authority.check_full(&directory)?;
        Ok(Self {
            objects: root.join("objects"),
            configured,
            root,
            directory,
            registry,
            mutation: Some(Mutation {
                authority,
                registry: witness,
            }),
            poisoned: Cell::new(false),
        })
    }

    /// Read a coherent registry under a shared lock without creating or
    /// syncing anything. Canonicalize only the existing configured parent;
    /// a store-root symlink is still not an admissible private directory.
    pub fn with_read<T>(read: impl FnOnce(Option<&Self>) -> Result<T>) -> Result<T> {
        let configured = data_home()?;
        let path = configured.join("bundle-store");
        match check_private(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return read(None),
            Err(e) => return Err(e.into()),
        }
        let canonical = configured.canonicalize()?;
        let root = canonical.join("bundle-store");
        let before = DirStamp::from_metadata(&path.symlink_metadata()?)?;
        check_private(&root)?;
        let directory = Arc::new(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(&root)?,
        );
        directory.lock_shared()?;
        let check = || -> Result<()> {
            check_private(&path)?;
            if DirStamp::read(&directory)? != before
                || DirStamp::from_metadata(&path.symlink_metadata()?)? != before
                || DirStamp::from_metadata(&root.symlink_metadata()?)? != before
                || configured.canonicalize()?.as_os_str() != canonical.as_os_str()
            {
                return Err("store directory changed during read".into());
            }
            Ok(())
        };
        check()?;
        // Use the original locked directory rather than a later named path.
        let registry = read_registry(Path::new(&format!(
            "/proc/self/fd/{}",
            directory.as_raw_fd()
        )))?;
        check()?;
        let store = Self {
            objects: root.join("objects"),
            configured,
            root,
            directory,
            registry,
            mutation: None,
            poisoned: Cell::new(false),
        };
        read(Some(&store))
    }

    pub(crate) fn identity(&self) -> Result<StoreIdentity> {
        let actual = self.configured.join("bundle-store");
        let mark = DirStamp::read(&self.directory)?;
        if DirStamp::from_metadata(&actual.symlink_metadata()?)? != mark
            || DirStamp::from_metadata(&self.root.symlink_metadata()?)? != mark
            || self
                .configured
                .canonicalize()?
                .join("bundle-store")
                .as_os_str()
                != self.root.as_os_str()
        {
            return Err("store directory changed during observation".into());
        }
        StoreIdentity::capture(&self.configured, &self.root, &self.directory)
    }

    fn mutation(&self) -> Result<&Mutation> {
        if self.poisoned.get() {
            return Err("store publication not confirmed; reopen and inspect the registry before another operation".into());
        }
        self.mutation
            .as_ref()
            .ok_or_else(|| "expected exclusive store mutation authority".into())
    }

    pub fn open_revision(&self, revision: &Revision) -> io::Result<File> {
        if self.poisoned.get() || !is_digest(&revision.digest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or unavailable revision authority",
            ));
        }
        if let Some(mutation) = &self.mutation {
            mutation
                .authority
                .check_full(&self.directory)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let name = CString::new(revision.digest.as_bytes())?;
            return durable::regular_at(&mutation.authority.objects, &name).map(|(file, _)| file);
        }
        check_private(&self.objects)?;
        plain_read(&self.path(revision))
    }

    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.registry.apps
    }
    pub fn get(&self, id: &str) -> Result<&Entry> {
        if self.poisoned.get() {
            return Err("store publication not confirmed; reopen and inspect the registry".into());
        }
        validate_id(id)?;
        self.registry
            .apps
            .get(id)
            .ok_or_else(|| format!("application is not installed: {id}").into())
    }
    pub fn path(&self, r: &Revision) -> PathBuf {
        self.objects.join(&r.digest)
    }

    pub fn verify_revision(&self, id: &str, r: &Revision) -> Result<(File, Package)> {
        let mut f = self.open_revision(r)?;
        let mark = self
            .mutation
            .as_ref()
            .map(|_| FileStamp::read(&f))
            .transpose()?;
        let p = bundle_runtime::verify(&mut f)?;
        if p.manifest.id != id || Revision::from_package(&p) != *r {
            return Err("installed object does not match app registry".into());
        }
        if let Some(mark) = mark {
            let mutation = self.mutation()?;
            mark.check(
                &mutation.authority.objects,
                &CString::new(r.digest.as_bytes())?,
                &f,
            )?;
            mutation.authority.check_full(&self.directory)?;
        }
        f.rewind()?;
        Ok((f, p))
    }

    pub fn load(&self, id: &str, r: &Revision) -> Result<(File, Package)> {
        let (f, p) = self.verify_revision(id, r)?;
        bundle_runtime::require_trust(&p)?;
        Ok((f, p))
    }

    /// Verified reuse never rewrites/chmods an existing object. Sync the
    /// actual verified FD and retain its exact named stamp through commit.
    pub(crate) fn durable_revision(&self, id: &str, r: &Revision) -> Result<DurableRevision> {
        r.validate()?;
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        let name = CString::new(r.digest.as_bytes())?;
        let (file, mark) = durable::regular_at(&mutation.authority.objects, &name)?;
        self.durable_revision_opened(id, r, file, mark)
    }

    // Repair passes a strictly classified original object FD, never reopening
    // the target between inspection, verification, sync, and cutover.
    fn durable_revision_opened(
        &self,
        id: &str,
        r: &Revision,
        mut file: File,
        mark: FileStamp,
    ) -> Result<DurableRevision> {
        let mutation = self.mutation()?;
        let name = CString::new(r.digest.as_bytes())?;
        mark.check(&mutation.authority.objects, &name, &file)?;
        let package = bundle_runtime::verify(&mut file)?;
        if package.manifest.id != id || Revision::from_package(&package) != *r {
            return Err("installed object does not match app registry".into());
        }
        mark.check(&mutation.authority.objects, &name, &file)?;
        bundle_runtime::require_trust(&package)?;
        let witness = DurableRevision {
            revision: r.clone(),
            package,
            file,
            mark,
        };
        (|| -> Result<()> {
            witness.sync(&mutation.authority.objects)?;
            mutation.authority.objects.sync_all()?;
            witness.check(&mutation.authority.objects)?;
            mutation.authority.check_full(&self.directory)
        })()
        .map_err(|e| format!("object durability not confirmed before activation: {e}"))?;
        Ok(witness)
    }

    pub(crate) fn prepare_revision_check(
        &self,
        revision: &Revision,
        file: &File,
    ) -> Result<RevisionCheck> {
        revision.validate()?;
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        let witness =
            RevisionCheck::prepare(Arc::clone(&mutation.authority.objects), revision, file)?;
        mutation.authority.check_full(&self.directory)?;
        Ok(witness)
    }

    // The source may disappear as soon as we return. Never register its path.
    fn stage(&self, path: &Path) -> Result<(Stage, Package, FileStamp)> {
        let mut source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        self.stage_open(&mut source)
    }
    fn stage_open(&self, source: &mut File) -> Result<(Stage, Package, FileStamp)> {
        self.stage_open_checked(source, None)
    }

    fn stage_open_checked(
        &self,
        source: &mut File,
        expected: Option<FileStamp>,
    ) -> Result<(Stage, Package, FileStamp)> {
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        source.rewind()?;
        let meta = source.metadata()?;
        if !meta.is_file() {
            return Err("expected regular package file".into());
        }
        let source_len = if let Some(expected) = expected {
            if FileStamp::read(source)? != expected || meta.len() != expected.len() {
                return Err("repair source changed before staging".into());
            }
            expected.len()
        } else {
            meta.len()
        };
        // Recognized tree-v1 geometry is bounded on the same held FD and
        // original length before staging. The full staged verification and
        // existing repair/trust/registry witnesses remain authoritative.
        let tree_layout = bundle_format::preflight_tree_copy(source, &meta)?;
        let mut out = Stage::create(Arc::clone(&mutation.authority.objects), ".incoming-")?;
        if let Some(layout) = &tree_layout {
            if layout.observed_len() != source_len {
                return Err("tree-v1 source length changed before staging".into());
            }
            layout.copy_bounded(source, out.file_mut())?;
        } else if io::copy(
            &mut (&mut *source).take(source_len.saturating_add(1)),
            out.file_mut(),
        )? != source_len
        {
            return Err("package length changed during copy".into());
        }
        if let Some(expected) = expected
            && FileStamp::read(source)? != expected
        {
            return Err("repair source changed during staging".into());
        }
        let mark = out.mark()?;
        let package = bundle_runtime::verify(out.file_mut())?;
        if let Some(layout) = tree_layout {
            layout.check_verified(&package)?;
        }
        out.check(mark)?;
        bundle_runtime::require_trust(&package)?;
        mutation.authority.check_full(&self.directory)?;
        out.check(mark)?;
        Ok((out, package, mark))
    }

    fn publish(
        &self,
        id: &str,
        r: &Revision,
        mut temp: Stage,
        package: Package,
        verified: FileStamp,
    ) -> Result<DurableRevision> {
        r.validate()?;
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        if package.manifest.id != id || Revision::from_package(&package) != *r {
            return Err("staged package identity changed".into());
        }
        let dest = CString::new(r.digest.as_bytes())?;
        if FileStamp::named(&mutation.authority.objects, &dest)?.is_some() {
            return self.durable_revision(id, r);
        }
        temp.check(verified)?;
        temp.file()
            .set_permissions(fs::Permissions::from_mode(0o400))?;
        let before = temp.sync().map_err(|e| {
            format!("staged object durability not confirmed before publication: {e}")
        })?;
        if !verified.same_after_chmod(before, 0o400) {
            return Err("staged object changed after package verification".into());
        }
        mutation.authority.check_full(&self.directory)?;
        // Single atomic, no-replace object publication. Never fall back to
        // overwrite or retry a name after an uncertain publication attempt.
        let mark = match temp.rename(&dest, before, false) {
            Ok(mark) => mark,
            Err(e) if temp.attempted => {
                self.poisoned.set(true);
                return Err(format!("object publication attempted, durability not confirmed; inspect store before retrying: {e}").into());
            }
            Err(e) => return Err(e),
        };
        let file = temp.into_file().map_err(|e| {
            self.poisoned.set(true);
            format!("object published, durability not confirmed: {e}")
        })?;
        let witness = DurableRevision {
            revision: r.clone(),
            package,
            file,
            mark,
        };
        let confirmed = (|| -> Result<()> {
            witness.sync(&mutation.authority.objects)?;
            mutation.authority.objects.sync_all()?;
            witness.check(&mutation.authority.objects)?;
            mutation.authority.check_full(&self.directory)
        })();
        confirmed.map_err(|e| {
            self.poisoned.set(true);
            format!(
                "object published, durability not confirmed; no registry reference was added: {e}"
            )
        })?;
        Ok(witness)
    }

    /// Prepare a single atomic registry activation, or a no-rewrite
    /// durability barrier for a previously applied exact plan.
    pub(crate) fn prepare_activation(
        &self,
        changes: Vec<(String, Entry)>,
        revisions: Vec<DurableRevision>,
    ) -> Result<PreparedActivation> {
        let mut next = self.registry.clone();
        let mut seen = BTreeSet::new();
        for (id, entry) in changes {
            if !seen.insert(id.clone()) {
                return Err("duplicate activation target".into());
            }
            if !revisions
                .iter()
                .any(|w| w.package.manifest.id == id && w.revision == entry.active)
            {
                return Err("missing verified durable active object for activation".into());
            }
            next.apps.insert(id, entry);
        }
        self.prepare_registry(next, revisions)
    }

    fn prepare_registry(
        &self,
        next: Registry,
        revisions: Vec<DurableRevision>,
    ) -> Result<PreparedActivation> {
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        // Each supplied witness is an exact, already verified and synced
        // actual file. Do not inspect unrelated stored objects.
        for witness in &revisions {
            witness.check(&mutation.authority.objects)?;
        }
        mutation.registry.sync(&self.directory).map_err(|e| {
            format!("existing registry durability not confirmed before activation: {e}")
        })?;
        let staged = if next == self.registry {
            None
        } else {
            let mut bytes = serde_json::to_vec_pretty(&next)?;
            if bytes.len() as u64 >= MAX_REGISTRY {
                return Err("registry too large".into());
            }
            bytes.push(b'\n');
            if parse_registry(Some(&bytes))? != next {
                return Err("staged registry schema changed".into());
            }
            let mut stage = Stage::create(Arc::clone(&self.directory), ".registry-")?;
            stage.file_mut().write_all(&bytes)?;
            let mark = stage.sync().map_err(|e| {
                format!("registry stage durability not confirmed before publication: {e}")
            })?;
            stage.check_bytes(mark, &bytes)?;
            Some((stage, mark, bytes))
        };
        // Bottom-up even for an interrupted previously existing tree, not
        // just newly created leaves. No publisher custody during any sync.
        mutation.authority.barrier(&self.directory).map_err(|e| {
            format!("store durability barrier failed before registry publication: {e}")
        })?;
        mutation.registry.full(&self.directory)?;
        if let Some((stage, mark, bytes)) = &staged {
            stage.check_bytes(*mark, bytes)?;
        }
        for witness in &revisions {
            witness.check(&mutation.authority.objects)?;
        }
        Ok(PreparedActivation {
            directory: Arc::clone(&self.directory),
            old: mutation.registry.mark(),
            next,
            staged,
            revisions,
        })
    }

    fn validate_prepared_held(&self, prepared: &PreparedActivation) -> Result<()> {
        let mutation = self.mutation()?;
        if !Arc::ptr_eq(&self.directory, &prepared.directory)
            || mutation.registry.mark() != prepared.old
        {
            return Err("store or registry authority changed before activation".into());
        }
        mutation.authority.check_held(&self.directory)?;
        mutation.registry.check(&self.directory)?;
        if let Some((stage, mark, _)) = &prepared.staged {
            stage.check(*mark)?;
        }
        for witness in &prepared.revisions {
            witness.check(&mutation.authority.objects)?;
        }
        Ok(())
    }

    /// Ops preserves the existing Store -> shared publishers lock ordering.
    /// The caller's callback is only its existing short metadata/trust check.
    pub(crate) fn commit_activation(
        &mut self,
        prepared: PreparedActivation,
        check_trust: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.commit_inner(prepared, true, check_trust)
    }

    fn commit_inner(
        &mut self,
        mut prepared: PreparedActivation,
        lock_publishers: bool,
        check_trust: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // Re-observe the complete old and staged registry bytes before
        // entering the short guard. Inside there are only held/named stamps.
        self.validate_prepared_held(&prepared)?;
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        mutation.registry.full(&self.directory)?;
        if let Some((stage, mark, bytes)) = &prepared.staged {
            stage.check_bytes(*mark, bytes)?;
        }
        let cutover = || -> Result<Option<FileStamp>> {
            self.validate_prepared_held(&prepared)?;
            for witness in &prepared.revisions {
                bundle_runtime::require_trust(witness.package())?;
            }
            check_trust()?;
            self.validate_prepared_held(&prepared)?;
            if let Some((stage, mark, _)) = &mut prepared.staged {
                // First create must not overwrite even an unexpected empty
                // leaf. Replacement of an already reviewed registry is one
                // atomic rename with the exact previous stamp checked above.
                let published = stage.rename(c"registry.json", *mark, prepared.old.is_some())?;
                self.mutation()?.authority.check_held(&self.directory)?;
                Ok(Some(published))
            } else {
                Ok(None)
            }
        };
        let result = if lock_publishers {
            bundle_runtime::with_existing_publisher_lock(cutover)
        } else {
            // Direct app commands keep existing trust semantics. No publisher
            // directory creation just to activate an unsigned package.
            cutover()
        };
        let published = match result {
            Ok(mark) => mark,
            Err(e) => {
                if let Some((stage, _, _)) = &prepared.staged
                    && stage.attempted
                {
                    self.poisoned.set(true);
                    return Err((if stage.renamed {
                        format!("registry renamed, durability not confirmed: {e}")
                    } else {
                        format!("registry publication attempted, activation/durability not confirmed: {e}")
                    }).into());
                }
                return Err(e);
            }
        };

        if let Some(mark) = published {
            // Publisher lock is already released. Only after an exact
            // visible new name and exact bytes are observed does the
            // in-memory registry follow that visible state.
            let confirm = (|| -> Result<RegistryWitness> {
                let (stage, _, bytes) =
                    prepared.staged.take().ok_or("missing published registry")?;
                self.mutation()?.authority.check_full(&self.directory)?;
                RegistryWitness::published(&self.directory, stage.into_file()?, mark, bytes)
            })();
            let witness = match confirm {
                Ok(witness) => witness,
                Err(e) => {
                    self.poisoned.set(true);
                    return Err(format!("registry renamed, durability not confirmed: {e}").into());
                }
            };
            self.registry = prepared.next;
            self.mutation
                .as_mut()
                .ok_or("missing mutation authority")?
                .registry = witness;
            let confirmed = (|| -> Result<()> {
                let mutation = self.mutation()?;
                mutation.registry.sync(&self.directory)?;
                mutation.authority.barrier(&self.directory)?;
                mutation.registry.full(&self.directory)?;
                for revision in &prepared.revisions {
                    revision.check(&mutation.authority.objects)?;
                }
                mutation.authority.check_full(&self.directory)
            })();
            if let Err(e) = confirmed {
                self.poisoned.set(true);
                return Err(format!("registry renamed, durability not confirmed: {e}").into());
            }
        } else {
            // Successful no-op acknowledges the exact previously durable
            // current registry and relevant objects, never rewrites them.
            let mutation = self.mutation()?;
            mutation.registry.full(&self.directory)?;
            for revision in &prepared.revisions {
                revision.check(&mutation.authority.objects)?;
            }
            mutation.authority.check_full(&self.directory)?;
        }
        Ok(())
    }

    // Do not extend this gate to generic Store::load, durable_revision,
    // repair or historical/data/withdrawal operations. The verified active
    // target alone must be executable under the tree policy. Its exact
    // retained package and named stamp are checked again by commit_inner;
    // for tree targets use the shared publisher lock for that cutover.
    fn activation_target(witness: &DurableRevision) -> Result<bool> {
        bundle_runtime::require_tree_execution(witness.package())?;
        Ok(witness.package().filesystem == bundle_fs::tree::NAME)
    }

    pub fn install(
        &mut self,
        path: &Path,
        target: Option<&str>,
        allow_unsigned: bool,
        from: Option<&str>,
    ) -> Result<String> {
        let mut outgoing = None;
        if let Some(id) = target {
            let existing = self.get(id)?;
            if from.is_some_and(|h| h != existing.active.digest) {
                return Err("active version changed; nothing updated".into());
            }
            outgoing = Some(self.durable_revision(id, &existing.active)?);
        }
        let (tmp, p, verified) = self.stage(path)?;
        // --allow-unsigned applies only to the legacy update contract.
        // Signing changes the Bundle digest; an unsigned tree intermediate
        // is never an active revision.
        bundle_runtime::require_tree_execution(&p)?;
        let id = p.manifest.id.clone();
        if target.is_some_and(|expected| expected != id) {
            return Err("update has a different application ID".into());
        }
        let next = Revision::from_package(&p);
        let previous = self.registry.apps.get(&id).cloned();
        if let Some(old) = &previous {
            if old.active == next {
                let witness = match outgoing {
                    Some(witness) => witness,
                    None => self.durable_revision(&id, &next)?,
                };
                let tree_target = Self::activation_target(&witness)?;
                let prepared = self.prepare_activation(Vec::new(), vec![witness])?;
                self.commit_inner(prepared, tree_target, || Ok(()))?;
                return Ok(id);
            }
            if target.is_none() {
                return Err("app already installed; use app update".into());
            }
            if old.active.publisher != next.publisher {
                return Err("cannot change publisher of installed app".into());
            }
            if next.publisher.is_none() && !allow_unsigned {
                return Err("unsigned update has no authenticated publisher; inspect it and explicitly pass --allow-unsigned".into());
            }
        }
        let target = self.publish(&id, &next, tmp, p, verified)?;
        let tree_target = Self::activation_target(&target)?;
        let revisions = std::iter::once(target).chain(outgoing).collect();
        let prepared = self.prepare_activation(
            vec![(
                id.clone(),
                Entry {
                    active: next,
                    previous: previous.map(|e| e.active),
                },
            )],
            revisions,
        )?;
        self.commit_inner(prepared, tree_target, || Ok(()))?;
        Ok(id)
    }

    pub fn rollback(&mut self, id: &str) -> Result<()> {
        let entry = self.get(id)?.clone();
        let prev = entry.previous.ok_or("no previous version")?;
        // The rescue target must be verified and durable. Do not require the
        // possibly broken outgoing package to become readable/syncable.
        let target = self.durable_revision(id, &prev)?;
        let tree_target = Self::activation_target(&target)?;
        let prepared = self.prepare_activation(
            vec![(
                id.to_owned(),
                Entry {
                    active: prev,
                    previous: Some(entry.active),
                },
            )],
            vec![target],
        )?;
        self.commit_inner(prepared, tree_target, || Ok(()))
    }

    /// Conditional rollback binds an ordered pair in the existing locked
    /// registry. Replaying the same pair confirms rather than toggles it.
    /// Like plain rollback, only the rescue target needs to be healthy.
    pub(super) fn rollback_conditional(
        &mut self,
        id: &str,
        from: &str,
        to: &str,
    ) -> Result<(bool, Entry)> {
        validate_id(id)?;
        if !is_digest(from) || !is_digest(to) || from == to {
            return Err("conditional rollback requires distinct Bundle digests".into());
        }
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        mutation.registry.full(&self.directory)?;
        let stale = "stale conditional rollback pair; inspect 'bundle app info ID --json'";
        let entry = self.registry.apps.get(id).ok_or(stale)?.clone();
        let previous = entry.previous.as_ref().ok_or(stale)?;
        let (changed, target, changes) = if entry.active.digest == from && previous.digest == to {
            let target = previous.clone();
            let next = Entry {
                active: target.clone(),
                previous: Some(entry.active),
            };
            (true, target, vec![(id.to_owned(), next)])
        } else if entry.active.digest == to && previous.digest == from {
            (false, entry.active, Vec::new())
        } else {
            // Reject stale state before verifying/syncing any object or
            // preparing a registry write. No fallback to plain rollback.
            return Err(stale.into());
        };
        // Do not load the outgoing/from object, even on a replay: rescue
        // rollback must work when that copy is missing or corrupt. The exact
        // original verified to object and registry are retained by commit.
        let witness = self.durable_revision(id, &target)?;
        let tree_target = Self::activation_target(&witness)?;
        let signed = witness.package().publisher.is_some();
        let prepared = self.prepare_activation(changes, vec![witness])?;
        // Signed conditional rollback uses the existing shared publisher lock
        // under the exclusive Store. Unsigned replay/swap keeps direct trust
        // semantics without provisioning trust state.
        self.commit_inner(prepared, signed || tree_target, || Ok(()))?;
        Ok((changed, self.get(id)?.clone()))
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        self.get(id)?;
        let mut next = self.registry.clone();
        next.apps.remove(id);
        let prepared = self.prepare_registry(next, Vec::new())?;
        self.commit_inner(prepared, false, || Ok(()))
    }

    pub fn gc(&self) -> Result<usize> {
        let mutation = self.mutation()?;
        mutation.authority.check_full(&self.directory)?;
        mutation.registry.full(&self.directory)?;
        // Never inspect/remove runtime profiles or manually named user files.
        let reachable: BTreeSet<&str> = self
            .entries()
            .values()
            .flat_map(|e| std::iter::once(&e.active).chain(&e.previous))
            .map(|r| r.digest.as_str())
            .collect();
        let objects_anchor = format!("/proc/self/fd/{}", mutation.authority.objects.as_raw_fd());
        let root_anchor = format!("/proc/self/fd/{}", self.directory.as_raw_fd());
        let mut durable_registry = false;
        let mut before_unlink = |parent: &File, name: &std::ffi::OsStr| -> Result<()> {
            use std::os::unix::ffi::OsStrExt;
            let name = CString::new(name.as_bytes())?;
            let mark = FileStamp::named(parent, &name)?.ok_or("GC candidate disappeared")?;
            // The visible registry can be the result of an earlier process's
            // unconfirmed rename. Confirm it before removing anything that
            // the old, not-yet-durable registry might still reference.
            if !durable_registry {
                mutation.registry.sync(&self.directory).map_err(|e| {
                    format!("registry durability not confirmed before GC; no files removed: {e}")
                })?;
                mutation.authority.barrier(&self.directory).map_err(|e| {
                    format!("store durability not confirmed before GC; no files removed: {e}")
                })?;
                mutation.registry.full(&self.directory)?;
                durable_registry = true;
            }
            mutation.authority.check_full(&self.directory)?;
            mutation.registry.check(&self.directory)?;
            if FileStamp::named(parent, &name)? != Some(mark) {
                return Err("GC candidate changed before removal".into());
            }
            Ok(())
        };
        let mut removed = 0;
        for entry in fs::read_dir(objects_anchor)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && ((is_digest(s) && !reachable.contains(s)) || s.starts_with(".incoming-"))
                && entry.file_type()?.is_file()
            {
                before_unlink(&mutation.authority.objects, &name)?;
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        if removed > 0 {
            mutation.authority.objects.sync_all()?;
        }
        // Atomic registry writes can leave only a staging file after interruption.
        let mut cleaned = false;
        for e in fs::read_dir(root_anchor)? {
            let e = e?;
            if e.file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(".registry-"))
                && e.file_type()?.is_file()
            {
                before_unlink(&self.directory, &e.file_name())?;
                fs::remove_file(e.path())?;
                cleaned = true;
            }
        }
        if cleaned {
            self.directory.sync_all()?;
        }
        mutation.registry.full(&self.directory)?;
        mutation.authority.check_full(&self.directory)?;
        Ok(removed)
    }
}

#[cfg(test)]
mod registry_decode_tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_duplicate_registry_fields_and_apps() {
        let revision = |digest: char| {
            format!(
                r#"{{"active":{{"digest":"{}","publisher":null}},"previous":null}}"#,
                digest.to_string().repeat(64)
            )
        };
        let a = revision('a');
        let b = revision('b');
        let good =
            format!(r#"{{"version":1,"apps":{{"org.example.Alpha":{a},"org.example.Beta":{b}}}}}"#);
        assert_eq!(parse_registry(Some(good.as_bytes())).unwrap().apps.len(), 2);
        let duplicate_app = format!(
            r#"{{"version":1,"apps":{{"org.example.Alpha":{a},"org.example.Alpha":{b}}}}}"#
        );
        let error = parse_registry(Some(duplicate_app.as_bytes())).unwrap_err();
        assert!(error.to_string().contains("duplicate application ID"));
        for duplicate in [
            br#"{"version":1,"apps":{},"apps":{}}"#.as_slice(),
            br#"{"version":1,"version":1,"apps":{}}"#.as_slice(),
        ] {
            let error = parse_registry(Some(duplicate)).unwrap_err();
            assert!(error.to_string().contains("duplicate field"));
        }
    }
}

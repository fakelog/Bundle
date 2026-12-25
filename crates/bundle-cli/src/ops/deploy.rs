//! Offline local deployment. No script execution, network, key import, or
//! grant/profile changes. A plan is a local snapshot, not remote authorization.
use super::{kit::FileStamp, policy::Policy};
use crate::app::store::{Entry, Revision, RevisionCheck, Store, is_digest};
use bundle_core::{Result, validate_id};
use bundle_format::Package;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

pub(super) const SCHEMA: u32 = 1;
pub(super) const MAX_APPS: usize = 128;
pub(super) const MAX_KIT: u64 = 256 << 10;
const MAX_PLAN: u64 = 1024 << 10;
const USAGE: &str = "bundle ops deploy plan KIT --policy POLICY --json\n\
bundle ops deploy adopt KIT --policy POLICY --plan PLAN --expected-plan-sha256 SHA\n\
bundle ops deploy apply KIT --policy POLICY --plan PLAN [--expected-plan-sha256 SHA]\n\
bundle ops deploy rollback KIT --policy POLICY --plan PLAN [--expected-plan-sha256 SHA]";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Kit {
    pub schema: u32,
    pub apps: Vec<KitApp>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KitApp {
    pub id: String,
    pub digest: String,
    pub publisher: String,
}
impl KitApp {
    fn revision(&self) -> Revision {
        Revision {
            digest: self.digest.clone(),
            publisher: Some(self.publisher.clone()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Action {
    Install,
    Update,
    Noop,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RollbackReadiness {
    NotApplicable,
    Eligible,
    PolicyDenied,
}
impl RollbackReadiness {
    fn evaluate(policy: &Policy, previous: &Package) -> Self {
        if policy.check(previous).is_empty() {
            Self::Eligible
        } else {
            Self::PolicyDenied
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlanAction {
    pub(super) id: String,
    pub(super) action: Action,
    pub(super) rollback: RollbackReadiness,
    before: Option<Entry>,
    after: Entry,
    package_bytes: u64,
}
impl PlanAction {
    pub(super) fn matches_target(&self, package: &Package) -> bool {
        package.manifest.id == self.id && Revision::from_package(package) == self.after.active
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    schema: u32,
    kit_sha256: String,
    policy_sha256: String,
    pub(super) actions: Vec<PlanAction>,
    staging_bytes_upper_bound: Option<u64>,
}

pub(super) struct Candidate {
    pub file: File,
    pub package: Package,
    pub bytes: u64,
    pub stamp: super::kit::FileStamp,
}
pub(super) struct Inputs<'a> {
    kit: Kit,
    kit_file: PathBuf,
    pub kit_sha256: String,
    policy_path: &'a Path,
    pub policy_sha256: String,
    pub policy: Policy,
    pub packages: Vec<Candidate>,
    _directory: File,
}
pub(super) fn open_regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_PATH)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected regular deployment file".into());
    }
    Ok(File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?)
}
fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    open_regular(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("deployment metadata exceeds limit".into());
    }
    Ok(bytes)
}
pub(super) fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

const METADATA_CHANGED: &str = "deployment input or checked revision changed";

fn named_stat(parent: &File, name: &CStr) -> io::Result<libc::stat> {
    let mut value = MaybeUninit::uninit();
    // SAFETY: one component in a live directory; the kernel initializes
    // the output buffer on success. Never follow the named component.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { value.assume_init() })
}

fn pin_at(parent: &File, name: &CStr, directory: bool) -> Result<File> {
    let flags = libc::O_PATH
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: name is one checked component, no creation flags.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DirectoryStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl DirectoryStamp {
    fn metadata(m: &fs::Metadata) -> Result<Self> {
        if !m.is_dir() {
            return Err(METADATA_CHANGED.into());
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
        })
    }
    fn read(file: &File) -> Result<Self> {
        Self::metadata(&file.metadata()?)
    }
    fn named(parent: &File, name: &CStr) -> Result<Self> {
        let s = named_stat(parent, name)?;
        if s.st_mode as u32 & libc::S_IFMT != libc::S_IFDIR {
            return Err(METADATA_CHANGED.into());
        }
        Ok(Self {
            dev: s.st_dev as u64,
            ino: s.st_ino as u64,
            mode: s.st_mode as u32,
            uid: s.st_uid,
            gid: s.st_gid,
        })
    }
}

struct ParentEdge {
    name: CString,
    file: File,
    stamp: DirectoryStamp,
}
struct CanonicalParent {
    configured: PathBuf,
    actual: PathBuf,
    expected: DirectoryStamp,
    slash: File,
    slash_stamp: DirectoryStamp,
    edges: Vec<ParentEdge>,
}

impl CanonicalParent {
    fn prepare(path: &Path) -> Result<Self> {
        // Resolve supported ordinary aliases BEFORE acquiring publishers.
        // Keep the actual canonical route; no pathname walk on the cutover.
        let actual = path.canonicalize()?;
        let expected = DirectoryStamp::metadata(&fs::metadata(path)?)?;
        if !actual.is_absolute() {
            return Err(METADATA_CHANGED.into());
        }
        let slash = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open("/")?;
        let slash_stamp = DirectoryStamp::read(&slash)?;
        let mut edges = Vec::<ParentEdge>::new();
        for part in actual.components().skip(1) {
            let Component::Normal(name) = part else {
                return Err(METADATA_CHANGED.into());
            };
            let name = CString::new(name.as_bytes())?;
            let parent = edges.last().map(|edge| &edge.file).unwrap_or(&slash);
            let stamp = DirectoryStamp::named(parent, &name)?;
            let file = pin_at(parent, &name, true)?;
            if DirectoryStamp::read(&file)? != stamp
                || DirectoryStamp::named(parent, &name)? != stamp
            {
                return Err(METADATA_CHANGED.into());
            }
            edges.push(ParentEdge { name, file, stamp });
        }
        let result = Self {
            configured: path.to_owned(),
            actual,
            expected,
            slash,
            slash_stamp,
            edges,
        };
        result.full()?;
        Ok(result)
    }

    // Preserve the original alias resolution contract outside global
    // trust. The bounded cutover uses only the captured actual directory
    // names/FDs, never a new interpretation of the caller's path.
    fn full(&self) -> Result<()> {
        self.current()?;
        if self.configured.canonicalize()? != self.actual
            || DirectoryStamp::metadata(&fs::metadata(&self.configured)?)? != self.expected
            || DirectoryStamp::read(self.end())? != self.expected
            || DirectoryStamp::metadata(&fs::metadata("/")?)? != self.slash_stamp
        {
            return Err(METADATA_CHANGED.into());
        }
        self.current()
    }

    fn end(&self) -> &File {
        self.edges
            .last()
            .map(|edge| &edge.file)
            .unwrap_or(&self.slash)
    }

    fn current(&self) -> Result<()> {
        if DirectoryStamp::read(&self.slash)? != self.slash_stamp {
            return Err(METADATA_CHANGED.into());
        }
        let mut parent = &self.slash;
        for edge in &self.edges {
            if DirectoryStamp::read(&edge.file)? != edge.stamp
                || DirectoryStamp::named(parent, &edge.name)? != edge.stamp
            {
                return Err(METADATA_CHANGED.into());
            }
            parent = &edge.file;
        }
        Ok(())
    }
}

enum HeldParent {
    // A kit's source directory already established by Inputs::load is the
    // authority, even if its original external pathname was subsequently moved.
    Kit { file: File, stamp: DirectoryStamp },
    Canonical(CanonicalParent),
}
impl HeldParent {
    fn file(&self) -> &File {
        match self {
            Self::Kit { file, .. } => file,
            Self::Canonical(path) => path.end(),
        }
    }
    fn full(&self) -> Result<()> {
        match self {
            Self::Kit { .. } => self.current(),
            Self::Canonical(path) => path.full(),
        }
    }
    fn current(&self) -> Result<()> {
        match self {
            Self::Kit { file, stamp } if DirectoryStamp::read(file)? == *stamp => Ok(()),
            Self::Kit { .. } => Err(METADATA_CHANGED.into()),
            Self::Canonical(path) => path.current(),
        }
    }
}

struct NamedLeaf {
    parent: HeldParent,
    name: CString,
}
impl NamedLeaf {
    fn new(parent: HeldParent, name: &std::ffi::OsStr) -> Result<Self> {
        // Path names are obtained as checked final components; reject
        // traversal independent of caller validation.
        let mut components = Path::new(name).components();
        if !matches!((components.next(), components.next()), (Some(Component::Normal(n)), None) if n == name)
        {
            return Err("expected a named deployment metadata file".into());
        }
        Ok(Self {
            parent,
            name: CString::new(name.as_bytes())?,
        })
    }

    fn at_kit(directory: &File) -> Result<Self> {
        let stamp = DirectoryStamp::read(directory)?;
        let file = directory.try_clone()?; // exact original open description
        Self::new(
            HeldParent::Kit { file, stamp },
            std::ffi::OsStr::new("kit.json"),
        )
    }

    fn path_parent(path: &Path) -> &Path {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    fn prepare(path: &Path) -> Result<Self> {
        let parent = HeldParent::Canonical(CanonicalParent::prepare(Self::path_parent(path))?);
        Self::new(
            parent,
            path.file_name().ok_or("expected named deployment file")?,
        )
    }

    /// Prepare the already-classified regular file outside global trust.
    fn open(&self) -> Result<File> {
        self.parent.full()?;
        let pin = pin_at(self.parent.file(), &self.name, false)?;
        let stamp = FileStamp::read(&pin)?;
        self.current(&pin, stamp)?;
        let file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
        self.current(&file, stamp)?;
        self.parent.full()?;
        Ok(file)
    }

    /// Only held and named metadata. No data read/hash, no resolution of
    /// the original arbitrary policy pathname or an open/reopen of the leaf.
    fn current(&self, file: &File, stamp: FileStamp) -> Result<()> {
        self.parent.current()?;
        if FileStamp::read(file)? != stamp {
            return Err(METADATA_CHANGED.into());
        }
        let held = file.metadata()?;
        let named = named_stat(self.parent.file(), &self.name)?;
        if !held.is_file()
            || named.st_mode as u32 & libc::S_IFMT != libc::S_IFREG
            || (
                named.st_dev as u64,
                named.st_ino as u64,
                u64::try_from(named.st_size)?,
                named.st_mtime as i64,
                named.st_mtime_nsec as i64,
                named.st_ctime as i64,
                named.st_ctime_nsec as i64,
                named.st_mode as u32,
                named.st_uid,
                named.st_gid,
                named.st_nlink as u64,
            ) != (
                held.dev(),
                held.ino(),
                held.len(),
                held.mtime(),
                held.mtime_nsec(),
                held.ctime(),
                held.ctime_nsec(),
                held.mode(),
                held.uid(),
                held.gid(),
                held.nlink(),
            )
            || FileStamp::read(file)? != stamp
        {
            return Err(METADATA_CHANGED.into());
        }
        self.parent.current()
    }
}

struct CheckedMetadata {
    file: File,
    named: NamedLeaf,
    stamp: FileStamp,
}

impl CheckedMetadata {
    fn prepare(named: NamedLeaf, expected: &str, limit: u64) -> Result<Self> {
        let file = named.open()?;
        let stamp = FileStamp::read(&file)?;
        if stamp.len() > limit {
            return Err("deployment metadata exceeds limit".into());
        }
        let mut bytes = Vec::new();
        (&file).take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != stamp.len() || hash(&bytes) != expected {
            return Err("kit or policy bytes changed during deployment; make a new plan".into());
        }
        let result = Self { file, named, stamp };
        result.named.parent.full()?;
        result.current()?;
        Ok(result)
    }

    fn current(&self) -> Result<()> {
        self.named.current(&self.file, self.stamp)
    }
}

impl<'a> Inputs<'a> {
    fn open(kit_dir: &Path, policy_path: &'a Path) -> Result<Self> {
        Self::load(kit_dir, policy_path, false)
    }

    pub fn open_for_inspect(kit_dir: &Path, policy_path: &'a Path) -> Result<Self> {
        Self::load(kit_dir, policy_path, true)
    }

    fn load(kit_dir: &Path, policy_path: &'a Path, bounded: bool) -> Result<Self> {
        // The final KIT component must be a real directory, even when the
        // caller spelled it with trailing separators.
        let name = kit_dir.file_name().ok_or("supply a named kit directory")?;
        let parent = kit_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(parent.join(name))?;
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let kit_file = root.join("kit.json");
        let bytes = read_regular(&kit_file, MAX_KIT)?;
        let shape: serde_json::Value = serde_json::from_slice(&bytes)?;
        if !shape
            .as_object()
            .and_then(|o| o.get("apps"))
            .and_then(|v| v.as_array())
            .is_some_and(|apps| apps.iter().all(serde_json::Value::is_object))
        {
            return Err("expected kit object with named application entries".into());
        }
        let kit: Kit = serde_json::from_slice(&bytes)?;
        if kit.schema != SCHEMA || kit.apps.is_empty() || kit.apps.len() > MAX_APPS {
            return Err("unsupported kit schema or application count".into());
        }
        let mut last = None;
        for app in &kit.apps {
            validate_id(&app.id)?;
            if last.is_some_and(|id: &str| id >= app.id.as_str())
                || !is_digest(&app.digest)
                || !is_digest(&app.publisher)
            {
                return Err(
                    "kit IDs must be unique and sorted and fingerprints must be lowercase hex"
                        .into(),
                );
            }
            last = Some(app.id.as_str());
        }
        let (policy, policy_bytes) = Policy::load_with_bytes(policy_path)?;
        let mut packages = Vec::new();
        let mut total = 0;
        for app in &kit.apps {
            let mut file = open_regular(&root.join(format!("{}.bundle", app.digest)))?;
            let stamp = super::kit::FileStamp::read(&file)?;
            let bytes = stamp.len();
            if bounded {
                super::kit::include_size(&mut total, bytes)?;
            }
            let package = bundle_runtime::verify(&mut file)
                .map_err(|e| format!("cannot verify kit revision for {}: {e}", app.id))?;
            if package.manifest.id != app.id || Revision::from_package(&package) != app.revision() {
                return Err(format!(
                    "kit identity or publisher differs from verified revision for {}",
                    app.id
                )
                .into());
            }
            check_package(&policy, &app.id, &package)?;
            if bounded && super::kit::FileStamp::read(&file)? != stamp {
                return Err("kit member changed while it was verified".into());
            }
            file.rewind()?;
            packages.push(Candidate {
                file,
                package,
                bytes,
                stamp,
            });
        }
        Ok(Self {
            kit,
            kit_file,
            kit_sha256: hash(&bytes),
            policy_path,
            policy_sha256: hash(&policy_bytes),
            policy,
            packages,
            _directory: directory,
        })
    }

    pub fn check_metadata(&self) -> Result<()> {
        if hash(&read_regular(&self.kit_file, MAX_KIT)?) != self.kit_sha256
            || hash(&Policy::load_with_bytes(self.policy_path)?.1) != self.policy_sha256
        {
            return Err("kit or policy bytes changed during deployment; make a new plan".into());
        }
        Ok(())
    }

    fn prepare_metadata(&self) -> Result<[CheckedMetadata; 2]> {
        Ok([
            CheckedMetadata::prepare(
                NamedLeaf::at_kit(&self._directory)?,
                &self.kit_sha256,
                MAX_KIT,
            )?,
            CheckedMetadata::prepare(
                NamedLeaf::prepare(self.policy_path)?,
                &self.policy_sha256,
                super::policy::MAX_POLICY_BYTES as u64,
            )?,
        ])
    }

    fn plan(
        &self,
        before: impl Fn(&str) -> Option<Entry>,
        mut readiness: impl FnMut(&str, &Revision) -> Result<RollbackReadiness>,
    ) -> Result<Plan> {
        let mut estimate = Some(0u64);
        let mut actions = Vec::new();
        for (app, candidate) in self.kit.apps.iter().zip(&self.packages) {
            let before = before(&app.id);
            let revision = app.revision();
            // Validate history even when recomputing from an approved plan
            // for replay, rather than deriving it from the live registry.
            if let Some(stored) = &before
                && (stored.active.publisher != revision.publisher
                    || !is_digest(&stored.active.digest)
                    || stored.previous.as_ref().is_some_and(|r| {
                        r.publisher != revision.publisher
                            || !is_digest(&r.digest)
                            || r.digest == stored.active.digest
                    }))
            {
                return Err(format!(
                    "inconsistent or different publisher for installed ID {}",
                    app.id
                )
                .into());
            }
            let (action, after) = match before.as_ref() {
                Some(e) if e.active == revision => (Action::Noop, e.clone()),
                Some(e) => (
                    Action::Update,
                    Entry {
                        active: revision,
                        previous: Some(e.active.clone()),
                    },
                ),
                None => (
                    Action::Install,
                    Entry {
                        active: revision,
                        previous: None,
                    },
                ),
            };
            if action != Action::Noop {
                estimate = estimate.and_then(|n| n.checked_add(candidate.bytes));
            }
            let rollback = if action == Action::Update {
                let readiness = readiness(&app.id, &before.as_ref().expect("update").active)?;
                if readiness == RollbackReadiness::NotApplicable {
                    return Err("update plan must declare its rollback policy status".into());
                }
                readiness
            } else {
                RollbackReadiness::NotApplicable
            };
            actions.push(PlanAction {
                id: app.id.clone(),
                action,
                rollback,
                before,
                after,
                package_bytes: candidate.bytes,
            });
        }
        Ok(Plan {
            schema: SCHEMA,
            kit_sha256: self.kit_sha256.clone(),
            policy_sha256: self.policy_sha256.clone(),
            actions,
            staging_bytes_upper_bound: estimate,
        })
    }
}
pub(super) fn check_package(policy: &Policy, id: &str, p: &Package) -> Result<()> {
    if p.publisher.is_none() {
        return Err(
            format!("offline deployments require a signed, pinned publisher for {id}").into(),
        );
    }
    bundle_runtime::require_trust(p).map_err(|e| format!("{id}: {e}"))?;
    let violations = policy.check(p);
    if !violations.is_empty() {
        return Err(format!(
            "policy rejects {id}: {}",
            serde_json::to_string(&violations)?
        )
        .into());
    }
    Ok(())
}

fn named_entry(e: &serde_json::Value) -> bool {
    e.is_object()
        && e["active"].is_object()
        && (e["previous"].is_null() || e["previous"].is_object())
}
// Approval identifies these initially captured raw bytes, not the lifetime
// of their pathname. Never re-read a replacement PLAN to change its meaning
// during an activation; read_plan validates the snapshot against the inputs.
fn checked_plan_bytes(path: &Path, expected: Option<&str>) -> Result<Vec<u8>> {
    if expected.is_some_and(|raw| !is_digest(raw)) {
        return Err("expected a lowercase raw plan SHA-256".into());
    }
    let bytes = read_regular(path, MAX_PLAN)?;
    if expected.is_some_and(|raw| raw != hash(&bytes)) {
        return Err("approved plan SHA-256 differs from the supplied plan bytes".into());
    }
    Ok(bytes)
}

fn read_plan(inputs: &Inputs<'_>, bytes: &[u8]) -> Result<Plan> {
    let shape: serde_json::Value = serde_json::from_slice(bytes)?;
    if !shape
        .as_object()
        .and_then(|o| o.get("actions"))
        .and_then(|v| v.as_array())
        .is_some_and(|rows| {
            rows.iter().all(|a| {
                a.is_object()
                    && named_entry(&a["after"])
                    && (a["before"].is_null() || named_entry(&a["before"]))
            })
        })
    {
        return Err("expected a plan object with named actions and revisions".into());
    }
    let proposed: Plan = serde_json::from_slice(bytes)?;
    // Validate every redundant/action/size field, not just fingerprints.
    let expected = inputs.plan(
        |id| {
            proposed
                .actions
                .iter()
                .find(|a| a.id == id)
                .and_then(|a| a.before.clone())
        },
        |id, _| {
            proposed
                .actions
                .iter()
                .find(|a| a.id == id)
                .map(|a| a.rollback)
                .ok_or_else(|| "missing rollback policy status".into())
        },
    )?;
    if proposed != expected {
        return Err(
            "plan no longer matches exact kit/policy bytes; create and approve a new plan".into(),
        );
    }
    Ok(proposed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Relation {
    Before,
    BeforeOrRolledBack,
    Applied,
    RolledBack,
    Stale,
}
fn reverse(a: &PlanAction) -> Entry {
    if a.action != Action::Update {
        return a.after.clone();
    }
    Entry {
        active: a.before.as_ref().expect("validated update").active.clone(),
        previous: Some(a.after.active.clone()),
    }
}
fn relation(store: Option<&Store>, plan: &Plan) -> Relation {
    let get = |a: &PlanAction| store.and_then(|s| s.entries().get(&a.id));
    let mut before = true;
    let mut applied = true;
    let mut reversed = true;
    for a in &plan.actions {
        before &= get(a) == a.before.as_ref();
        applied &= get(a) == Some(&a.after);
        reversed &= get(a) == Some(&reverse(a));
    }
    if applied {
        Relation::Applied
    } else if before && reversed {
        Relation::BeforeOrRolledBack
    } else if before {
        Relation::Before
    } else if reversed {
        Relation::RolledBack
    } else {
        Relation::Stale
    }
}

fn verify_current(store: Option<&Store>, plan: &Plan) -> Result<()> {
    if let Some(store) = store {
        for a in &plan.actions {
            if let Some(e) = store.entries().get(&a.id) {
                store.load(&a.id, &e.active)?;
            }
        }
    }
    Ok(())
}

fn ensure_live_trust(inputs: &Inputs<'_>, package: &Package) -> Result<()> {
    check_package(&inputs.policy, &package.manifest.id, package)
}

fn check_previous_readiness(
    inputs: &Inputs<'_>,
    action: &PlanAction,
    package: &Package,
) -> Result<()> {
    if RollbackReadiness::evaluate(&inputs.policy, package) != action.rollback {
        return Err(format!(
            "rollback policy status differs from the approved plan for {}",
            action.id
        )
        .into());
    }
    Ok(())
}

// Explicit ops rollback preserves its pre-existing verification of the
// outgoing object. Retain the actual Store's named revision authority and
// the verified file. This is NOT a new outgoing durability receipt.
struct ExistingRevisionCheck {
    observed: Observed,
    named: RevisionCheck,
}
impl ExistingRevisionCheck {
    fn open(store: &Store, id: &str, revision: &Revision) -> Result<Self> {
        let observed = observe(store, id, revision)?;
        let named = store.prepare_revision_check(revision, &observed.file)?;
        let result = Self { observed, named };
        result.current()?;
        Ok(result)
    }
    fn current(&self) -> Result<()> {
        if FileStamp::read(&self.observed.file)? != self.observed.stamp {
            return Err(METADATA_CHANGED.into());
        }
        self.named.check(&self.observed.file)?;
        if FileStamp::read(&self.observed.file)? != self.observed.stamp {
            return Err(METADATA_CHANGED.into());
        }
        bundle_runtime::require_trust(&self.observed.package)
    }
}

fn verify_previous(
    store: Option<&Store>,
    inputs: &Inputs<'_>,
    plan: &Plan,
) -> Result<Vec<Package>> {
    let mut previous = Vec::new();
    for a in &plan.actions {
        if a.action != Action::Update {
            continue;
        }
        let old = &a.before.as_ref().expect("update").active;
        let (_, package) = store
            .ok_or("expected registry for update")?
            .load(&a.id, old)?;
        check_previous_readiness(inputs, a, &package)?;
        previous.push(package);
    }
    Ok(previous)
}

fn warn_restricted_previous(plan: &Plan) {
    let denied: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| a.rollback == RollbackReadiness::PolicyDenied)
        .map(|a| a.id.as_str())
        .collect();
    if !denied.is_empty() {
        eprintln!(
            "warning: previous versions retained but policy disallows deployment rollback for: {}",
            denied.join(", ")
        );
    }
}

#[derive(Clone, Copy)]
enum ApplyStatus {
    Committed,
    AlreadyApplied,
}

fn apply(mut inputs: Inputs<'_>, plan: &Plan) -> Result<ApplyStatus> {
    // Read-only preflight rejects a stale plan without provisioning a store.
    // Retain the actual previously observed root identity, not its flock.
    inputs.check_metadata()?;
    let (initial, expected) = Store::with_read(|store| {
        let state = relation(store, plan);
        if !matches!(
            state,
            Relation::Before | Relation::BeforeOrRolledBack | Relation::Applied
        ) {
            return Err("stale deployment plan; no activation was performed".into());
        }
        verify_current(store, plan)?;
        verify_previous(store, &inputs, plan)?;
        Ok((state, store.map(Store::identity).transpose()?))
    })?;
    let mut store = Store::open_expected(expected.as_ref())?;
    let state = relation(Some(&store), plan);
    // A read-only Applied observation is no successful commit. Reacquire
    // the same store exclusively and require the exact applied registry pair
    // before completing a no-rewrite durability barrier.
    if (initial == Relation::Applied && state != Relation::Applied)
        || !matches!(
            state,
            Relation::Before | Relation::BeforeOrRolledBack | Relation::Applied
        )
    {
        return Err("stale deployment plan; no activation was performed".into());
    }
    let already_applied = state == Relation::Applied;
    let mut revisions = Vec::new();

    // Validate current objects under the exclusive store before staging.
    // For new updates the existing active becomes a newly retained previous;
    // for Noop and Applied it remains the active target. Both need durable
    // exact witnesses, but unrelated registry entries do not participate.
    for a in &plan.actions {
        if let Some(entry) = store.entries().get(&a.id) {
            let witness = store.durable_revision(&a.id, &entry.active)?;
            bundle_runtime::require_trust(witness.package())?;
            if already_applied || a.action == Action::Noop {
                ensure_live_trust(&inputs, witness.package())?;
            } else if a.action == Action::Update {
                check_previous_readiness(&inputs, a, witness.package())?;
            }
            revisions.push(witness);
        }
    }
    if already_applied {
        // An interrupted/ambiguous earlier Update may already have published
        // its registry pair before completing the durability barrier. Repair
        // the EXACT approved pair, not an unrelated Noop historical slot.
        for a in &plan.actions {
            if a.action == Action::Update {
                let approved = &a
                    .before
                    .as_ref()
                    .ok_or("update lacks approved baseline")?
                    .active;
                if a.after.previous.as_ref() != Some(approved)
                    || store.get(&a.id)?.previous.as_ref() != Some(approved)
                {
                    return Err("approved retained revision changed; make a new plan".into());
                }
                let witness = store.durable_revision(&a.id, approved)?;
                bundle_runtime::require_trust(witness.package())?;
                check_previous_readiness(&inputs, a, witness.package())?;
                revisions.push(witness);
            }
        }
    }
    let mut changes = Vec::new();
    if !already_applied {
        for (a, candidate) in plan.actions.iter().zip(&mut inputs.packages) {
            if a.action == Action::Noop {
                continue;
            }
            let witness = store.stage_deploy(&mut candidate.file, &a.id, &a.after.active)?;
            check_package(&inputs.policy, &a.id, witness.package())?;
            revisions.push(witness);
            changes.push((a.id.clone(), a.after.clone()));
        }
    }
    // Every active target is now pinned and verified by its exact revision.
    // Incoming target policy checks are pure and done before global trust.
    for candidate in &inputs.packages {
        ensure_live_trust(&inputs, &candidate.package)?;
    }
    let prepared = store.prepare_activation(changes, revisions)?;
    let metadata = inputs.prepare_metadata()?;

    // Core owns Store -> publishers cutover and durability confirmation.
    // No source hashing or fsync here, no registry mutation if unchanged.
    store.commit_activation(prepared, || {
        for checked in &metadata {
            checked.current()?;
        }
        for candidate in &inputs.packages {
            bundle_runtime::require_trust(&candidate.package)?;
        }
        for checked in &metadata {
            checked.current()?;
        }
        Ok(())
    })?;
    Ok(if already_applied {
        ApplyStatus::AlreadyApplied
    } else {
        ApplyStatus::Committed
    })
}

// Never filter an operator-approved batch. Adoption either accepts the exact
// unchanged plan, or declines it before looking up or opening a writable store.
fn ensure_install_only(plan: &Plan) -> Result<()> {
    let incompatible: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| match a.action {
            Action::Install => a.before.is_some() || a.after.previous.is_some(),
            Action::Noop => a.before.as_ref() != Some(&a.after),
            Action::Update => true,
        })
        .map(|a| a.id.as_str())
        .collect();
    if !incompatible.is_empty() {
        return Err(format!(
            "adopt refuses to replace existing revisions ({}); no applications adopted",
            incompatible.join(", ")
        )
        .into());
    }
    Ok(())
}

fn adopt(kit: &OsString, policy: &OsString, plan: &OsString, expected: &str) -> Result<()> {
    // SAFETY: getuid/geteuid take no arguments. Adoption belongs to a real
    // unprivileged session, never to the image builder or a setuid process.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if real == 0 || real != effective {
        return Err("adopt must be run as the unprivileged destination user".into());
    }
    let bytes = checked_plan_bytes(Path::new(plan), Some(expected))?;
    let inputs = Inputs::open(Path::new(kit), Path::new(policy))?;
    let plan = read_plan(&inputs, &bytes)?;
    ensure_install_only(&plan)?;
    let status = apply(inputs, &plan)?;
    for a in &plan.actions {
        let outcome = match (status, a.action) {
            (ApplyStatus::Committed, Action::Install) => "installed",
            _ => "already_present",
        };
        println!("{outcome} {}", a.id);
    }
    Ok(())
}

fn rollback(inputs: Inputs<'_>, plan: &Plan) -> Result<()> {
    inputs.check_metadata()?;
    let expected = Store::with_read(|store| {
        let state = relation(store, plan);
        if !matches!(
            state,
            Relation::Applied | Relation::RolledBack | Relation::BeforeOrRolledBack
        ) {
            return Err("stale rollback plan; no activation was performed".into());
        }
        verify_current(store, plan)?;
        for previous in verify_previous(store, &inputs, plan)? {
            // A policy-denied reverse target must not reach writable store
            // preparation merely because its rollback status was approved.
            ensure_live_trust(&inputs, &previous)?;
        }
        store.map(Store::identity).transpose()
    })?;
    // A rollback cannot create an empty replacement store.
    let mut store = Store::open_expected(Some(
        expected
            .as_ref()
            .ok_or("expected existing registry for rollback")?,
    ))?;
    let state = relation(Some(&store), plan);
    if !matches!(
        state,
        Relation::Applied | Relation::RolledBack | Relation::BeforeOrRolledBack
    ) {
        return Err("stale rollback plan; no activation was performed".into());
    }
    let mut changes = Vec::new();
    let mut revisions = Vec::new();
    let mut outgoing_checks = Vec::new();
    let installs: Vec<&str> = plan
        .actions
        .iter()
        .filter(|a| a.action == Action::Install)
        .map(|a| a.id.as_str())
        .collect();

    for a in &plan.actions {
        let current = &store.get(&a.id)?.active;
        let target = if a.action == Action::Update {
            let old = &a.before.as_ref().expect("update").active;
            if state == Relation::Applied {
                // Preserve explicit deploy rollback's prior verify_current
                // rule. The checked outgoing build is not a claim of new
                // durability for the historical slot; no outgoing fsync.
                outgoing_checks.push(ExistingRevisionCheck::open(&store, &a.id, current)?);
                changes.push((a.id.clone(), reverse(a)));
            }
            old
        } else {
            current
        };
        let witness = store.durable_revision(&a.id, target)?;
        if a.action == Action::Update {
            check_previous_readiness(&inputs, a, witness.package())?;
        }
        // An operator-approved rollback still cannot bypass the configured
        // policy for the retained target; the kit's target remains checked.
        ensure_live_trust(&inputs, witness.package())?;
        revisions.push(witness);
    }
    for candidate in &inputs.packages {
        ensure_live_trust(&inputs, &candidate.package)?;
    }
    let prepared = store.prepare_activation(changes, revisions)?;
    let metadata = inputs.prepare_metadata()?;
    store.commit_activation(prepared, || {
        for checked in &metadata {
            checked.current()?;
        }
        for candidate in &inputs.packages {
            bundle_runtime::require_trust(&candidate.package)?;
        }
        for outgoing in &outgoing_checks {
            outgoing.current()?;
        }
        for checked in &metadata {
            checked.current()?;
        }
        Ok(())
    })?;
    let status = match state {
        Relation::BeforeOrRolledBack => {
            "no change: already rolled back or not applied; registry pairs are identical"
        }
        Relation::RolledBack => "already rolled back",
        _ => "rollback complete",
    };
    println!(
        "{status}; newly installed applications kept: {}",
        installs.join(", ")
    );
    Ok(())
}

struct Observed {
    revision: Revision,
    file: File,
    stamp: FileStamp,
    package: Package,
}

fn observe(store: &Store, id: &str, revision: &Revision) -> Result<Observed> {
    let stamp = FileStamp::read(&store.open_revision(revision)?)?;
    let (file, package) = store.load(id, revision)?;
    if FileStamp::read(&file)? != stamp {
        return Err("installed revision changed during planning".into());
    }
    Ok(Observed {
        revision: revision.clone(),
        file,
        stamp,
        package,
    })
}

/// Prepared solely from the read-only registry and the verified staged kit.
/// Keeps active object identities until the short, non-activating publication.
pub(super) struct PreparedPlan {
    pub(super) plan: Plan,
    observed: BTreeMap<String, Observed>,
}
impl PreparedPlan {
    pub(super) fn read(inputs: &Inputs<'_>) -> Result<Self> {
        Store::with_read(|store| {
            let mut observed = BTreeMap::new();
            let plan = inputs.plan(
                |id| store.and_then(|s| s.entries().get(id)).cloned(),
                |id, revision| {
                    let view = observe(store.ok_or("expected existing registry")?, id, revision)?;
                    let readiness = RollbackReadiness::evaluate(&inputs.policy, &view.package);
                    observed.insert(id.to_owned(), view);
                    Ok(readiness)
                },
            )?;
            if let Some(s) = store {
                for action in &plan.actions {
                    if let Some(before) = &action.before
                        && !observed.contains_key(&action.id)
                    {
                        observed.insert(action.id.clone(), observe(s, &action.id, &before.active)?);
                    }
                }
            }
            Ok(Self { plan, observed })
        })
    }

    /// The exact installed revision already verified for this plan, not the
    /// rollback slot and not a second read of the store.
    pub(super) fn review_baseline(&self, action: &PlanAction) -> Result<Option<&Package>> {
        let Some(before) = &action.before else {
            if action.action == Action::Install {
                return Ok(None);
            }
            return Err("missing registry baseline for prepared action".into());
        };
        let observed = self
            .observed
            .get(&action.id)
            .filter(|o| o.revision == before.active)
            .ok_or("missing verified baseline for prepared action")?;
        Ok(Some(&observed.package))
    }

    pub(super) fn bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(&self.plan)?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_PLAN {
            return Err("prepared plan exceeds deployment metadata limit".into());
        }
        Ok(bytes)
    }

    pub(super) fn finalize(&self, publish: impl FnOnce() -> Result<()>) -> Result<()> {
        Store::with_read(|store| {
            for a in &self.plan.actions {
                if store.and_then(|s| s.entries().get(&a.id)) != a.before.as_ref() {
                    return Err(
                        "registry changed while preparing deployment; retry on the current state"
                            .into(),
                    );
                }
            }
            for observed in self.observed.values() {
                let s = store.ok_or("expected existing registry")?;
                if FileStamp::read(&observed.file)? != observed.stamp
                    || FileStamp::read(&s.open_revision(&observed.revision)?)? != observed.stamp
                {
                    return Err("local revision changed before publication".into());
                }
            }
            // Global order is Store -> publishers. Package copies and hashing
            // have finished, and publication only changes the explicit OUT.
            bundle_runtime::with_existing_publisher_lock(|| {
                for observed in self.observed.values() {
                    bundle_runtime::require_trust(&observed.package)?;
                }
                publish()
            })
        })
    }
}

fn execute(
    verb: &OsString,
    kit: &OsString,
    policy: &OsString,
    plan: &OsString,
    expected: Option<&str>,
) -> Result<()> {
    let bytes = checked_plan_bytes(Path::new(plan), expected)?;
    let inputs = Inputs::open(Path::new(kit), Path::new(policy))?;
    let plan = read_plan(&inputs, &bytes)?;
    if verb == "apply" {
        match apply(inputs, &plan)? {
            ApplyStatus::Committed => println!("deployment applied"),
            ApplyStatus::AlreadyApplied => println!("already applied"),
        }
        warn_restricted_previous(&plan);
        Ok(())
    } else {
        rollback(inputs, &plan)
    }
}

pub(crate) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [verb, kit, flag, policy, format]
            if verb == "plan" && flag == "--policy" && format == "--json" =>
        {
            let inputs = Inputs::open(Path::new(kit), Path::new(policy))?;
            let prepared = PreparedPlan::read(&inputs)?;
            inputs.check_metadata()?;
            println!("{}", serde_json::to_string_pretty(&prepared.plan)?);
            Ok(())
        }
        [verb, kit, flag, policy, pf, plan, hash_flag, expected]
            if verb == "adopt"
                && flag == "--policy"
                && pf == "--plan"
                && hash_flag == "--expected-plan-sha256" =>
        {
            adopt(
                kit,
                policy,
                plan,
                expected.to_str().ok_or("invalid expected plan SHA-256")?,
            )
        }
        [verb, kit, flag, policy, pf, plan, hash_flag, expected]
            if (verb == "apply" || verb == "rollback")
                && flag == "--policy"
                && pf == "--plan"
                && hash_flag == "--expected-plan-sha256" =>
        {
            execute(
                verb,
                kit,
                policy,
                plan,
                Some(expected.to_str().ok_or("invalid expected plan SHA-256")?),
            )
        }
        [verb, kit, flag, policy, pf, plan]
            if (verb == "apply" || verb == "rollback") && flag == "--policy" && pf == "--plan" =>
        {
            execute(verb, kit, policy, plan, None)
        }
        _ => Err(USAGE.into()),
    }
}

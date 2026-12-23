//! Offline local deployment. No script execution, network, key import, or
//! grant/profile changes. A plan is a local snapshot, not remote authorization.
use super::{kit::FileStamp, policy::Policy};
use crate::app::store::{Entry, Revision, Store, is_digest};
use bundle_core::{Result, validate_id};
use bundle_format::Package;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{Read, Seek},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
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

fn verify_previous(
    store: Option<&Store>,
    inputs: &Inputs<'_>,
    plan: &Plan,
) -> Result<Vec<Package>> {
    let mut packages = Vec::new();
    for a in &plan.actions {
        if a.action != Action::Update {
            continue;
        }
        let old = &a.before.as_ref().expect("update").active;
        let (_, package) = store
            .ok_or("expected registry for update")?
            .load(&a.id, old)?;
        if RollbackReadiness::evaluate(&inputs.policy, &package) != a.rollback {
            return Err(format!(
                "rollback policy status differs from the approved plan for {}",
                a.id
            )
            .into());
        }
        packages.push(package);
    }
    Ok(packages)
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
    // Avoid creating a store for a rejected plan. Recheck under the exclusive
    // lock because an ordinary app command may run between these two locks.
    let initial = Store::with_read(|store| {
        let state = relation(store, plan);
        if !matches!(
            state,
            Relation::Before | Relation::BeforeOrRolledBack | Relation::Applied
        ) {
            return Err("stale deployment plan; no activation was performed".into());
        }
        verify_current(store, plan)?;
        verify_previous(store, &inputs, plan)?;
        Ok(state)
    })?;
    if initial == Relation::Applied {
        return Ok(ApplyStatus::AlreadyApplied);
    }
    let mut store = Store::open()?;
    match relation(Some(&store), plan) {
        Relation::Applied => {
            verify_current(Some(&store), plan)?;
            verify_previous(Some(&store), &inputs, plan)?;
            return Ok(ApplyStatus::AlreadyApplied);
        }
        Relation::Before | Relation::BeforeOrRolledBack => verify_current(Some(&store), plan)?,
        _ => return Err("stale deployment plan; no activation was performed".into()),
    }
    let mut staged = Vec::new();
    let rollback_checks = verify_previous(Some(&store), &inputs, plan)?;
    let mut changes = Vec::new();
    for (a, candidate) in plan.actions.iter().zip(&mut inputs.packages) {
        if a.action == Action::Noop {
            continue;
        }
        staged.push(store.stage_deploy(&mut candidate.file, &a.id, &a.after.active)?);
        changes.push((a.id.clone(), a.after.clone()));
    }
    // Store -> publishers everywhere. Large file copy and verifier do not
    // run under this short shared publisher lock.
    bundle_runtime::with_existing_publisher_lock(|| {
        inputs.check_metadata()?;
        for package in staged
            .iter()
            .chain(inputs.packages.iter().map(|c| &c.package))
        {
            ensure_live_trust(&inputs, package)?;
        }
        for package in &rollback_checks {
            bundle_runtime::require_trust(package)?;
        }
        store.activate_many(changes)
    })?;
    Ok(ApplyStatus::Committed)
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
    Store::with_read(|store| {
        let state = relation(store, plan);
        if !matches!(
            state,
            Relation::Applied | Relation::RolledBack | Relation::BeforeOrRolledBack
        ) {
            return Err("stale rollback plan; no activation was performed".into());
        }
        verify_current(store, plan)
    })?;
    let mut store = Store::open()?;
    verify_current(Some(&store), plan)?;
    let state = relation(Some(&store), plan);
    if !matches!(
        state,
        Relation::Applied | Relation::RolledBack | Relation::BeforeOrRolledBack
    ) {
        return Err("stale rollback plan; no activation was performed".into());
    }
    let reverse_packages = verify_previous(Some(&store), &inputs, plan)?;
    let mut changes = Vec::new();
    let installs: Vec<&str> = plan
        .actions
        .iter()
        .filter(|a| a.action == Action::Install)
        .map(|a| a.id.as_str())
        .collect();
    for a in &plan.actions {
        if a.action != Action::Update {
            continue;
        }
        let e = reverse(a);
        if state == Relation::Applied {
            changes.push((a.id.clone(), e));
        }
    }
    bundle_runtime::with_existing_publisher_lock(|| {
        inputs.check_metadata()?;
        for package in reverse_packages
            .iter()
            .chain(inputs.packages.iter().map(|c| &c.package))
        {
            ensure_live_trust(&inputs, package)?;
        }
        store.activate_many(changes)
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

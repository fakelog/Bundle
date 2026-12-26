//! Explicit file-only service installation. The root-owned record is the last
//! publication; an orphan is not an installation and is never auto-adopted.
//! Definition-only activation, process lifecycle and standing boot
//! configuration are separate. No daemon reload, account creation or
//! service data-content I/O.
mod account;
mod activation;
mod boot;
mod deactivation;
mod definition_files;
mod definition_targets;
mod installed;
mod lifecycle;
mod materialize;
mod native;
mod owned_definition;
mod pending_fence;
mod policy;
mod unit_evidence;
use account::{Account, AccountPin};
pub(super) use activation::{
    PublishedDefinition, activate as activate_definition, plan as activation_plan,
};
pub(super) use boot::{
    BootCutRequest, BootDisablePlanningWitness, disable_boot, enable_boot, enable_boot_plan,
};
use bundle_core::{Result, service::Manifest};
use bundle_format::service::VerifiedServiceSnapshot;
pub(super) use deactivation::{DeactivationCutRequest, deactivate, deactivate_plan};
// Local negative target evidence is one component of exact definition.
pub(super) use definition_targets::LocalDefinitionTargets;
// Exact positive installed authority is composed with manager state only
// by the definition transaction; not authority to run a payload.
pub(super) use installed::{AccountEvidence, InstalledAuthority};
pub(super) use lifecycle::{
    FencedLifecycle, FinalLifecycleProof, OwnedObservation, RestartPlanningWitness,
    StartPlanningWitness, restart as restart_service, restart_plan as service_restart_plan,
    start as start_service, start_plan as service_start_plan, status as service_status,
    stop as stop_service,
};
#[allow(unused_imports)]
pub(super) use native::ServiceMainPin;
use native::{Admin, CHANGED, Route, Stamp};
pub(super) use native::{AdministratorAnchor, HostProof};
#[allow(unused_imports)]
pub(super) use owned_definition::OwnedDefinition;
use policy::{Effective, PolicyPin, hex, token, valid_sha};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    fs::File,
    io::Write,
};
const VAR: &str = "/var/lib/bundle-services";
const ETC: &str = "/etc/bundle-services";
const MAX_RECORD: u64 = 64 * 1024;
// MVP bounded capacity: four retained authority FDs per installed record.
const MAX_RECORDS: usize = 128;
const INSTALL_FD_RESERVE: usize = 128;
fn stage_headroom(verified: &VerifiedServiceSnapshot) -> Result<usize> {
    verified
        .package()
        .plan()
        .entries()
        .iter()
        .filter(|e| e.is_dir())
        .count()
        .checked_add(INSTALL_FD_RESERVE)
        .ok_or_else(|| "service descriptor budget overflow".into())
}

// Tracks the actual flock on the one original Store var-root open file
// description. An uncertain unlock or failed reacquisition is never treated
// as a held exclusive lock. No duplicate of this lock FD is made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LockState {
    Shared,
    Exclusive,
    Released,
    Poisoned,
}
/// One original var-root flock OFD, independent of any current package,
/// policy, account or code proof. Historical reduction/status never open
/// the complete positive Root. Full Root owns this same lock (no cloning,
/// upgrade, or second lock/registry).
struct StoreLock {
    lock: Cell<LockState>,
    var: Route,
}
struct Root {
    store: StoreLock,
    etc: Route,
    objects: Leaf,
    records: Leaf,
    data: Leaf,
    config: Leaf,
    policy: Leaf,
}
struct Leaf {
    file: File,
    stamp: Stamp,
    leaf: CString,
    data_metadata_only: bool,
}
impl Leaf {
    fn directory(parent: &File, name: &str, uid: u32, gid: u32, mode: u32) -> Result<Self> {
        let leaf = native::name(name)?;
        let (file, stamp) = native::child_dir(parent, &leaf, uid, Some(gid), Some(mode), true)?;
        native::no_acl(&file, true)?;
        let s = Self {
            file,
            stamp,
            leaf,
            data_metadata_only: false,
        };
        s.current(parent)?;
        Ok(s)
    }
    fn unrelated_data(parent: &File, name: &str, uid: u32, gid: u32) -> Result<Self> {
        let leaf = native::name(name)?;
        let (file, stamp) = native::data_identity(parent, &leaf, uid, gid)?;
        Ok(Self {
            file,
            stamp,
            leaf,
            data_metadata_only: true,
        })
    }
    fn current(&self, parent: &File) -> Result<()> {
        if self.data_metadata_only {
            return native::check_data_identity(parent, &self.leaf, &self.file, self.stamp);
        }
        native::native(&self.file)?;
        self.stamp.check_dir_named(parent, &self.leaf, &self.file)?;
        native::no_acl(&self.file, true)?;
        self.stamp.check_dir_named(parent, &self.leaf, &self.file)
    }
}
impl StoreLock {
    fn open(admin: &Admin, exclusive: bool) -> Result<Self> {
        // Historical reduction does not require executable code backing.
        // The positive Root below separately enforces the exact original
        // executable mount contract; both use the identical persistent
        // private var-root directory and actual one flock OFD.
        let var = Route::fixed_from_admin(admin, &["var", "lib", "bundle-services"], false)?;
        if exclusive {
            var.end().try_lock().map_err(|_| "service store busy")?;
        } else {
            var.end()
                .try_lock_shared()
                .map_err(|_| "service store busy")?;
        }
        let lock = Self {
            lock: Cell::new(if exclusive {
                LockState::Exclusive
            } else {
                LockState::Shared
            }),
            var,
        };
        lock.current(admin)?;
        Ok(lock)
    }
    fn current(&self, admin: &Admin) -> Result<()> {
        // store_root_anchor already requalifies the original Admin
        // credentials, proc custody and native slash with S2's existing
        // ownership/mode contract. Route::current checks its held and named
        // hierarchy once against that same original slash identity.
        let actual_root = Stamp::fd(admin.store_root_anchor()?)?.id;
        if self.var.stamps().next().is_none_or(|s| s.id != actual_root) {
            return Err(CHANGED.into());
        }
        self.var.current()
    }
    fn exclusive_phase(&self) -> Result<()> {
        if self.lock.get() != LockState::Exclusive {
            return Err("service mutation requires the original held exclusive Store lock".into());
        }
        Ok(())
    }
    fn require_exclusive(&self, admin: &Admin) -> Result<()> {
        self.exclusive_phase()?;
        self.current(admin)
    }
    fn require_positive_backing(&self) -> Result<()> {
        positive_backing_flags(self.var.mount_flags()?)
    }
    fn sync_ancestors(&self, admin: &Admin) -> Result<()> {
        self.require_exclusive(admin)?;
        self.var.sync_ancestors()?;
        self.require_exclusive(admin)
    }
    /// Actual fixed native mounted prefixes; no code or current policy
    /// contents needed for a historical unit's mount-dependency check.
    fn actual_mount_dependencies(&self, admin: &Admin) -> Result<Vec<String>> {
        self.current(admin)?;
        let mounted = self.mounted_prefixes()?;
        self.current(admin)?;
        Ok(mounted)
    }
    // Only an already-qualified current caller may use the captured route
    // calculation. No fresh lookup or separate Store lock acquisition.
    fn mounted_prefixes(&self) -> Result<Vec<String>> {
        let marks = self.var.stamps().collect::<Vec<_>>();
        let names = [
            "-.mount",
            "var.mount",
            "var-lib.mount",
            "var-lib-bundle\\x2dservices.mount",
        ];
        if marks.len() != names.len() {
            return Err(CHANGED.into());
        }
        let mut mounted = vec![names[0].to_owned()];
        for index in 1..marks.len() {
            if marks[index].id.mount != marks[index - 1].id.mount {
                mounted.push(names[index].to_owned());
            }
        }
        Ok(mounted)
    }
}
fn positive_backing_flags(flags: u64) -> Result<()> {
    if flags & u64::from(libc::ST_NOEXEC) != 0 {
        return Err("service backing must allow execution".into());
    }
    Ok(())
}
#[cfg(test)]
mod historical_lock_tests {
    use super::*;
    #[test]
    fn historical_store_slash_keeps_s2_group_compatibility_but_not_unsafe_mode() {
        let slash = Stamp {
            id: native::Identity {
                mount: 1,
                dev: (8, 1),
                ino: 2,
                kind: libc::S_IFDIR,
            },
            mode: 0o755,
            uid: 0,
            gid: 42,
            links: 2,
            bytes: 0,
            modified: (0, 0),
            changed: (0, 0),
        };
        // S2 Store routes accept a protected root-owned slash without
        // assigning special authority to its group, unlike C3's stricter
        // original root:root UnitPath/manager anchor. No native host read.
        assert!(slash.dir(0, None, None, None).is_ok());
        assert!(slash.dir(0, Some(0), None, None).is_err());
        let writable = Stamp {
            mode: 0o775,
            ..slash
        };
        assert!(writable.dir(0, None, None, None).is_err());
    }
    #[test]
    fn positive_c3_and_install_still_reject_noexec_backing() {
        assert!(positive_backing_flags(u64::from(libc::ST_NOEXEC)).is_err());
        assert!(positive_backing_flags(0).is_ok());
    }
}
impl Root {
    fn open(admin: &Admin, exclusive: bool) -> Result<Self> {
        let store = StoreLock::open(admin, exclusive)?;
        store.require_positive_backing()?;
        let etc = Route::fixed_from_admin(admin, &["etc", "bundle-services"], false)?;
        let objects = Leaf::directory(store.var.end(), "objects", 0, 0, 0o700)?;
        let records = Leaf::directory(store.var.end(), "records", 0, 0, 0o700)?;
        let data = Leaf::directory(store.var.end(), "data", 0, 0, 0o700)?;
        let config = Leaf::directory(etc.end(), "config", 0, 0, 0o700)?;
        let policy = Leaf::directory(etc.end(), "policy", 0, 0, 0o700)?;
        let root = Self {
            store,
            etc,
            objects,
            records,
            data,
            config,
            policy,
        };
        root.current(admin)?;
        Ok(root)
    }
    fn store_lock(&self) -> &StoreLock {
        &self.store
    }
    fn require_exclusive(&self, admin: &Admin) -> Result<()> {
        self.store.exclusive_phase()?;
        self.current(admin)
    }
    fn current(&self, admin: &Admin) -> Result<()> {
        self.store.current(admin)?;
        self.store.require_positive_backing()?;
        self.etc.current()?;
        for leaf in [&self.objects, &self.records, &self.data] {
            leaf.current(self.store.var.end())?;
        }
        for leaf in [&self.config, &self.policy] {
            leaf.current(self.etc.end())?;
        }
        Ok(())
    }
    fn sync_ancestors(&self, admin: &Admin) -> Result<()> {
        self.require_exclusive(admin)?;
        self.store.var.sync_ancestors()?;
        self.etc.sync_ancestors()?;
        self.require_exclusive(admin)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Record {
    schema: u32,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    manifest_sha256: String,
    artifact_sha256: String,
    policy_sha256: String,
    install_plan_sha256: String,
    account: Account,
    effective: Effective,
}
impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: u32,
            id: String,
            token: String,
            sha256: String,
            publisher: String,
            manifest_sha256: String,
            artifact_sha256: String,
            policy_sha256: String,
            install_plan_sha256: String,
            account: Account,
            effective: Effective,
        }
        let w: Wire = policy::object(de)?;
        Ok(Self {
            schema: w.schema,
            id: w.id,
            token: w.token,
            sha256: w.sha256,
            publisher: w.publisher,
            manifest_sha256: w.manifest_sha256,
            artifact_sha256: w.artifact_sha256,
            policy_sha256: w.policy_sha256,
            install_plan_sha256: w.install_plan_sha256,
            account: w.account,
            effective: w.effective,
        })
    }
}
impl Record {
    fn validate(&self, expected_token: &str) -> Result<()> {
        if self.schema != 1
            || self.token != expected_token
            || token(&self.id)? != expected_token
            || self.account.name != policy::account_name(expected_token)?
            || !policy::valid_account_id(self.account.uid)
            || !policy::valid_account_id(self.account.gid)
            || ![
                &self.sha256,
                &self.publisher,
                &self.manifest_sha256,
                &self.artifact_sha256,
                &self.policy_sha256,
                &self.install_plan_sha256,
            ]
            .into_iter()
            .all(|x| valid_sha(x))
            || !(32..=4096).contains(&self.effective.limit_nofile)
        {
            return Err("invalid service installation record".into());
        }
        Ok(())
    }
}
struct RecordPin {
    file: File,
    stamp: Stamp,
    leaf: CString,
    bytes: Vec<u8>,
    record: Record,
}
impl RecordPin {
    fn open(admin: &Admin, parent: &File, name: &str, expected_token: &str) -> Result<Self> {
        let leaf = native::name(name)?;
        let (file, stamp) =
            native::held_regular(admin, parent, &leaf, 0, Some(0), Some(0o600), MAX_RECORD)?;
        let bytes = native::read_exact_bytes(&file, stamp)?;
        let record: Record = serde_json::from_slice(&bytes)?;
        record.validate(expected_token)?;
        if serde_json::to_vec(&record)? != bytes {
            return Err("noncanonical service record".into());
        }
        let p = Self {
            file,
            stamp,
            leaf,
            bytes,
            record,
        };
        p.current(parent)?;
        Ok(p)
    }
    fn current(&self, parent: &File) -> Result<()> {
        self.stamp.check_named(parent, &self.leaf, &self.file)?;
        native::no_acl(&self.file, false)?;
        if native::read_exact_bytes(&self.file, self.stamp)? != self.bytes {
            return Err(CHANGED.into());
        }
        self.stamp.check_named(parent, &self.leaf, &self.file)
    }
}
/// Metadata reconciliation never enumerates contents of account-owned leaves.
/// All token records, state/config top leaves, and account claims must agree.
struct Inventory {
    records: BTreeMap<String, RecordPin>,
    data: BTreeMap<String, Leaf>,
    config: BTreeMap<String, Leaf>,
    objects: BTreeMap<String, Leaf>,
}
impl Inventory {
    fn open(admin: &Admin, root: &Root, target: &str, stage_need: usize) -> Result<Self> {
        let names = native::names(&root.records.file, MAX_RECORDS)?;
        let budget = names
            .len()
            .checked_mul(4)
            .and_then(|n| n.checked_add(stage_need))
            .ok_or("service descriptor budget overflow")?;
        admin.fd_headroom(budget)?;
        let mut i = Self {
            records: BTreeMap::new(),
            data: BTreeMap::new(),
            config: BTreeMap::new(),
            objects: BTreeMap::new(),
        };
        let (mut accounts, mut uids, mut gids) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for leaf in &names {
            let t = leaf
                .strip_suffix(".json")
                .filter(|t| valid_sha(t))
                .ok_or("unexpected service record entry; inspect before installation")?;
            let r = RecordPin::open(admin, &root.records.file, leaf, t)?;
            let a = &r.record.account;
            if !accounts.insert(a.name.clone()) || !uids.insert(a.uid) || !gids.insert(a.gid) {
                return Err("service records have conflicting account claims".into());
            }
            if i.objects.contains_key(&r.record.sha256) {
                return Err("service records share an object identity".into());
            }
            let object = Leaf::directory(&root.objects.file, &r.record.sha256, 0, 0, 0o555)?;
            i.objects.insert(r.record.sha256.clone(), object);
            i.records.insert(t.to_owned(), r);
        }
        let expected: BTreeSet<_> = i.records.keys().cloned().collect();
        if native::names(&root.data.file, MAX_RECORDS)? != expected
            || native::names(&root.config.file, MAX_RECORDS)? != expected
        {
            return Err(
                "missing or orphan service data/configuration leaf; explicit inspection required"
                    .into(),
            );
        }
        for (t, r) in &i.records {
            let data = if t == target {
                Leaf::directory(
                    &root.data.file,
                    t,
                    r.record.account.uid,
                    r.record.account.gid,
                    0o700,
                )?
            } else {
                Leaf::unrelated_data(
                    &root.data.file,
                    t,
                    r.record.account.uid,
                    r.record.account.gid,
                )?
            };
            i.data.insert(t.clone(), data);
            i.config.insert(
                t.clone(),
                Leaf::directory(&root.config.file, t, 0, r.record.account.gid, 0o750)?,
            );
        }
        i.current(root, None, None, None)?;
        Ok(i)
    }
    fn current(
        &self,
        root: &Root,
        extra_data: Option<&Leaf>,
        extra_config: Option<&Leaf>,
        extra_record: Option<&CStr>,
    ) -> Result<()> {
        let mut names: BTreeSet<_> = self.records.keys().map(|t| format!("{t}.json")).collect();
        if let Some(record) = extra_record {
            if !names.insert(record.to_str()?.to_owned()) {
                return Err(CHANGED.into());
            }
        }
        if native::names(&root.records.file, MAX_RECORDS + 1)? != names {
            return Err(CHANGED.into());
        }
        for r in self.records.values() {
            r.current(&root.records.file)?;
        }
        for o in self.objects.values() {
            o.current(&root.objects.file)?;
        }
        let check =
            |parent: &File, leaves: &BTreeMap<String, Leaf>, extra: Option<&Leaf>| -> Result<()> {
                let mut names: BTreeSet<_> = leaves.keys().cloned().collect();
                if let Some(v) = extra {
                    if !names.insert(v.leaf.to_str()?.to_owned()) {
                        return Err(CHANGED.into());
                    }
                    v.current(parent)?;
                }
                if native::names(parent, MAX_RECORDS + 1)? != names {
                    return Err(CHANGED.into());
                }
                for l in leaves.values() {
                    l.current(parent)?;
                }
                Ok(())
            };
        check(&root.data.file, &self.data, extra_data)?;
        check(&root.config.file, &self.config, extra_config)
    }
    fn account_available(&self, token: &str, account: &Account) -> Result<()> {
        if self.records.iter().any(|(t, r)| {
            t != token
                && (r.record.account.name == account.name
                    || r.record.account.uid == account.uid
                    || r.record.account.gid == account.gid)
        }) {
            return Err("dedicated service account is already claimed by another service".into());
        }
        Ok(())
    }
}

struct Witness(Sha256);
impl Witness {
    fn new() -> Self {
        Self::with_domain(b"Bundle.ServiceInstallAuthority.v1\0")
    }
    fn with_domain(domain: &[u8]) -> Self {
        let mut h = Self(Sha256::new());
        h.field(domain);
        h
    }
    fn field(&mut self, b: &[u8]) {
        self.0.update((b.len() as u64).to_be_bytes());
        self.0.update(b);
    }
    fn u64(&mut self, n: u64) {
        self.field(&n.to_be_bytes());
    }
    fn identity(&mut self, s: Stamp) {
        self.u64(s.id.mount);
        self.u64(u64::from(s.id.dev.0));
        self.u64(u64::from(s.id.dev.1));
        self.u64(s.id.ino);
        self.u64(u64::from(s.id.kind));
        self.u64(u64::from(s.uid));
        self.u64(u64::from(s.gid));
    }
    fn dir(&mut self, s: Stamp) {
        self.identity(s);
        self.u64(u64::from(s.mode));
    }
    fn file(&mut self, s: Stamp) {
        self.dir(s);
        self.u64(u64::from(s.links));
        self.u64(s.bytes);
        self.field(&s.modified.0.to_be_bytes());
        self.u64(u64::from(s.modified.1));
        self.field(&s.changed.0.to_be_bytes());
        self.u64(u64::from(s.changed.1));
    }
    fn finish(self) -> String {
        hex(&self.finish_bytes())
    }
    fn finish_bytes(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}
#[derive(Clone, Serialize)]
struct Paths {
    object: String,
    package: String,
    root: String,
    record: String,
    data: String,
    config: String,
    policy: String,
}
impl Paths {
    fn new(t: &str, d: &str) -> Self {
        let object = format!("{VAR}/objects/{d}");
        Self {
            package: format!("{object}/package.bundle"),
            root: format!("{object}/root"),
            object,
            record: format!("{VAR}/records/{t}.json"),
            data: format!("{VAR}/data/{t}"),
            config: format!("{ETC}/config/{t}"),
            policy: format!("{ETC}/policy/{t}.json"),
        }
    }
}
#[derive(Clone, Serialize)]
struct Plan {
    schema: u32,
    operation: &'static str,
    action: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    manifest: Manifest,
    manifest_sha256: String,
    artifact_sha256: String,
    policy_sha256: String,
    account: Account,
    effective: Effective,
    filesystem: &'static str,
    backend: &'static str,
    paths: Paths,
    authority_sha256: String,
    activation: bool,
}
#[derive(Serialize)]
pub(super) struct PlanReport {
    #[serde(flatten)]
    plan: Plan,
    pub(super) plan_sha256: String,
}
impl PlanReport {
    fn new(plan: Plan) -> Result<Self> {
        let bytes = serde_json::to_vec(&plan)?;
        let mut h = Sha256::new();
        h.update(b"Bundle.ServiceInstallPlan.v1\0");
        h.update(u64::try_from(bytes.len())?.to_be_bytes());
        h.update(&bytes);
        Ok(Self {
            plan,
            plan_sha256: hex(&h.finalize()),
        })
    }
}
struct Observation {
    policy: PolicyPin,
    account: AccountPin,
    inventory: Inventory,
    report: PlanReport,
}
impl Observation {
    fn capture(admin: &Admin, root: &Root, verified: &VerifiedServiceSnapshot) -> Result<Self> {
        root.current(admin)?;
        let p = verified.package();
        let publisher = hex(verified.require_signed()?);
        let digest = hex(p.digest());
        let manifest = p.manifest();
        let t = token(&manifest.id)?;
        let policy = PolicyPin::open(admin, &root.policy.file, &t)?;
        let effective = policy.policy.authorize(verified)?;
        let account = AccountPin::open(admin, &policy.policy)?;
        let stage_need = stage_headroom(verified)?;
        let inventory = Inventory::open(admin, root, &t, stage_need)?;
        admin.fd_headroom(stage_need)?;
        inventory.account_available(&t, &account.account)?;
        let manifest_sha256 = hex(&Sha256::digest(p.manifest_bytes()));
        let artifact_sha256 = hex(&materialize::source_sha(verified)?);
        let action = if let Some(r) = inventory.records.get(&t) {
            let v = &r.record;
            if v.id != manifest.id
                || v.sha256 != digest
                || v.publisher != publisher
                || v.account != account.account
                || v.manifest_sha256 != manifest_sha256
                || v.artifact_sha256 != artifact_sha256
                // The historical nofile limit is an activation-policy value, not
                // installed code identity. Current approval still binds fresh limits.
                || v.effective.resources != effective.resources
            {
                return Err("existing service record differs from exact requested installation; use explicit lifecycle operations".into());
            }
            let object = inventory.objects.get(&digest).ok_or(CHANGED)?;
            materialize::verify_object(
                admin,
                &root.objects.file,
                &object.leaf,
                &object.file,
                verified,
            )?;
            "already_installed"
        } else {
            if inventory.records.len() >= MAX_RECORDS {
                return Err("service record capacity reached".into());
            }
            native::ensure_absent(&root.objects.file, &native::name(&digest)?)?;
            native::ensure_absent(&root.data.file, &native::name(&t)?)?;
            native::ensure_absent(&root.config.file, &native::name(&t)?)?;
            "install"
        };
        let mut h = Witness::new();
        h.u64(root.store.var.mount_flags()?);
        h.u64(root.etc.mount_flags()?);
        for s in root.store.var.stamps().chain(root.etc.stamps()) {
            h.dir(s)
        }
        for l in [
            &root.objects,
            &root.records,
            &root.data,
            &root.config,
            &root.policy,
        ] {
            h.dir(l.stamp)
        }
        h.file(policy.stamp);
        h.file(account.passwd_stamp);
        h.file(account.group_stamp);
        for (t, r) in &inventory.records {
            h.field(t.as_bytes());
            h.file(r.stamp);
            let data = inventory.data.get(t).ok_or(CHANGED)?;
            if data.data_metadata_only {
                h.identity(data.stamp)
            } else {
                h.dir(data.stamp)
            }
            h.dir(inventory.config.get(t).ok_or(CHANGED)?.stamp);
            h.dir(
                inventory
                    .objects
                    .get(&r.record.sha256)
                    .ok_or(CHANGED)?
                    .stamp,
            );
        }
        h.field(action.as_bytes());
        let report = PlanReport::new(Plan {
            schema: 1,
            operation: "service_install",
            action,
            id: manifest.id.clone(),
            token: t.clone(),
            sha256: digest.clone(),
            publisher,
            manifest: manifest.clone(),
            manifest_sha256,
            artifact_sha256,
            policy_sha256: policy.sha256.clone(),
            account: account.account.clone(),
            effective,
            filesystem: bundle_fs::tree::NAME,
            backend: "systemd-root-directory-v1",
            paths: Paths::new(&t, &digest),
            authority_sha256: h.finish(),
            activation: false,
        })?;
        let seen = Self {
            policy,
            account,
            inventory,
            report,
        };
        seen.current(admin, root, None, None, None)?;
        if action == "install" {
            native::ensure_absent(&root.objects.file, &native::name(&digest)?)?;
        }
        Ok(seen)
    }
    fn current(
        &self,
        admin: &Admin,
        root: &Root,
        data: Option<&Leaf>,
        config: Option<&Leaf>,
        record: Option<&CStr>,
    ) -> Result<()> {
        root.current(admin)?;
        self.policy.current(&root.policy.file)?;
        self.inventory.current(root, data, config, record)?;
        root.current(admin)?;
        self.account.current()?;
        self.policy.current(&root.policy.file)
    }
}

/// One authenticated root caller, acquired before opening untrusted input.
pub(super) struct Administrator(Admin);
impl Administrator {
    pub(super) fn acquire() -> Result<Self> {
        Ok(Self(Admin::current_root()?))
    }
}
pub(super) fn validate_approval(
    digest: &str,
    publisher: &str,
    plan: &str,
    confirm: bool,
) -> Result<()> {
    if !confirm || !valid_sha(digest) || !valid_sha(publisher) || !valid_sha(plan) {
        return Err("service install requires exact lowercase digest, publisher, plan SHA-256 and --confirm".into());
    }
    Ok(())
}

/// Advisory, read-only plan against one verified artifact and the actual
/// administrator-owned policy/record snapshot. It never creates a lock/leaf.
pub(super) fn plan(
    admin: &Administrator,
    verified: &VerifiedServiceSnapshot,
) -> Result<PlanReport> {
    verified.require_signed()?;
    let root = Root::open(&admin.0, false)?;
    Ok(Observation::capture(&admin.0, &root, verified)?.report)
}
#[derive(Serialize)]
pub(super) struct InstallReceipt {
    schema: u32,
    operation: &'static str,
    pub(super) status: &'static str,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    plan_sha256: String,
    activation: bool,
    object_durable: bool,
    data_durable: bool,
    config_durable: bool,
    record_durable: bool,
    phase: &'static str,
    detail: Option<String>,
}
impl InstallReceipt {
    fn new(report: &PlanReport) -> Self {
        Self {
            schema: 1,
            operation: "service_install",
            status: "blocked",
            id: report.plan.id.clone(),
            token: report.plan.token.clone(),
            sha256: report.plan.sha256.clone(),
            publisher: report.plan.publisher.clone(),
            plan_sha256: report.plan_sha256.clone(),
            activation: false,
            object_durable: false,
            data_durable: false,
            config_durable: false,
            record_durable: false,
            phase: "preflight",
            detail: None,
        }
    }
    pub(super) fn exit_code(&self) -> i32 {
        match self.status {
            "installed" | "already_installed" => 0,
            "partial" | "publication_unknown" => 2,
            _ => 1,
        }
    }
}
fn new_leaf(parent: &File, leaf: &CStr, uid: u32, gid: u32, mode: u32) -> Result<Leaf> {
    native::ensure_absent(parent, leaf)?;
    let (file, mark) = native::create_dir(parent, leaf)?;
    mark.check_named(parent, leaf, &file)?;
    let owned = native::set_owner(&file, mark, uid, gid)?;
    owned.check_named(parent, leaf, &file)?;
    let fixed = native::set_mode(&file, owned, mode)?;
    fixed.dir(
        uid,
        Some(gid),
        Some(mode),
        Some(Stamp::fd(parent)?.id.mount),
    )?;
    fixed.check_named(parent, leaf, &file)?;
    file.sync_all()?;
    fixed.check_named(parent, leaf, &file)?;
    parent.sync_all()?;
    fixed.check_named(parent, leaf, &file)?;
    Ok(Leaf {
        file,
        stamp: fixed,
        leaf: leaf.to_owned(),
        data_metadata_only: false,
    })
}
fn sync_leaf(parent: &File, leaf: &Leaf) -> Result<()> {
    leaf.current(parent)?;
    leaf.file.sync_all()?;
    parent.sync_all()?;
    leaf.current(parent)
}
/// Exact root-only installation. The separately reviewed plan and both
/// expected artifact identities are checked before the first mutation.
/// Existing exact installation is a no-replace durability recheck, not repair.
/// A partial or uncertain publication stays visible for explicit inspection.
pub(super) fn install(
    authority: &Administrator,
    verified: &VerifiedServiceSnapshot,
    expected_digest: &str,
    expected_publisher: &str,
    expected_plan: &str,
    confirm: bool,
) -> Result<InstallReceipt> {
    validate_approval(expected_digest, expected_publisher, expected_plan, confirm)?;
    let p = verified.package();
    let publisher = hex(verified.require_signed()?);
    if expected_digest != hex(p.digest()) || expected_publisher != publisher {
        return Err(
            "service artifact digest or publisher differs from reviewed installation".into(),
        );
    }
    let admin = &authority.0;
    let root = Root::open(admin, true)?;
    let obs = Observation::capture(admin, &root, verified)?;
    if obs.report.plan_sha256 != expected_plan {
        return Err("service install plan changed; review and approve a fresh plan".into());
    }
    obs.current(admin, &root, None, None, None)?;
    let mut receipt = InstallReceipt::new(&obs.report);
    if obs.report.plan.action == "already_installed" {
        receipt.phase = "existing_durability";
        let check = (|| -> Result<()> {
            let obj = obs.inventory.objects.get(expected_digest).ok_or(CHANGED)?;
            materialize::sync_object(admin, &root.objects.file, &obj.leaf, &obj.file, verified)?;
            receipt.object_durable = true;
            let t = &obs.report.plan.token;
            sync_leaf(&root.data.file, obs.inventory.data.get(t).ok_or(CHANGED)?)?;
            receipt.data_durable = true;
            sync_leaf(
                &root.config.file,
                obs.inventory.config.get(t).ok_or(CHANGED)?,
            )?;
            receipt.config_durable = true;
            let r = obs.inventory.records.get(t).ok_or(CHANGED)?;
            r.current(&root.records.file)?;
            r.file.sync_all()?;
            root.records.file.sync_all()?;
            root.sync_ancestors(admin)?;
            r.current(&root.records.file)?;
            obs.current(admin, &root, None, None, None)?;
            receipt.record_durable = true;
            receipt.status = "already_installed";
            receipt.phase = "complete";
            Ok(())
        })();
        if let Err(error) = check {
            receipt.status = "publication_unknown";
            receipt.detail = Some(error.to_string());
        }
        return Ok(receipt);
    }
    let t = &obs.report.plan.token;
    let final_name = native::name(expected_digest)?;
    let data_name = native::name(t)?;
    let record_name = native::name(&format!("{t}.json"))?;
    // Before any stage creation all roots, target names and exact approved
    // authority must still match the read-only plan just recomputed under lock.
    native::ensure_absent(&root.objects.file, &final_name)?;
    native::ensure_absent(&root.data.file, &data_name)?;
    native::ensure_absent(&root.config.file, &data_name)?;
    native::ensure_absent(&root.records.file, &record_name)?;
    obs.current(admin, &root, None, None, None)?;
    root.sync_ancestors(admin)?;
    obs.current(admin, &root, None, None, None)?;
    admin.fd_headroom(stage_headroom(verified)?)?;
    let apply = (|| -> Result<()> {
        receipt.phase = "object_stage";
        receipt.status = "partial";
        let mut stage = materialize::Stage::create(&root.objects.file)?;
        stage.populate(admin, &root.objects.file, verified)?;
        obs.current(admin, &root, None, None, None)?;
        native::ensure_absent(&root.objects.file, &final_name)?;
        native::ensure_absent(&root.data.file, &data_name)?;
        native::ensure_absent(&root.config.file, &data_name)?;
        receipt.phase = "object_publish";
        receipt.status = "publication_unknown";
        let object_mark = match stage.publish(&root.objects.file, &final_name) {
            Ok(mark) => mark,
            Err(error) => {
                if !stage.attempted {
                    receipt.status = "partial";
                }
                return Err(error);
            }
        };
        receipt.object_durable = true;
        receipt.status = "partial";
        let object_current = || -> Result<()> {
            object_mark.check_named(&root.objects.file, &final_name, &stage.file)
        };
        obs.current(admin, &root, None, None, None)?;
        object_current()?;
        receipt.phase = "data_leaf";
        let data = new_leaf(
            &root.data.file,
            &data_name,
            obs.account.account.uid,
            obs.account.account.gid,
            0o700,
        )?;
        receipt.data_durable = true;
        obs.current(admin, &root, Some(&data), None, None)?;
        object_current()?;
        receipt.phase = "config_leaf";
        let config = new_leaf(
            &root.config.file,
            &data_name,
            0,
            obs.account.account.gid,
            0o750,
        )?;
        receipt.config_durable = true;
        obs.current(admin, &root, Some(&data), Some(&config), None)?;
        object_current()?;
        let plan = &obs.report.plan;
        let record = Record {
            schema: 1,
            id: plan.id.clone(),
            token: t.clone(),
            sha256: plan.sha256.clone(),
            publisher: plan.publisher.clone(),
            manifest_sha256: plan.manifest_sha256.clone(),
            artifact_sha256: plan.artifact_sha256.clone(),
            policy_sha256: plan.policy_sha256.clone(),
            install_plan_sha256: obs.report.plan_sha256.clone(),
            account: plan.account.clone(),
            effective: plan.effective.clone(),
        };
        record.validate(t)?;
        let bytes = serde_json::to_vec(&record)?;
        if bytes.len() as u64 > MAX_RECORD {
            return Err("service record exceeds bound".into());
        }
        receipt.phase = "record_stage";
        let stage_name = native::random_stage()?;
        let (mut file, before) = native::create_file(&root.records.file, &stage_name)?;
        file.write_all(&bytes)?;
        let written = Stamp::fd(&file)?;
        if written.id != before.id
            || written.uid != 0
            || written.gid != 0
            || written.links != 1
            || written.bytes != bytes.len() as u64
            || native::read_exact_bytes(&file, written)? != bytes
        {
            return Err(CHANGED.into());
        }
        written.check_named(&root.records.file, &stage_name, &file)?;
        let stamp = native::set_mode(&file, written, 0o600)?;
        stamp.check_named(&root.records.file, &stage_name, &file)?;
        file.sync_all()?;
        stamp.check_named(&root.records.file, &stage_name, &file)?;
        materialize::verify_object(
            admin,
            &root.objects.file,
            &final_name,
            &stage.file,
            verified,
        )?;
        root.sync_ancestors(admin)?;
        obs.current(admin, &root, Some(&data), Some(&config), Some(&stage_name))?;
        object_current()?;
        stamp.check_named(&root.records.file, &stage_name, &file)?;
        native::ensure_absent(&root.records.file, &record_name)?;
        receipt.phase = "record_publish";
        receipt.status = "publication_unknown";
        native::rename_noreplace(&root.records.file, &stage_name, &record_name)?;
        let after = Stamp::fd(&file)?;
        if (Stamp {
            changed: after.changed,
            ..stamp
        }) != after
        {
            return Err(CHANGED.into());
        }
        after.check_named(&root.records.file, &record_name, &file)?;
        native::ensure_absent(&root.records.file, &stage_name)?;
        root.records.file.sync_all()?;
        root.sync_ancestors(admin)?;
        after.check_named(&root.records.file, &record_name, &file)?;
        if native::read_exact_bytes(&file, after)? != bytes {
            return Err(CHANGED.into());
        }
        obs.current(admin, &root, Some(&data), Some(&config), Some(&record_name))?;
        object_current()?;
        after.check_named(&root.records.file, &record_name, &file)?;
        receipt.record_durable = true;
        receipt.status = "installed";
        receipt.phase = "complete";
        Ok(())
    })();
    if let Err(error) = apply {
        receipt.detail = Some(error.to_string());
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> Plan {
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "version": 1, "profile": "service", "id": "org.example.worker", "entrypoint": "bin/worker",
            "resources": {"network":"none", "cpu_quota_percent":50, "memory_max_bytes":67108864, "tasks_max":16}
        })).unwrap();
        let t = token(&manifest.id).unwrap();
        let digest = "a".repeat(64);
        Plan {
            schema: 1,
            operation: "service_install",
            action: "install",
            id: manifest.id.clone(),
            token: t.clone(),
            sha256: digest.clone(),
            publisher: "b".repeat(64),
            manifest_sha256: "c".repeat(64),
            artifact_sha256: "d".repeat(64),
            policy_sha256: "e".repeat(64),
            account: Account {
                name: policy::account_name(&t).unwrap(),
                uid: 995,
                gid: 995,
            },
            effective: Effective {
                resources: manifest.resources.clone(),
                limit_nofile: 256,
            },
            manifest,
            filesystem: "tree-v1",
            backend: "systemd-root-directory-v1",
            paths: Paths::new(&t, &digest),
            authority_sha256: "f".repeat(64),
            activation: false,
        }
    }

    #[test]
    fn approval_plan_binds_live_policy_state_and_exact_action() {
        let p = candidate();
        let original = PlanReport::new(p.clone()).unwrap();
        assert_eq!(
            original.plan_sha256,
            PlanReport::new(p.clone()).unwrap().plan_sha256
        );
        let mut changed = p.clone();
        changed.effective.limit_nofile = 257;
        assert_ne!(
            original.plan_sha256,
            PlanReport::new(changed).unwrap().plan_sha256
        );
        let mut existing = p.clone();
        existing.action = "already_installed";
        assert_ne!(
            original.plan_sha256,
            PlanReport::new(existing).unwrap().plan_sha256
        );
        let mut changed = p;
        changed.authority_sha256 = "0".repeat(64);
        assert_ne!(
            original.plan_sha256,
            PlanReport::new(changed).unwrap().plan_sha256
        );
        assert!(
            validate_approval(
                &original.plan.sha256,
                &original.plan.publisher,
                &original.plan_sha256,
                true
            )
            .is_ok()
        );
        assert!(
            validate_approval(
                &original.plan.sha256,
                &original.plan.publisher,
                &original.plan_sha256,
                false
            )
            .is_err()
        );
        assert!(
            validate_approval(
                &"A".repeat(64),
                &original.plan.publisher,
                &original.plan_sha256,
                true
            )
            .is_err()
        );
    }

    #[test]
    fn durable_receipt_promotes_only_verified_completion_status() {
        let report = PlanReport::new(candidate()).unwrap();
        let mut receipt = InstallReceipt::new(&report);
        assert_eq!(receipt.exit_code(), 1);
        receipt.status = "partial";
        assert_eq!(receipt.exit_code(), 2);
        receipt.status = "publication_unknown";
        assert_eq!(receipt.exit_code(), 2);
        receipt.status = "installed";
        assert_eq!(receipt.exit_code(), 0);
        receipt.status = "already_installed";
        assert_eq!(receipt.exit_code(), 0);
    }
}

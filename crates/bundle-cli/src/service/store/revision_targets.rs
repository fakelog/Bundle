//! Read-only native metadata and target authority for explicit revision
//! plans. The same original shared Store lock is retained throughout.
//! This is not manager/quiescence/definition proof, a public admission,
//! a mutation permit or another registry. A future writer must acquire
//! a new exclusive proof and compare the complete approved plan.
#![allow(dead_code)]

use super::{
    Administrator, DataConfigInventory, Leaf, LockState, RegistrationInventory, Root,
    SelectedDataPolicy, StoreLock, Witness,
    account::AccountPin,
    installed::verify_revision_claims,
    materialize::{StoredObject, source_sha},
    native::{self, CHANGED, Route},
    policy::{Effective, PolicyPin, hex, token},
    revisions::{Revision, RevisionId, RevisionRecord, State},
};
use bundle_core::{
    Result,
    service::{Network, Resources},
};
use bundle_format::service::VerifiedServiceSnapshot;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"Bundle.ServiceRevisionTargetAuthority.v1\0";
const READ_FD_RESERVE: usize = 128;

fn selected<'a>(
    registrations: &'a RegistrationInventory,
    id: &str,
    identity: &str,
) -> Result<&'a RevisionRecord> {
    let record = &registrations
        .record(identity)
        .ok_or("no canonical service registration for the requested ID")?
        .record;
    if record.id() != id || record.token() != identity || token(id)? != identity {
        return Err(CHANGED.into());
    }
    if record.state() != State::Installed || record.current().is_none() {
        return Err(
            "service registration is not installed; no revision transition available".into(),
        );
    }
    Ok(record)
}

fn require_shared(store: &StoreLock) -> Result<()> {
    if store.lock.get() != LockState::Shared {
        return Err(
            "service revision planning requires the original held shared Store lock".into(),
        );
    }
    Ok(())
}
fn frame_route(h: &mut Witness, label: &[u8], route: &Route) -> Result<()> {
    h.field(label);
    h.u64(route.mount_flags()?);
    h.u64(u64::try_from(route.stamps().count())?);
    for stamp in route.stamps() {
        h.dir(stamp);
    }
    Ok(())
}
fn frame_parent(h: &mut Witness, role: &[u8], parent: &Leaf) {
    h.field(role);
    h.dir(parent.stamp);
}
fn frame_selected(h: &mut Witness, old: &RevisionRecord) -> Result<()> {
    let current = old.current().ok_or(CHANGED)?;
    h.field(old.id().as_bytes());
    h.field(old.token().as_bytes());
    h.u64(old.generation());
    h.field(current.sha256().as_bytes());
    h.field(current.publisher().as_bytes());
    h.field(&Sha256::digest(old.canonical_bytes()));
    Ok(())
}
fn frame_metadata(
    h: &mut Witness,
    old: &RevisionRecord,
    registrations: &RegistrationInventory,
    top: &DataConfigInventory,
) -> Result<()> {
    frame_selected(h, old)?;
    registrations.frame_metadata(h)?;
    top.frame_revision_metadata(h)
}

/// Positive target admission is independent of the outgoing current code's
/// old policy/availability. The selected installed registration and its
/// actual account/data/config identities are retained, not replaced.
struct PositiveRegistration<'a> {
    admin: &'a Administrator,
    root: Root,
    registrations: RegistrationInventory,
    top: DataConfigInventory,
    token: String,
    policy: PolicyPin,
    account: AccountPin,
}
impl<'a> PositiveRegistration<'a> {
    fn capture(admin: &'a Administrator, id: &str) -> Result<Self> {
        let identity = token(id)?;
        let root = Root::open(&admin.0, false)?;
        let registrations =
            RegistrationInventory::capture(&admin.0, &root.records.file, READ_FD_RESERVE)?;
        selected(&registrations, id, &identity)?;
        let top = DataConfigInventory::capture(
            &root.data.file,
            &root.config.file,
            &registrations,
            SelectedDataPolicy::Strict(&identity),
        )?;
        admin.0.fd_headroom(READ_FD_RESERVE)?;
        let policy = PolicyPin::open(&admin.0, &root.policy.file, &identity)?;
        let account = AccountPin::open(&admin.0, &policy.policy)?;
        let proof = Self {
            admin,
            root,
            registrations,
            top,
            token: identity,
            policy,
            account,
        };
        proof.current()?;
        Ok(proof)
    }
    fn selected(&self) -> &RevisionRecord {
        // The immutable registration map and token are owned together.
        // Capture verified this exact installed canonical record.
        &self
            .registrations
            .record(&self.token)
            .expect("captured selected registration")
            .record
    }
    fn current(&self) -> Result<()> {
        require_shared(self.root.store_lock())?;
        self.root.current(&self.admin.0)?;
        self.registrations.current(&self.root.records.file)?;
        self.top
            .current(&self.root.data.file, &self.root.config.file)?;
        self.policy.current(&self.root.policy.file)?;
        self.account.current()?;
        let old = selected(&self.registrations, self.selected().id(), &self.token)?;
        if self.policy.policy.id != old.id() || &self.account.account != old.account() {
            return Err(
                "current service policy account differs from the registered account".into(),
            );
        }
        self.registrations
            .account_available(&self.token, &self.account.account)?;
        self.policy.current(&self.root.policy.file)?;
        self.root.current(&self.admin.0)?;
        require_shared(self.root.store_lock())
    }
    fn authorize(&self, snapshot: &VerifiedServiceSnapshot) -> Result<Effective> {
        let old = self.selected();
        if snapshot.package().manifest().id != old.id() || &self.account.account != old.account() {
            return Err(CHANGED.into());
        }
        self.policy.policy.authorize(snapshot)
    }
    fn frame(&self, operation: &[u8], facts: &TargetFacts) -> Result<Witness> {
        let mut h = Witness::with_domain(DOMAIN);
        h.field(operation);
        frame_route(&mut h, b"var-route", &self.root.store.var)?;
        frame_route(&mut h, b"etc-route", &self.root.etc)?;
        for (role, parent) in [
            (b"records".as_slice(), &self.root.records),
            (b"data".as_slice(), &self.root.data),
            (b"config".as_slice(), &self.root.config),
            (b"objects".as_slice(), &self.root.objects),
            (b"policy".as_slice(), &self.root.policy),
        ] {
            frame_parent(&mut h, role, parent);
        }
        frame_metadata(&mut h, self.selected(), &self.registrations, &self.top)?;
        h.field(b"current-policy");
        h.file(self.policy.stamp);
        h.field(self.policy.sha256.as_bytes());
        h.field(b"current-account");
        self.account.installed_witness(&mut h);
        h.field(self.account.account.name.as_bytes());
        h.u64(u64::from(self.account.account.uid));
        h.u64(u64::from(self.account.account.gid));
        facts.frame(&mut h);
        Ok(h)
    }
}

/// Exact facts derived from the actual held verified target and current
/// authorization. This is only a projection for the revision-plan H and
/// pure metadata transition. It carries no independent materialization
/// or manager authority.
#[derive(Eq, PartialEq)]
struct TargetFacts {
    identity: RevisionId,
    manifest_sha256: String,
    artifact_sha256: String,
    artifact_len: u64,
    effective: Effective,
}
impl TargetFacts {
    fn capture(
        snapshot: &VerifiedServiceSnapshot,
        artifact_sha256: &[u8; 32],
        effective: Effective,
    ) -> Result<Self> {
        let package = snapshot.package();
        let identity = RevisionId::new(&hex(package.digest()), &hex(snapshot.require_signed()?))?;
        let manifest_sha256 = hex(&Sha256::digest(package.manifest_bytes()));
        if &effective.resources != &package.manifest().resources
            || effective.resources.network != Network::None
            || !(32..=4096).contains(&effective.limit_nofile)
        {
            return Err(CHANGED.into());
        }
        Ok(Self {
            identity,
            manifest_sha256,
            artifact_sha256: hex(artifact_sha256),
            artifact_len: snapshot.len(),
            effective,
        })
    }
    fn current_claims(
        &self,
        snapshot: &VerifiedServiceSnapshot,
        effective: Effective,
    ) -> Result<()> {
        let package = snapshot.package();
        if self.identity.sha256() != hex(package.digest())
            || self.identity.publisher() != hex(snapshot.require_signed()?)
            || self.manifest_sha256 != hex(&Sha256::digest(package.manifest_bytes()))
            || self.artifact_len != snapshot.len()
            || self.effective != effective
            || &self.effective.resources != &package.manifest().resources
        {
            return Err(CHANGED.into());
        }
        // Raw artifact digest is checked against the very same immutable
        // snapshot on current_full, or against the original stored object.
        Ok(())
    }
    fn frame(&self, h: &mut Witness) {
        h.field(b"verified-target");
        h.field(self.identity.sha256().as_bytes());
        h.field(self.identity.publisher().as_bytes());
        h.field(self.manifest_sha256.as_bytes());
        h.field(self.artifact_sha256.as_bytes());
        h.u64(self.artifact_len);
        h.field(match self.effective.resources.network {
            Network::None => b"none",
        });
        h.u64(u64::from(self.effective.resources.cpu_quota_percent));
        h.u64(self.effective.resources.memory_max_bytes);
        h.u64(u64::from(self.effective.resources.tasks_max));
        h.u64(u64::from(self.effective.limit_nofile));
    }
}

/// Actual new signed source, retained sealed for the complete passive
/// plan; globally new D and actual literal native destination absence.
/// Neither outgoing current nor retired object files are opened.
pub(super) struct UpdateTarget<'a> {
    base: PositiveRegistration<'a>,
    snapshot: &'a VerifiedServiceSnapshot,
    facts: TargetFacts,
    authority: [u8; 32],
}
impl<'a> UpdateTarget<'a> {
    pub(super) fn capture(
        admin: &'a Administrator,
        id: &str,
        snapshot: &'a VerifiedServiceSnapshot,
    ) -> Result<Self> {
        token(id)?;
        snapshot.require_signed()?;
        if snapshot.package().manifest().id != id {
            return Err(
                "service update artifact ID differs from the requested registration".into(),
            );
        }
        let base = PositiveRegistration::capture(admin, id)?;
        let digest = hex(snapshot.package().digest());
        if base.registrations.reserved(&digest) {
            return Err(
                "service update digest is already reserved by a canonical registration".into(),
            );
        }
        native::ensure_absent(&base.root.objects.file, &native::name(&digest)?)?;
        let effective = base.authorize(snapshot)?;
        let facts = TargetFacts::capture(snapshot, &source_sha(snapshot)?, effective)?;
        let mut proof = Self {
            base,
            snapshot,
            facts,
            authority: [0; 32],
        };
        proof.authority = proof.witness()?;
        proof.current_custody()?;
        Ok(proof)
    }
    fn witness(&self) -> Result<[u8; 32]> {
        let mut h = self.base.frame(b"update", &self.facts)?;
        // The original actual objects parent is already bound above; the
        // named destination must remain truly absent in both checks.
        h.field(b"target-object-absent");
        Ok(h.finish_bytes())
    }
    fn require_absent(&self) -> Result<()> {
        if self
            .base
            .registrations
            .reserved(self.target_identity().sha256())
        {
            return Err(CHANGED.into());
        }
        native::ensure_absent(
            &self.base.root.objects.file,
            &native::name(self.target_identity().sha256())?,
        )
    }
    pub(super) fn administrator(&self) -> &Administrator {
        self.base.admin
    }
    pub(super) fn store_lock(&self) -> &StoreLock {
        self.base.root.store_lock()
    }
    pub(super) fn selected(&self) -> &RevisionRecord {
        self.base.selected()
    }
    pub(super) fn contains_installed_registration(&self, token: &str) -> bool {
        self.base
            .registrations
            .contains_installed_registration(token)
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority
    }
    pub(super) fn target_identity(&self) -> &RevisionId {
        &self.facts.identity
    }
    pub(super) fn target_manifest_sha256(&self) -> &str {
        &self.facts.manifest_sha256
    }
    pub(super) fn target_artifact_sha256(&self) -> &str {
        &self.facts.artifact_sha256
    }
    pub(super) fn target_resources(&self) -> &Resources {
        &self.facts.effective.resources
    }
    pub(super) fn current_policy_sha256(&self) -> &str {
        &self.base.policy.sha256
    }
    pub(super) fn current_limit_nofile_ceiling(&self) -> u32 {
        self.facts.effective.limit_nofile
    }
    pub(super) fn current_custody(&self) -> Result<()> {
        self.base.current()?;
        self.require_absent()?;
        self.facts
            .current_claims(self.snapshot, self.base.authorize(self.snapshot)?)?;
        if self.witness()? != self.authority {
            return Err(CHANGED.into());
        }
        self.require_absent()
    }
    pub(super) fn current_full(&self) -> Result<()> {
        self.current_custody()?;
        if hex(&source_sha(self.snapshot)?) != self.facts.artifact_sha256 {
            return Err(CHANGED.into());
        }
        self.current_custody()
    }
}

/// The exact actual selected previous revision only. Its original native
/// object, raw signed artifact and materialized tree are retained/checked
/// as in positive installed authority. Old policy/nofile/H remain the
/// immutable historical revision row, not approval to run it now.
pub(super) struct RollbackTarget<'a> {
    base: PositiveRegistration<'a>,
    object: Leaf,
    stored: StoredObject,
    facts: TargetFacts,
    authority: [u8; 32],
}
impl<'a> RollbackTarget<'a> {
    pub(super) fn capture(admin: &'a Administrator, id: &str) -> Result<Self> {
        let base = PositiveRegistration::capture(admin, id)?;
        let previous = base
            .selected()
            .previous()
            .ok_or("service registration has no exact previous revision")?;
        let object = Leaf::directory(&base.root.objects.file, previous.sha256(), 0, 0, 0o555)?;
        let stored = StoredObject::capture(
            &admin.0,
            &base.root.objects.file,
            &object.leaf,
            &object.file,
        )?;
        let effective = base.authorize(stored.snapshot())?;
        let facts = TargetFacts::capture(stored.snapshot(), stored.raw_sha(), effective)?;
        let mut proof = Self {
            base,
            object,
            stored,
            facts,
            authority: [0; 32],
        };
        proof.current_claims()?;
        proof.stored.current(
            &proof.base.admin.0,
            &proof.base.root.objects.file,
            &proof.object.leaf,
            &proof.object.file,
        )?;
        proof.authority = proof.witness()?;
        proof.current_custody()?;
        Ok(proof)
    }
    fn current_claims(&self) -> Result<()> {
        let snapshot = self.stored.snapshot();
        let previous = self.previous();
        if self.object.leaf.to_str()? != previous.sha256()
            || !self.base.registrations.reserved(previous.sha256())
            || hex(self.stored.raw_sha()) != self.facts.artifact_sha256
        {
            return Err(CHANGED.into());
        }
        self.facts
            .current_claims(snapshot, self.base.authorize(snapshot)?)?;
        verify_revision_claims(
            self.selected(),
            previous,
            &self.base.token,
            snapshot.package().manifest(),
            self.target_identity().sha256(),
            self.target_identity().publisher(),
            self.target_manifest_sha256(),
            self.target_artifact_sha256(),
        )
    }
    fn witness(&self) -> Result<[u8; 32]> {
        let mut h = self.base.frame(b"rollback", &self.facts)?;
        h.field(b"target-previous-original");
        h.field(self.object.leaf.as_bytes());
        h.dir(self.object.stamp);
        let [object, artifact, root] = self.stored.stamps();
        h.dir(object);
        h.file(artifact);
        h.dir(root);
        h.field(self.stored.raw_sha());
        Ok(h.finish_bytes())
    }
    pub(super) fn administrator(&self) -> &Administrator {
        self.base.admin
    }
    pub(super) fn store_lock(&self) -> &StoreLock {
        self.base.root.store_lock()
    }
    pub(super) fn selected(&self) -> &RevisionRecord {
        self.base.selected()
    }
    pub(super) fn previous(&self) -> &Revision {
        // This exact immutable row in the original retained record was
        // mandatory at capture; never synthesize a previous revision.
        self.selected()
            .previous()
            .expect("captured exact previous revision")
    }
    pub(super) fn contains_installed_registration(&self, token: &str) -> bool {
        self.base
            .registrations
            .contains_installed_registration(token)
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority
    }
    pub(super) fn target_identity(&self) -> &RevisionId {
        &self.facts.identity
    }
    pub(super) fn target_manifest_sha256(&self) -> &str {
        &self.facts.manifest_sha256
    }
    pub(super) fn target_artifact_sha256(&self) -> &str {
        &self.facts.artifact_sha256
    }
    pub(super) fn target_resources(&self) -> &Resources {
        &self.facts.effective.resources
    }
    pub(super) fn current_policy_sha256(&self) -> &str {
        &self.base.policy.sha256
    }
    pub(super) fn current_limit_nofile_ceiling(&self) -> u32 {
        self.facts.effective.limit_nofile
    }
    pub(super) fn current_custody(&self) -> Result<()> {
        self.base.current()?;
        self.object.current(&self.base.root.objects.file)?;
        self.stored.check_custody(
            &self.base.root.objects.file,
            &self.object.leaf,
            &self.object.file,
        )?;
        self.current_claims()?;
        if self.witness()? != self.authority {
            return Err(CHANGED.into());
        }
        self.stored.check_custody(
            &self.base.root.objects.file,
            &self.object.leaf,
            &self.object.file,
        )
    }
    pub(super) fn current_full(&self) -> Result<()> {
        self.current_custody()?;
        self.stored.current(
            &self.base.admin.0,
            &self.base.root.objects.file,
            &self.object.leaf,
            &self.object.file,
        )?;
        self.current_custody()
    }
}

/// Minimal historical registration route. Does not open the objects or
/// policy parent, require executable backing, read NSS or current account
/// database, or open a service's data directory for content/ACL inspection.
struct RemovalRoot {
    store: StoreLock,
    etc: Route,
    records: Leaf,
    data: Leaf,
    config: Leaf,
}
impl RemovalRoot {
    fn capture(admin: &Administrator) -> Result<Self> {
        let store = StoreLock::open(&admin.0, false)?;
        let etc = Route::fixed_from_admin(&admin.0, &["etc", "bundle-services"], false)?;
        let records = Leaf::directory(store.var.end(), "records", 0, 0, 0o700)?;
        let data = Leaf::directory(store.var.end(), "data", 0, 0, 0o700)?;
        let config = Leaf::directory(etc.end(), "config", 0, 0, 0o700)?;
        let root = Self {
            store,
            etc,
            records,
            data,
            config,
        };
        root.current(admin)?;
        Ok(root)
    }
    fn current(&self, admin: &Administrator) -> Result<()> {
        require_shared(&self.store)?;
        self.store.current(&admin.0)?;
        self.etc.current()?;
        self.records.current(self.store.var.end())?;
        self.data.current(self.store.var.end())?;
        self.config.current(self.etc.end())?;
        require_shared(&self.store)
    }
}

/// Historical logical removal preparation retains exact original
/// registration and complete numeric account/digest reservations plus
/// actual original protected top state/configuration identities. Missing
/// current policy, code, guard or NSS cannot invalidate this reduction,
/// but an inconsistent registration/top inventory is never adopted.
pub(super) struct RemoveTarget<'a> {
    admin: &'a Administrator,
    root: RemovalRoot,
    registrations: RegistrationInventory,
    top: DataConfigInventory,
    token: String,
    authority: [u8; 32],
}
impl<'a> RemoveTarget<'a> {
    pub(super) fn capture(admin: &'a Administrator, id: &str) -> Result<Self> {
        let identity = token(id)?;
        let root = RemovalRoot::capture(admin)?;
        let registrations =
            RegistrationInventory::capture(&admin.0, &root.records.file, READ_FD_RESERVE)?;
        selected(&registrations, id, &identity)?;
        let top = DataConfigInventory::capture(
            &root.data.file,
            &root.config.file,
            &registrations,
            SelectedDataPolicy::MetadataOnly,
        )?;
        admin.0.fd_headroom(READ_FD_RESERVE)?;
        let mut proof = Self {
            admin,
            root,
            registrations,
            top,
            token: identity,
            authority: [0; 32],
        };
        proof.authority = proof.witness()?;
        proof.current_custody()?;
        Ok(proof)
    }
    fn witness(&self) -> Result<[u8; 32]> {
        let mut h = Witness::with_domain(DOMAIN);
        h.field(b"remove");
        frame_route(&mut h, b"var-route", &self.root.store.var)?;
        frame_route(&mut h, b"etc-route", &self.root.etc)?;
        frame_parent(&mut h, b"records", &self.root.records);
        frame_parent(&mut h, b"data", &self.root.data);
        frame_parent(&mut h, b"config", &self.root.config);
        frame_metadata(&mut h, self.selected(), &self.registrations, &self.top)?;
        Ok(h.finish_bytes())
    }
    pub(super) fn administrator(&self) -> &Administrator {
        self.admin
    }
    pub(super) fn store_lock(&self) -> &StoreLock {
        &self.root.store
    }
    pub(super) fn selected(&self) -> &RevisionRecord {
        &self
            .registrations
            .record(&self.token)
            .expect("captured selected registration")
            .record
    }
    pub(super) fn contains_installed_registration(&self, token: &str) -> bool {
        self.registrations.contains_installed_registration(token)
    }
    pub(super) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority
    }
    pub(super) fn current_custody(&self) -> Result<()> {
        self.root.current(self.admin)?;
        self.registrations.current(&self.root.records.file)?;
        self.top
            .current(&self.root.data.file, &self.root.config.file)?;
        selected(&self.registrations, self.selected().id(), &self.token)?;
        if self.witness()? != self.authority {
            return Err(CHANGED.into());
        }
        self.root.current(self.admin)
    }
    pub(super) fn current_full(&self) -> Result<()> {
        // Historical reduction has no current-code/signature/admission
        // prerequisite, so its full proof is exactly the metadata custody.
        self.current_custody()
    }
}

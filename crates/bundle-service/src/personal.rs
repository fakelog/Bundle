use crate::directory::{Dir, LockedDir, hex};
use bundle_core::{
    Result,
    service::{Resources, validate_id},
};
use bundle_deploy::RevisionId;
use bundle_format::service::{self, VerifiedServiceSnapshot};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Component};

const RECORD: &str = "selection.json";
const MAX_RECORD: u64 = 128 * 1024;
const MAX_HISTORY: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Install,
    Update,
    Rollback,
    Remove,
}

#[derive(Debug, Serialize)]
pub struct Plan {
    scope: &'static str,
    pub operation: Operation,
    uid: u32,
    id: String,
    generation: u64,
    current: Option<RevisionId>,
    target: Option<RevisionId>,
    entrypoint: Option<String>,
    resources: Option<Resources>,
    prior_state_sha256: Option<String>,
}
impl Plan {
    pub fn hash(&self) -> Result<String> {
        let mut hash = Sha256::new();
        hash.update(b"Bundle.PersonalSelection.v1\0");
        hash.update(serde_json::to_vec(self)?);
        Ok(hex(&hash.finalize()))
    }
    fn confirm(&self, expected: &str) -> Result<()> {
        if self.hash()? != expected {
            return Err("personal service review changed; review again".into());
        }
        Ok(())
    }
}

/// A review of the exact selected signed artifact, not a launch authorization
/// or a report of a running process.
#[derive(Debug, Serialize)]
pub struct StartPlan {
    version: u32,
    scope: &'static str,
    operation: &'static str,
    uid: u32,
    id: String,
    generation: u64,
    revision: RevisionId,
    entrypoint: String,
    resources: Resources,
    selection_sha256: String,
}
impl StartPlan {
    pub fn hash(&self) -> Result<String> {
        let mut hash = Sha256::new();
        hash.update(b"Bundle.PersonalStart.v1\0");
        hash.update(serde_json::to_vec(self)?);
        Ok(hex(&hash.finalize()))
    }
}

/// A personal account's selection, not an authorization to start an executable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Selection {
    pub uid: u32,
    pub id: String,
    pub generation: u64,
    pub current: Option<RevisionId>,
    pub previous: Option<RevisionId>,
    pub history: Vec<RevisionId>,
}
fn required_option<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(de)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    uid: u32,
    id: String,
    generation: u64,
    #[serde(deserialize_with = "required_option")]
    current: Option<RevisionId>,
    #[serde(deserialize_with = "required_option")]
    previous: Option<RevisionId>,
    history: Vec<RevisionId>,
}
impl State {
    fn validate(&self, uid: u32, id: &str) -> Result<()> {
        let first = self
            .history
            .first()
            .ok_or("empty personal service history")?;
        let mut seen = std::collections::BTreeSet::new();
        if self.version != 1
            || self.uid != uid
            || self.id != id
            || self.generation == 0
            || self.history.len() > MAX_HISTORY
            || self.generation < self.history.len() as u64
            || (self.generation == 1 && (self.current.is_none() || self.previous.is_some()))
            || (self.generation == u64::MAX && self.current.is_some())
            || self
                .history
                .iter()
                .any(|r| r.publisher() != first.publisher() || !seen.insert(r.sha256()))
            || self
                .current
                .iter()
                .chain(&self.previous)
                .any(|r| !self.history.contains(r))
            || (self.previous.is_some()
                && (self.current.is_none() || self.previous == self.current))
        {
            return Err("invalid personal service selection".into());
        }
        Ok(())
    }
    fn selection(&self) -> Selection {
        Selection {
            uid: self.uid,
            id: self.id.clone(),
            generation: self.generation,
            current: self.current.clone(),
            previous: self.previous.clone(),
            history: self.history.clone(),
        }
    }
}

fn account(uid: [u32; 3], gid: [u32; 3]) -> Result<u32> {
    if uid[0] == 0
        || gid[0] == 0
        || uid.iter().any(|x| *x != uid[0])
        || gid.iter().any(|x| *x != gid[0])
    {
        return Err("personal services require an ordinary non-root account".into());
    }
    Ok(uid[0])
}

/// The literal passwd home (not a caller-selected HOME/XDG override) anchors
/// this store. No system service records or administrator policies are used.
pub struct PersonalStore {
    uid: u32,
    home: Dir,
}
impl PersonalStore {
    pub fn open() -> Result<Self> {
        let (mut r, mut e, mut s, mut gr, mut ge, mut gs) = (0, 0, 0, 0, 0, 0);
        // SAFETY: six disjoint output pointers.
        if unsafe { libc::getresuid(&mut r, &mut e, &mut s) } != 0
            || unsafe { libc::getresgid(&mut gr, &mut ge, &mut gs) } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let uid = account([r, e, s], [gr, ge, gs])?;
        let path = bundle_permissions::account_home_path(uid)?;
        let mut home = Dir(File::open("/")?);
        home.check(uid, true, false)?;
        for c in path.components() {
            if let Component::Normal(part) = c {
                home = home
                    .child(part, uid, false, true, false)?
                    .ok_or("account home does not exist")?;
            }
        }
        home.check(uid, false, false)?;
        Ok(Self { uid, home })
    }
    fn base(&self, create: bool) -> Result<Option<Dir>> {
        let mut dir = Dir(self.home.0.try_clone()?);
        for part in [".local", "state", "bundle", "personal-services-v1"] {
            let Some(next) = dir.child(
                part.as_ref(),
                self.uid,
                create,
                false,
                part == "personal-services-v1",
            )?
            else {
                return Ok(None);
            };
            dir = next;
        }
        Ok(Some(dir))
    }
    fn lookup(&self, id: &str, create: bool) -> Result<Option<LockedService>> {
        validate_id(id)?;
        let Some(base) = self.base(create)? else {
            return Ok(None);
        };
        let Some(dir) = base.child(id.as_ref(), self.uid, create, false, true)? else {
            return Ok(None);
        };
        Ok(Some(LockedService {
            uid: self.uid,
            id: id.to_owned(),
            dir: LockedDir::acquire(dir)?,
        }))
    }
    pub fn list(&self) -> Result<Vec<Selection>> {
        let mut result = Vec::new();
        let Some(base) = self.base(false)? else {
            return Ok(result);
        };
        for (i, entry) in rustix::fs::Dir::read_from(&base.0)?.enumerate() {
            if i > 4097 {
                return Err("too many personal service directories".into());
            }
            let entry = entry?;
            let id = entry.file_name().to_str()?;
            if matches!(id, "." | "..") {
                continue;
            }
            if let Some(selection) = self.info(id)?
                && selection.current.is_some()
            {
                result.push(selection);
            }
        }
        result.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(result)
    }
    pub fn info(&self, id: &str) -> Result<Option<Selection>> {
        let Some(service) = self.lookup(id, false)? else {
            return Ok(None);
        };
        Ok(service.state()?.map(|state| state.selection()))
    }
    pub fn plan_start(&self, id: &str) -> Result<StartPlan> {
        self.lookup(id, false)?
            .ok_or("personal service not installed")?
            .plan_start()
    }
    pub fn plan_install(&self, snapshot: &VerifiedServiceSnapshot) -> Result<Plan> {
        let id = &snapshot.package().manifest().id;
        match self.lookup(id, false)? {
            Some(service) => service.plan_install(snapshot),
            None => plan(self.uid, id, None, Operation::Install, Some(snapshot)),
        }
    }
    pub fn apply_install(
        &self,
        snapshot: &VerifiedServiceSnapshot,
        expected: &str,
    ) -> Result<Selection> {
        // Review before provisioning directories; recheck under the selected service lock.
        self.plan_install(snapshot)?.confirm(expected)?;
        self.lookup(&snapshot.package().manifest().id, true)?
            .ok_or("cannot create personal service store")?
            .apply_install(snapshot, expected)
    }
    pub fn plan_rollback(&self, id: &str) -> Result<Plan> {
        self.lookup(id, false)?
            .ok_or("personal service not installed")?
            .plan_rollback()
    }
    pub fn apply_rollback(&self, id: &str, expected: &str) -> Result<Selection> {
        self.lookup(id, false)?
            .ok_or("personal service not installed")?
            .apply_rollback(expected)
    }
    pub fn plan_remove(&self, id: &str) -> Result<Plan> {
        self.lookup(id, false)?
            .ok_or("personal service not installed")?
            .plan_remove()
    }
    pub fn apply_remove(&self, id: &str, expected: &str) -> Result<Selection> {
        self.lookup(id, false)?
            .ok_or("personal service not installed")?
            .apply_remove(expected)
    }
}

fn plan(
    uid: u32,
    id: &str,
    state: Option<&State>,
    operation: Operation,
    target: Option<&VerifiedServiceSnapshot>,
) -> Result<Plan> {
    validate_id(id)?;
    let revision = target.map(RevisionId::from_service).transpose()?;
    if let Some(snapshot) = target
        && snapshot.package().manifest().id != id
    {
        return Err("personal service identity changed".into());
    }
    let current = state.and_then(|s| s.current.clone());
    if revision.is_some() && revision == current {
        return Err("personal service revision already selected".into());
    }
    let generation = state.map_or(0, |s| s.generation);
    if generation == u64::MAX || (generation == u64::MAX - 1 && operation != Operation::Remove) {
        return Err("personal service generation exhausted".into());
    }
    if let (Some(s), Some(r)) = (state, revision.as_ref()) {
        if r.publisher() != s.history[0].publisher() {
            return Err("personal service publisher changed".into());
        }
        if operation == Operation::Update && s.history.contains(r) {
            return Err("retained revision requires explicit rollback".into());
        }
        if s.history.len() == MAX_HISTORY && !s.history.contains(r) {
            return Err("personal service revision capacity exhausted".into());
        }
    }
    Ok(Plan {
        scope: "personal-user",
        operation,
        uid,
        id: id.to_owned(),
        generation,
        current,
        target: revision,
        entrypoint: target.map(|s| s.package().manifest().entrypoint.clone()),
        resources: target.map(|s| s.package().manifest().resources.clone()),
        prior_state_sha256: state
            .map(|s| serde_json::to_vec(s).map(|bytes| hex(&Sha256::digest(bytes))))
            .transpose()?,
    })
}
struct LockedService {
    uid: u32,
    id: String,
    dir: LockedDir,
}
impl LockedService {
    fn state(&self) -> Result<Option<State>> {
        let Some(file) = self.dir.0.read(RECORD, self.uid)? else {
            return Ok(None);
        };
        if file.metadata()?.len() > MAX_RECORD {
            return Err("personal service record too large".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD
            || bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{')
        {
            return Err("invalid personal service record".into());
        }
        let state: State = serde_json::from_slice(&bytes)?;
        state.validate(self.uid, &self.id)?;
        Ok(Some(state))
    }
    fn object_name(revision: &RevisionId) -> String {
        format!(
            "object-{}-{}.bundle",
            revision.sha256(),
            revision.publisher()
        )
    }
    fn checked_object(
        &self,
        mut file: File,
        revision: &RevisionId,
    ) -> Result<VerifiedServiceSnapshot> {
        let snapshot = service::verify(&mut file)?;
        if snapshot.package().manifest().id != self.id
            || RevisionId::from_service(&snapshot)? != *revision
        {
            return Err("personal service object changed".into());
        }
        Ok(snapshot)
    }
    fn snapshot(&self, revision: &RevisionId) -> Result<VerifiedServiceSnapshot> {
        self.checked_object(
            self.dir
                .0
                .read(&Self::object_name(revision), self.uid)?
                .ok_or("stored personal revision missing")?,
            revision,
        )
    }
    fn plan_start(&self) -> Result<StartPlan> {
        let state = self.state()?.ok_or("personal service not installed")?;
        let revision = state
            .current
            .as_ref()
            .ok_or("personal service not installed")?;
        let snapshot = self.snapshot(revision)?;
        let manifest = snapshot.package().manifest();
        Ok(StartPlan {
            version: 1,
            scope: "personal-user",
            operation: "start",
            uid: self.uid,
            id: self.id.clone(),
            generation: state.generation,
            revision: revision.clone(),
            entrypoint: manifest.entrypoint.clone(),
            resources: manifest.resources.clone(),
            selection_sha256: hex(&Sha256::digest(serde_json::to_vec(&state)?)),
        })
    }
    fn plan_install(&self, snapshot: &VerifiedServiceSnapshot) -> Result<Plan> {
        let state = self.state()?;
        let operation = if state.as_ref().and_then(|s| s.current.as_ref()).is_some() {
            Operation::Update
        } else {
            Operation::Install
        };
        plan(
            self.uid,
            &self.id,
            state.as_ref(),
            operation,
            Some(snapshot),
        )
    }
    fn plan_rollback(&self) -> Result<Plan> {
        let state = self.state()?.ok_or("personal service not installed")?;
        let previous = state
            .previous
            .as_ref()
            .ok_or("no previous personal revision")?;
        let snapshot = self.snapshot(previous)?;
        plan(
            self.uid,
            &self.id,
            Some(&state),
            Operation::Rollback,
            Some(&snapshot),
        )
    }
    fn plan_remove(&self) -> Result<Plan> {
        let state = self
            .state()?
            .filter(|s| s.current.is_some())
            .ok_or("personal service not installed")?;
        plan(self.uid, &self.id, Some(&state), Operation::Remove, None)
    }
    fn select(&self, plan: Plan) -> Result<Selection> {
        let mut state = self.state()?.unwrap_or(State {
            version: 1,
            uid: self.uid,
            id: self.id.clone(),
            generation: 0,
            current: None,
            previous: None,
            history: Vec::new(),
        });
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or("personal service generation exhausted")?;
        state.previous = if plan.target.is_some() {
            state.current.take()
        } else {
            None
        };
        state.current = plan.target;
        if let Some(r) = &state.current
            && !state.history.contains(r)
        {
            state.history.push(r.clone());
        }
        state.validate(self.uid, &self.id)?;
        self.dir
            .0
            .publish(RECORD, true, |f| Ok(serde_json::to_writer(f, &state)?))?;
        Ok(state.selection())
    }
    fn apply_install(
        &self,
        snapshot: &VerifiedServiceSnapshot,
        expected: &str,
    ) -> Result<Selection> {
        let plan = self.plan_install(snapshot)?;
        plan.confirm(expected)?;
        let revision = plan.target.as_ref().ok_or("missing personal revision")?;
        let name = Self::object_name(revision);
        if let Some(file) = self.dir.0.read(&name, self.uid)? {
            self.checked_object(file, revision)?;
        } else {
            self.dir
                .0
                .publish(&name, false, |f| snapshot.copy_bundle(f))?;
        }
        self.select(plan)
    }
    fn apply_rollback(&self, expected: &str) -> Result<Selection> {
        let plan = self.plan_rollback()?;
        plan.confirm(expected)?;
        self.select(plan)
    }
    fn apply_remove(&self, expected: &str) -> Result<Selection> {
        let plan = self.plan_remove()?;
        plan.confirm(expected)?;
        self.select(plan)
    }
}
#[cfg(test)]
#[path = "personal_tests.rs"]
mod tests;

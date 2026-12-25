//! The v2 UI witness is a short-lived capability, never persisted or inferred
//! from the state displayed in a dialog. The exact choices FD is unlocked
//! during UI and reused for the answer, not looked up again by name.
use super::{Policy, ReviewedState, ReviewedStates};
use crate::native_choice::{self, PreparedRecord, SavedLeaf};
use bundle_core::Result;
use std::{collections::BTreeMap, fs::File, sync::Arc};

const LOCK: &str = "permission-choices.lock";
const CHANGED: &str = "permission choices changed during consent; reopen the package";

pub(super) struct Choices {
    saved: SavedLeaf,
}
impl Choices {
    fn open(policy: &Policy) -> Result<Arc<Self>> {
        let file = policy.private_lock_file(LOCK)?;
        Ok(Arc::new(Self {
            saved: SavedLeaf::from_pin(policy, LOCK, file)?,
        }))
    }
    pub(super) fn file(&self) -> &File {
        &self.saved.file
    }
    pub(super) fn original(&self) -> crate::system_profile::FileStamp {
        self.saved.original()
    }
    pub(super) fn current(&self, policy: &Policy) -> Result<()> {
        self.saved.current(policy, LOCK)?;
        policy.validate_lock(LOCK, &self.saved.file)
    }
    pub(super) fn locked<T>(
        &self,
        policy: &Policy,
        operation: impl FnOnce(&File) -> Result<T>,
    ) -> Result<T> {
        self.current(policy)?;
        let fd = &self.saved.file;
        fd.try_lock()
            .map_err(|_| "permission choices busy; reopen the package")?;
        let result = (|| {
            self.current(policy)?;
            let value = operation(fd)?;
            self.current(policy)?;
            Ok(value)
        })();
        fd.unlock()?;
        result
    }
}

struct OriginalMarker {
    name: String,
    leaf: Option<SavedLeaf>,
}
impl OriginalMarker {
    fn capture(policy: &Policy, name: String) -> Result<Self> {
        let leaf = native_choice::pin_marker(policy, &name)?
            .map(|fd| SavedLeaf::from_pin(policy, &name, fd))
            .transpose()?;
        let this = Self { name, leaf };
        this.current(policy)?;
        Ok(this)
    }
    fn current(&self, policy: &Policy) -> Result<()> {
        match &self.leaf {
            Some(saved) => saved.current(policy, &self.name),
            None if !native_choice::marker(policy, &self.name)? => Ok(()),
            None => Err(CHANGED.into()),
        }
    }
}

struct Nonce {
    name: String,
    record: PreparedRecord,
    bytes: Option<[u8; 32]>,
}
impl Nonce {
    fn value(record: &PreparedRecord, dir: &File, name: &str) -> Result<Option<[u8; 32]>> {
        record
            .sample(dir, name)?
            .map(|(_, bytes)| bytes.try_into().map_err(|_| CHANGED.into()))
            .transpose()
    }
    fn capture(policy: &Policy, key: &str) -> Result<Option<Self>> {
        if !crate::system_profile::required_revision::eligible(key) {
            return Ok(None);
        }
        let name = format!("required-revision-{key}");
        let dir = policy.profile.as_deref().ok_or(CHANGED)?;
        policy.validate_held_profile(dir)?;
        let record = native_choice::prepare_record_with(dir, &name, 32, |pin, mark, flags, _| {
            policy.reopen_native_choice(pin, mark, flags)
        })?;
        let bytes = Self::value(&record, dir, &name)?;
        policy.validate_held_profile(dir)?;
        Ok(Some(Self {
            name,
            record,
            bytes,
        }))
    }
    fn current(&self, policy: &Policy) -> Result<()> {
        let dir = policy.profile.as_deref().ok_or(CHANGED)?;
        policy.validate_held_profile(dir)?;
        if Self::value(&self.record, dir, &self.name)? != self.bytes {
            return Err(CHANGED.into());
        }
        policy.validate_held_profile(dir)
    }
}

pub(super) struct PendingRow {
    markers: [OriginalMarker; 3],
    revision: Option<Nonce>,
}
impl PendingRow {
    fn capture(policy: &Policy, key: &str, state: ReviewedState) -> Result<Self> {
        if !policy.required.iter().any(|k| k == key) {
            return Err(CHANGED.into());
        }
        let grant = OriginalMarker::capture(policy, key.to_owned())?;
        let decided = OriginalMarker::capture(policy, format!("decided-{key}"))?;
        let retry = OriginalMarker::capture(policy, format!("retry-{key}"))?;
        if grant.leaf.is_some()
            || !matches!(
                (state, decided.leaf.is_some(), retry.leaf.is_some()),
                (ReviewedState::Undecided, false, false)
                    | (ReviewedState::RetryPending, true, true)
            )
        {
            return Err(CHANGED.into());
        }
        let row = Self {
            markers: [grant, decided, retry],
            revision: Nonce::capture(policy, key)?,
        };
        row.current(policy)?;
        Ok(row)
    }
    /// Gate the FIRST actual per-row cutover as well as the preflight.
    /// Later cutovers validate the newly published revision/tombstone, not
    /// the state invalidated by this very transaction. A failed original
    /// comparison stays failed for all remaining reduction attempts.
    pub(super) fn run<T, G>(
        &self,
        policy: &Policy,
        guard: impl Fn() -> Result<G>,
        body: impl FnOnce(&dyn Fn() -> Result<G>) -> Result<T>,
    ) -> Result<T> {
        let checked = std::cell::Cell::new(None);
        let check = || -> Result<G> {
            let held = guard()?;
            match checked.get() {
                Some(false) => return Err(CHANGED.into()),
                None => {
                    let result = self.current(policy);
                    checked.set(Some(result.is_ok()));
                    result?;
                }
                Some(true) => {}
            }
            Ok(held)
        };
        self.current(policy)?;
        body(&check)
    }
    pub(super) fn current(&self, policy: &Policy) -> Result<()> {
        for marker in &self.markers {
            marker.current(policy)?;
        }
        if let Some(v) = &self.revision {
            v.current(policy)?;
        }
        Ok(())
    }
}

pub(super) type Rows = BTreeMap<String, PendingRow>;
pub(super) struct NativeConsent {
    pub(super) choices: Arc<Choices>,
    pub(super) overlays: Rows,
}
impl NativeConsent {
    pub(super) fn open(policy: &Policy) -> Result<Option<Self>> {
        policy
            .profile_contract
            .requires_native_local()
            .then(|| -> Result<Self> {
                Ok(Self {
                    choices: Choices::open(policy)?,
                    overlays: Rows::new(),
                })
            })
            .transpose()
    }
    pub(super) fn capture(policy: &Policy, pending: &ReviewedStates) -> Result<Rows> {
        pending
            .iter()
            .map(|(k, s)| Ok((k.clone(), PendingRow::capture(policy, k, *s)?)))
            .collect()
    }
    pub(super) fn validate(&self, policy: &Policy) -> Result<()> {
        self.choices.current(policy)?;
        for row in self.overlays.values() {
            row.current(policy)?;
        }
        self.choices.current(policy)
    }
}

pub(super) fn choices<T>(
    policy: &Policy,
    native: Option<&NativeConsent>,
    op: impl FnOnce(&File) -> Result<T>,
) -> Result<T> {
    match native {
        Some(n) => n.choices.locked(policy, op),
        None => op(&policy.choices_lock()?),
    }
}

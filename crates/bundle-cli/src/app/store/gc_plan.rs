//! Explicit local garbage-collection approval; never used by automatic or
//! legacy GC. Registry-changing Bundle commands obey the same store flock.
use super::{
    Store, check_private, data_home,
    durable::{Authority, RegistryWitness},
    is_digest, parse_registry, plain_read, registry_bytes,
};
use bundle_core::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};

const USAGE: &str =
    "bundle app gc --dry-run --json\nbundle app gc --apply-plan PLAN --expected-plan-sha256 SHA";
const MAX_PLAN: u64 = 256 << 10;
const MAX_ENTRIES: usize = 4_096;
const MAX_CANDIDATES: usize = 128;
const MAX_MEMBER: u64 = 4 << 30;
const MAX_WORK: u64 = 16 << 30;
const SCHEMA: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    device: u64,
    inode: u64,
}
impl Key {
    fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    key: Key,
    logical_bytes: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    mode: u32,
}
impl Stamp {
    fn of(metadata: &Metadata) -> Self {
        Self {
            key: Key::of(metadata),
            logical_bytes: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
            mode: metadata.mode() & 0o7777,
        }
    }

    fn candidate(metadata: &Metadata) -> Option<Self> {
        // SAFETY: geteuid has no arguments.
        (metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.nlink() == 1
            && metadata.mode() & 0o7077 == 0
            && metadata.mode() & 0o400 != 0
            && (64..=MAX_MEMBER).contains(&metadata.len()))
        .then(|| Self::of(metadata))
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    digest: String,
    file_sha256: String,
    file: Stamp,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    store: Key,
    objects: Option<Key>,
}
#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Excluded {
    registered: usize,
    unknown_name: usize,
    not_private_regular: usize,
    not_verified: usize,
}
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
enum Approval {
    #[serde(rename = "REVIEW_REQUIRED")]
    ReviewRequired,
}
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: u32,
    status: Approval,
    registry_sha256: Option<String>,
    scope: Option<Scope>,
    logical_bytes: u64,
    excluded: Excluded,
    candidates: Vec<Candidate>,
}
impl Plan {
    fn new(scope: Option<Scope>, registry_sha256: Option<String>) -> Self {
        Self {
            schema: SCHEMA,
            status: Approval::ReviewRequired,
            registry_sha256,
            scope,
            logical_bytes: 0,
            excluded: Excluded::default(),
            candidates: Vec::new(),
        }
    }
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
fn private_directory(path: &Path) -> io::Result<File> {
    check_private(path)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let m = directory.metadata()?;
    // SAFETY: geteuid has no arguments.
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a private directory",
        ));
    }
    Ok(directory)
}

struct View {
    scope: Scope,
    registry_sha256: Option<String>,
    objects: Option<File>,
}
impl View {
    /// Inspect the names anchored to the locked store inode, not user paths.
    fn open(store: &Store) -> Result<Self> {
        let anchor = fd_path(&store.directory);
        let root = store.directory.metadata()?;
        if Key::of(&store.root.symlink_metadata()?) != Key::of(&root) {
            return Err("store directory moved during inspection".into());
        }
        let bytes = registry_bytes(&anchor)?;
        if parse_registry(bytes.as_deref())? != store.registry {
            return Err("registry changed during inspection".into());
        }
        let objects = match private_directory(&anchor.join("objects")) {
            Ok(directory) => Some(directory),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let object_key = objects
            .as_ref()
            .map(|o| o.metadata().map(|m| Key::of(&m)))
            .transpose()?;
        Ok(Self {
            scope: Scope {
                store: Key::of(&root),
                objects: object_key,
            },
            registry_sha256: bytes.as_deref().map(sha),
            objects,
        })
    }
    fn matches(&self, plan: &Plan) -> bool {
        plan.scope.as_ref() == Some(&self.scope) && self.registry_sha256 == plan.registry_sha256
    }
}

fn reachable(store: &Store) -> BTreeSet<&str> {
    store
        .entries()
        .values()
        .flat_map(|entry| {
            std::iter::once(&entry.active)
                .chain(&entry.previous)
                .map(|r| r.digest.as_str())
        })
        .collect()
}
fn checked_candidate(path: &Path, digest: &str, expected: Stamp) -> Result<Candidate> {
    let mut source = plain_read(path)?;
    if Stamp::candidate(&source.metadata()?) != Some(expected) {
        return Err("object identity changed before verification".into());
    }
    let package = bundle_runtime::verify(&mut source)?;
    if package.key() != digest {
        return Err("object digest does not match its name".into());
    }
    source.rewind()?;
    let mut hasher = Sha256::new();
    if io::copy(
        &mut (&mut source).take(expected.logical_bytes + 1),
        &mut hasher,
    )? != expected.logical_bytes
        || Stamp::candidate(&source.metadata()?) != Some(expected)
        || stamp_name(path)? != Some(expected)
    {
        return Err("object changed while being verified".into());
    }
    Ok(Candidate {
        digest: digest.to_owned(),
        file_sha256: format!("{:x}", hasher.finalize()),
        file: expected,
    })
}
fn stamp_name(path: &Path) -> io::Result<Option<Stamp>> {
    path.symlink_metadata().map(|m| Stamp::candidate(&m))
}

fn dry_run() -> Result<Plan> {
    Store::with_read(|some| {
        let Some(store) = some else {
            return Ok(Plan::new(None, None));
        };
        let view = View::open(store)?;
        let mut plan = Plan::new(Some(view.scope), view.registry_sha256);
        let Some(objects) = view.objects else {
            return Ok(plan);
        };
        let reachable = reachable(store);
        let dir = fd_path(&objects);
        let mut verified_bytes = 0u64;
        for (index, entry) in fs::read_dir(&dir)?.enumerate() {
            if index >= MAX_ENTRIES {
                return Err("store exceeds the 4096-entry review limit; no plan produced".into());
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(digest) = name.to_str().filter(|s| is_digest(s)) else {
                plan.excluded.unknown_name += 1;
                continue;
            };
            if reachable.contains(digest) {
                plan.excluded.registered += 1;
                continue;
            }
            let path = dir.join(digest);
            let Some(stamp) = stamp_name(&path)? else {
                plan.excluded.not_private_regular += 1;
                continue;
            };
            if verified_bytes == 0 {
                crate::ops::check_package_verifier_scratch()?;
            }
            verified_bytes += stamp.logical_bytes;
            if verified_bytes > MAX_WORK {
                return Err("store exceeds the 16 GiB review limit; no plan produced".into());
            }
            let Ok(candidate) = checked_candidate(&path, digest, stamp) else {
                plan.excluded.not_verified += 1;
                continue;
            };
            if plan.candidates.len() >= MAX_CANDIDATES {
                return Err(
                    "store exceeds the 128-candidate review limit; no plan produced".into(),
                );
            }
            plan.logical_bytes += stamp.logical_bytes;
            plan.candidates.push(candidate);
        }
        plan.candidates
            .sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
        Ok(plan)
    })
}

fn read_plan(path: &Path, expected_sha: &str) -> Result<Plan> {
    if !is_digest(expected_sha) {
        return Err("expected-plan-sha256 must be a lowercase SHA-256".into());
    }
    let mut file = plain_read(path)?;
    let before = Stamp::of(&file.metadata()?);
    if before.logical_bytes > MAX_PLAN {
        return Err("GC plan exceeds the 256 KiB limit".into());
    }
    let mut raw = Vec::new();
    (&mut file).take(MAX_PLAN + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 != before.logical_bytes || Stamp::of(&file.metadata()?) != before {
        return Err("GC plan changed while reading".into());
    }
    if sha(&raw) != expected_sha {
        return Err("GC plan does not match the expected raw SHA-256".into());
    }
    let plan: Plan = serde_json::from_slice(&raw)?;
    if canonical(&plan)? != raw {
        return Err("GC plan is not the exact canonical review JSON".into());
    }
    if plan.schema != SCHEMA
        || plan.candidates.len() > MAX_CANDIDATES
        || plan.registry_sha256.as_ref().is_some_and(|h| !is_digest(h))
        || (plan.scope.is_none() && plan.registry_sha256.is_some())
        || (!plan.candidates.is_empty()
            && !plan.scope.as_ref().is_some_and(|s| s.objects.is_some()))
    {
        return Err("invalid GC plan scope, schema or candidate count".into());
    }
    let mut last = None;
    let mut bytes = 0;
    for c in &plan.candidates {
        if !is_digest(&c.digest)
            || !is_digest(&c.file_sha256)
            || last.is_some_and(|previous: &str| previous >= c.digest.as_str())
            || !(64..=MAX_MEMBER).contains(&c.file.logical_bytes)
        {
            return Err("invalid or duplicate GC candidate".into());
        }
        last = Some(c.digest.as_str());
        bytes += c.file.logical_bytes;
        if bytes > MAX_WORK {
            return Err("GC plan exceeds the verification limit".into());
        }
    }
    if bytes != plan.logical_bytes {
        return Err("invalid GC plan total".into());
    }
    Ok(plan)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Applied,
    Stale,
    IoError,
    Partial,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Durability {
    NotApplicable,
    Synced,
    Uncertain,
}

#[derive(Debug, Serialize)]
struct Outcome<'a> {
    schema: u32,
    status: Status,
    reason: Option<&'static str>,
    removed: Vec<&'a str>,
    remaining: Option<Vec<&'a str>>,
    removed_logical_bytes: u64,
    durability: Durability,
}
impl<'a> Outcome<'a> {
    fn empty(status: Status, reason: Option<&'static str>) -> Self {
        let no_attempts = status == Status::Stale;
        Self {
            schema: SCHEMA,
            status,
            reason,
            removed: Vec::new(),
            remaining: if no_attempts { None } else { Some(Vec::new()) },
            removed_logical_bytes: 0,
            durability: Durability::NotApplicable,
        }
    }
    fn stale(reason: &'static str) -> Self {
        Self::empty(Status::Stale, Some(reason))
    }
    fn not_removed(reason: &'static str, candidates: &'a [Candidate]) -> Self {
        let mut value = Self::empty(Status::IoError, Some(reason));
        value.remaining = Some(candidates.iter().map(|c| c.digest.as_str()).collect());
        value
    }
}

#[derive(Clone, Copy)]
enum DeleteError {
    Changed,
    Unlink,
}

fn remove_reviewed<'a>(
    candidates: &'a [Candidate],
    mut remove_one: impl FnMut(&Candidate) -> std::result::Result<(), DeleteError>,
    sync: impl FnOnce() -> io::Result<()>,
) -> Outcome<'a> {
    let mut outcome = Outcome::empty(Status::Applied, None);
    for (index, c) in candidates.iter().enumerate() {
        if let Err(error) = remove_one(c) {
            let (empty_status, reason) = match error {
                DeleteError::Changed => (Status::Stale, "candidate_changed_before_unlink"),
                DeleteError::Unlink => (Status::IoError, "unlink_failed"),
            };
            outcome.status = if outcome.removed.is_empty() {
                empty_status
            } else {
                Status::Partial
            };
            outcome.reason = Some(reason);
            outcome.remaining = Some(
                candidates[index..]
                    .iter()
                    .map(|c| c.digest.as_str())
                    .collect(),
            );
            break;
        }
        outcome.removed.push(&c.digest);
        outcome.removed_logical_bytes += c.file.logical_bytes;
    }
    if !outcome.removed.is_empty() {
        if sync().is_ok() {
            outcome.durability = Durability::Synced;
        } else {
            outcome.status = Status::Partial;
            outcome.reason = Some(if outcome.reason.is_some() {
                "removal_interrupted_and_directory_sync_failed"
            } else {
                "directory_sync_failed"
            });
            outcome.durability = Durability::Uncertain;
        }
    }
    outcome
}

fn apply_locked<'a>(store: &Store, plan: &'a Plan) -> Outcome<'a> {
    let Ok(view) = View::open(store) else {
        return Outcome::stale("store_cannot_be_rechecked");
    };
    if !view.matches(plan) {
        return Outcome::stale("store_or_registry_changed");
    }
    if plan.candidates.is_empty() {
        return Outcome::empty(Status::Applied, None);
    }
    let Some(objects) = view.objects else {
        return Outcome::stale("object_directory_changed");
    };
    let objects = Arc::new(objects);
    // Retain the already locked root and reviewed objects directory. A plan
    // may be observed after interrupted publication in another process;
    // mere visibility of the new registry does not authorize deletion.
    let Ok(authority) = Authority::capture_existing(
        store.configured.clone(),
        &store.directory,
        Arc::clone(&objects),
    ) else {
        return Outcome::stale("store_directory_authority_changed_or_unavailable");
    };
    let Ok((registry, witness)) = RegistryWitness::capture(&store.directory) else {
        return Outcome::stale("registry_cannot_be_rechecked");
    };
    if registry != store.registry || witness.raw_bytes().map(sha) != plan.registry_sha256 {
        return Outcome::stale("store_or_registry_changed");
    }
    let reachable = reachable(store);
    let object_dir = fd_path(&objects);
    if crate::ops::check_package_verifier_scratch().is_err() {
        return Outcome::stale("verifier_scratch_is_not_safe");
    }
    // Validate the entire reviewed set before the first unlink. Do not
    // enumerate or add new candidates. Legacy GC uses this same store flock.
    for expected in &plan.candidates {
        if reachable.contains(expected.digest.as_str()) {
            return Outcome::stale("candidate_is_registered");
        }
        let path = object_dir.join(&expected.digest);
        match checked_candidate(&path, &expected.digest, expected.file) {
            Ok(verified) if &verified == expected => (),
            _ => return Outcome::stale("candidate_missing_changed_or_unverified"),
        }
    }
    let check_scope = || -> Result<()> {
        authority.check_full(&store.directory)?;
        witness.full(&store.directory)?;
        if !View::open(store).is_ok_and(|current| current.matches(plan)) {
            return Err("store or registry changed after review".into());
        }
        witness.check(&store.directory)?;
        authority.check_full(&store.directory)
    };
    if check_scope().is_err() {
        return Outcome::stale("store_or_registry_changed");
    }
    // No publisher custody, no provisioning. Confirm the exact registry
    // (including absence) and all actual directory edges before any unlink.
    if witness.sync(&store.directory).is_err() || authority.barrier(&store.directory).is_err() {
        return Outcome::not_removed(
            "registry_or_store_durability_not_confirmed",
            &plan.candidates,
        );
    }
    if check_scope().is_err() {
        return Outcome::stale("store_or_registry_changed");
    }
    for candidate in &plan.candidates {
        if !stamp_name(&object_dir.join(&candidate.digest)).is_ok_and(|s| s == Some(candidate.file))
        {
            return Outcome::stale("candidate_missing_or_changed_before_removal");
        }
    }
    remove_reviewed(
        &plan.candidates,
        |candidate| {
            let path = object_dir.join(&candidate.digest);
            // External modifications are not serialized by the Bundle flock.
            // Refuse observed changes immediately; no race-proof unlink/CAS claim.
            if authority.check_full(&store.directory).is_err()
                || witness.check(&store.directory).is_err()
                || !stamp_name(&path).is_ok_and(|s| s == Some(candidate.file))
            {
                return Err(DeleteError::Changed);
            }
            fs::remove_file(path).map_err(|_| DeleteError::Unlink)
        },
        || {
            check_scope().map_err(|e| io::Error::other(e.to_string()))?;
            objects.sync_all()?;
            check_scope().map_err(|e| io::Error::other(e.to_string()))
        },
    )
}

fn apply(plan: &Plan) -> Result<Outcome<'_>> {
    let configured = data_home()?;
    let root = configured.join("bundle-store");
    let directory = match private_directory(&root) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound && plan.scope.is_none() => {
            return Ok(Outcome::empty(Status::Applied, None));
        }
        Err(_) => return Ok(Outcome::stale("store_missing_or_unreadable")),
    };
    directory.lock()?;
    let registry = match super::read_registry(&fd_path(&directory)) {
        Ok(registry) => registry,
        Err(_) => return Ok(Outcome::stale("store_cannot_be_rechecked")),
    };
    let store = Store {
        objects: root.join("objects"),
        configured,
        root,
        directory: std::sync::Arc::new(directory),
        registry,
        // The GC plan retains its independent existing-only deletion
        // authority. apply_locked captures the held durability proof only
        // for a nonempty approved plan, not an activation transaction.
        mutation: None,
        poisoned: std::cell::Cell::new(false),
    };
    Ok(apply_locked(&store, plan))
}

fn output(value: &impl Serialize) -> Result<()> {
    let bytes = canonical(value)?;
    if bytes.len() as u64 > MAX_PLAN {
        return Err("GC review JSON exceeds the output limit".into());
    }
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

pub(in crate::app) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [mode, json] if mode == "--dry-run" && json == "--json" => output(&dry_run()?),
        [mode, path, flag, expected]
            if mode == "--apply-plan" && flag == "--expected-plan-sha256" =>
        {
            let expected = expected
                .to_str()
                .ok_or("expected-plan-sha256 must be ASCII")?;
            let plan = read_plan(Path::new(path), expected)?;
            let report = apply(&plan)?;
            output(&report)?;
            if report.status != Status::Applied {
                std::process::exit(1)
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reviewed(labels: &[&str]) -> Vec<Candidate> {
        labels
            .iter()
            .map(|label| Candidate {
                digest: (*label).to_owned(),
                file_sha256: "0".repeat(64),
                file: Stamp {
                    key: Key {
                        device: 1,
                        inode: 1,
                    },
                    logical_bytes: 64,
                    mtime: (0, 0),
                    ctime: (0, 0),
                    mode: 0o400,
                },
            })
            .collect()
    }

    #[test]
    fn unlink_error_leaves_exact_remaining_set_and_syncs_successful_unlink() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("one"), b"synthetic").unwrap();
        fs::create_dir(tmp.path().join("two")).unwrap();
        fs::write(tmp.path().join("three"), b"not attempted").unwrap();
        let candidates = reviewed(&["one", "two", "three"]);
        let result = remove_reviewed(
            &candidates,
            |c| fs::remove_file(tmp.path().join(&c.digest)).map_err(|_| DeleteError::Unlink),
            || File::open(tmp.path())?.sync_all(),
        );
        assert_eq!(result.status, Status::Partial);
        assert_eq!(result.reason, Some("unlink_failed"));
        assert_eq!(result.removed, ["one"]);
        assert_eq!(result.remaining.unwrap(), ["two", "three"]);
        assert_eq!(result.removed_logical_bytes, 64);
        assert_eq!(result.durability, Durability::Synced);
        assert!(!tmp.path().join("one").exists());
        assert!(tmp.path().join("two").is_dir());
        assert_eq!(
            fs::read(tmp.path().join("three")).unwrap(),
            b"not attempted"
        );
    }

    #[test]
    fn sync_failure_after_unlink_reports_visible_progress_not_durability() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("only");
        fs::write(&target, b"synthetic").unwrap();
        let candidates = reviewed(&["only"]);
        let result = remove_reviewed(
            &candidates,
            |_| fs::remove_file(&target).map_err(|_| DeleteError::Unlink),
            || Err(io::Error::other("controlled sync error")),
        );
        assert_eq!(result.status, Status::Partial);
        assert_eq!(result.reason, Some("directory_sync_failed"));
        assert_eq!(result.removed, ["only"]);
        assert_eq!(result.remaining.unwrap().len(), 0);
        assert_eq!(result.durability, Durability::Uncertain);
        assert!(!target.exists());
    }

    #[test]
    fn observed_late_identity_change_stops_without_touching_later_files() {
        let candidates = reviewed(&["first", "changed", "later"]);
        let result = remove_reviewed(
            &candidates,
            |c| match c.digest.as_str() {
                "first" => Ok(()),
                "changed" => Err(DeleteError::Changed),
                _ => panic!("GC continued after a changed candidate"),
            },
            || Ok(()),
        );
        assert_eq!(result.status, Status::Partial);
        assert_eq!(result.removed, ["first"]);
        assert_eq!(result.remaining.unwrap(), ["changed", "later"]);
        assert_eq!(result.durability, Durability::Synced);
    }
}

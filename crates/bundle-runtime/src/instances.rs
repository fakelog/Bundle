use crate::{shared, snapshot, verify, verify_snapshot};
use bundle_core::Result;
use bundle_format::Package;
use bundle_fs::tree;
use bundle_permissions::{
    Policy, instances as leases,
    live_control::{ControlReply, ControlRequest, ControlStatus, LiveEntry, opaque_token},
};
use serde::Serialize;
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    time::{Duration, Instant},
};

const LIMIT: usize = 1024;

pub struct InstanceTarget {
    digest: [u8; 32],
    identity: Option<(String, Option<[u8; 32]>)>,
}

impl InstanceTarget {
    pub fn file(file: &mut File, expected: Option<&str>) -> Result<Self> {
        if leases::uid() == 0 {
            return Err("instance management must run as the target non-root user".into());
        }
        let package = verify_snapshot(file)?;
        if expected.is_some_and(|value| value != package.key()) {
            return Err("package SHA-256 does not match expected digest".into());
        }
        Ok(Self {
            digest: package.digest,
            identity: Some((package.manifest.id, package.publisher)),
        })
    }

    pub fn digest(key: &str) -> Result<Self> {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("expected exact package SHA-256".into());
        }
        let mut digest = [0; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16)?;
        }
        Ok(Self {
            digest,
            identity: None,
        })
    }

    fn key(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn matches(&self, p: &Package) -> bool {
        p.digest == self.digest
            && self
                .identity
                .as_ref()
                .is_none_or(|(id, key)| &p.manifest.id == id && &p.publisher == key)
    }
}

#[derive(Serialize)]
pub struct InstanceReport {
    pub schema: u32,
    pub sha256: String,
    pub verified: usize,
    pub unknown: usize,
    pub stale_ignored: usize,
    pub snapshot_lease: &'static str,
    pub coverage: &'static str,
}

impl InstanceReport {
    fn new(target: &InstanceTarget) -> Self {
        Self {
            schema: 1,
            sha256: target.key(),
            verified: 0,
            unknown: 0,
            stale_ignored: 0,
            snapshot_lease: "unknown",
            coverage: "verified_supervisors_lower_bound",
        }
    }
}

#[derive(Serialize)]
pub struct StopReport {
    pub schema: u32,
    pub before: InstanceReport,
    pub after: InstanceReport,
    pub requested: usize,
    pub observed_exit: usize,
    pub pending: usize,
    pub timeout: usize,
    pub unknown: usize,
    pub complete: bool,
}

#[derive(Debug, Eq, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    uid: u32,
    nlink: u64,
}

impl From<Metadata> for Identity {
    fn from(m: Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mode: m.mode(),
            uid: m.uid(),
            nlink: m.nlink(),
        }
    }
}

/// Extra immutable-metadata witness for the actual peer executable, kept
/// separately from the unchanged legacy candidate identity.
#[derive(Eq, PartialEq)]
struct TreeExecutableStamp {
    identity: Identity,
    gid: u32,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl TreeExecutableStamp {
    fn read(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err("tree supervisor executable not regular".into());
        }
        Ok(Self {
            gid: meta.gid(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            identity: Identity::from(meta),
        })
    }
}

/// Retain the original peer pin and authenticated read descriptor for the
/// actual verified sealed tree. Neither a pathname nor a metadata-only
/// observation may stand in for these held bytes at the stop cutover.
struct TreePeerImage {
    pin: File,
    image: File,
    stamp: snapshot::TreeSnapshotStamp,
    proof: leases::TreePeerProof,
    executable: TreeExecutableStamp,
}
impl TreePeerImage {
    fn current(&self, peer: &leases::Peer) -> Result<()> {
        self.proof.current(peer)?;
        if snapshot::TreeSnapshotStamp::read(&self.image)? != self.stamp
            || !self.stamp.matches_pin(&self.pin)?
            || !self.stamp.matches_pin(self.proof.snapshot())?
            || TreeExecutableStamp::read(self.proof.executable())? != self.executable
        {
            return Err("supervisor tree snapshot changed".into());
        }
        self.proof.current(peer)
    }
}

/// Select the new provisional sealed lane only for a bounded anonymous
/// native shmem candidate. If it fails, the exact preexisting legacy
/// verifier remains available, but cannot accept an actual tree package.
/// A successful provisional lane also cannot broaden legacy large policy.
fn tree_candidate(pin: &File) -> Option<(File, snapshot::TreeSnapshotStamp)> {
    let meta = pin.metadata().ok()?;
    if !meta.is_file()
        || meta.nlink() != 0
        || meta.uid() != leases::uid()
        || !(64..=tree::MAX_PACKAGE_BYTES).contains(&meta.len())
    {
        return None;
    }
    let mut fs = std::mem::MaybeUninit::uninit();
    // SAFETY: fstatfs on the exact held O_PATH pin.
    if unsafe { libc::fstatfs(pin.as_raw_fd(), fs.as_mut_ptr()) } != 0
        || unsafe { fs.assume_init() }.f_type as libc::c_long != libc::TMPFS_MAGIC
    {
        return None;
    }
    let image = crate::system_apps::reopen_anonymous_inspection_snapshot(pin).ok()?;
    let stamp = snapshot::TreeSnapshotStamp::read(&image).ok()?;
    stamp.matches_pin(pin).ok()?.then_some((image, stamp))
}

struct Candidate {
    name: OsString,
    file: File,
    lock: leases::Owner,
    peer: leases::Peer,
    lease: Identity,
    snapshot: Identity,
    tree_image: Option<TreePeerImage>,
    exe: Identity,
}

impl Candidate {
    fn verify(
        name: OsString,
        file: File,
        lock: leases::Owner,
        target: &InstanceTarget,
    ) -> Result<Self> {
        let lease = Identity::from(leases::check_file(&file)?);
        let peer = leases::Peer::open(lock.pid)?;
        if leases::supervisor(&file)? != Some(lock) {
            return Err("supervisor lease changed".into());
        }
        let pin = peer.snapshot(lock.offset)?;
        let original = Identity::from(pin.metadata()?);
        let (mut image, tree_stamp) = match tree_candidate(&pin) {
            Some((image, stamp)) => (image, Some(stamp)),
            None => (
                shared::validated_snapshot(&pin, None)?.ok_or("invalid immutable snapshot")?,
                None,
            ),
        };
        let package = verify(&mut image)?;
        if !target.matches(&package) {
            return Err("supervisor snapshot digest differs".into());
        }
        let tree_image = if package.filesystem == tree::NAME {
            let stamp = tree_stamp.ok_or("invalid immutable tree-v1 snapshot")?;
            stamp.require_package(&package)?;
            if package.publisher.is_none() {
                return Err("unsigned tree-v1 supervisor".into());
            }
            let proof = peer.tree_proof(lock.offset)?;
            let executable = TreeExecutableStamp::read(proof.executable())?;
            let held = TreePeerImage {
                pin,
                image,
                stamp,
                proof,
                executable,
            };
            held.current(&peer)?;
            Some(held)
        } else {
            // Fully sealed large memfds are an exception ONLY for actual
            // tree packages. Keep the legacy >64 MiB mode requirement
            // even where this provisional reader happened to work.
            if tree_stamp.is_some()
                && original.len > snapshot::MEMFD_THRESHOLD
                && original.mode & 0o777 != 0o400
            {
                return Err("invalid legacy immutable snapshot".into());
            }
            None
        };
        let metadata = if let Some(tree_image) = &tree_image {
            // The actual peer and self executable pins come from the same
            // genuine proc custody as the snapshot. No raw alias can make
            // a different supervisor look like the current CLI inode.
            let pinned = tree_image.proof.executable();
            let meta = pinned.metadata()?;
            if !meta.is_file() {
                return Err("supervisor executable not regular".into());
            }
            if !tree_image.proof.current_cli_executable() {
                let mut executable = crate::system_apps::reopen_inspection_input(pinned)?;
                if TreeExecutableStamp::read(&executable)? != tree_image.executable
                    || !target.matches(&verify(&mut executable)?)
                    || TreeExecutableStamp::read(&executable)? != tree_image.executable
                    || TreeExecutableStamp::read(pinned)? != tree_image.executable
                {
                    return Err("supervisor executable differs".into());
                }
            }
            tree_image.current(&peer)?;
            meta
        } else {
            let exe = peer.executable()?;
            let metadata = exe.metadata()?;
            if !metadata.is_file() {
                return Err("supervisor executable not regular".into());
            }
            let self_exe = fs::metadata("/proc/self/exe")?;
            // Legacy exact current CLI inode or verified embedded artifact.
            if metadata.dev() != self_exe.dev() || metadata.ino() != self_exe.ino() {
                let mut image = File::open(format!("/proc/self/fd/{}", exe.as_raw_fd()))?;
                if !target.matches(&verify(&mut image)?) {
                    return Err("supervisor executable differs".into());
                }
            }
            metadata
        };
        let candidate = Self {
            name,
            file,
            lock,
            peer,
            lease,
            snapshot: original,
            tree_image,
            exe: Identity::from(metadata),
        };
        candidate.recheck()?;
        Ok(candidate)
    }

    fn recheck(&self) -> Result<()> {
        if Identity::from(leases::check_file(&self.file)?) != self.lease
            || leases::supervisor(&self.file)? != Some(self.lock)
        {
            return Err("supervisor lease changed".into());
        }
        if let Some(tree_image) = &self.tree_image {
            // No fresh proc target opens at all while byte-zero request
            // locks may exist in this process.
            tree_image.current(&self.peer)?;
            if Identity::from(tree_image.proof.executable().metadata()?) != self.exe {
                return Err("supervisor executable changed".into());
            }
        } else {
            self.peer.validate()?;
            if Identity::from(self.peer.snapshot(self.lock.offset)?.metadata()?) != self.snapshot
                || Identity::from(self.peer.executable()?.metadata()?) != self.exe
            {
                return Err("supervisor identity changed".into());
            }
            self.peer.validate()?;
        }
        if leases::supervisor(&self.file)? != Some(self.lock) {
            return Err("supervisor lease changed".into());
        }
        Ok(())
    }

    fn exited(&self) -> Result<bool> {
        // A PID exit is not proof the application received our request or
        // that all of its resources disappeared. Require both observations.
        Ok(self.peer.exited()? && leases::supervisor(&self.file)?.is_none())
    }
}

fn profile(target: &InstanceTarget) -> Result<Option<File>> {
    Policy::existing_profile(&target.digest)?
        .map(|path| leases::open_profile(&path))
        .transpose()
}

fn scan(target: &InstanceTarget, writable: bool) -> Result<(InstanceReport, Vec<Candidate>)> {
    if leases::uid() == 0 {
        return Err("instance management must run as the target non-root user".into());
    }
    let mut report = InstanceReport::new(target);
    let Some(profile) = (match profile(target) {
        Ok(p) => p,
        Err(_) => {
            report.unknown += 1;
            return Ok((report, Vec::new()));
        }
    }) else {
        report.snapshot_lease = "absent";
        return Ok((report, Vec::new()));
    };
    scan_pinned(target, writable, &profile, false)
}

fn scan_pinned(
    target: &InstanceTarget,
    writable: bool,
    profile: &File,
    strict: bool,
) -> Result<(InstanceReport, Vec<Candidate>)> {
    let mut report = InstanceReport::new(target);
    let mut candidates = Vec::new();
    let dir = match if strict {
        leases::open_live_dir(profile)
    } else {
        leases::open_dir(profile)
    } {
        Ok(dir) => dir,
        Err(_) => {
            report.unknown += 1;
            report.snapshot_lease = snapshot_state(profile);
            return Ok((report, candidates));
        }
    };
    if let Some(dir) = dir {
        let entries = match fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) {
            Ok(entries) => entries,
            Err(_) => {
                report.unknown += 1;
                report.snapshot_lease = snapshot_state(profile);
                return Ok((report, candidates));
            }
        };
        let mut inodes = HashSet::new();
        let mut duplicate_pids = HashSet::new();
        let mut pids = HashSet::new();
        for (i, entry) in entries.enumerate() {
            if i >= LIMIT {
                // The scan has no completeness guarantee beyond this bound.
                report.unknown += 1;
                break;
            }
            let result = (|| -> Result<Option<Candidate>> {
                let name = entry?.file_name();
                if !leases::lease_name(&name) {
                    return Err("unexpected instance entry".into());
                }
                // Pin before opening for I/O; don't open unexpected devices
                // or FIFOs from directory entries. Drop this O_PATH pin now,
                // before any byte-zero request lock can exist.
                let pin = if strict {
                    leases::pin_live_lease(&dir, &name)?
                } else {
                    leases::open_at(&dir, &name, libc::O_PATH | libc::O_NOFOLLOW)?
                };
                let m = leases::check_file(&pin)?;
                let mut options = OpenOptions::new();
                options
                    .read(true)
                    .write(writable)
                    .custom_flags(libc::O_NONBLOCK);
                let file = options.open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
                if Identity::from(leases::check_file(&file)?) != Identity::from(m) {
                    return Err("instance file changed".into());
                }
                drop(pin);
                let meta = file.metadata()?;
                if !inodes.insert((meta.dev(), meta.ino())) {
                    return Err("duplicate instance inode".into());
                }
                let Some(lock) = leases::supervisor(&file)? else {
                    return Ok(None);
                };
                if !pids.insert(lock.pid) {
                    duplicate_pids.insert(lock.pid);
                    return Err("duplicate supervisor record".into());
                }
                Candidate::verify(name, file, lock, target).map(Some)
            })();
            match result {
                Ok(Some(candidate)) => candidates.push(candidate),
                Ok(None) => report.stale_ignored += 1,
                Err(_) => report.unknown += 1,
            }
        }
        candidates.retain(|candidate| {
            if duplicate_pids.contains(&candidate.lock.pid) {
                report.unknown += 1;
                false
            } else {
                true
            }
        });
    }
    report.verified = candidates.len();
    report.snapshot_lease = snapshot_state(profile);
    Ok((report, candidates))
}

fn snapshot_state(profile: &File) -> &'static str {
    match shared::has_live_reader(profile) {
        Ok(true) => "present",
        Ok(false) => "absent",
        Err(_) => "unknown",
    }
}

pub fn instances(target: &InstanceTarget) -> Result<InstanceReport> {
    scan(target, false).map(|(report, _)| report)
}

/// Explicit cooperative shutdown only. There is no external signal, PID
/// kill, escalation or registry change here; the supervisor sees a byte-zero
/// lock and acts on its own child. This function must not be invoked from
/// launch/revoke/untrust paths.
pub fn stop_instances(target: &InstanceTarget) -> Result<StopReport> {
    let (before, candidates) = scan(target, true)?;
    let mut requested = 0;
    let mut observed_exit = 0;
    let mut pending = 0;
    let mut unknown = 0;
    let mut waiting = Vec::new();
    // Scan has closed all temporary opens of each lease inode before this
    // loop. Retain the exact request FD until after the bounded wait.
    for candidate in candidates {
        if candidate.recheck().is_err() {
            if candidate.exited().unwrap_or(false) {
                observed_exit += 1;
            } else {
                unknown += 1;
            }
            continue;
        }
        match leases::request_stop(&candidate.file) {
            Ok(()) => {
                requested += 1;
                // Check the original supervisor is still there. A request
                // lock is not an acknowledgement.
                if candidate.recheck().is_err() {
                    if candidate.exited().unwrap_or(false) {
                        observed_exit += 1;
                    } else {
                        unknown += 1;
                    }
                    // Withdraw an unconfirmed request, without implying it
                    // could not already have been observed.
                    continue;
                }
                waiting.push(candidate);
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EACCES) | Some(libc::EAGAIN)
                ) =>
            {
                pending += 1
            }
            Err(_) => unknown += 1,
        }
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    // Keep even exited candidates' request descriptors open until this
    // loop finishes; do not reopen their inodes in the same process.
    let mut observed = vec![false; waiting.len()];
    loop {
        for (candidate, exited) in waiting.iter().zip(observed.iter_mut()) {
            if !*exited && candidate.exited().unwrap_or(false) {
                *exited = true;
                observed_exit += 1;
            }
        }
        if observed.iter().all(|done| *done) || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let timeout = observed.iter().filter(|done| !**done).count();
    drop(waiting); // all request locks released before any rescan
    let after = instances(target)?;
    let complete = before.unknown == 0
        && before.snapshot_lease != "unknown"
        && before.verified == observed_exit
        && pending == 0
        && timeout == 0
        && unknown == 0
        && after.verified == 0
        && after.unknown == 0
        && after.snapshot_lease == "absent";
    Ok(StopReport {
        schema: 1,
        before,
        after,
        requested,
        observed_exit,
        pending,
        timeout,
        unknown,
        complete,
    })
}

// Live file review is a separate endpoint, not an extension of the stop
// byte-zero lock. It can only inspect/reduce a verified live supervisor.
const MAX_LIVE_INSTANCES: usize = 8;
const MAX_LIVE_ROWS: usize = 1024;

#[derive(Serialize)]
pub struct LiveRow {
    pub instance: String,
    #[serde(flatten)]
    pub entry: LiveEntry,
}

#[derive(Serialize)]
pub struct LiveInventoryReport {
    pub schema: u32,
    pub operation: &'static str,
    pub id: String,
    pub sha256: String,
    pub status: &'static str,
    pub unknown: usize,
    pub entries: Vec<LiveRow>,
}

#[derive(Serialize)]
pub struct LiveInspectReport {
    pub schema: u32,
    pub operation: &'static str,
    pub id: String,
    pub sha256: String,
    pub instance: String,
    pub grant: String,
    pub status: &'static str,
    pub entry: Option<LiveRow>,
}

#[derive(Serialize)]
pub struct LiveRevokeReport {
    pub schema: u32,
    pub operation: &'static str,
    pub id: String,
    pub sha256: String,
    pub instance: String,
    pub grant: String,
    pub status: &'static str,
    pub attempted: Option<bool>,
    pub acknowledged: Option<bool>,
    pub selected_absent: Option<bool>,
}

fn live_target(file: &mut File, digest: &str) -> Result<InstanceTarget> {
    if leases::uid() == 0 {
        return Err("live file review requires the non-root owner".into());
    }
    let package = verify_snapshot(file)?;
    if digest != package.key()
        || package.publisher.is_none()
        || !package.manifest.live_file_chooser_files_v1()
    {
        return Err("live file review requires the exact signed files-v1 build".into());
    }
    Ok(InstanceTarget {
        digest: package.digest,
        identity: Some((package.manifest.id, package.publisher)),
    })
}

impl InstanceTarget {
    fn live_id(&self) -> Result<String> {
        self.identity
            .as_ref()
            .map(|(id, _)| id.clone())
            .ok_or_else(|| "missing exact live build identity".into())
    }
}

impl Candidate {
    fn live_name(&self) -> Result<String> {
        if !leases::lease_name(&self.name) {
            return Err("invalid live supervisor name".into());
        }
        Ok(self
            .name
            .to_str()
            .ok_or("invalid live supervisor name")?
            .to_owned())
    }

    fn live_recheck(&self, profile: &leases::NativeProfileView) -> Result<()> {
        self.recheck()?;
        profile.current()?;
        let held_profile = profile.profile().ok_or("live native profile disappeared")?;
        let dir = leases::open_live_dir(held_profile)?.ok_or("live lease directory disappeared")?;
        let pin = leases::pin_live_lease(&dir, &self.name)?;
        if Identity::from(leases::check_file(&pin)?) != self.lease {
            return Err("live supervisor lease name changed".into());
        }
        self.recheck()?;
        profile.current()
    }
    fn exchange(
        &self,
        profile: &leases::NativeProfileView,
        request: &ControlRequest,
    ) -> Result<ControlReply> {
        leases::exchange_live(
            profile.profile().ok_or("missing live native profile")?,
            &self.name,
            self.lock.pid,
            request,
            || self.live_recheck(profile),
        )
    }
}

fn live_scan_unknown(report: &InstanceReport) -> usize {
    report.unknown
        + usize::from(report.snapshot_lease == "unknown")
        + usize::from(report.snapshot_lease == "present" && report.verified == 0)
}

fn scan_live_native(
    target: &InstanceTarget,
) -> Result<(InstanceReport, Vec<Candidate>, leases::NativeProfileView)> {
    let view = leases::NativeProfileView::passive(&target.digest)?;
    view.current()?;
    let (report, candidates) = if let Some(profile) = view.profile() {
        scan_pinned(target, false, profile, true)?
    } else {
        let mut report = InstanceReport::new(target);
        report.snapshot_lease = "absent";
        (report, Vec::new())
    };
    view.current()?;
    Ok((report, candidates, view))
}

pub fn live_files_inventory(file: &mut File, digest: &str) -> Result<LiveInventoryReport> {
    let target = live_target(file, digest)?;
    let native = scan_live_native(&target);
    let (mut candidates, profile, mut unknown) = match native {
        Ok((scan, cs, view)) => (cs, Some(view), live_scan_unknown(&scan)),
        Err(_) => (Vec::new(), None, 1),
    };
    let mut entries = Vec::new();
    // Bound the number of simultaneous verified host endpoints and the
    // returned rows. Partial coverage is never an actionable ok inventory.
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    unknown += candidates.len().saturating_sub(MAX_LIVE_INSTANCES);
    candidates.truncate(MAX_LIVE_INSTANCES);
    if let Some(profile) = &profile {
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for candidate in &candidates {
                workers.push(scope.spawn(move || {
                    let instance = candidate.live_name().map_err(|_| "invalid instance")?;
                    let reply = candidate
                        .exchange(profile, &ControlRequest::Inventory {})
                        .map_err(|_| "unconfirmed exchange")?;
                    if reply.status != ControlStatus::Ok {
                        return Err("live inventory not confirmed");
                    }
                    Ok::<_, &'static str>(
                        reply
                            .entries
                            .into_iter()
                            .map(|entry| LiveRow {
                                instance: instance.clone(),
                                entry,
                            })
                            .collect::<Vec<_>>(),
                    )
                }));
            }
            for worker in workers {
                match worker.join() {
                    Ok(Ok(mut rows)) if entries.len() + rows.len() <= MAX_LIVE_ROWS => {
                        entries.append(&mut rows)
                    }
                    _ => unknown += 1,
                }
            }
        });
    } else if !candidates.is_empty() {
        unknown += candidates.len();
    }
    Ok(LiveInventoryReport {
        schema: 1,
        operation: "live_file_inventory",
        id: target.live_id()?,
        sha256: target.key(),
        status: if unknown == 0 { "ok" } else { "unconfirmed" },
        unknown,
        entries,
    })
}

fn exact_live_request(
    target: &InstanceTarget,
    instance: &str,
    request: &ControlRequest,
) -> Result<Option<ControlReply>> {
    if !leases::lease_name(OsStr::new(instance)) {
        return Err("invalid live instance token".into());
    }
    request.validate()?;
    let Ok((scan, candidates, profile)) = scan_live_native(target) else {
        return Ok(None);
    };
    if live_scan_unknown(&scan) != 0 {
        return Ok(None);
    }
    let mut matching = candidates.iter().filter(|c| c.name == OsStr::new(instance));
    let Some(candidate) = matching.next() else {
        return Ok(Some(ControlReply::stale()));
    };
    if matching.next().is_some() {
        return Ok(None);
    }
    // Any transport error after a possible response or dispatch remains
    // uncertain. Never turn it into a definitive no-attempt or retry.
    Ok(candidate.exchange(&profile, request).ok())
}

fn status(status: ControlStatus) -> &'static str {
    match status {
        ControlStatus::Ok => "ok",
        ControlStatus::Blocked => "blocked",
        ControlStatus::Stale => "stale",
        ControlStatus::Confirmed => "confirmed",
        ControlStatus::Unconfirmed => "unconfirmed",
    }
}

pub fn live_files_inspect(
    file: &mut File,
    digest: &str,
    instance: &str,
    grant: &str,
) -> Result<LiveInspectReport> {
    let target = live_target(file, digest)?;
    if !opaque_token(grant) {
        return Err("invalid live grant token".into());
    }
    let request = ControlRequest::Inspect {
        grant: grant.to_owned(),
    };
    let reply = exact_live_request(&target, instance, &request)?;
    let mut report = LiveInspectReport {
        schema: 1,
        operation: "live_file_inspect",
        id: target.live_id()?,
        sha256: target.key(),
        instance: instance.to_owned(),
        grant: grant.to_owned(),
        status: "unconfirmed",
        entry: None,
    };
    if let Some(reply) = reply {
        report.status = status(reply.status);
        report.entry = reply.entries.into_iter().next().map(|entry| LiveRow {
            instance: instance.to_owned(),
            entry,
        });
    }
    Ok(report)
}

pub fn live_files_revoke(
    file: &mut File,
    digest: &str,
    instance: &str,
    grant: &str,
    entry_state: &str,
) -> Result<LiveRevokeReport> {
    let target = live_target(file, digest)?;
    if !opaque_token(grant) || !opaque_token(entry_state) {
        return Err("invalid live grant or review token".into());
    }
    let request = ControlRequest::Revoke {
        grant: grant.to_owned(),
        if_entry_state: entry_state.to_owned(),
    };
    let reply = exact_live_request(&target, instance, &request)?;
    let mut report = LiveRevokeReport {
        schema: 1,
        operation: "live_file_revoke",
        id: target.live_id()?,
        sha256: target.key(),
        instance: instance.to_owned(),
        grant: grant.to_owned(),
        status: "unconfirmed",
        attempted: None,
        acknowledged: None,
        selected_absent: None,
    };
    if let Some(reply) = reply {
        report.status = status(reply.status);
        report.attempted = Some(reply.attempted);
        report.acknowledged = Some(reply.acknowledged);
        report.selected_absent = Some(reply.selected_absent);
    }
    Ok(report)
}

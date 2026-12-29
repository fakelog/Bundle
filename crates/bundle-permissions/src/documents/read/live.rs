//! Instance-only read FileChooser exports, independent of persistent grants.
//! The host picker returns local paths only to this module. The sandbox sees
//! the already pinned, separate Documents FUSE view, mounted read-only.
use super::{
    SHORT, Selection, Session, Source, batch, bus, check_recipient, filesystem, needs_version,
    pin_entry_profile, pin_recipient_view_for_context, printable_id, read_only, safe_basename,
    same_file, selected_source, validate_source_context,
};
use crate::{
    documents::read::folder::{LiveMutationGate, UncertainLiveGrant},
    documents::{
        DOC_PATH, DOCUMENTS, LiveFilter, LiveFilters, Results, choose_paths_with_live_filters,
    },
    live_control::Reduction,
    protected_paths,
    system_profile::Identity,
};
use bundle_core::Result;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zbus::Fd;

pub(crate) struct ReadSelection<'a> {
    pub(crate) label: &'a str,
    pub(crate) state_root: Option<PathBuf>,
    pub(crate) multiple: bool,
    pub(crate) filters: &'a LiveFilters,
    pub(crate) initial_filter: Option<&'a LiveFilter>,
}

const MAX_FILES: usize = 16;
// The broker bounds requests per instance. Keep the physical recipient
// inventory independently bounded, regardless of per-request quota.
const MAX_GRANTS: usize = 128;
const MAX_EXPORT_BODY: usize = 320 * 1024;
const REVIEW: Duration = Duration::from_secs(60);

/// An authenticated observation establishes extra authority, not merely
/// an unavailable portal, replaced file or missing permission. Only the
/// former merits terminating an otherwise running editor before mutation.
#[derive(Debug)]
pub(crate) struct UnsafeLiveReadAuthority;
impl std::fmt::Display for UnsafeLiveReadAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unexpected live read authority")
    }
}
impl std::error::Error for UnsafeLiveReadAuthority {}

fn compare_inventory(
    listed: &HashMap<String, Vec<u8>>,
    expected: &HashMap<String, Vec<u8>>,
) -> Result<()> {
    // An absent selected file or externally withdrawn grant alone is not an
    // extra authority. Refuse review/withdrawal, but do not kill the editor.
    if listed
        .iter()
        .any(|(id, path)| expected.get(id) != Some(path))
    {
        return Err(UnsafeLiveReadAuthority.into());
    }
    if listed != expected {
        return Err("live read inventory unavailable or reduced".into());
    }
    Ok(())
}

fn compare_rights(rights: &[String]) -> Result<()> {
    if rights.iter().any(|right| right != "read") {
        return Err(UnsafeLiveReadAuthority.into());
    }
    read_only(rights)
}

// Object identity prevents a retained receipt from matching a later grant
// even if Documents reuses the same ID and source path.
struct Receipt;

pub(crate) struct ReadGrant {
    recipient: String,
    id: String,
    relative: PathBuf,
    source: PathBuf,
    receipt: Arc<Receipt>,
}

impl ReadGrant {
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }
}

struct ReadProof {
    receipt: Arc<Receipt>,
    source: Source,
    relative: PathBuf,
    virtual_file: File,
}

#[derive(Clone, Default)]
struct Ledger {
    paths: HashMap<String, Vec<u8>>,
    proofs: HashMap<String, Arc<ReadProof>>,
}

impl Ledger {
    fn exact(&self, other: &Self) -> bool {
        self.paths == other.paths
            && self.proofs.len() == other.proofs.len()
            && self
                .proofs
                .iter()
                .all(|(id, proof)| other.proofs.get(id).is_some_and(|p| Arc::ptr_eq(p, proof)))
    }

    fn remove(&mut self, id: &str) {
        self.paths.remove(id);
        self.proofs.remove(id);
    }

    fn contains(&self, app: &str, grant: &ReadGrant) -> bool {
        grant.recipient == app
            && printable_id(&grant.id)
            && self.proofs.get(&grant.id).is_some_and(|proof| {
                Arc::ptr_eq(&proof.receipt, &grant.receipt)
                    && proof.relative == grant.relative
                    && proof.source.path == grant.source
                    && self.paths.get(&grant.id).is_some_and(|path| {
                        path.strip_suffix(&[0]) == Some(grant.source.as_os_str().as_bytes())
                    })
            })
    }
}

pub(crate) struct ReadView {
    app: String,
    ctx: bus::Context,
    epoch: Arc<bus::EndpointEpoch>,
    pin: File,
    expected: Mutex<Ledger>,
}

fn live_args<'a>(
    files: impl Iterator<Item = &'a File>,
    app: &'a str,
) -> (Vec<Fd<'a>>, u32, &'a str, Vec<&'static str>) {
    // Neither reuse-existing nor persistent nor export-directory.
    (files.map(Fd::from).collect(), 0, app, vec!["read"])
}

fn check_selection_count(n: usize, multiple: bool) -> Result<()> {
    if n == 0 || n > MAX_FILES || (!multiple && n != 1) {
        return Err("invalid live file selection count".into());
    }
    Ok(())
}

fn confirm_ids(ids: &[String], n: usize, before: &HashMap<String, Vec<u8>>) -> Result<()> {
    if ids.len() != n
        || n == 0
        || n > MAX_FILES
        || ids
            .iter()
            .any(|id| !printable_id(id) || before.contains_key(id))
        || ids.iter().collect::<HashSet<_>>().len() != n
    {
        return Err("fresh distinct live file IDs not confirmed".into());
    }
    Ok(())
}

fn exact_revoke_ack(reply: &zbus::Message) -> Result<()> {
    let body = reply.body();
    if !body.is_empty()
        || reply.header().unix_fds().unwrap_or(0) != 0
        || body.deserialize::<()>().is_err()
    {
        return Err("unconfirmed live read mutation reply".into());
    }
    Ok(())
}

fn same_view(a: &File, b: &File, ctx: bus::Context) -> Result<()> {
    let leased = ctx.lease_inode().ok_or("missing live file runtime lease")?;
    let x = Identity::read(a)?;
    let y = Identity::read(b)?;
    let am = a.metadata()?;
    let bm = b.metadata()?;
    if x != y
        || x.inode_pair() == leased
        || !am.is_dir()
        || !bm.is_dir()
        || am.nlink() == 0
        || bm.nlink() == 0
    {
        return Err("live read recipient view changed".into());
    }
    Ok(())
}

impl ReadView {
    pub(crate) fn prepare(
        base: &str,
        ctx: bus::Context,
        receipt: &super::recovery::LiveRecipient,
    ) -> Result<Self> {
        check_recipient(base, ctx)?;
        if !ctx.is_profile_v2() || ctx.exclusion().is_none() {
            return Err("live files require acquired runtime profile".into());
        }
        let app = receipt.name().to_owned();
        bus::run(SHORT, async {
            let s = Session::open_pinned(receipt.epoch(), ctx).await?;
            needs_version(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, 2).await?;
            let epoch = Arc::clone(s.endpoint().ok_or("missing live documents endpoint")?);
            let unchanged = || epoch.recheck_short();
            if !s.list(&app, &unchanged).await?.is_empty() {
                return Err("fresh live file recipient unexpectedly has entries".into());
            }
            let mount = s.mount().await?;
            let a = app.clone();
            let pin = filesystem(move || pin_recipient_view_for_context(&mount, &a, ctx)).await?;
            if !s.list(&app, &unchanged).await?.is_empty() {
                return Err("live recipient changed while staging empty file view".into());
            }
            s.current().await?;
            Ok(Self {
                app,
                ctx,
                epoch,
                pin,
                expected: Mutex::new(Ledger::default()),
            })
        })
    }

    pub(crate) fn file(&self) -> &File {
        &self.pin
    }

    pub(crate) fn recheck_metadata(&self) -> Result<()> {
        self.epoch.recheck_short()
    }

    pub(crate) fn recheck(&self) -> Result<()> {
        bus::run(SHORT, async {
            let s = Session::open_pinned(&self.epoch, self.ctx).await?;
            let mount = s.mount().await?;
            let app = self.app.clone();
            let ctx = self.ctx;
            let old = protected_paths::duplicate_guarded(&self.pin, ctx.lease_inode())?;
            filesystem(move || {
                let new = pin_recipient_view_for_context(&mount, &app, ctx)?;
                same_view(&old, &new, ctx)
            })
            .await?;
            s.current().await
        })
    }

    fn select(
        &self,
        label: &str,
        state_root: Option<PathBuf>,
        multiple: bool,
        filters: &LiveFilters,
        initial_filter: Option<&LiveFilter>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Source>> {
        let ctx = self.ctx;
        let leased = ctx.lease_inode();
        validate_source_context(leased, ctx, state_root.as_deref(), None)?;
        let mut epoch = None;
        let mut count = None;
        let paths = bus::run(
            Duration::from_secs(300),
            choose_paths_with_live_filters(
                label,
                if multiple {
                    Selection::MultipleRead
                } else {
                    Selection::ReadOnlyFileExplicit
                },
                &mut count,
                &mut epoch,
                None,
                ctx,
                true,
                filters,
                initial_filter,
                Some(cancel),
            ),
        )
        .map_err(|e| {
            if e.is::<crate::documents::PickerCancelled>() {
                e
            } else {
                "live file selection invalid, cancelled or unavailable; no file exported".into()
            }
        })?;
        if cancel.load(Ordering::Acquire) {
            return Err("live file selection cancelled; no file exported".into());
        }
        check_selection_count(paths.len(), multiple)?;
        let epoch = epoch.ok_or("missing exact picker session")?;
        let endpoint = epoch
            .endpoint
            .as_ref()
            .ok_or("missing live picker endpoint")?;
        bus::run(SHORT, async {
            let conn = self.epoch.connect().await?;
            endpoint.current(&conn).await?;
            self.epoch.current(&conn).await
        })?;
        bus::run(
            SHORT,
            filesystem(move || {
                let mut inodes = HashSet::new();
                paths
                    .into_iter()
                    .map(|path| {
                        let mut source =
                            selected_source(path, leased, ctx, state_root.clone(), None)?;
                        let meta = source.file.metadata()?;
                        if !inodes.insert((meta.dev(), meta.ino())) {
                            return Err("selected paths resolve to the same file".into());
                        }
                        source.picker_epoch = Some(epoch.clone());
                        Ok(source)
                    })
                    .collect::<Result<Vec<_>>>()
            }),
        )
        .map_err(|_| {
            "select distinct, unchanged readable regular files with safe names; no files exported"
                .into()
        })
    }

    pub(crate) fn select_commit(
        &self,
        selection: ReadSelection<'_>,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
        authorize: impl Fn() -> Result<File>,
        current: impl Fn() -> Result<()>,
    ) -> Result<Vec<ReadGrant>> {
        let sources = self.select(
            selection.label,
            selection.state_root,
            selection.multiple,
            selection.filters,
            selection.initial_filter,
            gate.cancelled(),
        )?;
        self.recheck()?;
        let ctx = self.ctx;
        let mut sent = false;
        let mut known = Vec::new();
        let deadline = Instant::now() + SHORT;
        let result = bus::run(SHORT, async {
            current()?;
            let s = Session::open_pinned(&self.epoch, ctx).await?;
            let before = s.list(&self.app, &current).await?;
            // A mounted instance view is already authoritative. Unexpected
            // inventory is not safe merely because the next grant is unsent.
            let previous = self
                .expected
                .lock()
                .map_err(|_| "live file inventory lock failed")?
                .clone();
            if previous.paths != before {
                fatal.store(true, Ordering::Release);
                return Err("unexpected live file recipient inventory".into());
            }
            if before.len().saturating_add(sources.len()) > MAX_GRANTS {
                return Err("live file recipient limit reached".into());
            }
            for (id, path) in &before {
                let (_, rights) = s.info(&self.app, id, path, &current).await?;
                if read_only(&rights).is_err() {
                    fatal.store(true, Ordering::Release);
                    return Err("live read rights changed".into());
                }
            }
            let checking = sources
                .iter()
                .map(Source::duplicate)
                .collect::<Result<Vec<_>>>()?;
            filesystem(move || {
                for source in &checking {
                    source.check()?;
                }
                Ok(())
            })
            .await?;
            if s.list(&self.app, &current).await? != before {
                fatal.store(true, Ordering::Release);
                return Err("live file recipient changed before grant".into());
            }
            s.current().await?;
            let args = live_args(sources.iter().map(|s| &s.file), &self.app);
            gate.prepare_export()?;
            let reply = {
                let _publisher = authorize()?;
                current()?;
                self.epoch.recheck_short()?;
                if Instant::now() >= deadline {
                    return Err("live file request expired".into());
                }
                gate.begin()?;
                // Once sent, even failed or malformed replies are not proof
                // of no mutation. The parent must terminate the running app.
                sent = true;
                bus::call(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, "AddFull", &args).await?
            };
            let body = reply.body();
            if body.len() > MAX_EXPORT_BODY {
                return Err("live file export reply exceeds limit".into());
            }
            body.validate()?;
            let (ids, _): (Vec<String>, Results) = body.deserialize()?;
            confirm_ids(&ids, sources.len(), &before)?;
            // Only a fresh distinct returned ID paired with its exact
            // selected source may be used for best-effort compensation.
            known = ids
                .iter()
                .zip(&sources)
                .map(|(id, source)| {
                    Ok(ReadGrant {
                        recipient: self.app.clone(),
                        id: id.clone(),
                        relative: Path::new(id).join(safe_basename(&source.path)?),
                        source: source.path.clone(),
                        receipt: Arc::new(Receipt),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let entries = ids
                .iter()
                .zip(&sources)
                .map(|(id, source)| batch::Entry {
                    id,
                    source,
                    previous: None,
                })
                .collect::<Vec<_>>();
            let (view, pins) =
                batch::verify_view(&s, &self.app, &entries, Some(&before), &current).await?;
            let old = protected_paths::duplicate_guarded(&self.pin, ctx.lease_inode())?;
            filesystem(move || same_view(&old, &view, ctx)).await?;
            current()?;
            let mut after = before;
            for grant in &known {
                let mut bytes = grant.source.as_os_str().as_bytes().to_vec();
                bytes.push(0);
                after.insert(grant.id.clone(), bytes);
            }
            if s.list(&self.app, &current).await? != after {
                return Err("live file recipient inventory not confirmed".into());
            }
            s.current().await?;
            current()?;
            let proofs = known
                .iter()
                .zip(&sources)
                .zip(pins)
                .map(|((grant, source), virtual_file)| {
                    Ok((
                        grant.id.clone(),
                        Arc::new(ReadProof {
                            receipt: Arc::clone(&grant.receipt),
                            source: source.duplicate()?,
                            relative: grant.relative.clone(),
                            virtual_file,
                        }),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut ledger = self
                .expected
                .lock()
                .map_err(|_| "live file inventory lock failed")?;
            if !ledger.exact(&previous) {
                return Err("live read ledger changed during grant".into());
            }
            ledger.paths = after;
            ledger.proofs.extend(proofs);
            Ok(())
        });
        match result {
            Ok(()) => Ok(known),
            Err(e) if !sent => Err(e),
            Err(_) => {
                fatal.store(true, Ordering::Release);
                // This cannot retract an FD already opened from a mounted
                // view, even if compensation succeeds. Fail closed always.
                let _ = self.revoke_grants(known);
                Err(UncertainLiveGrant.into())
            }
        }
    }

    // Review uses held receipt and pin authority, not a caller-supplied
    // path, a name observed in List, or a freshly looked-up recipient.
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self
            .expected
            .lock()
            .map_err(|_| "live file inventory lock failed")?
            .clone())
    }

    async fn verify_inventory(&self, s: &Session, expected: &Ledger) -> Result<()> {
        let current = || self.epoch.recheck_short();
        s.current().await?;
        let listed = s.list(&self.app, &current).await?;
        compare_inventory(&listed, &expected.paths)?;
        if listed.len() > MAX_GRANTS || listed.len() != expected.proofs.len() {
            return Err("live read inventory differs from held ledger".into());
        }
        for (id, path) in &listed {
            let proof = expected
                .proofs
                .get(id)
                .ok_or("missing held live read proof")?;
            let (source, rights) = s.info(&self.app, id, path, &current).await?;
            compare_rights(&rights)?;
            if source.as_os_str() != proof.source.path.as_os_str()
                || proof.relative != Path::new(id).join(safe_basename(&source)?)
            {
                return Err("live read grant source or relative identity changed".into());
            }
        }
        let mount = s.mount().await?;
        let old_view = protected_paths::duplicate_guarded(&self.pin, self.ctx.lease_inode())?;
        let app = self.app.clone();
        let ctx = self.ctx;
        let proofs = expected.proofs.clone();
        filesystem(move || {
            let view = pin_recipient_view_for_context(&mount, &app, ctx)?;
            same_view(&old_view, &view, ctx)?;
            for proof in proofs.values() {
                // Unlike writable named authority, an exact readable file
                // is pinned to the selected inode. Replacement invalidates
                // the old receipt even if its path and doc ID are unchanged.
                proof.source.check()?;
                let observed = pin_entry_profile(&view, &proof.relative, ctx)?;
                same_file(&proof.virtual_file, &observed)?;
                if Identity::read(&proof.virtual_file)? != Identity::read(&observed)? {
                    return Err("live read virtual file identity changed".into());
                }
            }
            same_view(&old_view, &view, ctx)
        })
        .await?;
        compare_inventory(&s.list(&self.app, &current).await?, &listed)?;
        s.current().await
    }

    pub(crate) fn review_grant(&self, grant: &ReadGrant) -> Result<()> {
        let expected = self.snapshot()?;
        if !expected.contains(&self.app, grant) {
            return Err("live read receipt is stale".into());
        }
        self.review_snapshot(&expected)
    }

    pub(crate) fn review_grants(&self, grants: &[&ReadGrant]) -> Result<()> {
        let expected = self.snapshot()?;
        if grants.len() != expected.paths.len()
            || grants.len() > MAX_GRANTS
            || grants.iter().map(|g| &g.id).collect::<HashSet<_>>().len() != grants.len()
            || grants.iter().any(|g| !expected.contains(&self.app, g))
        {
            return Err("live read receipts do not match held inventory".into());
        }
        self.review_snapshot(&expected)
    }

    fn review_snapshot(&self, expected: &Ledger) -> Result<()> {
        bus::run(REVIEW, async {
            let session = Session::open_pinned(&self.epoch, self.ctx).await?;
            self.verify_inventory(&session, expected).await?;
            if !self.snapshot()?.exact(expected) {
                return Err("live read ledger changed during review".into());
            }
            Ok(())
        })
    }

    pub(crate) fn revoke_reviewed(&self, grant: &ReadGrant, fatal: &AtomicBool) -> Reduction {
        let expected = match self.snapshot() {
            Ok(expected) => expected,
            Err(_) => return Reduction::Blocked,
        };
        if !expected.contains(&self.app, grant) {
            // Old or mismatched receipt, not a mutation target.
            return Reduction::Blocked;
        }
        let mut sent = false;
        let mut acknowledged = false;
        let mut remaining = expected.clone();
        remaining.remove(&grant.id);
        let result = bus::run(REVIEW, async {
            let s = Session::open_pinned(&self.epoch, self.ctx).await?;
            self.verify_inventory(&s, &expected).await?;
            if !self.snapshot()?.exact(&expected) {
                return Err("live read ledger changed before withdrawal".into());
            }
            let source_path = expected
                .paths
                .get(&grant.id)
                .ok_or("missing held read path")?;
            let current = || self.epoch.recheck_short();
            let (source, rights) = s.info(&self.app, &grant.id, source_path, &current).await?;
            compare_rights(&rights)?;
            if source.as_os_str() != grant.source.as_os_str() {
                return Err("reviewed live read source changed before withdrawal".into());
            }
            s.current().await?;
            self.epoch.recheck_short()?;
            // Set attempted before the method starts. A lost transport or an
            // error after sending is never evidence of no reduction.
            sent = true;
            let reply = bus::call(
                &s.conn,
                &s.owner,
                DOC_PATH,
                DOCUMENTS,
                "RevokePermissions",
                &(&grant.id, &self.app, vec!["read"]),
            )
            .await?;
            exact_revoke_ack(&reply)?;
            acknowledged = true;
            s.current().await?;
            self.verify_inventory(&s, &remaining).await?;
            crate::documents::review::confirm_profile_absence(
                &s.conn,
                &s.owner,
                &self.app,
                &grant.id,
                source_path,
            )
            .await?;
            if s.list(&self.app, &current).await? != remaining.paths {
                return Err("live read postimage changed".into());
            }
            s.current().await
        })
        .and_then(|()| {
            // Commit the in-memory reduction only after the bounded bus
            // transaction itself succeeds (including its final deadline).
            let mut ledger = self
                .expected
                .lock()
                .map_err(|_| "live file inventory lock failed")?;
            if !ledger.exact(&expected) {
                return Err("live read ledger changed during withdrawal".into());
            }
            // Only confirmed absence and unchanged siblings consume this
            // receipt. On any ambiguity the caller terminates the instance.
            *ledger = remaining;
            Ok(())
        });
        match result {
            Ok(()) => Reduction::Confirmed,
            Err(_) if sent => {
                fatal.store(true, Ordering::Release);
                Reduction::Unconfirmed { acknowledged }
            }
            Err(e) => {
                if e.is::<UnsafeLiveReadAuthority>() {
                    fatal.store(true, Ordering::Release);
                }
                Reduction::Blocked
            }
        }
    }

    pub(crate) fn revoke_grants(&self, grants: Vec<ReadGrant>) -> Result<()> {
        if grants.is_empty() {
            return Ok(());
        }
        if grants.len() > MAX_FILES
            || grants
                .iter()
                .any(|grant| grant.recipient != self.app || !printable_id(&grant.id))
        {
            return Err("live file grant belongs to another recipient".into());
        }
        bus::run(SHORT, async {
            let s = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            let mut remaining = s.list(&self.app, &current).await?;
            for grant in grants {
                if let Some(path) = remaining.remove(&grant.id) {
                    let (source, rights) = s.info(&self.app, &grant.id, &path, &current).await?;
                    if source.as_os_str() != grant.source.as_os_str() {
                        return Err("live file grant identity changed before rollback".into());
                    }
                    read_only(&rights)?;
                    s.current().await?;
                    current()?;
                    s.revoke(&self.app, &grant.id, &rights).await?;
                    if s.list(&self.app, &current).await? != remaining {
                        return Err("exact live file grant rollback not confirmed".into());
                    }
                }
                s.current().await?;
                self.expected
                    .lock()
                    .map_err(|_| "live file inventory lock failed")?
                    .remove(&grant.id);
            }
            Ok(())
        })
    }

    pub(crate) fn revoke_all(&self) -> Result<()> {
        // Reduction for this random recipient only, never Delete or a
        // persistent profile grant. A vanished portal is not proof of removal.
        bus::run(Duration::from_secs(60), async {
            let s = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            let listed = s.list(&self.app, &current).await?;
            if listed.len() > MAX_GRANTS {
                return Err("unexpected live file inventory".into());
            }
            for (id, path) in listed {
                let (_, rights) = s.info(&self.app, &id, &path, &current).await?;
                read_only(&rights)?;
                s.current().await?;
                current()?;
                s.revoke(&self.app, &id, &rights).await?;
            }
            if !s.list(&self.app, &current).await?.is_empty() {
                return Err("live file recipient withdrawal not confirmed".into());
            }
            s.current().await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture_grant(app: &str, id: &str, basename: &str) -> Result<(ReadGrant, Arc<ReadProof>)> {
        let source = Path::new("/fixture").join(basename);
        let receipt = Arc::new(Receipt);
        let relative = Path::new(id).join(basename);
        let grant = ReadGrant {
            recipient: app.to_owned(),
            id: id.to_owned(),
            source: source.clone(),
            relative: relative.clone(),
            receipt: receipt.clone(),
        };
        // No portal or source validation occurs in these pure ledger tests.
        // Production proofs can only be built after pinning and authenticated
        // export confirmation; the temporary FDs simply stand in for pins.
        let proof = ReadProof {
            receipt,
            relative,
            source: Source {
                file: tempfile::tempfile()?,
                path: source,
                picker_epoch: None,
                expected_mount: None,
                leased: None,
                ctx: bus::Context::host(),
                strict: None,
            },
            virtual_file: tempfile::tempfile()?,
        };
        Ok((grant, Arc::new(proof)))
    }

    fn add_to_ledger(ledger: &mut Ledger, grant: &ReadGrant, proof: Arc<ReadProof>) {
        let mut source = grant.source.as_os_str().as_bytes().to_vec();
        source.push(0);
        ledger.paths.insert(grant.id.clone(), source);
        ledger.proofs.insert(grant.id.clone(), proof);
    }

    #[test]
    fn live_read_receipt_rejects_same_id_and_path_from_another_generation() -> Result<()> {
        let (grant, proof) = fixture_grant("recipient", "one", "file")?;
        let (stale, _) = fixture_grant("recipient", "one", "file")?;
        let mut ledger = Ledger::default();
        add_to_ledger(&mut ledger, &grant, proof);
        assert!(ledger.contains("recipient", &grant));
        assert!(!ledger.contains("recipient", &stale));
        assert!(!ledger.contains("different", &grant));
        ledger
            .paths
            .insert("one".to_owned(), b"/different\0".to_vec());
        assert!(!ledger.contains("recipient", &grant));
        Ok(())
    }

    #[test]
    fn live_read_exact_reduction_preserves_all_sibling_receipts() -> Result<()> {
        let (first, a) = fixture_grant("recipient", "one", "a")?;
        let (sibling, b) = fixture_grant("recipient", "two", "b")?;
        let mut before = Ledger::default();
        add_to_ledger(&mut before, &first, a);
        add_to_ledger(&mut before, &sibling, b);
        assert!(before.exact(&before.clone()));
        let mut remaining = before.clone();
        remaining.remove(&first.id);
        assert!(!remaining.contains("recipient", &first));
        assert!(remaining.contains("recipient", &sibling));
        assert!(before.contains("recipient", &first));
        let (new, replacement) = fixture_grant("recipient", "two", "b")?;
        let mut changed = remaining.clone();
        add_to_ledger(&mut changed, &new, replacement);
        assert!(!remaining.exact(&changed));
        assert_eq!(remaining.paths, changed.paths);
        assert!(!remaining.exact(&before));
        Ok(())
    }

    #[test]
    fn live_read_observation_distinguishes_extra_authority_from_missing_grant() {
        let expected = HashMap::from([("one".to_owned(), b"/file\0".to_vec())]);
        let reduced = HashMap::new();
        assert!(compare_inventory(&expected, &expected).is_ok());
        assert!(
            !compare_inventory(&reduced, &expected)
                .unwrap_err()
                .is::<UnsafeLiveReadAuthority>()
        );
        let changed = HashMap::from([("one".to_owned(), b"/unexpected\0".to_vec())]);
        assert!(
            compare_inventory(&changed, &expected)
                .unwrap_err()
                .is::<UnsafeLiveReadAuthority>()
        );
        assert!(
            compare_inventory(&expected, &reduced)
                .unwrap_err()
                .is::<UnsafeLiveReadAuthority>()
        );
        assert!(compare_rights(&["read".to_owned()]).is_ok());
        assert!(
            !compare_rights(&[])
                .unwrap_err()
                .is::<UnsafeLiveReadAuthority>()
        );
        assert!(
            compare_rights(&["read".to_owned(), "write".to_owned()])
                .unwrap_err()
                .is::<UnsafeLiveReadAuthority>()
        );
    }

    #[test]
    fn live_read_reduction_ack_rejects_extra_payload() -> Result<()> {
        let method = zbus::Message::method_call(DOC_PATH, "RevokePermissions")
            .interface(DOCUMENTS)
            .build(&("doc", "app", vec!["read"]))?;
        let good = zbus::Message::method_return(&method.header()).build(&())?;
        let bad = zbus::Message::method_return(&method.header()).build(&"unexpected")?;
        assert!(exact_revoke_ack(&good).is_ok());
        assert!(exact_revoke_ack(&bad).is_err());
        Ok(())
    }

    #[test]
    fn live_read_selection_and_batch_bounds() {
        for (n, multi, ok) in [
            (0, false, false),
            (1, false, true),
            (2, false, false),
            (1, true, true),
            (16, true, true),
            (17, true, false),
        ] {
            assert_eq!(check_selection_count(n, multi).is_ok(), ok);
        }
    }

    #[test]
    fn live_read_grants_must_have_exact_fresh_ids() {
        let prior = HashMap::from([("existing".to_owned(), b"/file\0".to_vec())]);
        for ids in [
            vec![],
            vec!["existing", "new"],
            vec!["new", "new"],
            vec!["../x", "new"],
        ] {
            assert!(
                confirm_ids(
                    &ids.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                    2,
                    &prior
                )
                .is_err()
            );
        }
        assert!(confirm_ids(&["a".to_owned(), "b".to_owned()], 2, &prior).is_ok());
    }

    #[test]
    fn live_read_export_has_no_persistence_reuse_or_write_flags() -> Result<()> {
        let file = tempfile::tempfile()?;
        let (_, flags, app, rights) = live_args(std::iter::once(&file), "recipient");
        assert_eq!(flags, 0);
        assert_eq!(app, "recipient");
        assert_eq!(rights, ["read"]);
        Ok(())
    }
}

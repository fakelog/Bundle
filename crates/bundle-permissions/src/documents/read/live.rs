//! Instance-only read FileChooser exports, independent of persistent grants.
//! The host picker returns local paths only to this module. The sandbox sees
//! the already pinned, separate Documents FUSE view, mounted read-only.
use super::{
    SHORT, Selection, Session, Source, batch, bus, check_recipient, filesystem, needs_version,
    pin_recipient_view_for_context, printable_id, read_only, safe_basename, selected_source,
    validate_source_context,
};
use crate::{
    documents::read::folder::{LiveMutationGate, UncertainLiveGrant},
    documents::{
        DOC_PATH, DOCUMENTS, LiveFilter, LiveFilters, Results, choose_paths_with_live_filters,
    },
    protected_paths,
    system_profile::Identity,
};
use bundle_core::Result;
use sha2::{Digest, Sha256};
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

const MAX_FILES: usize = 16;
// The broker bounds requests per instance. Keep the physical recipient
// inventory independently bounded, regardless of per-request quota.
const MAX_GRANTS: usize = 128;
const MAX_EXPORT_BODY: usize = 320 * 1024;

pub(crate) struct ReadGrant {
    recipient: String,
    id: String,
    relative: PathBuf,
    source: PathBuf,
}

impl ReadGrant {
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }
}

pub(crate) struct ReadView {
    app: String,
    ctx: bus::Context,
    epoch: Arc<bus::EndpointEpoch>,
    pin: File,
    expected: Mutex<HashMap<String, Vec<u8>>>,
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
    pub(crate) fn prepare(base: &str, ctx: bus::Context) -> Result<Self> {
        check_recipient(base, ctx)?;
        if !ctx.is_profile_v2() || ctx.exclusion().is_none() {
            return Err("live files require acquired runtime profile".into());
        }
        let mut hash = Sha256::new();
        hash.update(b"fakelog.Bundle.Read.LiveRecipient.v1\0");
        hash.update(base.as_bytes());
        hash.update(bus::token()?.as_bytes());
        let app = format!("io.github.fakelog.Bundle.h2{:x}", hash.finalize());
        bus::run(SHORT, async {
            let s = Session::open(ctx).await?;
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
                expected: Mutex::new(HashMap::new()),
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
        label: &str,
        state_root: Option<PathBuf>,
        multiple: bool,
        filters: &LiveFilters,
        initial_filter: Option<&LiveFilter>,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
        authorize: impl Fn() -> Result<File>,
        current: impl Fn() -> Result<()>,
    ) -> Result<Vec<ReadGrant>> {
        let sources = self.select(
            label,
            state_root,
            multiple,
            filters,
            initial_filter,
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
            if *self
                .expected
                .lock()
                .map_err(|_| "live file inventory lock failed")?
                != before
            {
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
            let (view, _) =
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
            *self
                .expected
                .lock()
                .map_err(|_| "live file inventory lock failed")? = after;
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

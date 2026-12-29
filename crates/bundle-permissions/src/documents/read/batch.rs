//! Ordered, bounded read-only exports. A method timeout is not evidence that
//! the service made no changes. Keep the preimage and authenticated reply
//! outside the timed future, including on the timeout boundary.
use super::*;
use crate::BatchFailure;
use crate::documents::{PickerCancelled, choose_paths, export_args_many};
use std::{collections::HashSet, sync::Arc};

const MAX_FILES: usize = 16;
const MAX_URI: usize = 16 * 1024;
const MAX_URI_BYTES: usize = 256 * 1024;
type BatchResult<T> = std::result::Result<T, BatchFailure>;

fn valid_count(n: usize) -> bool {
    (1..=MAX_FILES).contains(&n)
}

pub(in crate::documents) fn decode_many(uris: &[String]) -> Result<Vec<PathBuf>> {
    if !valid_count(uris.len())
        || uris.iter().any(|u| u.len() > MAX_URI)
        || uris.iter().map(String::len).sum::<usize>() > MAX_URI_BYTES
    {
        return Err("expected 1–16 bounded local file URIs".into());
    }
    // Decode the entire response in its original order before opening files.
    let paths = uris
        .iter()
        .map(|u| batch_local_uri(u))
        .collect::<Result<Vec<_>>>()?;
    if paths.iter().collect::<HashSet<_>>().len() != paths.len() {
        return Err("the chooser returned duplicate files".into());
    }
    Ok(paths)
}

pub(super) fn batch_local_uri(uri: &str) -> Result<PathBuf> {
    let path = uri
        .strip_prefix("file:")
        .ok_or("expected a local file URI")?;
    // RFC 3986 path = pchar segments separated by '/'. '%' is checked
    // by the common decoder below, including complete hex escapes and
    // rejection of encoded separators. No implicit escaping/normalization.
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%".contains(&b))
    {
        return Err("invalid local file URI path characters".into());
    }
    // The single-file validator also rejects nonempty authorities, relative
    // paths, query/fragment, aliases and unsafe basenames.
    local_uri(uri)
}

pub(crate) fn select_many(
    label: &str,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    state_root: Option<PathBuf>,
    host: Option<HostSourceWitness>,
) -> BatchResult<Vec<Source>> {
    validate_source_context(leased, ctx, state_root.as_deref(), host.as_ref())
        .map_err(|_| BatchFailure::new("failed", "invalid document source context", None))?;
    let mut count = None;
    let mut epoch = None;
    let paths = bus::run(
        Duration::from_secs(300),
        choose_paths(label, Selection::MultipleRead, &mut count, &mut epoch, ctx),
    )
    .map_err(|e| {
        if e.is::<PickerCancelled>() {
            BatchFailure::new(
                "cancelled",
                "file selection cancelled; nothing exported",
                count,
            )
        } else {
            BatchFailure::new(
                "failed",
                "file chooser unavailable or invalid selection; nothing exported",
                count,
            )
        }
    })?;
    bus::run(
        SHORT,
        filesystem(move || {
            let mut inodes = HashSet::new();
            paths
                .into_iter()
                .map(|path| {
                    let mut source =
                        selected_source(path, leased, ctx, state_root.clone(), host.clone())?;
                    source.picker_epoch = epoch.clone();
                    let meta = source.file.metadata()?;
                    if !inodes.insert((meta.dev(), meta.ino())) {
                        return Err("selected paths resolve to the same file".into());
                    }
                    Ok(source)
                })
                .collect::<Result<Vec<_>>>()
        }),
    )
    .map_err(|_| {
        BatchFailure::new(
            "failed",
            "select distinct, unchanged readable regular files with safe names; nothing exported",
            count,
        )
    })
}

type PinnedView = (Arc<File>, File);
pub(super) struct Entry<'a> {
    pub(super) id: &'a str,
    pub(super) source: &'a Source,
    pub(super) previous: Option<&'a PinnedView>,
}

#[derive(Debug)]
struct InventoryChanged;

impl std::fmt::Display for InventoryChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unexpected change in recipient inventory")
    }
}

impl std::error::Error for InventoryChanged {}

// All entries come from one authenticated bus lifetime and one actual FUSE
// directory. Do not assemble independent single-file results into a batch.
pub(super) async fn verify_view(
    session: &Session,
    app: &str,
    entries: &[Entry<'_>],
    before: Option<&HashMap<String, Vec<u8>>>,
    current: &dyn Fn() -> Result<()>,
) -> Result<(File, Vec<File>)> {
    if !valid_count(entries.len()) {
        return Err("invalid document count".into());
    }
    let leased = entries.first().and_then(|entry| entry.source.leased);
    let ctx = entries.first().ok_or("missing source")?.source.ctx;
    let host = entries
        .first()
        .and_then(|entry| entry.source.host_witness());
    bind_host_recipient(ctx, host.as_ref(), app)?;
    let current_policy = current;
    let current = || -> Result<()> {
        bind_host_recipient(ctx, host.as_ref(), app)?;
        current_policy()
    };
    if entries
        .iter()
        .any(|entry| match (&host, entry.source.host_witness()) {
            (Some(a), Some(b)) => !a.same(&b),
            (None, None) => false,
            _ => true,
        })
    {
        return Err("inconsistent native host source proof".into());
    }
    if ctx.lease_inode() != leased
        || entries
            .iter()
            .any(|entry| entry.source.leased != leased || entry.source.ctx != ctx)
    {
        return Err("inconsistent document source lease".into());
    }
    current()?;
    session.current().await?;
    let listed = session.list(app, &current).await?;
    current()?;
    if let Some(prior) = before {
        let returned: HashSet<_> = entries.iter().map(|entry| entry.id).collect();
        // Enabling the marker exposes the whole recipient view, not only the
        // returned paths. Never activate a concurrent, unrelated grant or
        // silently tolerate changed rights on an earlier one.
        if listed
            .keys()
            .any(|id| !prior.contains_key(id) && !returned.contains(id.as_str()))
            || prior
                .iter()
                .any(|(id, value)| listed.get(id) != Some(value))
        {
            return Err(InventoryChanged.into());
        }
        for (id, value) in prior {
            if !returned.contains(id.as_str()) {
                current()?;
                let (_, rights) = session
                    .info(app, id, value, &current)
                    .await
                    .map_err(|_| InventoryChanged)?;
                current()?;
                read_only(&rights).map_err(|_| InventoryChanged)?;
            }
        }
    }
    let mut records = Vec::with_capacity(entries.len());
    let mut unique = HashSet::new();
    for entry in entries {
        if !printable_id(entry.id) || !unique.insert(entry.id) {
            return Err("invalid or repeated export ID".into());
        }
        current()?;
        let (host, relative) = session
            .read_location(app, entry.id, &listed, &current)
            .await?;
        current()?;
        if host.as_os_str() != entry.source.path.as_os_str() {
            return Err("export does not correspond to selected file in response order".into());
        }
        let previous = match entry.previous {
            Some((view, file)) => Some((
                Arc::clone(view),
                crate::protected_paths::duplicate_guarded(file, leased)?,
            )),
            None => None,
        };
        records.push((relative, entry.source.duplicate()?, previous));
    }
    let mount = session.mount().await?;
    let recipient = app.to_owned();
    let checked = filesystem(move || {
        let view = pin_recipient_view_for_context(&mount, &recipient, ctx)?;
        let mut pins = Vec::with_capacity(records.len());
        for (relative, source, previous) in &records {
            source.check()?;
            let file = pin_entry(&view, relative, leased, source.ctx)?;
            if let Some((old_view, old_file)) = previous {
                let a = view.metadata()?;
                let b = old_view.metadata()?;
                if (a.dev(), a.ino()) != (b.dev(), b.ino())
                    || (ctx.is_profile_v2()
                        && crate::system_profile::Identity::read(old_view)?
                            != crate::system_profile::Identity::read(&view)?)
                {
                    return Err("recipient view changed".into());
                }
                same_file(old_file, &file)?;
                if ctx.is_profile_v2()
                    && crate::system_profile::Identity::read(old_file)?
                        != crate::system_profile::Identity::read(&file)?
                {
                    return Err("recipient file mount changed".into());
                }
            }
            pins.push(file);
        }
        for ((relative, source, _), file) in records.iter().zip(&pins) {
            source.check()?;
            if ctx.is_profile_v2() {
                let confirmed = pin_entry(&view, relative, leased, ctx)?;
                same_file(file, &confirmed)?;
                if crate::system_profile::Identity::read(file)?
                    != crate::system_profile::Identity::read(&confirmed)?
                {
                    return Err("recipient file mount changed".into());
                }
            } else {
                same_file(
                    file,
                    &crate::protected_paths::lease_disjoint(
                        open_beneath(&view, relative, libc::O_PATH | libc::O_NOFOLLOW)?,
                        leased,
                    )?,
                )?;
            }
        }
        Ok((view, pins))
    })
    .await?;
    if before.is_some() && session.list(app, &current).await? != listed {
        return Err(InventoryChanged.into());
    }
    session.current().await?;
    current()?;
    Ok(checked)
}

pub(crate) fn launch_views(
    exports: &[Export],
    current: &dyn Fn() -> Result<()>,
) -> Result<(File, Vec<File>)> {
    bus::run(SHORT, async {
        let first = exports.first().ok_or("missing selection")?;
        let session = first.session().await?;
        let mut entries = Vec::with_capacity(exports.len());
        for e in exports {
            if e.owner != first.owner
                || e.app != first.app
                || e.bus_id != first.bus_id
                || e.relative != Path::new(&e.id).join(safe_basename(&e.source.path)?)
            {
                return Err("inconsistent document receipt".into());
            }
            entries.push(Entry {
                id: &e.id,
                source: &e.source,
                previous: e.virtual_pins.as_ref(),
            });
        }
        verify_view(&session, &first.app, &entries, None, current).await
    })
    .map_err(|_| "selected documents no longer confirmed in this build's portal view".into())
}

struct Snapshot {
    before: HashMap<String, Vec<u8>>,
    owner: String,
    bus_id: String,
}

enum Undo {
    Removed,
    AlreadyAbsent,
}

// An ID alone is never enough to compensate a grant. No List diff or retry
// is performed; authenticate the owner and compare both Info and the source.
async fn undo(
    session: &Session,
    app: &str,
    id: &str,
    source: &Source,
    current: &impl Fn() -> Result<()>,
    authorize_reduction: &impl Fn() -> Result<Option<File>>,
    deadline: Instant,
) -> Result<Undo> {
    source.bind_recipient(app)?;
    current()?;
    session.current().await?;
    let listed = session.list(app, current).await?;
    if !listed.contains_key(id) {
        session.current().await?;
        return Ok(Undo::AlreadyAbsent);
    }
    let (host, _) = session.read_location(app, id, &listed, current).await?;
    if host.as_os_str() != source.path.as_os_str() {
        return Err("recipient file identity changed".into());
    }
    let source = source.duplicate()?;
    filesystem(move || source.check()).await?;
    session.current().await?;
    current()?;
    session
        .revoke_guarded(
            app,
            id,
            &["read".to_owned()],
            current,
            authorize_reduction,
            deadline,
        )
        .await?;
    current()?;
    if session.list(app, current).await?.contains_key(id) {
        return Err("recipient grant removal not confirmed".into());
    }
    session.current().await?;
    Ok(Undo::Removed)
}

// Parallel writers outside Bundle and lost transport make compensation best
// effort, not a transaction guarantee. An empty snapshot was verified for a
// first enable; otherwise the preexisting IDs are never candidates.
struct Candidate<'a> {
    id: &'a str,
    source: Option<&'a Source>,
}

struct PortalOwner<'a> {
    name: &'a str,
    bus_id: &'a str,
}

fn compensate(
    app: &str,
    owner: PortalOwner<'_>,
    candidates: &[Candidate<'_>],
    report: &mut BatchFailure,
    current: &impl Fn() -> Result<()>,
    ctx: bus::Context,
    authorize_reduction: &impl Fn() -> Result<Option<File>>,
) {
    let deadline = Instant::now() + SHORT;
    report.unconfirmed = candidates.iter().map(|c| c.id.to_owned()).collect();
    let _ = bus::run(SHORT, async {
        let host = candidates
            .iter()
            .find_map(|candidate| candidate.source)
            .and_then(Source::host_witness);
        if candidates
            .iter()
            .filter_map(|candidate| candidate.source)
            .any(|source| {
                source.ctx != ctx
                    || match (&host, source.host_witness()) {
                        (Some(a), Some(b)) => !a.same(&b),
                        (None, None) => false,
                        _ => true,
                    }
            })
        {
            return Err("inconsistent exact compensation source".into());
        }
        let current_policy = current;
        let current = || -> Result<()> {
            bind_host_recipient(ctx, host.as_ref(), app)?;
            current_policy()
        };
        current()?;
        let session = if ctx.is_profile_v2() {
            let source = candidates
                .iter()
                .find_map(|candidate| candidate.source)
                .ok_or("missing exact compensation epoch")?;
            if source.ctx != ctx {
                return Err("compensation document context changed".into());
            }
            source.open_session().await?
        } else {
            Session::open(ctx).await?
        };
        if session.owner != owner.name || session.bus_id != owner.bus_id {
            return Err("documents portal session changed".into());
        }
        for candidate in candidates {
            current()?;
            let Some(source) = candidate.source else {
                continue;
            };
            if let Ok(result) = undo(
                &session,
                app,
                candidate.id,
                source,
                &current,
                authorize_reduction,
                deadline,
            )
            .await
            {
                if matches!(result, Undo::Removed) {
                    report.rolled_back.push(candidate.id.to_owned());
                }
                report.unconfirmed.retain(|id| id != candidate.id);
            }
        }
        Ok(())
    });
    if !report.unconfirmed.is_empty() || report.unknown_count != Some(0) {
        report.status = "unconfirmed";
        report.message =
            "read grants not fully confirmed; inspect documents list and revoke if necessary";
    }
}

pub(crate) fn rollback_many(
    exports: &[Export],
    current: impl Fn() -> Result<()>,
    authorize_reduction: impl Fn() -> Result<Option<File>>,
) -> BatchFailure {
    let mut report = BatchFailure::new(
        "failed",
        "selection not committed; no new read grants remain",
        Some(exports.len()),
    );
    if let Some(first) = exports.first() {
        let candidates: Vec<_> = exports
            .iter()
            .filter(|e| e.new)
            .map(|e| Candidate {
                id: &e.id,
                source: Some(&e.source),
            })
            .collect();
        if !candidates.is_empty() {
            compensate(
                &first.app,
                PortalOwner {
                    name: &first.owner,
                    bus_id: &first.bus_id,
                },
                &candidates,
                &mut report,
                &current,
                first.source.ctx,
                &authorize_reduction,
            );
        }
    }
    report
}

pub(crate) fn commit_many(
    app: &str,
    first: bool,
    sources: Vec<Source>,
    authorize: impl Fn() -> Result<File>,
    current: impl Fn() -> Result<()>,
    authorize_reduction: impl Fn() -> Result<Option<File>>,
) -> BatchResult<Vec<Export>> {
    let n = sources.len();
    let failed = |message| BatchFailure::new("failed", message, Some(n));
    if !valid_count(n) {
        return Err(failed("invalid read recipient or selection count"));
    }
    let ctx = sources
        .first()
        .ok_or_else(|| failed("missing document source"))?
        .ctx;
    if check_recipient(app, ctx).is_err() {
        return Err(failed("invalid read recipient for this profile mode"));
    }
    if sources.iter().any(|source| source.ctx != ctx) {
        return Err(failed("inconsistent document source context"));
    }
    let host = sources.first().and_then(Source::host_witness);
    if sources
        .iter()
        .any(|source| match (&host, source.host_witness()) {
            (Some(a), Some(b)) => !a.same(&b),
            (None, None) => false,
            _ => true,
        })
        || bind_host_recipient(ctx, host.as_ref(), app).is_err()
    {
        return Err(failed("inconsistent native host selection authority"));
    }
    let current_policy = current;
    let current = || -> Result<()> {
        bind_host_recipient(ctx, host.as_ref(), app)?;
        current_policy()
    };
    let names = sources
        .iter()
        .map(|source| safe_basename(&source.path).map(str::to_owned))
        .collect::<Result<Vec<_>>>()
        .map_err(|_| failed("invalid selected filename"))?;
    let mut cleanup_pending = false;
    let mut snapshot = None;
    let mut response: Option<Vec<String>> = None;
    let deadline = Instant::now() + SHORT;
    let result = bus::run(SHORT, async {
        current()?;
        let session = sources
            .first()
            .ok_or("missing exact document selection")?
            .open_session()
            .await?;
        if ctx.is_profile_v2() {
            let epoch = sources[0]
                .picker_epoch
                .as_ref()
                .ok_or("missing exact batch epoch")?;
            if sources.iter().any(|source| {
                source
                    .picker_epoch
                    .as_ref()
                    .is_none_or(|other| !Arc::ptr_eq(other, epoch))
            }) {
                return Err("batch document picker epoch changed".into());
            }
        }
        if sources.iter().any(|source| {
            source.picker_epoch.as_ref().is_none_or(|e| {
                e.owner != session.owner || e.bus_id != session.bus_id || e.ctx != ctx
            })
        }) {
            return Err("documents portal session changed since selection".into());
        }
        let leased = sources.first().and_then(|source| source.leased);
        if sources.iter().any(|source| source.leased != leased) {
            return Err("inconsistent document source lease".into());
        }
        let before = session
            .prepare(
                app,
                super::FirstEnable {
                    first,
                    cleanup_pending: &mut cleanup_pending,
                },
                &current,
                leased,
                &authorize_reduction,
                deadline,
            )
            .await?;
        if first {
            session.current().await?;
            cleanup_pending = false;
        }
        let checking = sources
            .iter()
            .map(Source::duplicate)
            .collect::<Result<Vec<_>>>()?;
        filesystem(move || {
            for source in checking {
                source.check()?;
            }
            Ok(())
        })
        .await?;
        session.current().await?;
        let args = export_args_many(sources.iter().map(|s| &s.file), app);
        let reply = {
            let _publisher = authorize()?;
            if ctx.is_profile_v2() {
                current()?;
                session
                    .endpoint()
                    .ok_or("missing exact portal endpoint")?
                    .recheck_short()?;
                if Instant::now() >= deadline {
                    return Err("document operation deadline expired before mutation".into());
                }
            }
            // The transaction may have reached the service even if no reply is
            // returned. Don't infer IDs from whatever appears in a later List.
            snapshot = Some(Snapshot {
                before,
                owner: session.owner.clone(),
                bus_id: session.bus_id.clone(),
            });
            bus::call(
                &session.conn,
                &session.owner,
                DOC_PATH,
                DOCUMENTS,
                "AddFull",
                &args,
            )
            .await?
        };
        let (ids, _): (Vec<String>, Results) = reply.body().deserialize()?;
        let ids = response.insert(ids);
        if ids.len() != n {
            return Err("unexpected number of export IDs".into());
        }
        let entries: Vec<_> = ids
            .iter()
            .zip(&sources)
            .map(|(id, source)| Entry {
                id,
                source,
                previous: None,
            })
            .collect();
        let prior = snapshot.as_ref().ok_or("missing inventory snapshot")?;
        let verified = verify_view(&session, app, &entries, Some(&prior.before), &current).await?;
        current()?;
        Ok(verified)
    });

    // Everything after confirmation is infallible: names were validated before
    // export and again by read_location. Retain both original source and
    // virtual file pins, in the exact order returned by the chooser.
    let inventory_changed = result
        .as_ref()
        .err()
        .is_some_and(|e| e.is::<InventoryChanged>());
    match (result, snapshot, response) {
        (Ok((view, files)), Some(state), Some(ids)) => {
            let view = Arc::new(view);
            let exports = ids
                .into_iter()
                .zip(sources)
                .zip(files)
                .zip(names)
                .map(|(((id, source), file), name)| {
                    // The basename was checked while parsing, pinning and verifying Info.
                    let relative = Path::new(&id).join(name);
                    Export {
                        app: app.to_owned(),
                        new: !state.before.contains_key(&id),
                        id,
                        relative,
                        source,
                        owner: state.owner.clone(),
                        bus_id: state.bus_id.clone(),
                        virtual_pins: Some((view.clone(), file)),
                    }
                })
                .collect();
            Ok(exports)
        }
        (_, None, _) if cleanup_pending => {
            let mut report = failed(
                "stale recipient grant cleanup not confirmed; no new export was attempted; inspect this build's documents before retrying",
            );
            report.status = "unconfirmed";
            report.unknown_count = None;
            Err(report)
        }
        (_, None, _) => Err(failed(
            "document inventory, source, or publisher check failed before export; inspect this build's document list",
        )),
        (_, Some(_), None) => {
            let mut report = failed(
                "export reply not confirmed; inspect this build's documents; no automatic retry",
            );
            report.status = "unconfirmed";
            report.unknown_count = None;
            Err(report)
        }
        (_, Some(state), Some(ids)) => {
            let mut report = failed("batch not confirmed; inspect this build’s document list");
            let mut candidates = Vec::new();
            // Wrong size, duplicate or invalid IDs: never treat an unreturned
            // ID as known. Only a bounded response can establish correlation.
            if ids.len() > MAX_FILES {
                report.status = "unconfirmed";
                report.message = "unexpected export reply; inspect documents list before retrying";
                report.unknown_count = None;
                return Err(report);
            }
            let mut seen = HashSet::new();
            if inventory_changed
                || ids.len() != n
                || ids.iter().any(|id| !printable_id(id) || !seen.insert(id))
            {
                report.unknown_count = None;
            }
            for (i, id) in ids.iter().enumerate() {
                if !printable_id(id) || state.before.contains_key(id) || ids[..i].contains(id) {
                    continue;
                }
                // Repeated IDs or excess IDs do not identify a unique input.
                let source = if ids[i + 1..].contains(id) {
                    None
                } else {
                    sources.get(i)
                };
                candidates.push(Candidate { id, source });
            }
            compensate(
                app,
                PortalOwner {
                    name: &state.owner,
                    bus_id: &state.bus_id,
                },
                &candidates,
                &mut report,
                &current,
                ctx,
                &authorize_reduction,
            );
            Err(report)
        }
    }
}

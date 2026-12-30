//! Instance-local writable-file SaveFile lane. Only an authenticated host
//! chooser can select a source; the sandbox sees its private Documents view.
//! No directory export, mutable host path authority, reuse or persistence.
use super::{
    DOC_PATH, DOCUMENTS, Results, SHORT, Session, activate, bus, filesystem, needs_version,
    pin_recipient_view_for_context, printable_id, safe_basename,
};
use crate::{
    DocumentScope,
    documents::read::folder::{LiveMutationGate, UncertainLiveGrant},
    documents::{
        DESKTOP, DESKTOP_PATH, PickerCancelled, REQUEST,
        writable::selected::{WriteSource, live_save_response, validate_path},
    },
    folder_source::FolderSource,
    live_control::Reduction,
    protected_paths,
    system_profile::{Identity, User},
};
use bundle_core::Result;
use futures_util::{
    FutureExt, StreamExt,
    future::{Either, select},
};
use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    num::NonZeroUsize,
    os::unix::{ffi::OsStrExt, fs::MetadataExt, io::AsRawFd},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zbus::{Connection, Fd, MessageStream, OwnedObjectPath, Variant, message::Type};

mod batch;
mod progress;
pub(crate) use batch::{BatchNames, MAX_BATCH};

pub(crate) enum WriteChoice<'a> {
    Single {
        suggested_name: Option<&'a str>,
        filters: &'a crate::documents::LiveFilters,
        initial_filter: Option<&'a crate::documents::LiveFilter>,
    },
    Batch {
        names: BatchNames,
        app_id: &'a str,
    },
}

pub(crate) struct WriteSelection<'a> {
    pub(crate) label: &'a str,
    pub(crate) state_root: Option<PathBuf>,
    pub(crate) choice: WriteChoice<'a>,
}

const CHOOSER: &str = "org.freedesktop.portal.FileChooser";
const MAX_LIVE: usize = 32;
const SETUP: Duration = Duration::from_secs(20);
const PICKER: Duration = Duration::from_secs(270);
const COMMIT: Duration = Duration::from_secs(45);
const REVIEW: Duration = Duration::from_secs(60);
const RIGHTS: [&str; 2] = ["read", "write"];
const FLAGS: u32 = 0; // exact file, new ID, nonpersistent

fn exact_rights(rights: &[String]) -> bool {
    rights.len() == 2 && RIGHTS.iter().all(|key| rights.iter().any(|r| r == key))
}

fn safe_suggestion(name: &str) -> bool {
    safe_basename(Path::new(name)).is_ok_and(|base| base == name)
}

fn same_dir(a: &File, b: &File) -> Result<()> {
    let mark = Identity::read(a)?;
    if mark.kind != libc::S_IFDIR
        || mark != Identity::read(b)?
        || ![a, b]
            .iter()
            .all(|f| f.metadata().is_ok_and(|m| m.nlink() != 0))
    {
        return Err("live writable view identity changed".into());
    }
    Ok(())
}

fn absent(parent: &File, name: &str) -> Result<()> {
    let name = CString::new(name)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // No data FD, follow or creation. A dangling symlink is not absence.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != -1
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
    {
        return Err("selected name is no longer absent".into());
    }
    Ok(())
}

fn access(file: &File, mode: i32) -> Result<()> {
    // SAFETY: AT_EMPTY_PATH checks the held descriptor, not a fresh pathname.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            mode,
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err("selected entry is not accessible".into());
    }
    Ok(())
}

enum Source {
    Existing {
        path: PathBuf,
        pin: Arc<WriteSource>,
    },
    New {
        path: PathBuf,
        parent: Arc<FolderSource>,
        name: String,
    },
}
impl Source {
    fn from_selection(path: PathBuf, state: PathBuf, ctx: bus::Context) -> Result<Self> {
        validate_path(&path)?;
        let lease = ctx.lease_inode().ok_or("missing acquired profile")?;
        if let Ok(pin) = WriteSource::open(path.clone(), state.clone(), lease, ctx) {
            // An existing but unwritable/executable/unsafe object must never
            // be interpreted as a reservation; this error propagates.
            pin.check_live_write()?;
            return Ok(Self::Existing {
                path,
                pin: Arc::new(pin),
            });
        }
        // Not every failed existing-source check denotes an absent file.
        // Require the independently verified parent and exact ENOENT, or fail.
        let parent_path = path.parent().ok_or("missing named target parent")?;
        let name = safe_basename(&path)?.to_owned();
        let parent = FolderSource::open(parent_path, Some(lease), Some(state), ctx, None)?;
        let selected = Self::New {
            path,
            parent: Arc::new(parent),
            name,
        };
        selected.check()?;
        Ok(selected)
    }
    fn path(&self) -> &Path {
        match self {
            Self::Existing { path, .. } | Self::New { path, .. } => path,
        }
    }
    fn check(&self) -> Result<()> {
        match self {
            Self::Existing { pin, .. } => pin.check_live_write(),
            Self::New { parent, name, path } => {
                parent.recheck()?;
                if parent.path().join(name).as_os_str() != path.as_os_str() {
                    return Err("named target parent changed".into());
                }
                access(parent.file(), libc::W_OK | libc::X_OK)?;
                absent(parent.file(), name)?;
                parent.recheck()
            }
        }
    }
    fn call_new(&self) -> bool {
        matches!(self, Self::New { .. })
    }
}

async fn changed_stream(conn: &Connection, service: &str) -> Result<MessageStream> {
    let rule = zbus::MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(bus::DBUS)
        .path(bus::BUS_PATH)
        .interface(bus::DBUS)
        .member("NameOwnerChanged")
        .add_arg(service)
        .build()?;
    Ok(MessageStream::for_match_rule(rule, conn, NonZeroUsize::new(8)).await?)
}

async fn picker(
    epoch: &bus::EndpointEpoch,
    label: &str,
    choice: &WriteChoice<'_>,
    cancel: &AtomicBool,
) -> Result<PathBuf> {
    let batch = matches!(choice, WriteChoice::Batch { .. });
    if matches!(choice, WriteChoice::Single { suggested_name: Some(n), .. } if !safe_suggestion(n))
    {
        return Err("invalid SaveFile filename suggestion".into());
    }
    // Retain the same exact Documents epoch as the already mounted view.
    // Desktop owner watches start before binding its endpoint identity.
    let (conn, desktop, mut doc_changes, mut desk_changes) = tokio::time::timeout(SETUP, async {
        let conn = epoch.connect().await?;
        let mut doc_changes = changed_stream(&conn, DOCUMENTS).await?;
        let _ = activate(&conn, DESKTOP).await?;
        let desk_changes = changed_stream(&conn, DESKTOP).await?;
        let owner = bus::strict_owner(&conn, DESKTOP).await?;
        let desktop =
            bus::EndpointEpoch::capture(epoch.proof().clone(), &conn, DESKTOP, &owner).await?;
        needs_version(
            &conn,
            &owner,
            DESKTOP_PATH,
            CHOOSER,
            if batch { 3 } else { 1 },
        )
        .await?;
        epoch.current(&conn).await?;
        desktop.current(&conn).await?;
        if doc_changes.next().now_or_never().is_some() {
            return Err("Documents changed before SaveFile".into());
        }
        Ok::<_, Box<dyn std::error::Error>>((conn, desktop, doc_changes, desk_changes))
    })
    .await??;
    let owner = desktop.owner();
    let caller = conn
        .unique_name()
        .ok_or("missing host session sender")?
        .as_str();
    let token = format!("bundle_{}", bus::token()?);
    let path = format!(
        "{DESKTOP_PATH}/request/{}/{token}",
        caller.trim_start_matches(':').replace('.', "_")
    );
    let rule = zbus::MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(owner)
        .path(path.as_str())
        .interface(REQUEST)
        .member("Response")
        .build()?;
    let mut replies = tokio::time::timeout(
        SHORT,
        MessageStream::for_match_rule(rule, &conn, NonZeroUsize::new(4)),
    )
    .await??;
    let stop = async {
        let changes = select(doc_changes.next(), desk_changes.next());
        let cancelled = crate::portal::until_cancelled(cancel);
        futures_util::pin_mut!(changes, cancelled);
        let _ = select(cancelled, changes).await;
    };
    futures_util::pin_mut!(stop);
    if (&mut stop).now_or_never().is_some() {
        return Err("SaveFile cancelled or portal changed before selection".into());
    }
    let mut options = HashMap::from([("handle_token", Variant::from(token.as_str()))]);
    let (method, title) = match choice {
        WriteChoice::Single {
            suggested_name,
            filters,
            initial_filter,
        } => {
            options.insert(
                "accept_label",
                Variant::from("Разрешить запись в выбранный файл"),
            );
            if let Some(name) = suggested_name {
                options.insert("current_name", Variant::from(*name));
            }
            if !filters.is_empty() {
                options.insert("filters", Variant::from((*filters).clone()));
            }
            if let Some(filter) = initial_filter {
                options.insert("current_filter", Variant::from((*filter).clone()));
            }
            (
                "SaveFile",
                format!(
                    "Bundle: работающему приложению {label} будет разрешено создать, читать, изменять, заменить или удалить именно выбранный файл. Доступ только этому экземпляру приложения; остальные файлы не предоставляются."
                ),
            )
        }
        WriteChoice::Batch { .. } => {
            // Select a parent on the host ONLY. No directory FD or URI leaves
            // the broker. A separate, subsequent prompt discloses actual names.
            options.insert("directory", Variant::from(true));
            options.insert("multiple", Variant::from(false));
            options.insert("accept_label", Variant::from("Перейти к проверке имён"));
            (
                "OpenFile",
                format!(
                    "Bundle: выберите папку назначения для {label}. Доступ ещё не выдан. Имена файлов будут показаны для отдельного подтверждения."
                ),
            )
        }
    };
    let wait = tokio::time::timeout(PICKER, async {
        desktop.current(&conn).await?;
        epoch.current(&conn).await?;
        let reply = bus::call(
            &conn,
            owner,
            DESKTOP_PATH,
            CHOOSER,
            method,
            &("", title, options),
        )
        .await?;
        let body = reply.body();
        if body.signature() != &zbus::signature!("o")
            || body.len() > 512
            || reply.header().unix_fds().unwrap_or(0) != 0
        {
            return Err("unexpected SaveFile handle".into());
        }
        body.validate()?;
        if body.deserialize::<OwnedObjectPath>()?.as_str() != path {
            return Err("SaveFile handle changed".into());
        }
        let message = replies.next().await.ok_or("host SaveFile disconnected")??;
        let selected = live_save_response(&message, owner, &path, caller);
        desktop.current(&conn).await?;
        epoch.current(&conn).await?;
        selected
    });
    futures_util::pin_mut!(wait);
    let result = match select(&mut stop, wait).await {
        Either::Right((Ok(r), pending)) => {
            if pending.now_or_never().is_none() {
                r
            } else {
                Err("SaveFile cancelled or portal changed".into())
            }
        }
        _ => Err("SaveFile selection not confirmed".into()),
    };
    if result.is_err() {
        // This is only the generated upstream request on the captured owner.
        // A backend may already have closed it; no document export is made.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            bus::call(&conn, owner, &path, REQUEST, "Close", &()),
        )
        .await;
    }
    result
}

fn confirm_virtual(
    view: &File,
    id: &str,
    source: &Source,
    ctx: bus::Context,
) -> Result<(PathBuf, File)> {
    let name = safe_basename(source.path())?;
    let lease = ctx.lease_inode();
    let dir = protected_paths::pin_relative_profile(view, Path::new(id), lease, libc::S_IFDIR)?;
    let mark = Identity::read(&dir)?;
    let uid = User::read()?.uid;
    if mark.mount != Identity::read(view)?.mount
        || dir.metadata()?.uid() != uid
        || dir.metadata()?.nlink() == 0
    {
        return Err("virtual SaveFile directory changed".into());
    }
    let path = Path::new(id).join(name);
    if source.call_new() {
        // AddNamedFull reserves a parent/name, not an inode. Prove that the
        // portal gave us the exact writable virtual ID directory and that
        // the selected name has not appeared on either side yet.
        access(&dir, libc::W_OK | libc::X_OK)?;
        absent(&dir, name)?;
    } else {
        let file =
            protected_paths::pin_relative_profile(&dir, Path::new(name), lease, libc::S_IFREG)?;
        let mark_file = Identity::read(&file)?;
        if mark_file.mount != mark.mount
            || file.metadata()?.uid() != uid
            || file.metadata()?.nlink() == 0
        {
            return Err("virtual SaveFile file changed".into());
        }
        access(&file, libc::R_OK | libc::W_OK)?;
        let current =
            protected_paths::pin_relative_profile(&dir, Path::new(name), lease, libc::S_IFREG)?;
        if Identity::read(&current)? != mark_file {
            return Err("virtual SaveFile file changed".into());
        }
    }
    let current = protected_paths::pin_relative_profile(view, Path::new(id), lease, libc::S_IFDIR)?;
    same_dir(&dir, &current)?;
    source.check()?;
    Ok((path, dir))
}

pub(crate) struct WritableGrant {
    app: String,
    id: String,
    source: PathBuf,
    relative: PathBuf,
    // An already published receipt retains this virtual *ID directory* pin,
    // not the original data file, because a writable grant deliberately
    // permits replacing/deleting/creating the chosen basename.
    id_dir: Option<File>,
}
impl WritableGrant {
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }
    fn matches_receipt(&self, app: &str, value: Option<&Vec<u8>>) -> Result<()> {
        if self.app != app
            || !printable_id(&self.id)
            || self.relative.as_os_str()
                != Path::new(&self.id)
                    .join(safe_basename(&self.source)?)
                    .as_os_str()
            || value.and_then(|raw| raw.strip_suffix(&[0]))
                != Some(self.source.as_os_str().as_bytes())
            || self.id_dir.is_none()
        {
            return Err("stale live writable receipt".into());
        }
        Ok(())
    }
}

fn reduction_evidence(postimage: bool, attempted: bool, acknowledged: bool) -> Reduction {
    if postimage && attempted && acknowledged {
        Reduction::Confirmed
    } else if attempted {
        Reduction::Unconfirmed { acknowledged }
    } else {
        Reduction::Blocked
    }
}

pub(crate) struct WritableView {
    app: String,
    ctx: bus::Context,
    epoch: Arc<bus::EndpointEpoch>,
    pin: File,
    // Never infer earlier expected authorities from a new portal list.
    observed: Mutex<HashMap<String, Vec<u8>>>,
}
impl WritableView {
    pub(crate) fn prepare(
        base: &str,
        ctx: bus::Context,
        receipt: &super::recovery::LiveRecipient,
    ) -> Result<Self> {
        if !ctx.is_profile_v2()
            || ctx.exclusion().is_none()
            || !DocumentScope::Write.valid_profile_v2_recipient(base)
        {
            return Err("live SaveFile requires the verified writable profile recipient".into());
        }
        let app = receipt.name().to_owned();
        bus::run(SHORT, async {
            let s = Session::open_pinned(receipt.epoch(), ctx).await?;
            needs_version(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, 3).await?;
            let epoch = s
                .endpoint()
                .ok_or("missing writable documents epoch")?
                .clone();
            let current = || epoch.recheck_short();
            if !s.list(&app, &current).await?.is_empty() {
                return Err("fresh writable recipient not empty".into());
            }
            let mount = s.mount().await?;
            let recipient = app.clone();
            let pin =
                filesystem(move || pin_recipient_view_for_context(&mount, &recipient, ctx)).await?;
            if !s.list(&app, &current).await?.is_empty() {
                return Err("writable recipient changed while preparing".into());
            }
            s.current().await?;
            Ok(Self {
                app,
                ctx,
                epoch,
                pin,
                observed: Mutex::new(HashMap::new()),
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
            self.check_view(&s).await?;
            s.current().await
        })
    }
    async fn check_view(&self, session: &Session) -> Result<()> {
        let mount = session.mount().await?;
        let old = protected_paths::duplicate_guarded(&self.pin, self.ctx.lease_inode())?;
        let recipient = self.app.clone();
        let ctx = self.ctx;
        filesystem(move || {
            let current = pin_recipient_view_for_context(&mount, &recipient, ctx)?;
            same_dir(&old, &current)
        })
        .await
    }
    /// One authenticated choice or an explicitly confirmed batch. The sandbox
    /// receives complete, ordered URI results only, never a shared parent.
    /// A nontransactional Documents backend may publish intermediate IDs;
    /// uncertainty after a dispatch always terminates this instance.
    pub(crate) fn select_commit(
        &self,
        selection: WriteSelection<'_>,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
        authorize: impl Fn() -> Result<File>,
        current: impl Fn() -> Result<()>,
    ) -> Result<Vec<WritableGrant>> {
        let WriteSelection {
            label,
            state_root,
            choice,
        } = selection;
        current()?;
        let cancel = gate.cancelled();
        if cancel.load(Ordering::Acquire) {
            return Err(PickerCancelled.into());
        }
        // Do not prompt twice for a batch that cannot possibly fit. The
        // actual inventory is independently rechecked before the first grant.
        let requested = match &choice {
            WriteChoice::Single { .. } => 1,
            WriteChoice::Batch { names, .. } => names.len(),
        };
        if self
            .observed
            .lock()
            .map_err(|_| "live writable inventory poisoned")?
            .len()
            .saturating_add(requested)
            > MAX_LIVE
        {
            return Err("too many live writable grants".into());
        }
        if self.recheck().is_err() {
            fatal.store(true, Ordering::Release);
            return Err("mounted writable view no longer confirmed".into());
        }
        let path = bus::run(
            Duration::from_secs(310),
            picker(&self.epoch, label, &choice, cancel),
        )
        .map_err(|e| {
            if e.is::<PickerCancelled>() {
                e
            } else {
                "host SaveFile not confirmed".into()
            }
        })?;
        if cancel.load(Ordering::Acquire) {
            return Err(PickerCancelled.into());
        }
        let state = state_root.ok_or("missing native state root")?;
        let ctx = self.ctx;
        let sources = match choice {
            WriteChoice::Single { .. } => {
                let open = filesystem(move || Source::from_selection(path, state, ctx));
                let source = bus::run(SHORT, open)
                    .map_err(|_| "select an unchanged writable file or absent name in a private home subdirectory")?;
                vec![Arc::new(source)]
            }
            WriteChoice::Batch { names, app_id } => {
                let selected = path.clone();
                let proposed = names.clone();
                let open = filesystem(move || proposed.acquire(selected, state, ctx));
                let sources = bus::run(SHORT, open).map_err(
                    |_| "all batch targets must be absent in the exact host-selected directory",
                )?;
                drop(authorize()?);
                names.confirm(self, app_id, label, &path, cancel)?;
                sources
            }
        };
        let mut expected = self
            .observed
            .lock()
            .map_err(|_| "live writable inventory poisoned")?;
        let mut progress = progress::ExportProgress::new(
            sources.iter().map(|s| s.path().to_owned()).collect(),
            expected.len(),
        )?;
        let deadline = Instant::now() + COMMIT;
        let transaction = bus::run(COMMIT, async {
            let session = Session::open_pinned(&self.epoch, self.ctx).await?;
            needs_version(
                &session.conn,
                &session.owner,
                DOC_PATH,
                DOCUMENTS,
                if sources.iter().any(|source| source.call_new()) {
                    3
                } else {
                    2
                },
            )
            .await?;
            if self.check_view(&session).await.is_err() {
                fatal.store(true, Ordering::Release);
                return Err("mounted writable view no longer confirmed".into());
            }
            let before = session.list(&self.app, &current).await?;
            if before != *expected {
                fatal.store(true, Ordering::Release);
                return Err("live writable inventory changed".into());
            }
            for (id, value) in &before {
                let (_, rights) = session.info(&self.app, id, value, &current).await?;
                if !exact_rights(&rights) {
                    fatal.store(true, Ordering::Release);
                    return Err("live writable inventory rights changed".into());
                }
            }
            // Recheck *all* approved names after confirmation, before the
            // first mutation (a collision never degrades to a smaller batch).
            let checks = sources.clone();
            filesystem(move || checks.iter().try_for_each(|source| source.check())).await?;
            if session.list(&self.app, &current).await? != before {
                fatal.store(true, Ordering::Release);
                return Err("writable inventory changed before export".into());
            }
            let mut wanted = before;
            for source in &sources {
                let checked = source.clone();
                filesystem(move || checked.check()).await?;
                session.current().await?;
                gate.prepare_export()?;
                let reply = {
                    let _publisher = authorize()?;
                    current()?;
                    self.epoch.recheck_short()?;
                    if Instant::now() >= deadline || cancel.load(Ordering::Acquire) {
                        return Err("live save cancelled or deadline expired".into());
                    }
                    progress.dispatch(source.path(), gate)?;
                    match source.as_ref() {
                        Source::Existing { pin, .. } => {
                            bus::call(
                                &session.conn,
                                &session.owner,
                                DOC_PATH,
                                DOCUMENTS,
                                "AddFull",
                                &(
                                    vec![Fd::from(pin.read_pin())],
                                    FLAGS,
                                    self.app.as_str(),
                                    RIGHTS,
                                ),
                            )
                            .await?
                        }
                        Source::New { parent, name, .. } => {
                            bus::call(
                                &session.conn,
                                &session.owner,
                                DOC_PATH,
                                DOCUMENTS,
                                "AddNamedFull",
                                &(
                                    Fd::from(parent.file()),
                                    CString::new(name.as_bytes())?.into_bytes_with_nul(),
                                    FLAGS,
                                    self.app.as_str(),
                                    RIGHTS,
                                ),
                            )
                            .await?
                        }
                    }
                };
                let body = reply.body();
                let signature = if source.call_new() {
                    &zbus::signature!("(sa{sv})")
                } else {
                    &zbus::signature!("(asa{sv})")
                };
                if body.signature() != signature
                    || reply.header().unix_fds().unwrap_or(0) != 0
                    || body.len() > 64 * 1024
                {
                    return Err("invalid live SaveFile export reply".into());
                }
                body.validate()?;
                let id = if source.call_new() {
                    let (id, _): (String, Results) = body.deserialize()?;
                    id
                } else {
                    let (ids, _): (Vec<String>, Results) = body.deserialize()?;
                    let [id] = ids.try_into().map_err(|_| "expected one writable export")?;
                    id
                };
                progress.returned(&self.app, &id, source.path(), &mut wanted)?;
                let after = session.list(&self.app, &current).await?;
                if after != wanted {
                    return Err("portal writable inventory delta not exact".into());
                }
                // Verify the newly returned ID now. Check the entire inventory
                // again at the end to avoid quadratic host Info calls for batches.
                let (host_path, rights) = session
                    .info(
                        &self.app,
                        &id,
                        after.get(&id).ok_or("missing writable ID")?,
                        &current,
                    )
                    .await?;
                if !exact_rights(&rights) || host_path.as_os_str() != source.path().as_os_str() {
                    return Err("portal writable path or rights mismatch".into());
                }
                let view = protected_paths::duplicate_guarded(&self.pin, self.ctx.lease_inode())?;
                let (checked, ctx, id_copy) = (source.clone(), self.ctx, id.clone());
                let (confirmed, dir) =
                    filesystem(move || confirm_virtual(&view, &id_copy, &checked, ctx)).await?;
                progress.confirmed(&confirmed, dir)?;
            }
            // Re-observe every right and each new pinned virtual ID, then all
            // original sources. Never publish a partial vector or a stale name.
            self.verify_inventory(&session, &wanted).await?;
            self.verify_receipts(&wanted, &progress.receipts(), false)
                .await?;
            let checks = sources.clone();
            filesystem(move || checks.iter().try_for_each(|source| source.check())).await?;
            if session.list(&self.app, &current).await? != wanted {
                return Err("writable inventory changed after export".into());
            }
            session.current().await?;
            current()?;
            if cancel.load(Ordering::Acquire) || !progress.complete() {
                return Err("writable export incomplete or raced cancellation".into());
            }
            *expected = wanted;
            Ok(())
        });
        drop(expected);
        progress.finish(transaction.is_ok(), fatal, |grant| self.revoke_grant(grant))
    }
    /// Construct a pre/post image only from the broker's committed receipts.
    /// Every retained ID must still have exactly the same path and read/write
    /// rights. A fresh List result never becomes a replacement authority.
    async fn verify_inventory(
        &self,
        session: &Session,
        expected: &HashMap<String, Vec<u8>>,
    ) -> Result<()> {
        if expected.len() > MAX_LIVE {
            return Err("unexpected live writable inventory".into());
        }
        let current = || self.epoch.recheck_short();
        self.check_view(session).await?;
        if session.list(&self.app, &current).await? != *expected {
            return Err("live writable inventory changed".into());
        }
        for (id, raw) in expected {
            let (_, rights) = session.info(&self.app, id, raw, &current).await?;
            if !exact_rights(&rights) {
                return Err("live writable inventory rights changed".into());
            }
        }
        if session.list(&self.app, &current).await? != *expected {
            return Err("live writable inventory changed during review".into());
        }
        session.current().await
    }

    async fn verify_receipts(
        &self,
        expected: &HashMap<String, Vec<u8>>,
        grants: &[&WritableGrant],
        complete: bool,
    ) -> Result<()> {
        if complete && grants.len() != expected.len() {
            return Err("live writable receipt set changed".into());
        }
        let mut pins = Vec::with_capacity(grants.len());
        let mut names = std::collections::HashSet::new();
        let lease = self.ctx.lease_inode();
        for grant in grants {
            grant.matches_receipt(&self.app, expected.get(&grant.id))?;
            if !names.insert(grant.id.as_str()) {
                return Err("duplicate live writable receipt".into());
            }
            let dir = grant
                .id_dir
                .as_ref()
                .ok_or("missing exact virtual ID pin")?;
            pins.push((
                grant.id.clone(),
                protected_paths::duplicate_guarded(dir, lease)?,
            ));
        }
        let view = protected_paths::duplicate_guarded(&self.pin, lease)?;
        filesystem(move || {
            for (id, original) in pins {
                let fresh = protected_paths::pin_relative_profile(
                    &view,
                    Path::new(&id),
                    lease,
                    libc::S_IFDIR,
                )?;
                same_dir(&original, &fresh)?;
                if fresh.metadata()?.uid() != User::read()?.uid {
                    return Err("virtual ID owner changed".into());
                }
            }
            Ok(())
        })
        .await
    }

    fn review_receipts(&self, grants: &[&WritableGrant], complete: bool) -> Result<()> {
        let expected = self
            .observed
            .lock()
            .map_err(|_| "live writable inventory poisoned")?;
        bus::run(REVIEW, async {
            let session = Session::open_pinned(&self.epoch, self.ctx).await?;
            self.verify_inventory(&session, &expected).await?;
            self.verify_receipts(&expected, grants, complete).await?;
            let current = || self.epoch.recheck_short();
            if session.list(&self.app, &current).await? != *expected {
                return Err("live writable inventory changed during review".into());
            }
            session.current().await
        })
        .map_err(|_| "live writable inventory or exact receipt not confirmed".into())
    }

    /// Passive observation of the complete published ledger; even an empty
    /// ledger must agree with the real recipient under its pinned epoch.
    pub(crate) fn review_grants(&self, grants: &[&WritableGrant]) -> Result<()> {
        self.review_receipts(grants, true)
    }

    pub(crate) fn review_grant(&self, grant: &WritableGrant) -> Result<()> {
        self.review_receipts(&[grant], false)
    }

    /// Selective reduction of one previously reviewed, published receipt.
    /// The caller's separate token/revision checks precede this operation.
    /// The portal has no CAS method, so recheck the exact whole preimage,
    /// issue one RevokePermissions, re-observe Info and List, and preserve
    /// the local ledger until positively confirmed. No Delete, no retries.
    pub(crate) fn revoke_reviewed(&self, grant: &WritableGrant, fatal: &AtomicBool) -> Reduction {
        let Ok(mut expected) = self.observed.lock() else {
            return Reduction::Blocked;
        };
        if grant
            .matches_receipt(&self.app, expected.get(&grant.id))
            .is_err()
        {
            // A stale/cross-recipient receipt is not authority to reduce.
            return Reduction::Blocked;
        }
        let mut wanted = expected.clone();
        let Some(original) = wanted.remove(&grant.id) else {
            return Reduction::Blocked;
        };
        let mut attempted = false;
        let mut acknowledged = false;
        let start = Instant::now();
        let result = bus::run(REVIEW, async {
            let session = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            self.verify_inventory(&session, &expected).await?;
            self.verify_receipts(&expected, &[grant], false).await?;
            if session.list(&self.app, &current).await? != *expected {
                return Err("live writable inventory changed before revocation".into());
            }
            session.current().await?;
            current()?;
            let budget = REVIEW
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or("live writable review expired")?
                .min(SHORT);
            // Only these exact known rights. Capture progress outside the
            // bounded future; loss of the ACK means mutation is uncertain.
            attempted = true;
            let reply = tokio::time::timeout(
                budget,
                bus::call(
                    &session.conn,
                    &session.owner,
                    DOC_PATH,
                    DOCUMENTS,
                    "RevokePermissions",
                    &(&grant.id, &self.app, RIGHTS),
                ),
            )
            .await??;
            let b = reply.body();
            if !b.is_empty()
                || reply.header().unix_fds().unwrap_or(0) != 0
                || b.deserialize::<()>().is_err()
            {
                return Err("unconfirmed live writable mutation reply".into());
            }
            acknowledged = true;
            session.current().await?;
            self.verify_inventory(&session, &wanted).await?;
            crate::documents::review::confirm_profile_absence(
                &session.conn,
                &session.owner,
                &self.app,
                &grant.id,
                &original,
            )
            .await?;
            if session.list(&self.app, &current).await? != wanted {
                return Err("live writable postimage changed".into());
            }
            session.current().await?;
            Ok(())
        });
        let result = reduction_evidence(result.is_ok(), attempted, acknowledged);
        if result == Reduction::Confirmed {
            *expected = wanted;
        } else if attempted {
            // Mutation may have happened. The supervisor must terminate and
            // use its separate exact cleanup path; do not acknowledge success.
            // A read-only preflight failure alone is not a reason to stop an
            // editor: there was no mutation, and no proof of expanded rights.
            fatal.store(true, Ordering::Release);
        }
        result
    }

    pub(crate) fn revoke_grant(&self, grant: WritableGrant) -> Result<()> {
        if grant.app != self.app || !printable_id(&grant.id) {
            return Err("wrong live writable grant recipient".into());
        }
        let mut expected = self
            .observed
            .lock()
            .map_err(|_| "live writable inventory poisoned")?;
        bus::run(SHORT, async {
            let session = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            let mut listed = session.list(&self.app, &current).await?;
            if let Some(raw) = listed.remove(&grant.id) {
                let (source, rights) = session.info(&self.app, &grant.id, &raw, &current).await?;
                if source.as_os_str() != grant.source.as_os_str() || !exact_rights(&rights) {
                    return Err("live writable grant changed before reduction".into());
                }
                session.current().await?;
                current()?;
                session.revoke(&self.app, &grant.id, &rights).await?;
                if session.list(&self.app, &current).await? != listed {
                    return Err("exact live writable reduction not confirmed".into());
                }
            }
            session.current().await?;
            expected.remove(&grant.id);
            Ok(())
        })
    }
    pub(crate) fn revoke_all(&self) -> Result<()> {
        let mut expected = self
            .observed
            .lock()
            .map_err(|_| "live writable inventory poisoned")?;
        bus::run(COMMIT, async {
            let session = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            let listed = session.list(&self.app, &current).await?;
            if listed.len() > MAX_LIVE {
                return Err("unexpected live writable inventory".into());
            }
            for (id, raw) in listed {
                let (_, rights) = session.info(&self.app, &id, &raw, &current).await?;
                if !exact_rights(&rights) {
                    return Err("unexpected live writable rights".into());
                }
                session.current().await?;
                current()?;
                session.revoke(&self.app, &id, &rights).await?;
            }
            if !session.list(&self.app, &current).await?.is_empty() {
                return Err("live writable withdrawal not confirmed".into());
            }
            session.current().await?;
            expected.clear();
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn receipt(path: &Path, pin: Option<File>) -> WritableGrant {
        let id = "abc123".to_owned();
        WritableGrant {
            app: "org.example.Recipient".to_owned(),
            relative: Path::new(&id).join(path.file_name().unwrap()),
            id,
            source: path.to_owned(),
            id_dir: pin,
        }
    }

    #[test]
    fn live_write_review_requires_own_exact_published_name_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let selected = tmp.path().join("target.txt");
        let raw = CString::new(selected.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        let grant = receipt(&selected, Some(File::open(tmp.path()).unwrap()));
        let app = grant.app.clone();
        assert_eq!(
            grant.relative_path().file_name(),
            Some(std::ffi::OsStr::new("target.txt"))
        );
        assert_eq!(grant.relative_path().parent(), Some(Path::new("abc123")));
        assert!(grant.matches_receipt(&app, Some(&raw)).is_ok());
        assert!(grant.matches_receipt(&app, None).is_err());
        assert!(
            grant
                .matches_receipt("org.example.Other", Some(&raw))
                .is_err()
        );
        assert!(
            grant
                .matches_receipt(&app, Some(&b"/home/other/target.txt\0".to_vec()))
                .is_err()
        );
        assert!(
            receipt(&selected, None)
                .matches_receipt(&app, Some(&raw))
                .is_err()
        );
        // A selected absent name may become a real file; publication,
        // replacement and deletion of that name do not alter the receipt.
        std::fs::write(&selected, b"one").unwrap();
        std::fs::remove_file(&selected).unwrap();
        std::fs::write(&selected, b"replacement").unwrap();
        assert!(grant.matches_receipt(&app, Some(&raw)).is_ok());
        let mut edited = grant;
        edited.relative = PathBuf::from("abc123/not-selected.txt");
        assert!(edited.matches_receipt(&app, Some(&raw)).is_err());
    }

    #[test]
    fn live_write_virtual_id_directory_replacement_is_not_the_review_pin() {
        // Synthetic inode-identity check only; FUSE behavior requires the
        // native acceptance fixture.
        let tmp = tempfile::tempdir().unwrap();
        let name = tmp.path().join("doc-id");
        let moved = tmp.path().join("old-id");
        std::fs::create_dir(&name).unwrap();
        let original = File::open(&name).unwrap();
        same_dir(&original, &File::open(&name).unwrap()).unwrap();
        std::fs::rename(&name, &moved).unwrap();
        std::fs::create_dir(&name).unwrap();
        assert!(same_dir(&original, &File::open(&name).unwrap()).is_err());
        same_dir(&original, &File::open(&moved).unwrap()).unwrap();
    }

    #[test]
    fn live_write_reduction_needs_authenticated_ack_and_postimage() {
        assert_eq!(reduction_evidence(false, false, false), Reduction::Blocked);
        assert_eq!(reduction_evidence(true, false, false), Reduction::Blocked);
        assert_eq!(
            reduction_evidence(false, true, false),
            Reduction::Unconfirmed {
                acknowledged: false
            }
        );
        assert_eq!(
            reduction_evidence(false, true, true),
            Reduction::Unconfirmed { acknowledged: true }
        );
        assert_eq!(
            reduction_evidence(true, true, false),
            Reduction::Unconfirmed {
                acknowledged: false
            }
        );
        assert_eq!(reduction_evidence(true, true, true), Reduction::Confirmed);
    }

    #[test]
    fn filename_suggestion_is_inert_basename_only() {
        for name in [
            "/host/name",
            "sub/file",
            "..",
            ".",
            "",
            "a/../b",
            "a\n",
            ".hidden",
        ] {
            assert!(!safe_suggestion(name));
        }
        assert!(safe_suggestion("new file.txt"));
    }
    #[test]
    fn writable_lane_has_exact_rights_and_no_reuse_or_directory_flags() {
        assert_eq!(FLAGS, 0);
        assert!(exact_rights(&["read".into(), "write".into()]));
        for wrong in [
            vec!["write"],
            vec!["read", "read"],
            vec!["read", "write", "delete"],
        ] {
            assert!(!exact_rights(
                &wrong.into_iter().map(str::to_owned).collect::<Vec<_>>()
            ));
        }
    }
    #[test]
    fn absent_name_check_rejects_existing_and_dangling_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = File::open(tmp.path()).unwrap();
        absent(&dir, "new.txt").unwrap();
        std::fs::write(tmp.path().join("existing"), b"x").unwrap();
        std::os::unix::fs::symlink("nowhere", tmp.path().join("dangling")).unwrap();
        assert!(absent(&dir, "existing").is_err());
        assert!(absent(&dir, "dangling").is_err());
    }
}

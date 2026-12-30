//! Explicit, persistent folder selections. The host picker never acts as
//! the eventual recipient. Only an authenticated DIRECTORY AddFull can change
//! that recipient, and no host path or source FD escapes the permissions crate.
use super::{
    DOC_PATH, DOCUMENTS, Results, SHORT, Selection, Session, bus, filesystem, needs_version,
    open_beneath, pin_portal_root_for_context, pin_recipient_view_for_context, printable_id,
    safe_basename,
};
use crate::{
    documents::writable::selected::HostSourceWitness,
    documents::{PortalEpoch, choose_paths_hint},
    folder_source::FolderSource,
    protected_paths::mount_guarded,
};
use bundle_core::Result;
use std::{
    cell::Cell,
    collections::HashMap,
    fs::File,
    os::unix::{fs::MetadataExt, io::AsRawFd},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
use zbus::Fd;

pub(in crate::documents) fn decode(uris: &[String]) -> Result<PathBuf> {
    let [uri] = uris else {
        return Err("expected exactly one local directory URI".into());
    };
    if uri.len() > 16 * 1024 {
        return Err("directory URI too long".into());
    }
    // A chooser can append one ordinary trailing slash for a directory.
    // Do not trim repeated separators or decode an escaped slash.
    super::batch::batch_local_uri(uri.strip_suffix('/').unwrap_or(uri))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum FolderMode {
    Read,
    Workspace,
}

impl FolderMode {
    pub(crate) const fn scope(self) -> crate::DocumentScope {
        match self {
            Self::Read => crate::DocumentScope::Folder,
            Self::Workspace => crate::DocumentScope::Workspace,
        }
    }
    fn selection(self) -> Selection {
        match self {
            Self::Read => Selection::ReadOnlyFolderExplicit,
            Self::Workspace => Selection::WritableFolderExplicit,
        }
    }
    fn review_command(self) -> &'static str {
        match self {
            Self::Read => "bundle documents folders",
            Self::Workspace => "bundle documents workspaces",
        }
    }

    fn rights(self) -> Vec<&'static str> {
        self.selection().rights()
    }
    fn owned_rights(self) -> Vec<String> {
        self.rights().into_iter().map(str::to_owned).collect()
    }
    fn access_bits(self) -> i32 {
        libc::R_OK
            | libc::X_OK
            | if self == Self::Workspace {
                libc::W_OK
            } else {
                0
            }
    }
    fn check_source(self, source: &FolderSource) -> Result<()> {
        source.recheck()?;
        if self == Self::Workspace {
            // This is the verified O_PATH descriptor, never a pathname check.
            if unsafe {
                libc::syscall(
                    libc::SYS_faccessat2,
                    source.file().as_raw_fd(),
                    c"".as_ptr(),
                    self.access_bits(),
                    libc::AT_EACCESS | libc::AT_EMPTY_PATH,
                )
            } != 0
            {
                return Err("workspace is not readable, writable and searchable".into());
            }
        }
        Ok(())
    }
}
fn check_recipient(app: &str, ctx: bus::Context, mode: FolderMode) -> Result<()> {
    if !mode.scope().matches_mode(app, ctx.is_profile_v2()) {
        return Err("expected this build's exact folder recipient".into());
    }
    Ok(())
}

pub(crate) struct Selected {
    mode: FolderMode,
    source: Arc<FolderSource>,
    epoch: Arc<PortalEpoch>,
}

pub(crate) fn select(
    mode: FolderMode,
    label: &str,
    leased: Option<crate::protected_paths::Inode>,
    state_root: Option<PathBuf>,
    ctx: bus::Context,
    host: Option<HostSourceWitness>,
) -> Result<Selected> {
    select_with_cancel(mode, label, leased, state_root, ctx, host, None)
}

fn select_with_cancel(
    mode: FolderMode,
    label: &str,
    leased: Option<crate::protected_paths::Inode>,
    state_root: Option<PathBuf>,
    ctx: bus::Context,
    host: Option<HostSourceWitness>,
    cancel: Option<&AtomicBool>,
) -> Result<Selected> {
    super::validate_source_context(leased, ctx, state_root.as_deref(), host.as_ref())?;
    let mut epoch = None;
    let mut count = None;
    let paths = bus::run(Duration::from_secs(300), async {
        use futures_util::future::{Either, select};
        let picker = choose_paths_hint(
            label,
            mode.selection(),
            &mut count,
            &mut epoch,
            None,
            ctx,
            cancel.is_some(),
        );
        let stop = async {
            let Some(cancel) = cancel else {
                return std::future::pending::<()>().await;
            };
            while !cancel.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        match select(Box::pin(stop), Box::pin(picker)).await {
            Either::Left(_) => Err("folder selection cancelled by running application".into()),
            Either::Right((result, _)) => result,
        }
    })
    .map_err(|e| {
        if cancel.is_some() && e.is::<crate::documents::PickerCancelled>() {
            e
        } else {
            "folder selection cancelled, invalid or unavailable; no folder exported".into()
        }
    })?;
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err("folder selection cancelled; no folder exported".into());
    }
    let [path]: [PathBuf; 1] = paths.try_into().map_err(|_| "expected one folder")?;
    let epoch = epoch.ok_or("missing folder picker session")?;
    let source = bus::run(SHORT, filesystem(move || {
        safe_basename(&path)?;
        let source = FolderSource::open(&path, leased, state_root,ctx,host)?;
        if mode == FolderMode::Workspace { mode.check_source(&source)?; }
        Ok(source)
    })).map_err(|_| "select a visible, unchanged and readable subdirectory of your account home outside Bundle state and store")?;
    Ok(Selected {
        mode,
        source: Arc::new(source),
        epoch,
    })
}

async fn session(epoch: Option<&PortalEpoch>) -> Result<Session> {
    let ctx = epoch.map_or(bus::Context::host(), |epoch| epoch.ctx);
    let s = if ctx.is_profile_v2() {
        let endpoint = epoch
            .and_then(|epoch| epoch.endpoint.as_deref())
            .ok_or("missing exact folder chooser endpoint")?;
        Session::open_pinned(endpoint, ctx).await?
    } else {
        Session::open(ctx).await?
    };
    if epoch.is_some_and(|epoch| epoch.owner != s.owner || epoch.bus_id != s.bus_id) {
        return Err("documents portal session changed".into());
    }
    needs_version(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, 4).await?;
    s.current().await?;
    Ok(s)
}

fn same_dir(
    a: &File,
    b: &File,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
) -> Result<()> {
    let mount = |f: &File| -> Result<u64> {
        if ctx.is_profile_v2() {
            let id = crate::system_profile::Identity::read(f)?;
            if leased.is_some_and(|lease| id.inode_pair() == lease) {
                return Err("folder aliases live profile".into());
            }
            Ok(id.mount)
        } else {
            mount_guarded(f, leased)
        }
    };
    if mount(a)? != mount(b)? {
        return Err("directory mount identity changed".into());
    }
    let a = a.metadata()?;
    let b = b.metadata()?;
    if !a.is_dir()
        || !b.is_dir()
        || a.nlink() == 0
        || b.nlink() == 0
        || (a.dev(), a.ino()) != (b.dev(), b.ino())
    {
        return Err("expected the same linked directory".into());
    }
    Ok(())
}

pub(crate) fn pin_entry_profile(view: &File, relative: &Path, ctx: bus::Context) -> Result<File> {
    pin_entry(view, relative, ctx.lease_inode(), ctx, FolderMode::Read)
}
fn pin_entry(
    view: &File,
    relative: &Path,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    mode: FolderMode,
) -> Result<File> {
    let open = || -> Result<File> {
        if ctx.is_profile_v2() {
            if ctx.lease_inode() != leased {
                return Err("inconsistent folder context".into());
            }
            let pin = crate::protected_paths::pin_relative_profile(
                view,
                relative,
                leased,
                libc::S_IFDIR,
            )?;
            if pin.metadata()?.uid() != crate::system_profile::User::read()?.uid
                || pin.metadata()?.nlink() == 0
                || crate::system_profile::Identity::read(&pin)?.mount
                    != crate::system_profile::Identity::read(view)?.mount
            {
                return Err("virtual folder authority changed".into());
            }
            Ok(pin)
        } else {
            if leased.is_some() {
                return Err("missing folder context".into());
            }
            open_beneath(
                view,
                relative,
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        }
    };
    let pin = open()?;
    // Check effective read + search, without enumerating contents, following
    // links, reading files, opening devices, or exporting another directory.
    // SAFETY: AT_EMPTY_PATH refers only to this live pinned directory.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            pin.as_raw_fd(),
            c"".as_ptr(),
            mode.access_bits(),
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err("virtual folder is not readable/searchable".into());
    }
    same_dir(&pin, &open()?, leased, ctx)?;
    Ok(pin)
}

struct Entry {
    relative: PathBuf,
    source: Arc<FolderSource>,
    dir: File,
}

struct Inventory {
    listed: HashMap<String, Vec<u8>>,
    entries: HashMap<String, Entry>,
    view: Option<File>,
}

impl Inventory {
    fn after_export(
        &self,
        before: &Self,
        id: &str,
        leased: Option<crate::protected_paths::Inode>,
        ctx: bus::Context,
    ) -> Result<()> {
        // The exposed mount is the *whole* by-app view. An unrelated change
        // is not part of the user's choice. Unchanged IDs must still describe
        // the same source and actual virtual directory, not just the same text.
        if self
            .listed
            .keys()
            .any(|key| key != id && !before.listed.contains_key(key))
        {
            return Err("folder inventory changed".into());
        }
        if let Some(v) = &before.view {
            same_dir(
                self.view.as_ref().ok_or("missing recipient view")?,
                v,
                leased,
                ctx,
            )?;
        }
        for (old_id, raw) in &before.listed {
            if self.listed.get(old_id) != Some(raw) {
                return Err("existing folder changed".into());
            }
            let old = before.entries.get(old_id).ok_or("missing prior entry")?;
            let new = self.entries.get(old_id).ok_or("missing folder entry")?;
            same_dir(old.source.file(), new.source.file(), leased, ctx)?;
            same_dir(&old.dir, &new.dir, leased, ctx)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct FolderTarget<'a> {
    mode: FolderMode,
    app: &'a str,
}

// Validate every recorded grant before changing a recipient, and again
// afterwards. Read-only legacy launches may expose the aggregate view;
// workspace launches expose only the pinned selected FUSE directory.
// Observation of a single path need not disturb or expose another grant.
async fn inventory(
    FolderTarget { mode, app }: FolderTarget<'_>,
    s: &Session,
    only: Option<&str>,
    leased: Option<crate::protected_paths::Inode>,
    state_root: Option<PathBuf>,
    host: Option<HostSourceWitness>,
    current: &dyn Fn() -> Result<()>,
) -> Result<Inventory> {
    check_recipient(app, s.ctx, mode)?;
    super::validate_source_context(leased, s.ctx, state_root.as_deref(), host.as_ref())?;
    let current_policy = current;
    let host_current = host.clone();
    let ctx = s.ctx;
    let current = || -> Result<()> {
        if ctx == bus::Context::profile_v2_host() {
            host_current
                .as_ref()
                .ok_or("missing native host folder witness")?
                .bind(mode.scope(), app)?;
        } else if host_current.is_some() {
            return Err("unexpected host folder witness".into());
        }
        current_policy()
    };
    current()?;
    s.current().await?;
    let listed = s.list(app, &current).await?;
    current()?;
    if only.is_some_and(|id| !listed.contains_key(id)) {
        return Err("folder ID absent from recipient inventory".into());
    }
    let mut paths = Vec::new();
    for id in listed
        .keys()
        .filter(|k| only.is_none_or(|wanted| wanted == k.as_str()))
    {
        current()?;
        let (path, relative) = location(s, mode, app, id, &listed, &current).await?;
        current()?;
        paths.push((id.clone(), path, relative));
    }
    let mount = s.mount().await?;
    let recipient = app.to_owned();
    let ctx = s.ctx;
    if ctx.lease_inode() != leased {
        return Err("inconsistent folder source context".into());
    }
    let (view, entries) = filesystem(move || {
        if paths.is_empty() {
            pin_portal_root_for_context(&mount, ctx)?;
            return Ok((None, HashMap::new()));
        }
        let view = pin_recipient_view_for_context(&mount, &recipient, ctx)?;
        let mut checked = HashMap::new();
        for (id, path, relative) in paths {
            let source = Arc::new(FolderSource::open(
                &path,
                leased,
                state_root.clone(),
                ctx,
                host.clone(),
            )?);
            let dir = pin_entry(&view, &relative, leased, ctx, mode)?;
            mode.check_source(&source)?;
            checked.insert(
                id,
                Entry {
                    relative,
                    source,
                    dir,
                },
            );
        }
        Ok((Some(view), checked))
    })
    .await?;
    if s.list(app, &current).await? != listed {
        return Err("recipient inventory changed".into());
    }
    s.current().await?;
    current()?;
    Ok(Inventory {
        listed,
        entries,
        view,
    })
}

async fn check_source(mode: FolderMode, source: Arc<FolderSource>) -> Result<()> {
    filesystem(move || mode.check_source(&source)).await
}

async fn location(
    s: &Session,
    mode: FolderMode,
    app: &str,
    id: &str,
    listed: &HashMap<String, Vec<u8>>,
    current: &dyn Fn() -> Result<()>,
) -> Result<(PathBuf, PathBuf)> {
    if mode == FolderMode::Read {
        return s.read_location(app, id, listed, current).await;
    }
    check_recipient(app, s.ctx, mode)?;
    let (host, rights) = s
        .info(
            app,
            id,
            listed.get(id).ok_or("workspace absent from inventory")?,
            current,
        )
        .await?;
    if !workspace_rights(&rights) {
        return Err("workspace requires exactly read and write rights".into());
    }
    super::normalized(&host)?;
    let relative = Path::new(id).join(safe_basename(&host)?);
    Ok((host, relative))
}

fn workspace_rights(rights: &[String]) -> bool {
    rights.len() == 2 && rights.iter().any(|r| r == "read") && rights.iter().any(|r| r == "write")
}

async fn clear_stale(
    FolderTarget { mode, app }: FolderTarget<'_>,
    s: &Session,
    before: &Inventory,
    cleanup_pending: &mut bool,
    current: &impl Fn() -> Result<()>,
    authorize_reduction: &impl Fn() -> Result<Option<File>>,
    deadline: Instant,
) -> Result<()> {
    current()?;
    if !before.listed.is_empty() {
        // If a mutation times out the caller must not infer the old entries
        // were all removed. Never Delete a document or alter another recipient.
        for (id, old) in &before.entries {
            let listed = s.list(app, current).await?;
            let (path, _) = location(s, mode, app, id, &listed, current).await?;
            if path.as_os_str() != old.source.path().as_os_str() {
                return Err("stale folder identity changed".into());
            }
            check_source(mode, old.source.clone()).await?;
            s.current().await?;
            *cleanup_pending = true;
            current()?;
            s.revoke_guarded(
                app,
                id,
                &mode.owned_rights(),
                current,
                authorize_reduction,
                deadline,
            )
            .await?;
            current()?;
        }
    }
    if !s.list(app, current).await?.is_empty() {
        return Err("stale folder inventory did not clear".into());
    }
    s.current().await?;
    *cleanup_pending = false;
    current()
}

// A usable receipt has no public constructor, Clone or serializable source
// information. Hold both actual FUSE identities alive across chooser -> spawn.
pub(crate) struct Export {
    app: String,
    id: String,
    relative: PathBuf,
    selected: Selected,
    new: bool,
    view: File,
    dir: File,
}

impl Export {
    pub(crate) fn mode(&self) -> FolderMode {
        self.selected.mode
    }
    pub(crate) fn recipient_id(&self) -> &str {
        &self.app
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }

    pub(crate) fn launch_view(&self, current: &dyn Fn() -> Result<()>) -> Result<(File, File)> {
        bus::run(SHORT, async {
            let s = session(Some(&self.selected.epoch)).await?;
            let mode = self.selected.mode;
            let mut observation = inventory(FolderTarget { mode, app: &self.app }, &s, None, self.selected.source.leased(), self.selected.source.state_root(), self.selected.source.host_witness(),current).await?;
            let entry = observation.entries.remove(&self.id).ok_or("selected grant no longer exists")?;
            let view = observation.view.ok_or("missing folder view")?;
            let source = self.selected.source.clone();
            if entry.source.path().as_os_str() != source.path().as_os_str() || entry.relative != self.relative {
                return Err("selected folder changed".into());
            }
            let leased = self.selected.source.protected_inode();
            let old_view = crate::protected_paths::duplicate_guarded(&self.view,leased)?;
            let old_dir = crate::protected_paths::duplicate_guarded(&self.dir,leased)?;
            let pins = filesystem(move || {
                mode.check_source(&source)?;
                same_dir(source.file(), entry.source.file(), source.protected_inode(),source.context())?;
                same_dir(&old_view, &view, source.protected_inode(),source.context())?;
                same_dir(&old_dir, &entry.dir, source.protected_inode(),source.context())?;
                same_dir(&entry.dir, &pin_entry(&view, &entry.relative, source.leased(),source.context(),mode)?, source.protected_inode(),source.context())?;
                Ok((view, entry.dir))
            }).await?;
            s.current().await?;
            current()?;
            Ok(pins)
        }).map_err(|_| format!("selected folder or recipient inventory no longer confirmed; inspect {} list before relaunch", self.selected.mode.review_command()).into())
    }

    pub(crate) fn rollback(
        &self,
        current: impl Fn() -> Result<()>,
        authorize_reduction: impl Fn() -> Result<Option<File>>,
    ) -> Result<()> {
        if self.new {
            rollback(
                &self.app,
                &self.id,
                &self.selected,
                &current,
                &authorize_reduction,
            )?;
        }
        Ok(())
    }
}

fn rollback(
    app: &str,
    id: &str,
    selected: &Selected,
    current: &impl Fn() -> Result<()>,
    authorize_reduction: &impl Fn() -> Result<Option<File>>,
) -> Result<()> {
    let mode = selected.mode;
    let host = selected.source.host_witness();
    let current_policy = current;
    let current = || -> Result<()> {
        if selected.epoch.ctx == bus::Context::profile_v2_host() {
            host.as_ref()
                .ok_or("missing native host folder source witness")?
                .bind(mode.scope(), app)?;
        } else if host.is_some() {
            return Err("unexpected host folder source witness".into());
        }
        current_policy()
    };
    let deadline = Instant::now() + SHORT;
    bus::run(SHORT, async {
        current()?;
        let s = session(Some(&selected.epoch)).await?;
        let listed = s.list(app, &current).await?;
        if listed.contains_key(id) {
            let (path, _) = location(&s, mode, app, id, &listed, &current).await?;
            if path.as_os_str() != selected.source.path().as_os_str() {
                return Err("new grant no longer matches the selection".into());
            }
            check_source(mode, selected.source.clone()).await?;
            s.current().await?;
            current()?;
            s.revoke_guarded(
                app,
                id,
                &mode.owned_rights(),
                &current,
                authorize_reduction,
                deadline,
            )
            .await?;
            current()?;
            if s.list(app, &current).await?.contains_key(id) {
                return Err("new folder grant removal not confirmed".into());
            }
        }
        s.current().await?;
        current()
    })
    .map_err(|_| {
        format!(
            "folder rollback not confirmed; inspect {} inventory before retrying",
            mode.review_command()
        )
        .into()
    })
}

pub(crate) fn commit(
    app: &str,
    first: bool,
    selected: Selected,
    authorize: impl Fn() -> Result<File>,
    current: impl Fn() -> Result<()>,
    authorize_reduction: impl Fn() -> Result<Option<File>>,
) -> Result<Export> {
    commit_with_flags(
        app,
        first,
        selected,
        None,
        authorize,
        current,
        authorize_reduction,
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mutation {
    NotSent,
    Uncertain,
}

fn commit_with_flags(
    app: &str,
    first: bool,
    selected: Selected,
    live_mutation: Option<(&Cell<Mutation>, &LiveMutationGate, &AtomicBool)>,
    authorize: impl Fn() -> Result<File>,
    current: impl Fn() -> Result<()>,
    authorize_reduction: impl Fn() -> Result<Option<File>>,
) -> Result<Export> {
    check_recipient(app, selected.epoch.ctx, selected.mode)?;
    let mode = selected.mode;
    // Only the two fixed lanes: persistent historical choice, or a fresh
    // nonpersistent, non-reusing directory export for the running instance.
    let flags = if live_mutation.is_some() { 8u32 } else { 11u32 };
    let host = selected.source.host_witness();
    let ctx = selected.epoch.ctx;
    let current_policy = current;
    let current = || -> Result<()> {
        if ctx == bus::Context::profile_v2_host() {
            host.as_ref()
                .ok_or("missing native host folder source witness")?
                .bind(mode.scope(), app)?;
        } else if host.is_some() {
            return Err("unexpected host folder source witness".into());
        }
        current_policy()
    };
    current()?;
    let name = safe_basename(selected.source.path())?.to_owned();
    let mut cleanup_pending = false;
    let mut sent = false;
    let mut known: Option<(String, bool)> = None;
    // Keep mutation progress outside the timed future. If AddFull timed out,
    // never infer an ID from a later List or retry the operation.
    let deadline = Instant::now() + SHORT;
    let result = bus::run(SHORT, async {
        let s = session(Some(&selected.epoch)).await?;
        let mut before = inventory(
            FolderTarget { mode, app },
            &s,
            None,
            selected.source.leased(),
            selected.source.state_root(),
            selected.source.host_witness(),
            &current,
        )
        .await?;
        if first {
            clear_stale(
                FolderTarget { mode, app },
                &s,
                &before,
                &mut cleanup_pending,
                &current,
                &authorize_reduction,
                deadline,
            )
            .await?;
            before = Inventory {
                listed: HashMap::new(),
                entries: HashMap::new(),
                view: None,
            };
        }
        check_source(mode, selected.source.clone()).await?;
        if s.list(app, &current).await? != before.listed {
            return Err("folder inventory changed before export".into());
        }
        s.current().await?;
        let args = (
            vec![Fd::from(selected.source.file())],
            flags,
            app,
            mode.rights(),
        );
        if let Some((_, gate, _)) = live_mutation {
            gate.prepare_export()?;
        }
        let reply = {
            let _publisher = authorize()?;
            if selected.epoch.ctx.is_profile_v2() {
                current()?;
                s.endpoint()
                    .ok_or("missing exact portal endpoint")?
                    .recheck_short()?;
                if Instant::now() >= deadline {
                    return Err("document operation deadline expired before mutation".into());
                }
            }
            if let Some((phase, gate, _)) = live_mutation {
                gate.begin()?;
                phase.set(Mutation::Uncertain);
            }
            sent = true;
            bus::call(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, "AddFull", &args).await?
        };
        let (ids, _): (Vec<String>, Results) = reply.body().deserialize()?;
        let [id]: [String; 1] = ids
            .try_into()
            .map_err(|_| "expected exactly one folder ID")?;
        if !printable_id(&id) {
            return Err("invalid folder export ID".into());
        }
        known = Some((id.clone(), !before.listed.contains_key(&id)));
        let mut after = inventory(
            FolderTarget { mode, app },
            &s,
            None,
            selected.source.leased(),
            selected.source.state_root(),
            selected.source.host_witness(),
            &current,
        )
        .await?;
        let source = selected.source.clone();
        let pins = filesystem(move || {
            after.after_export(&before, &id, source.protected_inode(), source.context())?;
            let entry = after.entries.remove(&id).ok_or("selected grant missing")?;
            if entry.source.path().as_os_str() != source.path().as_os_str() {
                return Err("export path differs from selected folder".into());
            }
            mode.check_source(&source)?;
            same_dir(
                source.file(),
                entry.source.file(),
                source.protected_inode(),
                source.context(),
            )?;
            let view = after.view.ok_or("missing folder view")?;
            same_dir(
                &entry.dir,
                &pin_entry(
                    &view,
                    &entry.relative,
                    source.leased(),
                    source.context(),
                    mode,
                )?,
                source.protected_inode(),
                source.context(),
            )?;
            Ok((view, entry.dir))
        })
        .await?;
        s.current().await?;
        current()?;
        Ok(pins)
    });
    match (result, known) {
        (Ok((view, dir)), Some((id, new))) => Ok(Export {
            relative: Path::new(&id).join(name), app: app.to_owned(), id, selected, new, view, dir,
        }),
        (_, Some((id, new))) => {
            if let Some((_, _, fatal)) = live_mutation {
                fatal.store(true, Ordering::Release);
            }
            if new {
                rollback(app, &id, &selected, &current, &authorize_reduction)?;
            }
            Err(format!("folder inventory or selected source not confirmed; inspect {} inventory and selectively revoke", mode.review_command()).into())
        }
        (_, None) if sent => {
            if let Some((_, _, fatal)) = live_mutation { fatal.store(true, Ordering::Release); }
            Err(format!("directory export reply not confirmed; inspect {} inventory; no automatic retry", mode.review_command()).into())
        },
        (_, None) if cleanup_pending => Err(format!("stale folder cleanup not confirmed; no new export attempted; inspect {} inventory before retrying", mode.review_command()).into()),
        _ => Err(format!("folder inventory or selected source not confirmed; inspect {} inventory and selectively revoke", mode.review_command()).into()),
    }
}

// Explicit operator cleanup is deliberately not the automatic AddFull
// rollback/first-grant cleanup. A malformed or no-longer-safe *source* must
// remain revocable by its opaque ID without opening or validating that path.
async fn recorded_rights(s: &Session, app: &str, id: &str) -> Result<Vec<String>> {
    let (_, mut rights): (Vec<u8>, HashMap<String, Vec<String>>) =
        bus::call(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, "Info", &id)
            .await?
            .body()
            .deserialize()?;
    Ok(rights.remove(app).unwrap_or_default())
}

pub(in crate::documents) fn revoke_one(app: &str, id: &str) -> Result<()> {
    check_recipient(app, bus::Context::host(), FolderMode::Read)?;
    if !printable_id(id) {
        return Err("invalid folder ID; use an ID from documents folders list".into());
    }
    let found = bus::run(SHORT, async {
        // No chooser, mount, folder/source inspection, trust or grant. Use
        // the exact recipient and allow cleanup even after a portal downgrade.
        let s = Session::open(bus::Context::host()).await?;
        let listed = super::super::listed_ids(&s.conn, &s.owner, app).await?;
        s.current().await?;
        if !listed.iter().any(|entry| entry == id) {
            return Ok(false);
        }
        let rights = recorded_rights(&s, app, id).await?;
        s.current().await?;
        if !rights.is_empty() {
            // All and only the actually recorded rights for this pair.
            // Do not Delete the document, revoke another recipient, or
            // automatically repeat the mutation after an ambiguous response.
            s.revoke(app, id, &rights).await?;
        }
        if !recorded_rights(&s, app, id).await?.is_empty()
            || super::super::listed_ids(&s.conn, &s.owner, app)
                .await?
                .iter()
                .any(|entry| entry == id)
        {
            return Err("folder still listed or retains permissions".into());
        }
        s.current().await?;
        Ok(true)
    })
    .map_err(
        |_| "folder revocation not confirmed; inspect this build's folder list before retrying",
    )?;
    if !found {
        return Err("folder ID not listed for this build; refresh documents folders list".into());
    }
    Ok(())
}

pub(crate) fn path(app: &str, id: &str) -> Result<PathBuf> {
    path_with_context(app, id, &|| Ok(()), bus::Context::host())
}

pub(crate) fn path_guarded(
    app: &str,
    id: &str,
    current: &dyn Fn() -> Result<()>,
) -> Result<PathBuf> {
    path_with_context(app, id, current, bus::Context::profile_v2_host())
}

fn path_with_context(
    app: &str,
    id: &str,
    current: &dyn Fn() -> Result<()>,
    ctx: bus::Context,
) -> Result<PathBuf> {
    check_recipient(app, ctx, FolderMode::Read)?;
    if !printable_id(id) {
        return Err("invalid folder ID".into());
    }
    bus::run(SHORT, async {
        if ctx.is_profile_v2() {
            // Passive host management does not open the disclosed host
            // directory. Observe exact portal rights and native FUSE view.
            let s = Session::open(ctx).await?;
            needs_version(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, 4).await?;
            let listed = s.list(app, current).await?;
            let (_, relative) = s.read_location(app, id, &listed, current).await?;
            let mount = s.mount().await?;
            let recipient = app.to_owned();
            let checked = filesystem(move || {
                let view = crate::documents::writable::pin_recipient_view_profile(
                    &mount, &recipient, ctx,
                )?;
                pin_entry_profile(&view, &relative, ctx)?;
                Ok(relative)
            })
            .await?;
            s.current().await?;
            current()?;
            return Ok(checked);
        }
        let s = session(None).await?;
        let mut observation = inventory(
            FolderTarget {
                mode: FolderMode::Read,
                app,
            },
            &s,
            Some(id),
            None,
            None,
            None,
            current,
        )
        .await?;
        Ok(observation
            .entries
            .remove(id)
            .ok_or("folder not present")?
            .relative)
    })
    .map_err(|_| {
        "folder path not confirmed for this build; inspect its folder grants and Documents Portal"
            .into()
    })
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    #[test]
    fn workspace_is_an_explicit_directory_selection_with_only_read_write() {
        assert!(FolderMode::Read.selection() == Selection::ReadOnlyFolderExplicit);
        assert!(FolderMode::Workspace.selection() == Selection::WritableFolderExplicit);
        assert_eq!(FolderMode::Read.rights(), vec!["read"]);
        assert_eq!(FolderMode::Workspace.rights(), vec!["read", "write"]);
        for rights in [
            vec!["read"],
            vec!["write"],
            vec!["read", "read"],
            vec!["read", "write", "delete"],
            vec!["read", "grant-permissions"],
        ] {
            assert!(!workspace_rights(
                &rights.into_iter().map(str::to_owned).collect::<Vec<_>>()
            ));
        }
        assert!(workspace_rights(&["write".into(), "read".into()]));
    }

    #[test]
    fn workspace_has_only_a_separate_native_profile_recipient() {
        let hash = "a".repeat(64);
        let app = format!("io.github.fakelog.Bundle.p2{hash}");
        let scope = FolderMode::Workspace.scope();
        assert!(scope.valid_profile_v2_recipient(&app));
        assert!(!scope.valid_legacy_recipient(&app));
        assert!(!crate::DocumentScope::Folder.valid_profile_v2_recipient(&app));
        assert!(!scope.valid_profile_v2_recipient(&format!("io.github.fakelog.Bundle.f2{hash}")));
        assert!(!scope.valid_profile_v2_recipient(&format!("io.github.fakelog.Bundle.w2{hash}")));
        assert!(
            crate::document_recipient::DocumentBinding::legacy(&[0; 32])
                .for_scope(scope)
                .is_err()
        );
        assert!(
            crate::document_recipient::DocumentBinding::no_documents()
                .for_scope(scope)
                .is_err()
        );
    }
}

/// Instance-only portal view. The caller is a verified runtime authority;
/// no path or recipient may originate from the sandbox request. The nonce
/// is tied to the profile's existing typed workspace recipient, but is
/// never used for persisted profile grants or mounted on another launch.
/// Linearization gate for one live picker. Close before AddFull can be
/// acknowledged without a grant. Close at/after the mutation boundary
/// may leave an already-open file descriptor and forces instance stop.
/// Deliver marks successful response ownership only on the private bus.
pub(crate) struct LiveMutationGate {
    dispatch: Option<super::recovery::Dispatch>,
    marked: AtomicBool,
    dispatched: AtomicBool,
    state: AtomicU8,
    cancel: AtomicBool,
}
impl LiveMutationGate {
    const PENDING: u8 = 0;
    const MUTATING: u8 = 1;
    const CANCELLED: u8 = 2;
    const DELIVERED: u8 = 3;
    pub(crate) fn new() -> Self {
        Self {
            dispatch: None,
            marked: AtomicBool::new(false),
            dispatched: AtomicBool::new(false),
            state: AtomicU8::new(Self::PENDING),
            cancel: AtomicBool::new(false),
        }
    }
    pub(crate) fn journaled(dispatch: super::recovery::Dispatch) -> Self {
        Self {
            dispatch: Some(dispatch),
            ..Self::new()
        }
    }
    /// A single worker owns each request. Flush before taking the short
    /// publisher guard; the actual dispatch still repeats authorization and
    /// linearizes against Close inside that guard. One mark spans a batch.
    pub(crate) fn prepare_export(&self) -> Result<()> {
        if let Some(d) = &self.dispatch
            && !self.marked.load(Ordering::Acquire)
        {
            if self.cancel.load(Ordering::Acquire) {
                return Err("request already cancelled".into());
            }
            d.begin()?;
            self.marked.store(true, Ordering::Release);
        }
        Ok(())
    }
    pub(crate) fn finish_export(&self, verified: bool) -> Result<()> {
        if self.marked.load(Ordering::Acquire)
            && (verified || !self.dispatched.load(Ordering::Acquire))
        {
            self.dispatch
                .as_ref()
                .ok_or("untracked file export")?
                .settled()?;
            self.marked.store(false, Ordering::Release);
        }
        Ok(())
    }
    pub(crate) fn cancelled(&self) -> &AtomicBool {
        &self.cancel
    }
    pub(crate) fn cancel(&self) -> bool {
        let old = self.state.swap(Self::CANCELLED, Ordering::AcqRel);
        self.cancel.store(true, Ordering::Release);
        old == Self::MUTATING
    }
    pub(crate) fn try_cancel_before_dispatch(&self) -> bool {
        let pending = self
            .state
            .compare_exchange(
                Self::PENDING,
                Self::CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        // Also interrupt a committed host request, but cannot guarantee that
        // the external handler has not already acted in that case.
        self.cancel.store(true, Ordering::Release);
        pending
    }
    pub(crate) fn begin(&self) -> Result<()> {
        if self.dispatch.is_some() && !self.marked.load(Ordering::Acquire) {
            return Err("export has no durable journal mark".into());
        }
        self.state
            .compare_exchange(
                Self::PENDING,
                Self::MUTATING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| "live request cancelled before export")?;
        self.dispatched.store(true, Ordering::Release);
        Ok(())
    }
    pub(crate) fn deliver(&self) -> Result<()> {
        self.state
            .compare_exchange(
                Self::MUTATING,
                Self::DELIVERED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| "live request cancelled during export")?;
        Ok(())
    }
}

/// An instance-owned, newly granted document ID. Never deserialize an ID
/// from a sandbox request or reconstruct it from a later List response.
pub(crate) struct LiveGrant {
    recipient: String,
    id: String,
    relative: PathBuf,
    source: PathBuf,
}
impl LiveGrant {
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }
}
#[derive(Debug)]
pub(crate) struct UncertainLiveGrant;
impl std::fmt::Display for UncertainLiveGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("live workspace grant or exact rollback not confirmed")
    }
}
impl std::error::Error for UncertainLiveGrant {}

pub(crate) struct LiveView {
    app: String,
    ctx: bus::Context,
    epoch: Arc<bus::EndpointEpoch>,
    pin: File,
}
impl LiveView {
    pub(crate) fn prepare(
        base: &str,
        ctx: bus::Context,
        receipt: &super::recovery::LiveRecipient,
    ) -> Result<Self> {
        check_recipient(base, ctx, FolderMode::Workspace)?;
        if ctx.exclusion().is_none() {
            return Err("live workspace requires acquired runtime profile".into());
        }
        let app = receipt.name().to_owned();
        bus::run(SHORT, async {
            let s = Session::open_pinned(receipt.epoch(), ctx).await?;
            needs_version(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, 4).await?;
            let epoch = Arc::clone(s.endpoint().ok_or("missing live documents endpoint")?);
            let unchanged = || epoch.recheck_short();
            if !s.list(&app, &unchanged).await?.is_empty() {
                return Err("fresh live recipient unexpectedly has entries".into());
            }
            let mount = s.mount().await?;
            let a = app.clone();
            let pin = filesystem(move || pin_recipient_view_for_context(&mount, &a, ctx)).await?;
            if !s.list(&app, &unchanged).await?.is_empty() {
                return Err("live recipient changed while staging empty view".into());
            }
            s.current().await?;
            Ok(Self {
                app,
                ctx,
                epoch,
                pin,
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
            let old = crate::protected_paths::duplicate_guarded(&self.pin, ctx.lease_inode())?;
            filesystem(move || {
                let new = pin_recipient_view_for_context(&mount, &app, ctx)?;
                same_dir(&old, &new, ctx.lease_inode(), ctx)
            })
            .await?;
            s.current().await
        })
    }

    pub(crate) fn select(
        &self,
        label: &str,
        state_root: Option<PathBuf>,
        cancel: &AtomicBool,
    ) -> Result<Selected> {
        let selected = select_with_cancel(
            FolderMode::Workspace,
            label,
            self.ctx.lease_inode(),
            state_root,
            self.ctx,
            None,
            Some(cancel),
        )?;
        let endpoint = selected
            .epoch
            .endpoint
            .as_ref()
            .ok_or("missing live selection epoch")?;
        // Reconnect the retained original endpoint, then check the picker
        // epoch against that exact connection before any grant is attempted.
        bus::run(SHORT, async {
            let conn = self.epoch.connect().await?;
            endpoint.current(&conn).await?;
            self.epoch.current(&conn).await
        })?;
        Ok(selected)
    }

    /// Nonpersistent, distinct directory export; no reuse or cleanup of
    /// existing profile grants. The request authorization is rechecked at
    /// the actual mutation boundary by the existing checked transaction.
    pub(crate) fn commit(
        &self,
        selected: Selected,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
        authorize: impl Fn() -> Result<File>,
        current: impl Fn() -> Result<()>,
        reduce: impl Fn() -> Result<Option<File>>,
    ) -> Result<LiveGrant> {
        self.recheck()?;
        let phase = Cell::new(Mutation::NotSent);
        let export = match commit_with_flags(
            &self.app,
            false,
            selected,
            Some((&phase, gate, fatal)),
            authorize,
            &current,
            reduce,
        ) {
            Ok(export) => export,
            Err(e) if phase.get() == Mutation::NotSent => return Err(e),
            Err(_) => {
                fatal.store(true, Ordering::Release);
                return Err(UncertainLiveGrant.into());
            }
        };
        // No reuse flag: an existing ID is not ours to revoke as a new grant.
        if !export.new {
            fatal.store(true, Ordering::Release);
            return Err(UncertainLiveGrant.into());
        }
        let grant = LiveGrant {
            recipient: export.app.clone(),
            id: export.id.clone(),
            relative: export.relative.clone(),
            source: export.selected.source.path().to_owned(),
        };
        let checked = (|| -> Result<()> {
            let (view, _) = export.launch_view(&current)?;
            let old = crate::protected_paths::duplicate_guarded(&self.pin, self.ctx.lease_inode())?;
            let ctx = self.ctx;
            bus::run(
                SHORT,
                filesystem(move || same_dir(&old, &view, ctx.lease_inode(), ctx)),
            )?;
            self.recheck()
        })();
        match checked {
            Ok(()) => Ok(grant),
            Err(_) => {
                // A mounted view could already have yielded an open FD even
                // if the exact newest name is successfully rolled back.
                fatal.store(true, Ordering::Release);
                let _ = self.revoke_grant(grant);
                Err(UncertainLiveGrant.into())
            }
        }
    }

    /// Roll back only a new, precisely observed grant. An existing prior
    /// selection is never inferred from a List result or removed for a
    /// different request. Failure means the live mount cannot safely remain.
    pub(crate) fn revoke_grant(&self, grant: LiveGrant) -> Result<()> {
        if grant.recipient != self.app || !printable_id(&grant.id) {
            return Err("live grant belongs to another recipient".into());
        }
        bus::run(SHORT, async {
            let s = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            let mut remaining = s.list(&self.app, &current).await?;
            let Some(path) = remaining.remove(&grant.id) else {
                s.current().await?;
                return Ok(());
            };
            let (source, rights) = s.info(&self.app, &grant.id, &path, &current).await?;
            if source.as_os_str() != grant.source.as_os_str()
                || rights.is_empty()
                || !rights
                    .iter()
                    .all(|r| matches!(r.as_str(), "read" | "write"))
            {
                return Err("live grant identity or rights changed before rollback".into());
            }
            s.current().await?;
            current()?;
            s.revoke(&self.app, &grant.id, &rights).await?;
            if s.list(&self.app, &current).await? != remaining {
                return Err("exact live grant rollback or prior inventory not confirmed".into());
            }
            s.current().await
        })
    }

    /// Reduction only for this random instance recipient, never Delete or
    /// a profile grant. A vanished/restarted portal isn't proof of removal.
    pub(crate) fn revoke_all(&self) -> Result<()> {
        bus::run(SHORT, async {
            let s = Session::open_pinned(&self.epoch, self.ctx).await?;
            let current = || self.epoch.recheck_short();
            let listed = s.list(&self.app, &current).await?;
            if listed.len() > 16 {
                return Err("unexpected live workspace inventory".into());
            }
            for (id, path) in listed {
                let (_, rights) = s.info(&self.app, &id, &path, &current).await?;
                if rights.is_empty()
                    || !rights
                        .iter()
                        .all(|r| matches!(r.as_str(), "read" | "write"))
                {
                    return Err("unexpected live workspace rights".into());
                }
                s.current().await?;
                current()?;
                s.revoke(&self.app, &id, &rights).await?;
            }
            if !s.list(&self.app, &current).await?.is_empty() {
                return Err("live recipient withdrawal not confirmed".into());
            }
            s.current().await
        })
    }
}

#[cfg(test)]
mod live_gate_tests {
    use super::*;
    #[test]
    fn live_file_chooser_gate_linearizes_cancel_and_mutation() {
        let gate = LiveMutationGate::new();
        assert!(!gate.cancel());
        assert!(gate.cancelled().load(Ordering::Acquire));
        assert!(gate.begin().is_err());
        assert!(gate.deliver().is_err());

        let gate = LiveMutationGate::new();
        gate.begin().unwrap();
        assert!(gate.cancel()); // mutation may already be visible: fatal
        assert!(gate.deliver().is_err());

        let gate = LiveMutationGate::new();
        gate.begin().unwrap();
        gate.deliver().unwrap();
        assert!(!gate.cancel()); // response already linearized
        assert!(gate.begin().is_err());
    }
}

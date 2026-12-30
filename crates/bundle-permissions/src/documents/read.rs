//! Explicit host selection. The package receives neither the host path nor
//! the source FD. The only path exported to callers is relative to its own
//! read-only Documents Portal view.
mod batch;
mod existing;
pub(crate) mod folder;
pub(crate) mod live;
pub(crate) mod live_write;
pub(crate) mod recovery;
pub(super) use batch::decode_many;
pub(crate) use batch::{commit_many, launch_views, rollback_many, select_many};
pub use existing::validate_existing_document_id;
pub(crate) use existing::{Existing, open_existing};

use super::writable::selected::HostSourceWitness;
use super::{
    DOC_PATH, DOCUMENTS, Results, Selection, activate, bus, export_args, filesystem, needs_version,
    printable_id,
    writable::{
        info_for_recipient, open_beneath, open_beneath_inner, pin_portal_root_guarded,
        pin_portal_root_profile, pin_recipient_view_guarded, pin_recipient_view_profile,
        safe_basename, verified_mount,
    },
};
use bundle_core::Result;
use std::{
    collections::HashMap,
    fs::{self, File},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};
use zbus::Connection;

// Version dispatch is based on the captured typed mode. Strict helpers
// never accept legacy; legacy routes never enter the strict FUSE parser.
fn pin_portal_root_for_context(mount: &Path, ctx: bus::Context) -> Result<File> {
    if ctx.is_profile_v2() {
        pin_portal_root_profile(mount, ctx)
    } else {
        if ctx.lease_inode().is_some() {
            return Err("legacy portal has unexpected lease context".into());
        }
        pin_portal_root_guarded(mount, None)
    }
}
fn pin_recipient_view_for_context(mount: &Path, app: &str, ctx: bus::Context) -> Result<File> {
    if ctx.is_profile_v2() {
        pin_recipient_view_profile(mount, app, ctx)
    } else {
        if ctx.lease_inode().is_some() {
            return Err("legacy portal has unexpected lease context".into());
        }
        pin_recipient_view_guarded(mount, app, None)
    }
}

const SHORT: Duration = Duration::from_secs(12);

fn check_recipient(app: &str, ctx: bus::Context) -> Result<()> {
    let scope = crate::DocumentScope::Read;
    if !scope.has_recipient_prefix(app) {
        return Err("expected a file recipient".into());
    }
    if !scope.matches_mode(app, ctx.is_profile_v2()) {
        return Err("invalid digest-specific file recipient".into());
    }
    Ok(())
}

// Path APIs normally discard redundant slashes and dots. Compare original bytes:
// rejecting aliases is preferable to silently changing the user's choice.
fn normalized(path: &Path) -> Result<()> {
    let mut clean = PathBuf::from("/");
    if !path.is_absolute() {
        return Err("expected an absolute file path".into());
    }
    for part in path.components().skip(1) {
        match part {
            Component::Normal(v) => clean.push(v),
            _ => return Err("choose a normalized file path".into()),
        }
    }
    if clean.as_os_str() != path.as_os_str() {
        return Err("choose a normalized file path".into());
    }
    safe_basename(path)?;
    Ok(())
}

/// Lexical validation only, safe before prompting or acquiring any authority.
/// Preserve argument bytes: do not canonicalize aliases or interpret a URI.
pub fn validate_exact_read_path(path: &Path) -> Result<()> {
    if path.as_os_str().as_bytes().len() > 4096 || path.as_os_str().as_bytes().contains(&0) {
        return Err("expected a bounded absolute path to one visible file".into());
    }
    normalized(path)?;
    // The exact-path mode has narrower UI-safe syntax than the ordinary
    // picker. Reject hidden, non-UTF-8 and control/format components throughout.
    for component in path.components().skip(1) {
        let Component::Normal(name) = component else {
            return Err("expected a normalized absolute path".into());
        };
        safe_basename(Path::new(name))?;
    }
    Ok(())
}

pub(super) fn local_uri(uri: &str) -> Result<PathBuf> {
    let encoded = uri
        .strip_prefix("file:")
        .ok_or("expected one local file URI")?;
    let mut bytes = encoded.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let h = bytes.next().filter(u8::is_ascii_hexdigit);
            let l = bytes.next().filter(u8::is_ascii_hexdigit);
            match (h, l) {
                (Some(b'2'), Some(b'f' | b'F')) | (None, _) | (_, None) => {
                    return Err("invalid local file URI".into());
                }
                _ => {}
            }
        } else if !b.is_ascii_graphic() {
            return Err("invalid local file URI".into());
        }
    }
    let path = super::local_file(uri)?;
    normalized(&path)?;
    Ok(path)
}

pub(crate) struct Source {
    file: File, // O_PATH, no O_NOFOLLOW on the handle sent to AddFull
    path: PathBuf,
    picker_epoch: Option<std::sync::Arc<super::PortalEpoch>>,
    // Only the argv-target mode also pins the initial mount identity. It
    // must not follow a later bind mount of even the same file.
    expected_mount: Option<u64>,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    strict: Option<std::sync::Arc<super::writable::selected::WriteSource>>,
}

fn handle(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn pin_host(path: &Path, leased: Option<crate::protected_paths::Inode>) -> Result<File> {
    normalized(path)?;
    if leased.is_some() {
        return Err("leased source requires the native HOME proof".into());
    }
    open_beneath_inner(
        &File::open("/")?,
        path.strip_prefix("/")?,
        libc::O_PATH | libc::O_NOFOLLOW,
        false,
    )
}

fn same_file(a: &File, b: &File) -> Result<()> {
    let x = a.metadata()?;
    let y = b.metadata()?;
    if !x.is_file() || !y.is_file() || x.nlink() == 0 || (x.dev(), x.ino()) != (y.dev(), y.ino()) {
        return Err("selected file changed or is not a linked regular file".into());
    }
    Ok(())
}

impl Source {
    pub(crate) fn host_witness(&self) -> Option<HostSourceWitness> {
        self.strict.as_ref().and_then(|s| s.host_witness())
    }
    fn bind_recipient(&self, app: &str) -> Result<()> {
        check_recipient(app, self.ctx)?;
        bind_host_recipient(self.ctx, self.host_witness().as_ref(), app)
    }
    fn protected_inode(&self) -> Option<crate::protected_paths::Inode> {
        self.strict
            .as_ref()
            .and_then(|s| s.protected_inode())
            .or(self.leased)
    }
    fn same_source(&self, other: &File) -> Result<()> {
        same_file(&self.file, other)?;
        let protected = self.protected_inode();
        if let Some(expected) = self.expected_mount
            && (crate::protected_paths::mount_guarded(&self.file, protected)? != expected
                || crate::protected_paths::mount_guarded(other, protected)? != expected)
        {
            return Err("selected file mount changed".into());
        }
        Ok(())
    }

    fn check_pin(&self) -> Result<()> {
        if let Some(strict) = &self.strict {
            self.same_source(strict.read_pin())?;
            return strict.check_read_pin(&self.file, &self.path);
        }
        if fs::read_link(handle(&self.file))?.as_os_str() != self.path.as_os_str() {
            return Err("selected file changed".into());
        }
        self.same_source(&pin_host(&self.path, self.leased)?)
    }

    fn check(&self) -> Result<()> {
        self.check_pin()?;
        if let Some(strict) = &self.strict {
            strict.check_read(true)?;
            return self.same_source(strict.read_pin());
        }
        // Check effective read access on the same already inspected inode.
        // No read syscall, O_CREAT, or O_TRUNC.
        let readable = crate::protected_paths::lease_disjoint(
            File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(handle(&self.file))?,
            self.leased,
        )?;
        self.same_source(&readable)
    }

    async fn open_session(&self) -> Result<Session> {
        if self.ctx.is_profile_v2() {
            let epoch = self
                .picker_epoch
                .as_ref()
                .ok_or("missing exact document picker epoch")?;
            if epoch.ctx != self.ctx {
                return Err("document picker context changed".into());
            }
            let endpoint = epoch
                .endpoint
                .as_deref()
                .ok_or("missing authenticated document picker endpoint")?;
            let session = Session::open_pinned(endpoint, self.ctx).await?;
            if epoch.owner != session.owner || epoch.bus_id != session.bus_id {
                return Err("document picker epoch changed".into());
            }
            return Ok(session);
        }
        Session::open(self.ctx).await
    }

    fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            file: crate::protected_paths::duplicate_guarded(&self.file, self.protected_inode())?,
            path: self.path.clone(),
            picker_epoch: self.picker_epoch.clone(),
            expected_mount: self.expected_mount,
            leased: self.leased,
            ctx: self.ctx,
            strict: self.strict.clone(),
        })
    }
}

fn bind_host_recipient(
    ctx: bus::Context,
    host: Option<&HostSourceWitness>,
    app: &str,
) -> Result<()> {
    if ctx == bus::Context::profile_v2_host() {
        return host
            .ok_or("missing native host source witness")?
            .bind(crate::DocumentScope::Read, app);
    }
    if host.is_some() {
        return Err("unexpected host document source witness".into());
    }
    Ok(())
}

pub(super) fn validate_source_context(
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    state: Option<&Path>,
    host: Option<&HostSourceWitness>,
) -> Result<()> {
    if leased != ctx.lease_inode() {
        return Err("inconsistent document source context".into());
    }
    match (ctx.is_profile_v2(), leased, state, host) {
        (true, Some(_), Some(_), None) => Ok(()),
        (true, None, Some(root), Some(host)) if ctx == bus::Context::profile_v2_host() => {
            host.check(root, ctx)
        }
        (false, None, None, None) => Ok(()),
        _ => Err("missing actual launch lease or explicit host source witness".into()),
    }
}
fn pinned_source(
    path: PathBuf,
    exact_mount: bool,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    state_root: Option<PathBuf>,
    host: Option<HostSourceWitness>,
) -> Result<Source> {
    if ctx.is_profile_v2() {
        if ctx.lease_inode() != leased {
            return Err("inconsistent profile source context".into());
        }
        let root = state_root.ok_or("missing native state root")?;
        let source = match (leased, host) {
            (Some(lease), None) => {
                super::writable::selected::WriteSource::open(path.clone(), root, lease, ctx)?
            }
            (None, Some(host)) if ctx == bus::Context::profile_v2_host() => {
                super::writable::selected::WriteSource::open_host_read(path.clone(), root, host)?
            }
            _ => {
                return Err(
                    "missing actual launch lease or explicit native host source proof".into(),
                );
            }
        };
        let proof = std::sync::Arc::new(source);
        let protected = proof
            .protected_inode()
            .ok_or("missing actual protected profile")?;
        let file = crate::protected_paths::duplicate_guarded(proof.read_pin(), Some(protected))?;
        let expected_mount = Some(crate::protected_paths::mount_guarded(
            &file,
            Some(protected),
        )?);
        return Ok(Source {
            file,
            path,
            picker_epoch: None,
            expected_mount,
            leased,
            ctx,
            strict: Some(proof),
        });
    }
    if leased.is_some() || ctx.lease_inode().is_some() || state_root.is_some() || host.is_some() {
        return Err("inconsistent document source context".into());
    }
    let pin = pin_host(&path, leased)?;
    if !pin.metadata()?.is_file() {
        return Err("select a regular file".into());
    }
    // Portal APIs reject O_NOFOLLOW FDs. Never reopen the user's path for export.
    let file = crate::protected_paths::lease_disjoint(
        File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(handle(&pin))?,
        leased,
    )?;
    same_file(&pin, &file)?;
    let expected_mount = if exact_mount {
        let expected = crate::protected_paths::mount_guarded(&pin, leased)?;
        if crate::protected_paths::mount_guarded(&file, leased)? != expected {
            return Err("selected file mount changed".into());
        }
        Some(expected)
    } else {
        None
    };
    Ok(Source {
        file,
        path,
        picker_epoch: None,
        expected_mount,
        leased,
        ctx,
        strict: None,
    })
}

fn selected_source(
    path: PathBuf,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    state_root: Option<PathBuf>,
    host: Option<HostSourceWitness>,
) -> Result<Source> {
    let source = pinned_source(path, false, leased, ctx, state_root, host)?;
    source.check()?;
    Ok(source)
}

// The untrusted proposed path may only nominate one inode for confirmation.
// Keep its O_PATH pin (not an opened readable handle) through the host picker.
// The selection and the subsequent portal commit are bound to that same pin.
pub(crate) fn select_exact(
    label: &str,
    path: &Path,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    state_root: Option<PathBuf>,
    host: Option<HostSourceWitness>,
) -> std::result::Result<Source, crate::BatchFailure> {
    use crate::BatchFailure;
    let fail = |message| BatchFailure::new("failed", message, Some(1));
    validate_source_context(leased, ctx, state_root.as_deref(), host.as_ref())
        .map_err(|_| fail("invalid document source context"))?;
    // SAFETY: identity queries have no preconditions. Keep the host-side
    // selector per-user even if called outside the embedded runtime.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err(fail(
            "explicit file selection must run as the non-root user",
        ));
    }
    validate_exact_read_path(path)
        .map_err(|_| fail("invalid explicit file path; nothing exported"))?;
    let path = path.to_owned();
    let mut source = bus::run(
        SHORT,
        filesystem(move || {
            let source = pinned_source(path, true, leased, ctx, state_root, host)?;
            source.check_pin()?;
            Ok(source)
        }),
    )
    .map_err(|_| {
        fail("expected an unchanged, linked regular file without symlinks; nothing exported")
    })?;

    let parent = source
        .path
        .parent()
        .ok_or_else(|| fail("missing explicit file parent"))?;
    let mut count = None;
    let mut epoch = None;
    let paths = bus::run(
        Duration::from_secs(300),
        super::choose_paths_hint(
            label,
            Selection::ReadOnlyFileExplicit,
            &mut count,
            &mut epoch,
            Some(parent),
            ctx,
            false,
        ),
    )
    .map_err(|e| {
        if e.is::<super::PickerCancelled>() {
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
    let [confirmed] = paths.as_slice() else {
        return Err(fail("expected exactly one selected file; nothing exported"));
    };
    // Path equality is byte equality, not Path's normalized comparisons.
    // Never open a different path supplied by a chooser in this mode.
    if confirmed.as_os_str() != source.path.as_os_str() {
        return Err(fail("choose exactly the requested file; nothing exported"));
    }
    source.picker_epoch =
        Some(epoch.ok_or_else(|| fail("missing picker session; nothing exported"))?);
    bus::run(
        SHORT,
        filesystem(move || {
            source.check()?;
            Ok(source)
        }),
    )
    .map_err(|_| {
        fail("requested file or its mount changed, or access is unavailable; nothing exported")
    })
}

pub(crate) fn select(
    label: &str,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
    state_root: Option<PathBuf>,
    host: Option<HostSourceWitness>,
) -> Result<Source> {
    validate_source_context(leased, ctx, state_root.as_deref(), host.as_ref())?;
    let mut epoch = None;
    let path = if ctx.is_profile_v2() {
        let paths = bus::run(
            Duration::from_secs(300),
            super::choose_paths(
                label,
                Selection::ReadOnlyFileExplicit,
                &mut None,
                &mut epoch,
                ctx,
            ),
        )
        .map_err(|_| "file selection cancelled, invalid or unavailable; nothing was exported")?;
        let [path]: [PathBuf; 1] = paths.try_into().map_err(|_| "expected one file")?;
        if epoch
            .as_ref()
            .and_then(|epoch| epoch.endpoint.as_ref())
            .is_none()
        {
            return Err("missing authenticated file chooser epoch".into());
        }
        path
    } else {
        bus::run(
            Duration::from_secs(300),
            super::choose_in(label, Selection::ReadOnlyFileExplicit, ctx),
        )
        .map_err(|_| "file selection cancelled, invalid or unavailable; nothing was exported")?
    };
    bus::run(
        SHORT,
        filesystem(move || {
            let mut source = selected_source(path, leased, ctx, state_root, host)?;
            source.picker_epoch = epoch;
            Ok(source)
        }),
    )
    .map_err(|_| "selection is not an unchanged, readable regular file with a safe filename".into())
}

struct FirstEnable<'a> {
    first: bool,
    cleanup_pending: &'a mut bool,
}

struct Session {
    conn: Connection,
    owner: String,
    // Unique service names are only unique for this bus lifetime.
    bus_id: String,
    ctx: bus::Context,
    // Profile-v2 retains the authenticated socket and service epoch.
    // Legacy keeps the existing owner-only contract unchanged.
    endpoint: Option<std::sync::Arc<bus::EndpointEpoch>>,
}

impl Session {
    async fn open(ctx: bus::Context) -> Result<Self> {
        if ctx.is_profile_v2() {
            let proof = bus::session_proof_in(ctx).await?;
            let conn = bus::connect_pinned(&proof).await?;
            let owner = activate(&conn, DOCUMENTS).await?;
            let endpoint = bus::EndpointEpoch::capture(proof, &conn, DOCUMENTS, &owner).await?;
            if !endpoint.matches_context(ctx) {
                return Err("documents launch context changed".into());
            }
            needs_version(&conn, endpoint.owner(), DOC_PATH, DOCUMENTS, 2).await?;
            endpoint.current(&conn).await?;
            let bus_id = endpoint.bus_id().to_owned();
            return Ok(Self {
                conn,
                owner,
                bus_id,
                ctx,
                endpoint: Some(std::sync::Arc::new(endpoint)),
            });
        }
        let conn = bus::connect_in(ctx).await?;
        let bus_id = super::bus_id(&conn).await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 2).await?;
        Ok(Self {
            conn,
            owner,
            bus_id,
            ctx,
            endpoint: None,
        })
    }

    // Reuse the exact picker/receipt proof, never acquire another socket
    // merely because the new portal has a numerically equal unique name.
    async fn open_pinned(epoch: &bus::EndpointEpoch, ctx: bus::Context) -> Result<Self> {
        if epoch.service() != DOCUMENTS || !epoch.matches_context(ctx) {
            return Err("documents portal context changed".into());
        }
        let conn = epoch.connect().await?;
        needs_version(&conn, epoch.owner(), DOC_PATH, DOCUMENTS, 2).await?;
        epoch.current(&conn).await?;
        Ok(Self {
            conn,
            owner: epoch.owner().to_owned(),
            bus_id: epoch.bus_id().to_owned(),
            ctx,
            endpoint: Some(std::sync::Arc::new(epoch.clone())),
        })
    }

    fn endpoint(&self) -> Option<&std::sync::Arc<bus::EndpointEpoch>> {
        self.endpoint.as_ref()
    }

    async fn current(&self) -> Result<()> {
        if self.ctx.is_profile_v2() {
            let endpoint = self.endpoint().ok_or("missing documents portal epoch")?;
            if !endpoint.matches_context(self.ctx)
                || endpoint.owner() != self.owner
                || endpoint.bus_id() != self.bus_id
            {
                return Err("documents portal session changed".into());
            }
            return endpoint.current(&self.conn).await;
        }
        if bus::owner(&self.conn, DOCUMENTS).await? != self.owner {
            return Err("documents portal changed".into());
        }
        Ok(())
    }

    async fn mount(&self) -> Result<PathBuf> {
        if self.ctx.is_profile_v2() {
            let endpoint = self.endpoint().ok_or("missing documents portal epoch")?;
            self.current().await?;
            return super::verified_profile_mount(&self.conn, endpoint).await;
        }
        verified_mount(&self.conn, &self.owner).await
    }

    // The map is private. Compare the List and Info host names exactly; never print them.
    async fn list(
        &self,
        app: &str,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<HashMap<String, Vec<u8>>> {
        if self.ctx.is_profile_v2() {
            self.current().await?;
        }
        current()?;
        let reply = bus::call(&self.conn, &self.owner, DOC_PATH, DOCUMENTS, "List", &app).await?;
        let items = if self.ctx.is_profile_v2() {
            let items = super::review::decode_profile_list(&reply)?;
            self.current().await?;
            items
        } else {
            let items: HashMap<String, Vec<u8>> = reply.body().deserialize()?;
            if !items.keys().all(|id| printable_id(id)) {
                return Err("invalid document ID in recipient inventory".into());
            }
            items
        };
        current()?;
        Ok(items)
    }

    async fn info(
        &self,
        app: &str,
        id: &str,
        listed: &[u8],
        current: &dyn Fn() -> Result<()>,
    ) -> Result<(PathBuf, Vec<String>)> {
        if self.ctx.is_profile_v2() {
            self.current().await?;
        }
        current()?;
        let (host, rights) = if self.ctx.is_profile_v2() {
            let reply =
                bus::call(&self.conn, &self.owner, DOC_PATH, DOCUMENTS, "Info", &id).await?;
            let info = super::review::decode_profile_info(&reply, app)?;
            self.current().await?;
            info
        } else {
            info_for_recipient(&self.conn, &self.owner, app, id).await?
        };
        current()?;
        if listed.strip_suffix(&[0]) != Some(host.as_os_str().as_bytes()) {
            return Err("portal inventory and document information disagree".into());
        }
        Ok((host, rights))
    }

    async fn revoke(&self, app: &str, id: &str, rights: &[String]) -> Result<()> {
        bus::call(
            &self.conn,
            &self.owner,
            DOC_PATH,
            DOCUMENTS,
            "RevokePermissions",
            &(id, app, rights),
        )
        .await?
        .body()
        .deserialize::<()>()?;
        Ok(())
    }

    async fn revoke_guarded(
        &self,
        app: &str,
        id: &str,
        rights: &[String],
        current: &dyn Fn() -> Result<()>,
        authorize: &impl Fn() -> Result<Option<File>>,
        deadline: Instant,
    ) -> Result<()> {
        current()?;
        {
            // V1 reductions retain the existing behavior. V2 positive
            // transaction cleanup/compensation holds exact publisher custody
            // only across this one mutation, with the original scope witness.
            let publisher = authorize()?;
            current()?;
            if self.ctx.is_profile_v2() {
                if publisher.is_none() {
                    return Err("missing profile-v2 mutation publisher custody".into());
                }
                self.endpoint()
                    .ok_or("missing exact portal endpoint")?
                    .recheck_short()?;
                if Instant::now() >= deadline {
                    return Err("document operation deadline expired before mutation".into());
                }
            }
            self.revoke(app, id, rights).await?;
        }
        current()
    }

    async fn prepare(
        &self,
        app: &str,
        FirstEnable {
            first,
            cleanup_pending,
        }: FirstEnable<'_>,
        current: &impl Fn() -> Result<()>,
        leased: Option<crate::protected_paths::Inode>,
        authorize_reduction: &impl Fn() -> Result<Option<File>>,
        deadline: Instant,
    ) -> Result<HashMap<String, Vec<u8>>> {
        current()?;
        let mount = self.mount().await?;
        let ctx = self.ctx;
        if ctx.lease_inode() != leased {
            return Err("inconsistent document source context".into());
        }
        filesystem(move || pin_portal_root_for_context(&mount, ctx)).await?;
        // Keep the progress flag outside the enclosing timed future. Even a
        // lost RevokePermissions response may have changed the inventory;
        // only an authenticated empty List on the same owner ends cleanup.
        *cleanup_pending = first;
        let mut before = self.list(app, current).await?;
        for (id, value) in &before {
            let (_, rights) = self.info(app, id, value, current).await?;
            if first {
                // An old/failed grant must not become effective on re-enable.
                // Purge *all* recorded rights of this exact file recipient only.
                if rights.is_empty() {
                    return Err("stale recipient inventory cannot be confirmed".into());
                }
                self.current().await?;
                current()?;
                self.revoke_guarded(app, id, &rights, current, authorize_reduction, deadline)
                    .await?;
                current()?;
            } else {
                // Never change an existing grant's write/grant/delete rights to repair it.
                read_only(&rights)?;
            }
        }
        if first {
            before = self.list(app, current).await?;
            if !before.is_empty() {
                return Err("stale read recipient did not clear".into());
            }
        }
        current()?;
        Ok(before)
    }

    async fn read_location(
        &self,
        app: &str,
        id: &str,
        listed: &HashMap<String, Vec<u8>>,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<(PathBuf, PathBuf)> {
        let value = listed
            .get(id)
            .ok_or("document not in recipient inventory")?;
        let (host, rights) = self.info(app, id, value, current).await?;
        read_only(&rights)?;
        normalized(&host)?;
        let relative = Path::new(id).join(safe_basename(&host)?);
        Ok((host, relative))
    }

    async fn lookup(
        &self,
        app: &str,
        id: &str,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<PathBuf> {
        current()?;
        let listed = self.list(app, current).await?;
        current()?;
        let (_, relative) = self.read_location(app, id, &listed, current).await?;
        current()?;
        let mount = self.mount().await?;
        let recipient = app.to_owned();
        let ctx = self.ctx;
        let checked = filesystem(move || {
            let view = pin_recipient_view_for_context(&mount, &recipient, ctx)?;
            pin_entry_profile(&view, &relative, ctx)?;
            Ok(relative)
        })
        .await?;
        self.current().await?;
        current()?;
        Ok(checked)
    }
}

pub(super) fn pin_entry_profile(view: &File, relative: &Path, ctx: bus::Context) -> Result<File> {
    pin_entry(view, relative, ctx.lease_inode(), ctx)
}
fn pin_entry(
    view: &File,
    relative: &Path,
    leased: Option<crate::protected_paths::Inode>,
    ctx: bus::Context,
) -> Result<File> {
    if ctx.is_profile_v2() {
        use crate::{
            protected_paths as pins,
            system_profile::{Identity, User},
        };
        if ctx.lease_inode() != leased {
            return Err("missing captured document context for virtual document".into());
        }
        let pin = pins::pin_relative_profile(view, relative, leased, libc::S_IFREG)?;
        let mark = Identity::read(&pin)?;
        if mark.mount != Identity::read(view)?.mount
            || pin.metadata()?.uid() != User::read()?.uid
            || pin.metadata()?.nlink() == 0
        {
            return Err("virtual document authority changed".into());
        }
        let file = if leased.is_some() {
            pins::reopen_guarded(&pin, ctx, None, libc::O_RDONLY, libc::S_IFREG)?
        } else {
            // Host-only observation never opens a data-capable FD.
            if unsafe {
                libc::syscall(
                    libc::SYS_faccessat2,
                    pin.as_raw_fd(),
                    c"".as_ptr(),
                    libc::R_OK,
                    libc::AT_EACCESS | libc::AT_EMPTY_PATH,
                )
            } != 0
            {
                return Err("virtual document not readable".into());
            }
            pin
        };
        let fresh = pins::pin_relative_profile(view, relative, leased, libc::S_IFREG)?;
        if Identity::read(&fresh)? != mark
            || Identity::read(&file)? != mark
            || fresh.metadata()?.uid() != User::read()?.uid
        {
            return Err("virtual document changed".into());
        }
        same_file(&file, &fresh)?;
        return Ok(file);
    }
    if leased.is_some() || ctx.lease_inode().is_some() {
        return Err("inconsistent document source context".into());
    }
    // Check the actual virtual entry, not just a plausible path from Info.
    let pin = crate::protected_paths::lease_disjoint(
        open_beneath(view, relative, libc::O_PATH | libc::O_NOFOLLOW)?,
        leased,
    )?;
    if !pin.metadata()?.is_file() {
        return Err("portal entry is not a regular file".into());
    }
    let file = crate::protected_paths::lease_disjoint(
        File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(handle(&pin))?,
        leased,
    )?;
    same_file(&pin, &file)?;
    // Reconfirm that the returned name still denotes the pinned FUSE file.
    same_file(
        &file,
        &crate::protected_paths::lease_disjoint(
            open_beneath(view, relative, libc::O_PATH | libc::O_NOFOLLOW)?,
            leased,
        )?,
    )?;
    Ok(file)
}

fn read_only(rights: &[String]) -> Result<()> {
    if rights.len() != 1 || rights[0] != "read" {
        return Err("document lacks exact read-only rights for this build".into());
    }
    Ok(())
}

// This private capability never consents by itself: Policy must still check
// publisher trust and its digest-scoped local marker before using it.
pub(crate) struct Export {
    app: String,
    id: String,
    relative: PathBuf,
    source: Source,
    owner: String,
    bus_id: String,
    new: bool,
    // A batch also keeps the originally verified FUSE identities until launch.
    virtual_pins: Option<(std::sync::Arc<File>, File)>,
}

impl Export {
    pub(crate) fn recipient_id(&self) -> &str {
        &self.app
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }

    async fn session(&self) -> Result<Session> {
        self.source.bind_recipient(&self.app)?;
        let session = self.source.open_session().await?;
        if session.owner != self.owner || session.bus_id != self.bus_id {
            return Err("documents portal session changed".into());
        }
        Ok(session)
    }

    pub(crate) fn launch_view(&self, current: &dyn Fn() -> Result<()>) -> Result<(File, File)> {
        let (view, files) = launch_views(std::slice::from_ref(self), current)?;
        let [file]: [File; 1] = files.try_into().map_err(|_| "expected a single file")?;
        Ok((view, file))
    }

    pub(crate) fn rollback(
        &self,
        current: impl Fn() -> Result<()>,
        authorize_reduction: impl Fn() -> Result<Option<File>>,
    ) -> Result<()> {
        if !self.new {
            return Ok(());
        }
        let host = self.source.host_witness();
        let current_policy = current;
        let current = || -> Result<()> {
            bind_host_recipient(self.source.ctx, host.as_ref(), &self.app)?;
            current_policy()
        };
        let deadline = Instant::now() + SHORT;
        bus::run(SHORT, async {
            current()?;
            let session = self.session().await?;
            let listed = session.list(&self.app, &current).await?;
            if let Some(list_entry) = listed.get(&self.id) {
                // If a host administrator replaced this entry meanwhile, its
                // ID alone is no longer proof that we created the grant.
                let (host, rights) = session
                    .info(&self.app, &self.id, list_entry, &current)
                    .await?;
                read_only(&rights)?;
                if host.as_os_str() != self.source.path.as_os_str() {
                    return Err("new recipient grant identity changed".into());
                }
                // Revoke only this recipient's added read bit, not another
                // application's rights and not the document itself.
                if self.source.ctx.is_profile_v2() {
                    let source = self.source.duplicate()?;
                    filesystem(move || source.check()).await?;
                }
                session.current().await?;
                current()?;
                session
                    .revoke_guarded(
                        &self.app,
                        &self.id,
                        &["read".to_owned()],
                        &current,
                        &authorize_reduction,
                        deadline,
                    )
                    .await?;
                current()?;
                if session
                    .list(&self.app, &current)
                    .await?
                    .contains_key(&self.id)
                {
                    return Err("new recipient grant not fully removed".into());
                }
            }
            session.current().await?;
            current()
        })
        .map_err(|_| {
            "new read grant rollback not confirmed; inspect or revoke this build's documents".into()
        })
    }
}

pub(crate) fn commit(
    app: &str,
    first: bool,
    source: Source,
    authorize: impl Fn() -> Result<File>,
    current: impl Fn() -> Result<()>,
    authorize_reduction: impl Fn() -> Result<Option<File>>,
) -> Result<Export> {
    source.bind_recipient(app)?;
    let host = source.host_witness();
    let ctx = source.ctx;
    let current_policy = current;
    let current = || -> Result<()> {
        bind_host_recipient(ctx, host.as_ref(), app)?;
        current_policy()
    };
    current()?;
    let name = safe_basename(&source.path)?.to_owned();
    let deadline = Instant::now() + SHORT;
    let (id, new, owner, bus_id) = bus::run(SHORT, async {
        let session = source.open_session().await?;
        // The original single-file API deliberately keeps its prior error
        // reporting. Batch callers consume the structured cleanup progress.
        let before = session
            .prepare(
                app,
                FirstEnable {
                    first,
                    cleanup_pending: &mut false,
                },
                &current,
                source.leased,
                &authorize_reduction,
                deadline,
            )
            .await?;
        let check = source.duplicate()?;
        filesystem(move || check.check()).await?;
        session.current().await?;
        let args = export_args(&source.file, app);
        // Only this short mutation (not the chooser, inventory, FUSE IO,
        // confirmation, or rollback) holds the current publisher-policy lock.
        // If a call times out, its outcome is unknown: do not retry.
        let reply = {
            let _publisher = authorize()?;
            if source.ctx.is_profile_v2() {
                current()?;
                session
                    .endpoint()
                    .ok_or("missing exact portal endpoint")?
                    .recheck_short()?;
                if Instant::now() >= deadline {
                    return Err("document operation deadline expired before mutation".into());
                }
            }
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
        let [id]: [String; 1] = ids.try_into().map_err(|_| "expected one export ID")?;
        if !printable_id(&id) {
            return Err("invalid export ID".into());
        }
        let new = !before.contains_key(&id);
        current()?;
        Ok((id, new, session.owner, session.bus_id))
    })
    .map_err(
        |_| "read-only export not confirmed; inspect this build's documents before retrying",
    )?;
    let relative = Path::new(&id).join(name);
    let export = Export {
        app: app.to_owned(),
        id,
        relative,
        source,
        owner,
        bus_id,
        new,
        virtual_pins: None,
    };
    if export.launch_view(&current).is_err() || current().is_err() {
        // An acknowledged AddFull yields a known ID; ambiguous/timeout replies above do not.
        // Never erase an older selection when reuse_existing returns the same ID.
        export.rollback(current, &authorize_reduction)?;
        return Err("export not confirmed in this build's read-only portal view; inspect the current document list".into());
    }
    Ok(export)
}

/// Observation only: do not register as the recipient, open a chooser, change
/// a local marker, or grant rights. Returns only ID/safe-basename.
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
    check_recipient(app, ctx)?;
    if !printable_id(id) {
        return Err("invalid portal document ID".into());
    }
    bus::run(SHORT, async {
        current()?;
        let session = Session::open(ctx).await?;
        session.lookup(app, id, current).await
    })
    .map_err(|_| {
        "document path not confirmed for this build; check its file grants and Documents Portal"
            .into()
    })
}

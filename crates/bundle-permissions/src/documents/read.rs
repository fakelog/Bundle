//! Explicit host selection. The package receives neither the host path nor
//! the source FD. The only path exported to callers is relative to its own
//! read-only Documents Portal view.
mod batch;
mod existing;
pub(crate) mod folder;
pub(crate) use existing::{Existing, open_existing};
pub use existing::validate_existing_document_id;
pub(super) use batch::decode_many;
pub(crate) use batch::{commit_many, launch_views, rollback_many, select_many};

use super::{
    DOC_PATH, DOCUMENTS, Results, Selection, activate, bus, choose, export_args, filesystem,
    needs_version, printable_id,
    writable::{
        info_for_recipient, open_beneath, open_beneath_inner, pin_portal_root, pin_recipient_view,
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
    time::Duration,
};
use zbus::Connection;

const SHORT: Duration = Duration::from_secs(12);

fn check_recipient(app: &str) -> Result<()> {
    let digest = app
        .strip_prefix("os.medusa.Bundle.h")
        .ok_or("expected a file recipient")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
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
}

fn handle(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn pin_host(path: &Path) -> Result<File> {
    normalized(path)?;
    open_beneath_inner(
        &File::open("/")?,
        path.strip_prefix("/")?,
        libc::O_PATH | libc::O_NOFOLLOW,
        false, // an explicitly selected file can be on a different filesystem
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
    fn same_source(&self, other: &File) -> Result<()> {
        same_file(&self.file, other)?;
        if let Some(expected) = self.expected_mount {
            if crate::protected_paths::mount(&self.file)? != expected
                || crate::protected_paths::mount(other)? != expected
            {
                return Err("selected file mount changed".into());
            }
        }
        Ok(())
    }

    fn check_pin(&self) -> Result<()> {
        if fs::read_link(handle(&self.file))?.as_os_str() != self.path.as_os_str() {
            return Err("selected file changed".into());
        }
        self.same_source(&pin_host(&self.path)?)
    }

    fn check(&self) -> Result<()> {
        self.check_pin()?;
        // Check effective read access on the same already inspected inode.
        // No read syscall, O_CREAT, or O_TRUNC.
        let readable = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(handle(&self.file))?;
        self.same_source(&readable)
    }

    fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            path: self.path.clone(),
            picker_epoch: self.picker_epoch.clone(),
            expected_mount: self.expected_mount,
        })
    }
}

fn pinned_source(path: PathBuf, exact_mount: bool) -> Result<Source> {
    let pin = pin_host(&path)?;
    if !pin.metadata()?.is_file() {
        return Err("select a regular file".into());
    }
    // Portal APIs reject O_NOFOLLOW FDs. Never reopen the user's path for export.
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(handle(&pin))?;
    same_file(&pin, &file)?;
    let expected_mount = if exact_mount {
        let expected = crate::protected_paths::mount(&pin)?;
        if crate::protected_paths::mount(&file)? != expected {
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
    })
}

fn selected_source(path: PathBuf) -> Result<Source> {
    let source = pinned_source(path, false)?;
    source.check()?;
    Ok(source)
}

// The untrusted proposed path may only nominate one inode for confirmation.
// Keep its O_PATH pin (not an opened readable handle) through the host picker.
// The selection and the subsequent portal commit are bound to that same pin.
pub(crate) fn select_exact(
    label: &str,
    path: &Path,
) -> std::result::Result<Source, crate::BatchFailure> {
    use crate::BatchFailure;
    let fail = |message| BatchFailure::new("failed", message, Some(1));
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
            let source = pinned_source(path, true)?;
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

pub(crate) fn select(label: &str) -> Result<Source> {
    let path = bus::run(
        Duration::from_secs(300),
        choose(label, Selection::ReadOnlyFileExplicit),
    )
    .map_err(|_| "file selection cancelled, invalid or unavailable; nothing was exported")?;
    bus::run(SHORT, filesystem(move || selected_source(path))).map_err(|_| {
        "selection is not an unchanged, readable regular file with a safe filename".into()
    })
}

struct Session {
    conn: Connection,
    owner: String,
    // Unique service names are only unique for this bus lifetime.
    bus_id: String,
}

impl Session {
    async fn open() -> Result<Self> {
        let conn = bus::connect().await?;
        let bus_id = super::bus_id(&conn).await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 2).await?;
        Ok(Self {
            conn,
            owner,
            bus_id,
        })
    }

    async fn current(&self) -> Result<()> {
        if bus::owner(&self.conn, DOCUMENTS).await? != self.owner {
            return Err("documents portal changed".into());
        }
        Ok(())
    }

    // The map is private. Compare the List and Info host names exactly; never print them.
    async fn list(&self, app: &str) -> Result<HashMap<String, Vec<u8>>> {
        let items: HashMap<String, Vec<u8>> =
            bus::call(&self.conn, &self.owner, DOC_PATH, DOCUMENTS, "List", &app)
                .await?
                .body()
                .deserialize()?;
        if !items.keys().all(|id| printable_id(id)) {
            return Err("invalid document ID in recipient inventory".into());
        }
        Ok(items)
    }

    async fn info(&self, app: &str, id: &str, listed: &[u8]) -> Result<(PathBuf, Vec<String>)> {
        let (host, rights) = info_for_recipient(&self.conn, &self.owner, app, id).await?;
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

    async fn prepare(
        &self,
        app: &str,
        first: bool,
        cleanup_pending: &mut bool,
    ) -> Result<HashMap<String, Vec<u8>>> {
        let mount = verified_mount(&self.conn, &self.owner).await?;
        filesystem(move || pin_portal_root(&mount)).await?;
        // Keep the progress flag outside the enclosing timed future. Even a
        // lost RevokePermissions response may have changed the inventory;
        // only an authenticated empty List on the same owner ends cleanup.
        *cleanup_pending = first;
        let mut before = self.list(app).await?;
        for (id, value) in &before {
            let (_, rights) = self.info(app, id, value).await?;
            if first {
                // An old/failed grant must not become effective on re-enable.
                // Purge *all* recorded rights of this exact file recipient only.
                if rights.is_empty() {
                    return Err("stale recipient inventory cannot be confirmed".into());
                }
                self.current().await?;
                self.revoke(app, id, &rights).await?;
            } else {
                // Never change an existing grant's write/grant/delete rights to repair it.
                read_only(&rights)?;
            }
        }
        if first {
            before = self.list(app).await?;
            if !before.is_empty() {
                return Err("stale read recipient did not clear".into());
            }
        }
        Ok(before)
    }

    async fn read_location(
        &self,
        app: &str,
        id: &str,
        listed: &HashMap<String, Vec<u8>>,
    ) -> Result<(PathBuf, PathBuf)> {
        let value = listed
            .get(id)
            .ok_or("document not in recipient inventory")?;
        let (host, rights) = self.info(app, id, value).await?;
        read_only(&rights)?;
        normalized(&host)?;
        let relative = Path::new(id).join(safe_basename(&host)?);
        Ok((host, relative))
    }

    async fn lookup(&self, app: &str, id: &str) -> Result<PathBuf> {
        let (_, relative) = self.read_location(app, id, &self.list(app).await?).await?;
        let mount = verified_mount(&self.conn, &self.owner).await?;
        let recipient = app.to_owned();
        let checked = filesystem(move || {
            let view = pin_recipient_view(&mount, &recipient)?;
            pin_entry(&view, &relative)?;
            Ok(relative)
        })
        .await?;
        self.current().await?;
        Ok(checked)
    }
}

fn pin_entry(view: &File, relative: &Path) -> Result<File> {
    // Check the actual virtual entry, not just a plausible path from Info.
    let pin = open_beneath(view, relative, libc::O_PATH | libc::O_NOFOLLOW)?;
    if !pin.metadata()?.is_file() {
        return Err("portal entry is not a regular file".into());
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(handle(&pin))?;
    same_file(&pin, &file)?;
    // Reconfirm that the returned name still denotes the pinned FUSE file.
    same_file(
        &file,
        &open_beneath(view, relative, libc::O_PATH | libc::O_NOFOLLOW)?,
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
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }

    async fn session(&self) -> Result<Session> {
        let session = Session::open().await?;
        if session.owner != self.owner || session.bus_id != self.bus_id {
            return Err("documents portal session changed".into());
        }
        Ok(session)
    }

    pub(crate) fn launch_view(&self) -> Result<(File, File)> {
        let (view, files) = launch_views(std::slice::from_ref(self))?;
        let [file]: [File; 1] = files.try_into().map_err(|_| "expected a single file")?;
        Ok((view, file))
    }

    pub(crate) fn rollback(&self) -> Result<()> {
        if !self.new {
            return Ok(());
        }
        bus::run(SHORT, async {
            let session = self.session().await?;
            let listed = session.list(&self.app).await?;
            if let Some(list_entry) = listed.get(&self.id) {
                // If a host administrator replaced this entry meanwhile, its
                // ID alone is no longer proof that we created the grant.
                let (host, rights) = session.info(&self.app, &self.id, list_entry).await?;
                read_only(&rights)?;
                if host.as_os_str() != self.source.path.as_os_str() {
                    return Err("new recipient grant identity changed".into());
                }
                // Revoke only this recipient's added read bit, not another
                // application's rights and not the document itself.
                session.current().await?;
                session
                    .revoke(&self.app, &self.id, &["read".to_owned()])
                    .await?;
                if session.list(&self.app).await?.contains_key(&self.id) {
                    return Err("new recipient grant not fully removed".into());
                }
            }
            session.current().await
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
    authorize: impl FnOnce() -> Result<File>,
) -> Result<Export> {
    check_recipient(app)?;
    let name = safe_basename(&source.path)?.to_owned();
    let (id, new, owner, bus_id) = bus::run(SHORT, async {
        let session = Session::open().await?;
        // The original single-file API deliberately keeps its prior error
        // reporting. Batch callers consume the structured cleanup progress.
        let before = session.prepare(app, first, &mut false).await?;
        let check = source.duplicate()?;
        filesystem(move || check.check()).await?;
        session.current().await?;
        let args = export_args(&source.file, app);
        // Only this short mutation (not the chooser, inventory, FUSE IO,
        // confirmation, or rollback) holds the current publisher-policy lock.
        // If a call times out, its outcome is unknown: do not retry.
        let reply = {
            let _publisher = authorize()?;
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
    if export.launch_view().is_err() {
        // An acknowledged AddFull yields a known ID; ambiguous/timeout replies above do not.
        // Never erase an older selection when reuse_existing returns the same ID.
        export.rollback()?;
        return Err("export not confirmed in this build's read-only portal view; inspect the current document list".into());
    }
    Ok(export)
}

/// Observation only: do not register as the recipient, open a chooser, change
/// a local marker, or grant rights. Returns only ID/safe-basename.
pub(crate) fn path(app: &str, id: &str) -> Result<PathBuf> {
    check_recipient(app)?;
    if !printable_id(id) {
        return Err("invalid portal document ID".into());
    }
    bus::run(SHORT, async {
        let session = Session::open().await?;
        session.lookup(app, id).await
    })
    .map_err(|_| {
        "document path not confirmed for this build; check its file grants and Documents Portal"
            .into()
    })
}

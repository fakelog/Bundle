//! Explicit, persistent folder selections. The host picker never acts as
//! the eventual recipient. Only an authenticated DIRECTORY AddFull can change
//! that recipient, and no host path or source FD escapes the permissions crate.
use super::{
    DOC_PATH, DOCUMENTS, Results, SHORT, Selection, Session, bus, filesystem, needs_version,
    open_beneath, pin_portal_root, pin_recipient_view, printable_id, safe_basename, verified_mount,
};
use crate::{
    documents::{PortalEpoch, choose_paths},
    folder_source::FolderSource,
    protected_paths::mount,
};
use bundle_core::Result;
use std::{
    collections::HashMap,
    fs::File,
    os::unix::{fs::MetadataExt, io::AsRawFd},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zbus::Fd;

const UNSAFE_INVENTORY: &str = "folder inventory or selected source not confirmed; inspect 'documents folders list' and selectively revoke unsafe entries using 'documents folders revoke'";
const AMBIGUOUS: &str =
    "directory export reply not confirmed; inspect this build's folder grants; no automatic retry";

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

fn check_recipient(app: &str) -> Result<()> {
    let valid = app.strip_prefix("os.medusa.Bundle.f").is_some_and(|d| {
        d.len() == 64
            && d.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !valid {
        return Err("expected this build's exact folder recipient".into());
    }
    Ok(())
}

pub(crate) struct Selected {
    source: Arc<FolderSource>,
    epoch: Arc<PortalEpoch>,
}

pub(crate) fn select(label: &str) -> Result<Selected> {
    let mut epoch = None;
    let mut count = None;
    let paths = bus::run(
        Duration::from_secs(300),
        choose_paths(
            label,
            Selection::ReadOnlyFolderExplicit,
            &mut count,
            &mut epoch,
        ),
    )
    .map_err(|_| "folder selection cancelled, invalid or unavailable; no folder exported")?;
    let [path]: [PathBuf; 1] = paths.try_into().map_err(|_| "expected one folder")?;
    let epoch = epoch.ok_or("missing folder picker session")?;
    let source = bus::run(SHORT, filesystem(move || {
        safe_basename(&path)?;
        FolderSource::open(&path)
    })).map_err(|_| "select a visible, unchanged and readable subdirectory of your account home outside Bundle state and store")?;
    Ok(Selected {
        source: Arc::new(source),
        epoch,
    })
}

async fn session(epoch: Option<&PortalEpoch>) -> Result<Session> {
    let s = Session::open().await?;
    if epoch.is_some_and(|epoch| epoch.owner != s.owner || epoch.bus_id != s.bus_id) {
        return Err("documents portal session changed".into());
    }
    needs_version(&s.conn, &s.owner, DOC_PATH, DOCUMENTS, 4).await?;
    s.current().await?;
    Ok(s)
}

fn same_dir(a: &File, b: &File) -> Result<()> {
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

fn pin_entry(view: &File, relative: &Path) -> Result<File> {
    let pin = open_beneath(
        view,
        relative,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    // Check effective read + search, without enumerating contents, following
    // links, reading files, opening devices, or exporting another directory.
    // SAFETY: AT_EMPTY_PATH refers only to this live pinned directory.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            pin.as_raw_fd(),
            c"".as_ptr(),
            libc::R_OK | libc::X_OK,
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err("virtual folder is not readable/searchable".into());
    }
    same_dir(
        &pin,
        &open_beneath(
            view,
            relative,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?,
    )?;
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
    fn after_export(&self, before: &Self, id: &str) -> Result<()> {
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
            same_dir(self.view.as_ref().ok_or("missing recipient view")?, v)?;
        }
        for (old_id, raw) in &before.listed {
            if self.listed.get(old_id) != Some(raw) {
                return Err("existing folder changed".into());
            }
            let old = before.entries.get(old_id).ok_or("missing prior entry")?;
            let new = self.entries.get(old_id).ok_or("missing folder entry")?;
            same_dir(old.source.file(), new.source.file())?;
            same_dir(&old.dir, &new.dir)?;
        }
        Ok(())
    }
}

// With no filter the entire view is about to be enabled/exposed: validate
// every grant (also legacy entries) BEFORE any mutation, and again afterwards.
// Observation of a single path need not disturb or expose another grant.
async fn inventory(s: &Session, app: &str, only: Option<&str>) -> Result<Inventory> {
    s.current().await?;
    let listed = s.list(app).await?;
    if only.is_some_and(|id| !listed.contains_key(id)) {
        return Err("folder ID absent from recipient inventory".into());
    }
    let mut paths = Vec::new();
    for id in listed
        .keys()
        .filter(|k| only.is_none_or(|wanted| wanted == k.as_str()))
    {
        let (path, relative) = s.read_location(app, id, &listed).await?;
        paths.push((id.clone(), path, relative));
    }
    let mount = verified_mount(&s.conn, &s.owner).await?;
    let recipient = app.to_owned();
    let (view, entries) = filesystem(move || {
        if paths.is_empty() {
            pin_portal_root(&mount)?;
            return Ok((None, HashMap::new()));
        }
        let view = pin_recipient_view(&mount, &recipient)?;
        let mut checked = HashMap::new();
        for (id, path, relative) in paths {
            let source = Arc::new(FolderSource::open(&path)?);
            let dir = pin_entry(&view, &relative)?;
            source.recheck()?;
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
    if s.list(app).await? != listed {
        return Err("recipient inventory changed".into());
    }
    s.current().await?;
    Ok(Inventory {
        listed,
        entries,
        view,
    })
}

async fn check_source(source: Arc<FolderSource>) -> Result<()> {
    filesystem(move || source.recheck()).await
}

async fn clear_stale(
    s: &Session,
    app: &str,
    before: &Inventory,
    cleanup_pending: &mut bool,
) -> Result<()> {
    if !before.listed.is_empty() {
        // If a mutation times out the caller must not infer the old entries
        // were all removed. Never Delete a document or alter another recipient.
        for (id, old) in &before.entries {
            let listed = s.list(app).await?;
            let (path, _) = s.read_location(app, id, &listed).await?;
            if path.as_os_str() != old.source.path().as_os_str() {
                return Err("stale folder identity changed".into());
            }
            check_source(old.source.clone()).await?;
            s.current().await?;
            *cleanup_pending = true;
            s.revoke(app, id, &["read".to_owned()]).await?;
        }
    }
    if !s.list(app).await?.is_empty() {
        return Err("stale folder inventory did not clear".into());
    }
    s.current().await?;
    *cleanup_pending = false;
    Ok(())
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
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }

    pub(crate) fn launch_view(&self) -> Result<(File, File)> {
        bus::run(SHORT, async {
            let s = session(Some(&self.selected.epoch)).await?;
            let mut current = inventory(&s, &self.app, None).await?;
            let entry = current.entries.remove(&self.id).ok_or("selected grant no longer exists")?;
            let view = current.view.ok_or("missing folder view")?;
            let source = self.selected.source.clone();
            if entry.source.path().as_os_str() != source.path().as_os_str() || entry.relative != self.relative {
                return Err("selected folder changed".into());
            }
            let old_view = self.view.try_clone()?;
            let old_dir = self.dir.try_clone()?;
            let pins = filesystem(move || {
                source.recheck()?;
                same_dir(source.file(), entry.source.file())?;
                same_dir(&old_view, &view)?;
                same_dir(&old_dir, &entry.dir)?;
                same_dir(&entry.dir, &pin_entry(&view, &entry.relative)?)?;
                Ok((view, entry.dir))
            }).await?;
            s.current().await?;
            Ok(pins)
        }).map_err(|_| "selected folder or recipient inventory no longer safe; inspect 'documents folders list' before relaunch".into())
    }

    pub(crate) fn rollback(&self) -> Result<()> {
        if self.new {
            rollback(&self.app, &self.id, &self.selected)?;
        }
        Ok(())
    }
}

fn rollback(app: &str, id: &str, selected: &Selected) -> Result<()> {
    bus::run(SHORT, async {
        let s = session(Some(&selected.epoch)).await?;
        let listed = s.list(app).await?;
        if listed.contains_key(id) {
            let (path, _) = s.read_location(app, id, &listed).await?;
            if path.as_os_str() != selected.source.path().as_os_str() {
                return Err("new grant no longer matches the selection".into());
            }
            check_source(selected.source.clone()).await?;
            s.current().await?;
            s.revoke(app, id, &["read".to_owned()]).await?;
            if s.list(app).await?.contains_key(id) {
                return Err("new folder grant removal not confirmed".into());
            }
        }
        s.current().await
    }).map_err(|_| "folder rollback not confirmed; inspect 'documents folders list' and selectively revoke; no automatic retry".into())
}

pub(crate) fn commit(
    app: &str,
    first: bool,
    selected: Selected,
    authorize: impl FnOnce() -> Result<File>,
) -> Result<Export> {
    check_recipient(app)?;
    let name = safe_basename(selected.source.path())?.to_owned();
    let mut cleanup_pending = false;
    let mut sent = false;
    let mut known: Option<(String, bool)> = None;
    // Keep mutation progress outside the timed future. If AddFull timed out,
    // never infer an ID from a later List or retry the operation.
    let result = bus::run(SHORT, async {
        let s = session(Some(&selected.epoch)).await?;
        let mut before = inventory(&s, app, None).await?;
        if first {
            clear_stale(&s, app, &before, &mut cleanup_pending).await?;
            before = Inventory {
                listed: HashMap::new(),
                entries: HashMap::new(),
                view: None,
            };
        }
        check_source(selected.source.clone()).await?;
        if s.list(app).await? != before.listed {
            return Err("folder inventory changed before export".into());
        }
        s.current().await?;
        let args = (
            vec![Fd::from(selected.source.file())],
            11u32,
            app,
            vec!["read"],
        );
        let reply = {
            let _publisher = authorize()?;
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
        let mut after = inventory(&s, app, None).await?;
        let source = selected.source.clone();
        let pins = filesystem(move || {
            after.after_export(&before, &id)?;
            let entry = after.entries.remove(&id).ok_or("selected grant missing")?;
            if entry.source.path().as_os_str() != source.path().as_os_str() {
                return Err("export path differs from selected folder".into());
            }
            source.recheck()?;
            same_dir(source.file(), entry.source.file())?;
            let view = after.view.ok_or("missing folder view")?;
            same_dir(&entry.dir, &pin_entry(&view, &entry.relative)?)?;
            Ok((view, entry.dir))
        })
        .await?;
        s.current().await?;
        Ok(pins)
    });
    match (result, known) {
        (Ok((view, dir)), Some((id, new))) => Ok(Export {
            relative: Path::new(&id).join(name), app: app.to_owned(), id, selected, new, view, dir,
        }),
        (_, Some((id, new))) => {
            if new { rollback(app, &id, &selected)?; }
            Err(UNSAFE_INVENTORY.into())
        }
        (_, None) if sent => Err(AMBIGUOUS.into()),
        (_, None) if cleanup_pending => Err("stale folder cleanup not confirmed; no new export attempted; inspect this build's folder grants before retrying".into()),
        _ => Err(UNSAFE_INVENTORY.into()),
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
    check_recipient(app)?;
    if !printable_id(id) {
        return Err("invalid folder ID; use an ID from documents folders list".into());
    }
    let found = bus::run(SHORT, async {
        // No chooser, mount, folder/source inspection, trust or grant. Use
        // the exact recipient and allow cleanup even after a portal downgrade.
        let s = Session::open().await?;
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
    check_recipient(app)?;
    if !printable_id(id) {
        return Err("invalid folder ID".into());
    }
    bus::run(SHORT, async {
        let s = session(None).await?;
        let mut current = inventory(&s, app, Some(id)).await?;
        Ok(current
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

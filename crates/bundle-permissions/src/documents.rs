pub(crate) mod read;
pub(crate) mod read_copy;
pub(crate) mod review;
pub(crate) mod withdraw;
pub(crate) mod writable;
pub(super) use writable::{
    HostWritableProfile, add_writable, add_writable_profile_v2, select_writable,
    select_writable_profile_v2, writable_basename, writable_view,
};

use super::bus;
use crate::account_home;
use bundle_core::Result;
use futures_util::StreamExt;
use std::{
    collections::HashMap,
    env,
    fs::{self, File},
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::Duration,
};
use zbus::{
    Connection, Fd, Message, MessageStream, OwnedObjectPath, OwnedVariant, Variant, message::Type,
};

const DESKTOP: &str = "org.freedesktop.portal.Desktop";
const DESKTOP_PATH: &str = "/org/freedesktop/portal/desktop";
const REQUEST: &str = "org.freedesktop.portal.Request";
const DOCUMENTS: &str = "org.freedesktop.portal.Documents";
const DOC_PATH: &str = "/org/freedesktop/portal/documents";
type Results = HashMap<String, OwnedVariant>;
/// Bounded exact chooser hints, validated by the private application broker.
pub(crate) type LiveFilter = (String, Vec<(u32, String)>);
pub(crate) type LiveFilters = Vec<LiveFilter>;

async fn activate(conn: &Connection, service: &str) -> Result<String> {
    bus::call(
        conn,
        bus::DBUS,
        bus::BUS_PATH,
        bus::DBUS,
        "StartServiceByName",
        &(service, 0u32),
    )
    .await?
    .body()
    .deserialize::<u32>()?;
    bus::owner(conn, service).await
}

async fn register(app: &str) -> Result<(Connection, String)> {
    let proof = bus::session_proof().await?;
    let control = bus::connect_pinned(&proof).await?;
    let owner = activate(&control, DESKTOP).await?;
    let options = HashMap::<&str, Variant<'_>>::new();
    // Registry must be the first portal call on a fresh connection. A running
    // portal may still have the old desktop database cached.
    for attempt in 0..6 {
        // Each Registry retry needs a fresh connection but must keep the
        // same pinned session socket, server GUID and unique desktop owner.
        // GetNameOwner is a bus method, not a first call to the portal.
        let conn = bus::connect_pinned(&proof).await?;
        if conn.server_guid().as_str() != control.server_guid().as_str()
            || bus::owner(&conn, DESKTOP).await? != owner
        {
            return Err("session bus or desktop portal changed before registration".into());
        }
        bus::recheck_pinned(&proof).await?;
        let result = conn
            .call_method(
                Some(owner.as_str()),
                DESKTOP_PATH,
                Some("org.freedesktop.host.portal.Registry"),
                "Register",
                &(app, &options),
            )
            .await;
        match result {
            Err(zbus::Error::MethodError(name, _, reply))
                if attempt < 5
                    && name.as_str() == "org.freedesktop.portal.Error.Failed"
                    && bus::authentic(&reply, Type::Error, &owner) =>
            {
                tokio::time::sleep(Duration::from_millis((attempt + 1) * 100)).await;
            }
            result => {
                let reply = result?;
                if !bus::authentic(&reply, Type::MethodReturn, &owner) {
                    return Err("unexpected portal registration reply".into());
                }
                reply.body().deserialize::<()>()?;
                return Ok((conn, owner));
            }
        }
    }
    unreachable!()
}

fn desktop_entry(app: &str) -> Result<tempfile::TempPath> {
    let data = env::var_os("XDG_DATA_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/share")))
        .ok_or("missing home directory")?;
    if !data.is_absolute() {
        return Err("expected absolute data directory".into());
    }
    let dir = data.join("applications");
    fs::create_dir_all(&dir)?;
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    writeln!(
        file,
        "[Desktop Entry]\nType=Application\nName=Bundle {app}\nNoDisplay=true\nExec=/usr/bin/false"
    )?;
    let path = dir.join(format!("{app}.desktop"));
    file.persist_noclobber(&path)?;
    Ok(tempfile::TempPath::try_from_path(path)?)
}

fn local_file(uri: &str) -> Result<PathBuf> {
    let raw = uri.strip_prefix("file:").ok_or("expected a file URI")?;
    let path = raw.strip_prefix("//").unwrap_or(raw);
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return Err("expected one local file".into());
    }
    let bytes = percent_encoding::percent_decode_str(path).collect::<Vec<_>>();
    if bytes.contains(&0) {
        return Err("invalid file URI".into());
    }
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes)))
}

#[cfg(test)]
fn response(message: &Message, owner: &str, path: &str) -> Result<Option<PathBuf>> {
    response_with(message, owner, path, local_file)
}

fn response_with(
    message: &Message,
    owner: &str,
    path: &str,
    decode: fn(&str) -> Result<PathBuf>,
) -> Result<Option<PathBuf>> {
    let Some(uris) = response_uris(message, owner, path, None)? else {
        return Ok(None);
    };
    let [uri] = uris.as_slice() else {
        return Err("expected exactly one file".into());
    };
    decode(uri).map(Some)
}

#[derive(Debug)]
pub(crate) struct PickerCancelled;

impl std::fmt::Display for PickerCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("file selection cancelled")
    }
}

impl std::error::Error for PickerCancelled {}

fn response_uris(
    message: &Message,
    owner: &str,
    path: &str,
    max_body: Option<usize>,
) -> Result<Option<Vec<String>>> {
    let header = message.header();
    if !bus::authentic(message, Type::Signal, owner)
        || header.path().is_none_or(|p| p.as_str() != path)
        || header.interface().is_none_or(|i| i.as_str() != REQUEST)
        || header.member().is_none_or(|m| m.as_str() != "Response")
    {
        return Ok(None);
    }
    let body = message.body();
    // This bounds our decoding of the authenticated response, not the wire
    // allocation already performed by the D-Bus transport. Legacy selection
    // modes keep their previous behavior.
    if max_body.is_some_and(|limit| body.len() > limit) {
        return Err("file chooser response exceeds the decoding limit".into());
    }
    let (code, mut results): (u32, Results) = body.deserialize()?;
    match code {
        0 => Ok(Some(Vec::<String>::try_from(
            results.remove("uris").ok_or("missing file URI")?,
        )?)),
        1 => Err(PickerCancelled.into()),
        _ => Err("file selection failed".into()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Selection {
    File,
    ReadOnlyFileExplicit,
    ReadOnlyFolderExplicit,
    WritableFolderExplicit,
    MultipleRead,
    Folder,
    WritableFile,
    WritableName,
    WritableExistingExplicit,
}

impl Selection {
    fn explicit_read(self) -> bool {
        matches!(
            self,
            Self::ReadOnlyFileExplicit | Self::ReadOnlyFolderExplicit | Self::MultipleRead
        )
    }

    fn rights(self) -> Vec<&'static str> {
        if matches!(
            self,
            Self::WritableFile
                | Self::WritableName
                | Self::WritableExistingExplicit
                | Self::WritableFolderExplicit
        ) {
            vec!["read", "write"]
        } else {
            vec!["read"]
        }
    }
}

async fn needs_version(
    conn: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
    min: u32,
) -> Result<()> {
    let reply = bus::call(
        conn,
        owner,
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        &(interface, "version"),
    )
    .await?;
    let value: OwnedVariant = reply.body().deserialize()?;
    if u32::try_from(value)? < min {
        return Err(format!("{interface} version {min} or later required").into());
    }
    Ok(())
}

struct PortalEpoch {
    owner: String,
    bus_id: String,
    ctx: bus::Context,
    endpoint: Option<std::sync::Arc<bus::EndpointEpoch>>,
}

async fn bus_id(conn: &Connection) -> Result<String> {
    Ok(
        bus::call(conn, bus::DBUS, bus::BUS_PATH, bus::DBUS, "GetId", &())
            .await?
            .body()
            .deserialize::<String>()?,
    )
}

async fn choose(app: &str, selection: Selection) -> Result<PathBuf> {
    choose_in(app, selection, bus::Context::host()).await
}

async fn choose_in(app: &str, selection: Selection, ctx: bus::Context) -> Result<PathBuf> {
    if ctx.is_profile_v2()
        || matches!(
            selection,
            Selection::MultipleRead
                | Selection::ReadOnlyFolderExplicit
                | Selection::WritableFolderExplicit
        )
    {
        return Err("selection requires an epoch-aware consumer".into());
    }
    let paths = choose_paths(app, selection, &mut None, &mut None, ctx).await?;
    let [path]: [PathBuf; 1] = paths.try_into().map_err(|_| "expected one file")?;
    Ok(path)
}

async fn choose_paths(
    app: &str,
    selection: Selection,
    count: &mut Option<usize>,
    epoch: &mut Option<std::sync::Arc<PortalEpoch>>,
    ctx: bus::Context,
) -> Result<Vec<PathBuf>> {
    choose_paths_hint(app, selection, count, epoch, None, ctx, false).await
}

async fn choose_paths_hint(
    app: &str,
    selection: Selection,
    count: &mut Option<usize>,
    epoch: &mut Option<std::sync::Arc<PortalEpoch>>,
    hint_parent: Option<&Path>,
    ctx: bus::Context,
    live: bool,
) -> Result<Vec<PathBuf>> {
    choose_paths_with_live_filters(
        app,
        selection,
        count,
        epoch,
        hint_parent,
        ctx,
        live,
        &[],
        None,
        None,
    )
    .await
}

// Only the broker's parsed typed hints reach this layer. These options do
// not authorize a host path; the authenticated selection is still validated.
fn insert_live_filters(
    options: &mut HashMap<&str, Variant<'_>>,
    filters: &[LiveFilter],
    initial_filter: Option<&LiveFilter>,
) {
    if !filters.is_empty() {
        options.insert("filters", Variant::new(filters.to_vec()));
    }
    if let Some(filter) = initial_filter {
        options.insert("current_filter", Variant::new(filter.clone()));
    }
}

#[allow(clippy::too_many_arguments)]
async fn choose_paths_with_live_filters(
    app: &str,
    selection: Selection,
    count: &mut Option<usize>,
    epoch: &mut Option<std::sync::Arc<PortalEpoch>>,
    hint_parent: Option<&Path>,
    ctx: bus::Context,
    live: bool,
    filters: &[LiveFilter],
    initial_filter: Option<&LiveFilter>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<PathBuf>> {
    // Reserve time inside the outer 300s bound for an explicit Request.Close.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(290);
    let live_read = live
        && matches!(
            selection,
            Selection::ReadOnlyFileExplicit | Selection::MultipleRead
        );
    if live {
        if !live_read && selection != Selection::WritableFolderExplicit {
            return Err("invalid live chooser scope".into());
        }
        if !ctx.is_profile_v2() || ctx.lease_inode().is_none() || hint_parent.is_some() {
            return Err("live chooser requires exact leased profile-v2 runtime".into());
        }
    }
    if cancel.is_some() && !live_read {
        return Err("explicit live cancellation requires live regular-file selection".into());
    }
    if (!filters.is_empty() || initial_filter.is_some()) && !live_read {
        return Err("filters require a live regular-file selection".into());
    }
    if initial_filter.is_some_and(|f| !filters.contains(f)) {
        return Err("initial filter is not in validated filters".into());
    }
    if selection == Selection::WritableExistingExplicit {
        return Err("selected writable file requires its dedicated epoch-aware chooser".into());
    }
    if selection == Selection::WritableFolderExplicit
        && (!ctx.is_profile_v2() || ctx.lease_inode().is_none())
    {
        return Err("workspace chooser requires exact leased profile-v2 runtime".into());
    }
    if hint_parent.is_some() && selection != Selection::ReadOnlyFileExplicit {
        return Err("file chooser hint requires explicit single-file selection".into());
    }
    let mut desktop_endpoint = None;
    let (conn, owner) = if selection != Selection::File {
        // Ask as the host manager. Do not register the eventual recipient before
        // validating the folder: the chooser must not grant to it implicitly.
        // SAFETY: geteuid has no arguments or preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return Err("selection is per-user only".into());
        }
        let proof = if ctx.is_profile_v2() {
            Some(bus::session_proof_in(ctx).await?)
        } else {
            None
        };
        let conn = match &proof {
            Some(proof) => bus::connect_pinned(proof).await?,
            None => bus::connect_in(ctx).await?,
        };
        let owner = activate(&conn, DESKTOP).await?;
        if let Some(proof) = &proof {
            desktop_endpoint = Some(
                bus::EndpointEpoch::capture(std::sync::Arc::clone(proof), &conn, DESKTOP, &owner)
                    .await?,
            );
        }
        needs_version(
            &conn,
            &owner,
            DESKTOP_PATH,
            "org.freedesktop.portal.FileChooser",
            if matches!(
                selection,
                Selection::ReadOnlyFileExplicit | Selection::MultipleRead
            ) {
                1
            } else {
                3
            },
        )
        .await?;
        let doc_owner = activate(&conn, DOCUMENTS).await?;
        needs_version(
            &conn,
            &doc_owner,
            DOC_PATH,
            DOCUMENTS,
            match selection {
                Selection::Folder
                | Selection::ReadOnlyFolderExplicit
                | Selection::WritableFolderExplicit => 4,
                Selection::WritableName => 3,
                _ => 2,
            },
        )
        .await?;
        if ctx.is_profile_v2()
            || hint_parent.is_some()
            || matches!(
                selection,
                Selection::MultipleRead
                    | Selection::ReadOnlyFolderExplicit
                    | Selection::WritableFolderExplicit
            )
        {
            let endpoint = match proof {
                Some(proof) => Some(std::sync::Arc::new(
                    bus::EndpointEpoch::capture(proof, &conn, DOCUMENTS, &doc_owner).await?,
                )),
                None => None,
            };
            let bus_id = match &endpoint {
                Some(endpoint) => endpoint.bus_id().to_owned(),
                None => bus_id(&conn).await?,
            };
            *epoch = Some(std::sync::Arc::new(PortalEpoch {
                owner: doc_owner,
                bus_id,
                ctx,
                endpoint,
            }));
        }
        (conn, owner)
    } else {
        if ctx.is_profile_v2() {
            return Err("leased document selection requires explicit host confirmation".into());
        }
        let entry = desktop_entry(app)?;
        let pair = register(app).await?;
        entry.close()?;
        pair
    };
    let token = format!("bundle_{}", bus::token()?);
    let caller = conn.unique_name().ok_or("missing session bus identity")?;
    let sender = caller.as_str().trim_start_matches(':').replace('.', "_");
    let path = format!("{DESKTOP_PATH}/request/{sender}/{token}");
    let mut messages = MessageStream::from(&conn);
    bus::subscribe(
        &conn,
        &format!(
            "type='signal',sender='{owner}',interface='{REQUEST}',member='Response',path='{path}'"
        ),
    )
    .await?;
    if bus::owner(&conn, DESKTOP).await? != owner {
        return Err("desktop portal changed".into());
    }
    let mut options = HashMap::from([("handle_token", Variant::from(token.as_str()))]);
    if matches!(
        selection,
        Selection::Folder | Selection::ReadOnlyFolderExplicit | Selection::WritableFolderExplicit
    ) {
        options.insert("directory", Variant::from(true));
        options.insert("multiple", Variant::from(false));
        if selection == Selection::WritableFolderExplicit {
            // FileChooser selects the directory. Only our verified
            // Documents.AddFull, never a chooser hint, grants write.
            options.insert(
                "accept_label",
                Variant::from("Разрешить изменение всей папки"),
            );
        } else {
            options.insert("writable", Variant::from(false));
        }
    }
    if selection.explicit_read() {
        // FileChooser v1 defaults to a file rather than a directory;
        // directory selection itself was introduced by v3.
        options.insert(
            "multiple",
            Variant::from(selection == Selection::MultipleRead),
        );
        options.insert(
            "accept_label",
            Variant::from(if live_read {
                "Разрешить чтение для этого запуска"
            } else {
                "Разрешить постоянное чтение"
            }),
        );
        if live_read {
            options.insert("writable", Variant::from(false));
            insert_live_filters(&mut options, filters, initial_filter);
        }
    }
    if let Some(parent) = hint_parent {
        // OpenFile accepts current_folder (ay), not current_file. This is
        // only a hint; the backend may ignore it. Never use it as consent.
        let mut bytes = parent.as_os_str().as_bytes().to_vec();
        if !parent.is_absolute() || bytes.contains(&0) || bytes.len() > 4096 {
            return Err("invalid file chooser folder hint".into());
        }
        bytes.push(0);
        options.insert("current_folder", Variant::from(bytes));
    }
    if selection == Selection::WritableFile {
        options.insert("accept_label", Variant::from("Разрешить изменение файла"));
    }
    if selection == Selection::WritableName {
        options.insert("accept_label", Variant::from("Разрешить создание файла"));
    }
    let title = match selection {
        Selection::WritableFolderExplicit if live => format!(
            "Bundle: разрешить работающему приложению {app} читать, изменять и удалять всё в выбранном проекте, включая скрытые, новые и жёстко связанные файлы. Доступ для этого экземпляра приложения; при новом запуске потребуется новый выбор."
        ),
        Selection::WritableFolderExplicit => format!(
            "Bundle: разрешить {app} изменять и удалять всё в выбранном проекте, включая скрытые, новые и жёстко связанные файлы. Портал сохранит выдачу; для запуска нужен новый выбор."
        ),
        Selection::ReadOnlyFolderExplicit => format!(
            "Bundle: разрешить этой сборке постоянно читать всю папку, включая вложенные, скрытые и жёстко связанные файлы ({app})"
        ),
        Selection::Folder => {
            format!("Bundle: разрешить чтение выбранной папки и её содержимого ({app})")
        }
        Selection::WritableFile => format!(
            "Bundle: приложение сможет изменить, заменить или удалить выбранный существующий файл ({app})"
        ),
        Selection::WritableExistingExplicit => {
            return Err("selected writable file requires its dedicated epoch-aware chooser".into());
        }
        Selection::WritableName => format!(
            "Bundle: приложение сможет создать, изменить, заменить или удалить файл по выбранному новому имени ({app})"
        ),
        Selection::File => format!("Bundle {app}"),
        Selection::MultipleRead if live_read => format!(
            "Bundle: разрешить работающему приложению {app} читать до 16 выбранных файлов. Доступ только для этого экземпляра; при новом запуске потребуется новый выбор."
        ),
        Selection::ReadOnlyFileExplicit if live_read => format!(
            "Bundle: разрешить работающему приложению {app} читать выбранный файл. Доступ только для этого экземпляра; при новом запуске потребуется новый выбор."
        ),
        Selection::MultipleRead => {
            format!("Bundle: разрешить этой сборке постоянно читать до 16 выбранных файлов ({app})")
        }
        Selection::ReadOnlyFileExplicit if hint_parent.is_some() => format!(
            "Bundle: подтвердите постоянное чтение именно переданного файла; другой выбор будет отклонён ({app})"
        ),
        Selection::ReadOnlyFileExplicit => {
            format!("Bundle: разрешить этой сборке постоянно читать выбранный файл ({app})")
        }
    };
    if let Some(endpoint) = &desktop_endpoint {
        endpoint.current(&conn).await?;
    }
    if let Some(endpoint) = epoch.as_ref().and_then(|epoch| epoch.endpoint.as_ref()) {
        endpoint.current(&conn).await?;
    }
    let request = async {
        let reply = bus::call(
            &conn,
            &owner,
            DESKTOP_PATH,
            "org.freedesktop.portal.FileChooser",
            if matches!(selection, Selection::WritableFile | Selection::WritableName) {
                "SaveFile"
            } else {
                "OpenFile"
            },
            &("", title, options),
        )
        .await?;
        if reply.body().deserialize::<OwnedObjectPath>()?.as_str() != path {
            return Err("unexpected portal request handle".into());
        }
        while let Some(message) = messages.next().await {
            let message = message?;
            let response = if live_read {
                response_uris(&message, &owner, &path, Some(320 * 1024)).and_then(|uris| {
                    uris.map(|uris| {
                        *count = Some(uris.len());
                        if selection == Selection::ReadOnlyFileExplicit && uris.len() != 1 {
                            return Err("expected exactly one selected local file".into());
                        }
                        read::decode_many(&uris)
                    })
                    .transpose()
                })
            } else if hint_parent.is_some() {
                response_uris(&message, &owner, &path, Some(64 * 1024)).and_then(|uris| {
                    uris.map(|uris| {
                        *count = Some(uris.len());
                        if uris.len() != 1 {
                            return Err("expected exactly one selected local file".into());
                        }
                        read::decode_many(&uris)
                    })
                    .transpose()
                })
            } else if selection == Selection::MultipleRead {
                // 256 KiB of URIs plus 64 KiB for D-Bus containers and metadata.
                response_uris(&message, &owner, &path, Some(320 * 1024)).and_then(|uris| {
                    uris.map(|uris| {
                        *count = Some(uris.len());
                        read::decode_many(&uris)
                    })
                    .transpose()
                })
            } else if matches!(
                selection,
                Selection::ReadOnlyFolderExplicit | Selection::WritableFolderExplicit
            ) {
                response_uris(&message, &owner, &path, Some(64 * 1024)).and_then(|uris| {
                    uris.map(|uris| read::folder::decode(&uris).map(|path| vec![path]))
                        .transpose()
                })
            } else {
                let decode = if selection.explicit_read() {
                    read::local_uri
                } else {
                    local_file
                };
                response_with(&message, &owner, &path, decode).map(|path| path.map(|p| vec![p]))
            };
            if !matches!(response, Ok(None)) {
                if bus::owner(&conn, DESKTOP).await? != owner {
                    return Err("desktop portal changed".into());
                }
                if let Some(epoch) = epoch.as_ref()
                    && bus::owner(&conn, DOCUMENTS).await? != epoch.owner
                {
                    return Err("documents portal changed during selection".into());
                }
                if let Some(endpoint) = &desktop_endpoint {
                    endpoint.current(&conn).await?;
                }
                if let Some(endpoint) = epoch.as_ref().and_then(|epoch| epoch.endpoint.as_ref()) {
                    endpoint.current(&conn).await?;
                }
                return response?.ok_or_else(|| "missing picker result".into());
            }
        }
        Err("file chooser disconnected".into())
    };
    let Some(cancel) = cancel else {
        return request.await;
    };
    if cancel.load(std::sync::atomic::Ordering::Acquire) || tokio::time::Instant::now() >= deadline
    {
        return Err("live file selection cancelled or expired before request".into());
    }
    // Once a host request might be dispatched, attempt Close on the exact
    // predicted handle and authenticated owner before dropping connection.
    // Backend closure remains a best-effort property to verify on a native VM.
    let outcome = tokio::time::timeout_at(deadline, async {
        use futures_util::future::{Either, select};
        match select(
            Box::pin(crate::portal::until_cancelled(cancel)),
            Box::pin(request),
        )
        .await
        {
            Either::Left(_) => Err("live file selection cancelled".into()),
            Either::Right((result, _)) => result,
        }
    })
    .await;
    if !matches!(&outcome, Ok(Ok(_))) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            let desktop = desktop_endpoint
                .as_ref()
                .ok_or("missing live desktop endpoint")?;
            desktop.current(&conn).await?;
            bus::call(&conn, &owner, &path, REQUEST, "Close", &()).await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await;
    }
    outcome.map_err(|_| "live file selection expired")?
}

fn export_fd(path: &Path) -> Result<File> {
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    if !pin.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    // Documents rejects O_NOFOLLOW. Reopen the pinned inode, not the path.
    Ok(File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?)
}

fn export_folder_fd(path: &Path) -> Result<File> {
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let meta = pin.metadata()?;
    if uid == 0 || !meta.is_dir() || meta.uid() != uid {
        return Err("choose a directory owned by your unprivileged account".into());
    }
    let handle = format!("/proc/self/fd/{}", pin.as_raw_fd());
    let resolved = fs::read_link(&handle)?;
    let home = account_home(uid)?;
    let home_meta = fs::metadata(&home)?;
    if resolved == home
        || !resolved.starts_with(&home)
        || meta.nlink() == 0
        || (home_meta.dev() == meta.dev() && home_meta.ino() == meta.ino())
    {
        return Err(
            "choose a subdirectory of your account home, not the entire home or another host path"
                .into(),
        );
    }
    // Documents rejects O_NOFOLLOW; this reopens the same pinned directory.
    Ok(File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(handle)?)
}

fn mount_point(bytes: &[u8]) -> Result<PathBuf> {
    let runtime = PathBuf::from(env::var_os("XDG_RUNTIME_DIR").ok_or("missing runtime directory")?);
    let mount = runtime.join("doc");
    if !runtime.is_absolute() || bytes.strip_suffix(&[0]) != Some(mount.as_os_str().as_bytes()) {
        return Err("unexpected document portal mount".into());
    }
    let meta = mount.symlink_metadata()?;
    if !meta.is_dir() || meta.dev() == runtime.metadata()?.dev() {
        return Err("document portal is not mounted".into());
    }
    Ok(mount)
}

fn export_args<'a>(file: &'a File, app: &'a str) -> (Vec<Fd<'a>>, u32, &'a str, Vec<&'static str>) {
    export_args_many(std::iter::once(file), app)
}

fn export_args_many<'a>(
    files: impl Iterator<Item = &'a File>,
    app: &'a str,
) -> (Vec<Fd<'a>>, u32, &'a str, Vec<&'static str>) {
    (files.map(Fd::from).collect(), 3, app, vec!["read"])
}

pub(crate) async fn filesystem<T: Send + 'static>(
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    Ok(tokio::task::spawn_blocking(move || task().map_err(|e| e.to_string())).await??)
}

// IDs are opaque portal tokens, never paths. The List reply also carries
// host paths as byte strings; they must not escape this module.
fn printable_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

async fn listed_ids(conn: &Connection, owner: &str, app: &str) -> Result<Vec<String>> {
    // A blank app would list documents for the whole host user.
    if app.is_empty() {
        return Err("missing build-specific document scope".into());
    }
    let reply = bus::call(conn, owner, DOC_PATH, DOCUMENTS, "List", &app).await?;
    let records: HashMap<String, Vec<u8>> = reply.body().deserialize()?;
    let mut ids: Vec<_> = records.into_keys().collect();
    ids.sort_unstable();
    Ok(ids)
}

async fn revoke_rights(
    conn: &Connection,
    owner: &str,
    app: &str,
    id: &str,
    selection: Selection,
) -> Result<()> {
    bus::call(
        conn,
        owner,
        DOC_PATH,
        DOCUMENTS,
        "RevokePermissions",
        &(id, app, selection.rights()),
    )
    .await?
    .body()
    .deserialize::<()>()?;
    Ok(())
}

pub(super) fn list_for_build(app: &str) -> Result<Vec<String>> {
    if !crate::DocumentScope::ALL
        .into_iter()
        .any(|scope| scope.valid_legacy_recipient(app))
    {
        return Err("legacy portal operation requires a legacy recipient".into());
    }
    // Metadata only: no chooser, mount access, local profile writes or AddFull.
    bus::run(Duration::from_secs(60), async {
        let conn = bus::connect().await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        let ids = listed_ids(&conn, &owner, app).await?;
        if bus::owner(&conn, DOCUMENTS).await? != owner {
            return Err("documents portal changed".into());
        }
        if !ids.iter().all(|id| printable_id(id)) {
            return Err("unsupported document identifier".into());
        }
        Ok(ids)
    })
    .map_err(|_| "could not list this build's documents; check the Documents Portal session".into())
}

pub(super) fn revoke_one_for_build(app: &str, id: &str, selection: Selection) -> Result<()> {
    if !crate::DocumentScope::ALL
        .into_iter()
        .any(|scope| scope.valid_legacy_recipient(app))
    {
        return Err("legacy portal operation requires a legacy recipient".into());
    }
    if selection == Selection::Folder {
        return read::folder::revoke_one(app, id);
    }
    if !printable_id(id) {
        return Err("invalid portal document ID; use an ID from documents list".into());
    }
    // Distinguish a confirmed absent ID from an unavailable service or an
    // ambiguous reply. Never retry a mutation automatically.
    let scope_contains_id = bus::run(Duration::from_secs(60), async {
        let conn = bus::connect().await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        let ids = listed_ids(&conn, &owner, app).await?;
        if bus::owner(&conn, DOCUMENTS).await? != owner {
            return Err("documents portal changed".into());
        }
        if !ids.iter().any(|entry| entry == id) {
            return Ok(false);
        }
        revoke_rights(&conn, &owner, app, id, selection).await?;
        if bus::owner(&conn, DOCUMENTS).await? != owner {
            return Err("documents portal changed".into());
        }
        Ok(true)
    })
    .map_err(|_| "document revocation not confirmed; re-list this build before retrying")?;
    if !scope_contains_id {
        return Err("document ID not listed for this build; refresh documents list".into());
    }
    Ok(())
}

async fn documents(
    operation: &str,
    app: &str,
    selection: Selection,
    selected: Option<PathBuf>,
) -> Result<()> {
    if selection.explicit_read() || selection == Selection::WritableFolderExplicit {
        return Err("explicit document operation requires a verified host selection".into());
    }
    if matches!(
        selection,
        Selection::WritableName | Selection::WritableExistingExplicit
    ) || (selection == Selection::WritableFile && operation != "revoke")
    {
        return Err("writable documents require the dedicated file chooser".into());
    }
    let selected = match selected {
        Some(path) => Some(
            filesystem(move || match selection {
                Selection::File => export_fd(&path),
                Selection::Folder => export_folder_fd(&path),
                Selection::ReadOnlyFileExplicit
                | Selection::ReadOnlyFolderExplicit
                | Selection::WritableFolderExplicit
                | Selection::MultipleRead
                | Selection::WritableFile
                | Selection::WritableName
                | Selection::WritableExistingExplicit => Err("invalid selection".into()),
            })
            .await?,
        ),
        None => None,
    };
    let conn = bus::connect().await?;
    let owner = activate(&conn, DOCUMENTS).await?;
    if selection == Selection::Folder {
        needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 4).await?;
    }
    if selection == Selection::WritableFile {
        needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 2).await?;
    }
    if matches!(operation, "first" | "revoke") {
        for id in listed_ids(&conn, &owner, app).await? {
            revoke_rights(&conn, &owner, app, &id, selection).await?;
        }
    }
    if operation != "revoke" {
        let reply = bus::call(&conn, &owner, DOC_PATH, DOCUMENTS, "GetMountPoint", &()).await?;
        let bytes = reply.body().deserialize::<Vec<u8>>()?;
        let mount = filesystem(move || mount_point(&bytes)).await?;
        if let Some(file) = selected {
            let mut args = export_args(&file, app);
            if selection == Selection::Folder {
                args.1 |= 8;
            } // export-directory
            let reply = bus::call(&conn, &owner, DOC_PATH, DOCUMENTS, "AddFull", &args).await?;
            let (ids, _): (Vec<String>, Results) = reply.body().deserialize()?;
            if ids.len() != 1 || !printable_id(&ids[0]) {
                return Err("invalid document export".into());
            }
            println!("Document: {}", ids[0]);
        }
        let view = mount.join("by-app").join(app);
        if !filesystem(move || Ok(view.is_dir())).await? {
            return Err("per-application document view unavailable".into());
        }
    }
    if bus::owner(&conn, DOCUMENTS).await? != owner {
        return Err("documents portal changed".into());
    }
    Ok(())
}

/// Only a bounded, exact mount advertisement from the captured Documents
/// Portal owner. No environment-based path resolution on profile-v2.
async fn verified_profile_mount(conn: &Connection, epoch: &bus::EndpointEpoch) -> Result<PathBuf> {
    if epoch.service() != DOCUMENTS {
        return Err("unexpected documents portal epoch".into());
    }
    epoch.current(conn).await?;
    let expected = PathBuf::from(format!("/run/user/{}/doc", epoch.uid()));
    let reply = bus::call(
        conn,
        epoch.owner(),
        DOC_PATH,
        DOCUMENTS,
        "GetMountPoint",
        &(),
    )
    .await?;
    let body = reply.body();
    if body.len() > 16 * 1024 {
        return Err("invalid documents mount advertisement".into());
    }
    body.validate()?;
    let bytes: Vec<u8> = body.deserialize()?;
    if bytes.strip_suffix(&[0]) != Some(expected.as_os_str().as_bytes()) {
        return Err("unexpected documents mount".into());
    }
    epoch.current(conn).await?;
    Ok(expected)
}

/// Profile-v2 aggregate mount source for all three separate scopes: actual
/// same-recipient FUSE FD, not a late-resolved path, registration or grant.
/// Only the captured launch's real lease may qualify the source walker.
pub(super) fn profile_view(
    recipient: &crate::document_recipient::DocumentRecipient,
    ctx: bus::Context,
) -> Result<File> {
    if !ctx.is_profile_v2() {
        return Err("profile-v2 aggregate view requires its launch context".into());
    }
    if ctx.lease_inode().is_none() {
        return Err("missing document launch lease".into());
    }
    let app = recipient.id().to_owned();
    let scope = crate::DocumentScope::from_permission(recipient.permission())?;
    if !recipient.is_profile_v2() || !scope.valid_profile_v2_recipient(&app) {
        return Err("invalid profile-v2 document recipient".into());
    }
    if scope == crate::DocumentScope::Workspace {
        return Err("workspace access requires one exact selected portal directory".into());
    }
    let min_version = if scope == crate::DocumentScope::Folder {
        4
    } else {
        2
    };
    bus::run(Duration::from_secs(60), async {
        let proof = bus::session_proof_in(ctx).await?;
        let conn = bus::connect_pinned(&proof).await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        let epoch = bus::EndpointEpoch::capture(proof, &conn, DOCUMENTS, &owner).await?;
        if !epoch.matches_context(ctx) {
            return Err("documents launch context changed".into());
        }
        needs_version(&conn, epoch.owner(), DOC_PATH, DOCUMENTS, min_version).await?;
        let mount = verified_profile_mount(&conn, &epoch).await?;
        let view =
            filesystem(move || writable::pin_recipient_view_profile(&mount, &app, ctx)).await?;
        epoch.current(&conn).await?;
        Ok(view)
    })
}

pub(super) fn portal(operation: &str, app: &str, selection: Selection) -> Result<()> {
    if !crate::DocumentScope::ALL
        .into_iter()
        .any(|scope| scope.valid_legacy_recipient(app))
    {
        return Err("legacy portal operation requires a legacy recipient".into());
    }
    if selection == Selection::WritableExistingExplicit {
        return Err("selected writable file requires its dedicated epoch-aware chooser".into());
    }
    if selection.explicit_read() || selection == Selection::WritableFolderExplicit {
        return Err("explicit document operation requires a verified host selection".into());
    }
    let file = if matches!(operation, "add" | "first") {
        if matches!(selection, Selection::WritableFile | Selection::WritableName) {
            return Err(
                "writable documents require an explicit publisher-checked selection".into(),
            );
        }
        Some(bus::run(Duration::from_secs(300), choose(app, selection))?)
    } else {
        None
    };
    bus::run(
        Duration::from_secs(60),
        documents(operation, app, selection, file),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn live_read_hints_keep_portal_filter_types() -> Result<()> {
        let filter = (
            "Images".to_owned(),
            vec![(0u32, "*.png".to_owned()), (1u32, "image/png".to_owned())],
        );
        let mut options = HashMap::new();
        insert_live_filters(&mut options, std::slice::from_ref(&filter), Some(&filter));
        let message = Message::method_call(DESKTOP_PATH, "OpenFile")
            .interface("org.freedesktop.portal.FileChooser")
            .build(&("", "trusted title", options))?;
        let (_, _, mut decoded): (String, String, Results) = message.body().deserialize()?;
        let filters = decoded.remove("filters").ok_or("missing filters")?;
        let current = decoded
            .remove("current_filter")
            .ok_or("missing current filter")?;
        assert_eq!(filters.value_signature(), &zbus::signature!("a(sa(us))"));
        assert_eq!(current.value_signature(), &zbus::signature!("(sa(us))"));
        let filters = LiveFilters::try_from(filters)?;
        let current = LiveFilter::try_from(&*current)?;
        assert_eq!(filters.as_slice(), std::slice::from_ref(&filter));
        assert_eq!(current, filter);
        assert!(decoded.is_empty());
        Ok(())
    }

    #[test]
    fn only_one_local_uri_from_the_expected_request() -> Result<()> {
        let path = "/org/freedesktop/portal/desktop/request/1_20/bundle_abc";
        let signal = |code: u32, uris: Vec<&str>| {
            let results = HashMap::from([("uris", Variant::new(uris))]);
            Message::signal(path, REQUEST, "Response")
                .sender(":1.12")
                .build(&(code, results))
        };
        let message = signal(0, vec!["file:///tmp/%D1%84%20%FF"])?;
        assert!(response(&message, ":1.13", path)?.is_none());
        assert!(response(&message, ":1.12", "/other")?.is_none());
        let file = response(&message, ":1.12", path)?.unwrap();
        assert_eq!(file.as_os_str().as_bytes(), b"/tmp/\xd1\x84 \xff");
        for uris in [
            vec![],
            vec!["file:///tmp/a", "file:///tmp/b"],
            vec!["file://remote/tmp/file"],
            vec!["file:relative"],
            vec!["https://example.invalid/path"],
            vec!["file:///tmp/a?query"],
            vec!["file:///tmp/b#fragment"],
            vec!["file:///tmp/%00"],
        ] {
            assert!(response(&signal(0, uris)?, ":1.12", path).is_err());
        }
        assert!(response(&signal(1, vec!["file:///tmp/a"])?, ":1.12", path).is_err());
        Ok(())
    }

    #[test]
    fn export_pins_regular_file_and_sends_a_read_only_portal_grant() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("original");
        let link = dir.path().join("link");
        fs::write(&path, b"first")?;
        symlink(&path, &link)?;
        assert!(export_fd(&link).is_err());
        assert!(export_fd(dir.path()).is_err());
        let fd = export_fd(&path)?;
        fs::rename(&path, dir.path().join("moved"))?;
        fs::write(&path, b"second")?;
        assert_ne!(fd.metadata()?.ino(), path.metadata()?.ino());
        let message = Message::method_call(DOC_PATH, "AddFull")
            .interface(DOCUMENTS)
            .build(&export_args(&fd, "org.example.test"))?;
        assert_eq!(message.header().signature(), &zbus::signature!("(ahusas)"));
        assert_eq!(message.data().fds().len(), 1);
        let body = message.body();
        let (fds, flags, app, rights): (Vec<Fd<'_>>, u32, &str, Vec<&str>) = body.deserialize()?;
        let decoded = File::from(std::os::fd::OwnedFd::try_from(
            fds.into_iter().next().unwrap(),
        )?);
        assert_eq!(decoded.metadata()?.dev(), fd.metadata()?.dev());
        assert_eq!(decoded.metadata()?.ino(), fd.metadata()?.ino());
        assert_eq!(flags, 3);
        assert_eq!(app, "org.example.test");
        assert_eq!(rights, ["read"]);
        Ok(())
    }
}

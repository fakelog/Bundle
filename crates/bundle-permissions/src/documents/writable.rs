//! Write authority is deliberately separate from the read-only portal flow.
pub(crate) mod selected;
pub(crate) use super::read::live_write as live;
use super::{
    DOC_PATH, DOCUMENTS, Results, Selection, account_home, activate, bus, choose, filesystem,
    listed_ids, mount_point, needs_version, printable_id, revoke_rights,
};
use bundle_core::Result;
pub(crate) use selected::profile_write::{
    HostWritableProfile, add_writable_profile_v2, select_writable_profile_v2,
};
use std::{
    collections::HashMap,
    fs::{self, File},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::Duration,
};
use zbus::{Connection, Fd};

pub(crate) struct WritableSelection {
    file: File,
    path: PathBuf,
    // Present only for Save As: the FD pins the parent instead of an inode for the file.
    new_name: Option<String>,
}

impl WritableSelection {
    fn check(&self, require_absent: bool) -> Result<()> {
        let m = self.file.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let current = fs::read_link(format!("/proc/self/fd/{}", self.file.as_raw_fd()))?;
        if let Some(name) = &self.new_name {
            if uid == 0
                || !m.is_dir()
                || m.uid() != uid
                || m.nlink() == 0
                || m.mode() & 0o022 != 0
                || current.join(name).as_os_str() != self.path.as_os_str()
            {
                return Err("choose an unchanged private directory owned by your account".into());
            }
            // Check effective write/search rights on the pinned directory without touching it.
            if unsafe {
                libc::faccessat(
                    self.file.as_raw_fd(),
                    c".".as_ptr(),
                    libc::W_OK | libc::X_OK,
                    libc::AT_EACCESS,
                )
            } != 0
            {
                return Err("selected directory is not writable by this account".into());
            }
            if require_absent {
                let name = std::ffi::CString::new(name.as_bytes())?;
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                // A dangling symlink is an existing entry too; only ENOENT is acceptable.
                if unsafe {
                    libc::fstatat(
                        self.file.as_raw_fd(),
                        name.as_ptr(),
                        st.as_mut_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                {
                    return Err("name already exists; choose a new filename".into());
                }
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
                    return Err("cannot confirm that the selected filename is absent".into());
                }
            }
            return Ok(());
        }
        if uid == 0
            || !m.is_file()
            || m.uid() != uid
            || m.nlink() != 1
            || m.mode() & 0o111 != 0
            || current.as_os_str() != self.path.as_os_str()
        {
            return Err(
                "choose an unchanged owned, non-executable regular file with one link".into(),
            );
        }
        Ok(())
    }
}

// Use the host chooser, never the recipient's registered identity: accepting a
// picker response must not implicitly export the file. SaveFile supplies the
// user's explicit intention to allow edits; no file is created or truncated.
pub(crate) fn select_writable(
    recipient_label: &str,
    state_root: PathBuf,
    reserve: bool,
) -> Result<WritableSelection> {
    let path = bus::run(
        Duration::from_secs(300),
        choose(
            recipient_label,
            if reserve {
                Selection::WritableName
            } else {
                Selection::WritableFile
            },
        ),
    )?;
    bus::run(
        Duration::from_secs(60),
        filesystem(move || {
            let uid = unsafe { libc::geteuid() };
            if uid == 0 {
                return Err("refusing a writable document grant as root".into());
            }
            let home = account_home(uid)?;
            // The local state root exists by the time Policy opens a chooser.
            let state_root = if reserve {
                state_root.canonicalize()?
            } else {
                state_root
            };
            let relative = path
                .strip_prefix(&home)
                .map_err(|_| "choose a file location inside your account home")?;
            if relative.as_os_str().is_empty()
                || relative.components().any(|part| match part {
                    std::path::Component::Normal(name) => name.as_bytes().starts_with(b"."),
                    _ => true,
                })
                || path.starts_with(state_root)
            {
                return Err(
                    "do not select hidden files, Bundle state or paths outside your home".into(),
                );
            }
            if reserve {
                let name = safe_basename(&path)?.to_owned();
                let parent = relative.parent().ok_or("missing parent")?;
                let key = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                let pin = open_beneath(
                    &File::open(&home)?,
                    key,
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )?;
                let chosen = WritableSelection {
                    file: pin,
                    path,
                    new_name: Some(name),
                };
                chosen.check(true)?;
                let handle = format!("/proc/self/fd/{}", chosen.file.as_raw_fd());
                return Ok(WritableSelection {
                    file: File::options()
                        .read(true)
                        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                        .open(handle)?,
                    ..chosen
                });
            }
            let pin = open_beneath(
                &File::open(&home)?,
                relative,
                libc::O_PATH | libc::O_NOFOLLOW,
            )?;
            let chosen = WritableSelection {
                file: pin,
                path,
                new_name: None,
            };
            chosen.check(true)?;
            let handle = format!("/proc/self/fd/{}", chosen.file.as_raw_fd());
            // Access check on the pinned inode only; no O_CREAT, O_TRUNC or writes.
            File::options()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&handle)?;
            // Documents requires O_PATH without O_NOFOLLOW. Do not re-open by name.
            Ok(WritableSelection {
                file: File::options()
                    .read(true)
                    .custom_flags(libc::O_PATH)
                    .open(handle)?,
                ..chosen
            })
        }),
    )
}

pub(crate) fn add_writable(
    first: bool,
    app: &str,
    selected: WritableSelection,
) -> Result<(String, Option<String>)> {
    // Bound the portal commit while publisher and scope are locked. Neither
    // lock is held for the user interaction.
    bus::run(Duration::from_secs(12), commit_writable(first, app, selected))
        .map_err(|e| format!("writable document export not confirmed ({e}); inspect or revoke this build's writable grants before retrying").into())
}

async fn commit_writable(
    first: bool,
    app: &str,
    selected: WritableSelection,
) -> Result<(String, Option<String>)> {
    let conn = bus::connect().await?;
    let owner = activate(&conn, DOCUMENTS).await?;
    needs_version(
        &conn,
        &owner,
        DOC_PATH,
        DOCUMENTS,
        if selected.new_name.is_some() { 3 } else { 2 },
    )
    .await?;
    let mount = verified_mount(&conn, &owner).await?;
    let mut previous = listed_ids(&conn, &owner, app).await?;
    if !previous.iter().all(|id| printable_id(id)) {
        return Err("invalid existing writable document ID".into());
    }
    if first {
        // A prior failed export must never silently become visible on re-enable.
        for id in &previous {
            revoke_rights(&conn, &owner, app, id, Selection::WritableFile).await?;
        }
        previous = listed_ids(&conn, &owner, app).await?;
        if !previous.is_empty() {
            return Err("previous writable document permissions not fully cleared".into());
        }
    }
    let selected = filesystem(move || {
        selected.check(true)?;
        Ok(selected)
    })
    .await?;
    let rights = Selection::WritableFile.rights();
    let id = if let Some(name) = &selected.new_name {
        let filename = std::ffi::CString::new(name.as_bytes())?.into_bytes_with_nul();
        let args = (Fd::from(&selected.file), filename, 3u32, app, rights);
        let reply = bus::call(&conn, &owner, DOC_PATH, DOCUMENTS, "AddNamedFull", &args).await?;
        let (id, _): (String, Results) = reply.body().deserialize()?;
        id
    } else {
        let args = (vec![Fd::from(&selected.file)], 3u32, app, rights);
        let reply = bus::call(&conn, &owner, DOC_PATH, DOCUMENTS, "AddFull", &args).await?;
        let (ids, _): (Vec<String>, Results) = reply.body().deserialize()?;
        let [id]: [String; 1] = ids.try_into().map_err(|_| "expected one portal entry")?;
        id
    };
    if !printable_id(&id) {
        return Err("invalid portal entry".into());
    }
    let new_name = selected.new_name.clone();
    let check = async {
        confirm_export(&conn, &owner, app, &id, &selected.path, mount).await?;
        // A name is not an inode reservation. Check the selected parent again
        // without assuming nobody else has created the name since AddNamedFull.
        if new_name.is_some() {
            filesystem(move || selected.check(false)).await?;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    if let Err(error) = check {
        // AddFull(reuse_existing) can return an ID we already held. An
        // ambiguous confirmation of an additional selection must never
        // withdraw existing access. Roll back only a genuinely new grant.
        if !previous.contains(&id) {
            revoke_rights(&conn, &owner, app, &id, Selection::WritableFile).await?;
        }
        return Err(error);
    }
    Ok((id, new_name))
}

pub(super) async fn verified_mount(conn: &Connection, owner: &str) -> Result<PathBuf> {
    let bytes = bus::call(conn, owner, DOC_PATH, DOCUMENTS, "GetMountPoint", &())
        .await?
        .body()
        .deserialize::<Vec<u8>>()?;
    filesystem(move || mount_point(&bytes)).await
}

async fn confirm_export(
    conn: &Connection,
    owner: &str,
    app: &str,
    id: &str,
    expected: &Path,
    mount: PathBuf,
) -> Result<()> {
    let host = host_for_build(conn, owner, app, id).await?;
    if host.as_os_str() != expected.as_os_str() {
        return Err("portal returned a different document".into());
    }
    let recipient = app.to_owned();
    filesystem(move || pin_recipient_view(&mount, &recipient)).await?;
    if bus::owner(conn, DOCUMENTS).await? != owner {
        return Err("documents portal changed".into());
    }
    Ok(())
}

// No host path or another recipient's permission map ever leaves this module.
async fn host_for_build(conn: &Connection, owner: &str, app: &str, id: &str) -> Result<PathBuf> {
    let (host, rights) = info_for_recipient(conn, owner, app, id).await?;
    if rights.len() != 2
        || !rights.iter().any(|x| x == "read")
        || !rights.iter().any(|x| x == "write")
    {
        return Err("unexpected writable document rights".into());
    }
    Ok(host)
}

// Return only this exact recipient's rights; never expose the host pathname to a caller.
pub(super) async fn info_for_recipient(
    conn: &Connection,
    owner: &str,
    app: &str,
    id: &str,
) -> Result<(PathBuf, Vec<String>)> {
    let info = bus::call(conn, owner, DOC_PATH, DOCUMENTS, "Info", &id).await?;
    let (host, mut perms): (Vec<u8>, HashMap<String, Vec<String>>) = info.body().deserialize()?;
    let bytes = host.strip_suffix(&[0]).ok_or("invalid portal filename")?;
    if !bytes.starts_with(b"/") || bytes.contains(&0) {
        return Err("invalid portal filename".into());
    }
    Ok((
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes)),
        perms.remove(app).unwrap_or_default(),
    ))
}

pub(crate) fn safe_basename(path: &Path) -> Result<&str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("expected a printable UTF-8 filename")?;
    let printable = |c: char| {
        // escape_debug uses the standard library's Unicode printable table.
        // Allow ordinary ASCII punctuation without its debug-string escaping.
        c == ' ' || c.is_ascii_graphic() || c.escape_debug().eq(std::iter::once(c))
    };
    if name.trim().is_empty()
        || name.starts_with('.')
        || name.len() > 255
        || !name.chars().all(printable)
    {
        return Err("expected a visible, printable UTF-8 filename of at most 255 bytes".into());
    }
    Ok(name)
}

pub(crate) fn writable_basename(app: &str, id: &str) -> Result<String> {
    if !printable_id(id) {
        return Err("invalid document ID".into());
    }
    bus::run(Duration::from_secs(12), async {
        let conn = bus::connect().await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        if !listed_ids(&conn, &owner, app)
            .await?
            .iter()
            .any(|x| x == id)
        {
            return Err("no such writable entry for this build".into());
        }
        let path = host_for_build(&conn, &owner, app, id).await?;
        let name = safe_basename(&path)?.to_owned();
        if bus::owner(&conn, DOCUMENTS).await? != owner {
            return Err("documents portal changed".into());
        }
        Ok(name)
    })
}

pub(super) fn open_beneath(dir: &File, path: &Path, flags: libc::c_int) -> Result<File> {
    open_beneath_inner(dir, path, flags, true)
}

pub(super) fn open_beneath_inner(
    dir: &File,
    path: &Path,
    flags: libc::c_int,
    same_mount: bool,
) -> Result<File> {
    use std::os::fd::FromRawFd;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the extensible open_how ABI requires zeroed unused fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    if same_mount {
        how.resolve |= libc::RESOLVE_NO_XDEV;
    }
    // SAFETY: live directory descriptor and NUL-terminated relative path.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat2 returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

// Root and child must be on the same actual Documents Portal filesystem;
// never hand a path that could late-resolve to the host directory to bwrap.
pub(super) fn pin_portal_root(mount: &Path) -> Result<File> {
    pin_portal_root_guarded(mount, None)
}
pub(crate) fn pin_portal_root_guarded(mount: &Path, leased: Option<(u64, u64)>) -> Result<File> {
    if let Some(inode) = leased {
        return selected::profile_write::mount_root(mount, inode);
    }
    let root = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(mount)?;
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", root.as_raw_fd()))?;
    let id = info
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .map(str::trim)
        .ok_or("missing portal mount ID")?;
    let mounts = fs::read("/proc/self/mountinfo")?;
    let valid = mounts.split(|b| *b == b'\n').any(|line| {
        let mut fields = line.split(|b| *b == b' ');
        fields.next() == Some(id.as_bytes())
            && fields.nth(2) == Some(&b"/"[..])
            && fields.any(|field| field == b"-")
            && fields.next() == Some(&b"fuse.portal"[..])
            && fields.next() == Some(&b"portal"[..])
    });
    if !valid {
        return Err("documents require the XDG Documents Portal FUSE mount".into());
    }
    Ok(root)
}

pub(super) fn pin_recipient_view(mount: &Path, app: &str) -> Result<File> {
    pin_recipient_view_guarded(mount, app, None)
}
pub(crate) fn pin_recipient_view_guarded(
    mount: &Path,
    app: &str,
    leased: Option<(u64, u64)>,
) -> Result<File> {
    if let Some(inode) = leased {
        return selected::profile_write::recipient_view(mount, app, inode);
    }
    open_beneath(
        &pin_portal_root(mount)?,
        &Path::new("by-app").join(app),
        libc::O_PATH | libc::O_DIRECTORY,
    )
}

// The strict profile-v2 host and launch lanes share native/FUSE route
// qualification. Only a launch Context may supply an actual leased inode;
// a host Context still takes the strict route without a fabricated lease.
pub(crate) fn pin_portal_root_profile(mount: &Path, ctx: bus::Context) -> Result<File> {
    if !ctx.is_profile_v2() {
        return Err("expected a profile-v2 documents context".into());
    }
    selected::profile_write::mount_root_profile(mount, ctx.lease_inode())
}

pub(crate) fn pin_recipient_view_profile(
    mount: &Path,
    app: &str,
    ctx: bus::Context,
) -> Result<File> {
    if !ctx.is_profile_v2()
        || !crate::DocumentScope::ALL
            .into_iter()
            .any(|scope| scope.valid_profile_v2_recipient(app))
    {
        return Err("expected a profile-v2 documents context and recipient".into());
    }
    selected::profile_write::recipient_view_profile(mount, app, ctx.lease_inode())
}

pub(crate) fn writable_view(app: &str) -> Result<File> {
    // Historical host/legacy behavior is separate from the new leased
    // profile-view proof. Never allow a profile-v2 ID through this path.
    if app.starts_with("io.github.fakelog.Bundle.w2") {
        return Err("profile-v2 writable view requires the captured launch context".into());
    }
    bus::run(Duration::from_secs(60), async {
        let conn = bus::connect().await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 2).await?;
        let mount = verified_mount(&conn, &owner).await?;
        let id = app.to_owned();
        let fd = filesystem(move || pin_recipient_view(&mount, &id)).await?;
        if bus::owner(&conn, DOCUMENTS).await? != owner {
            return Err("documents portal changed".into());
        }
        Ok(fd)
    })
}

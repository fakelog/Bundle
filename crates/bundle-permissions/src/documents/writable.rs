//! Write authority is deliberately separate from the read-only portal flow.
use super::{
    DOC_PATH, DOCUMENTS, Results, Selection, account_home, activate, bus, choose, filesystem,
    listed_ids, mount_point, needs_version, printable_id, revoke_rights,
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
    path::{Path, PathBuf},
    time::Duration,
};
use zbus::{Connection, Fd};

pub(crate) struct WritableSelection {
    file: File,
    path: PathBuf,
}

impl WritableSelection {
    fn check(&self) -> Result<()> {
        let m = self.file.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let current = fs::read_link(format!("/proc/self/fd/{}", self.file.as_raw_fd()))?;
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
) -> Result<WritableSelection> {
    let path = bus::run(
        Duration::from_secs(300),
        choose(recipient_label, Selection::WritableFile),
    )?;
    bus::run(
        Duration::from_secs(60),
        filesystem(move || {
            let uid = unsafe { libc::geteuid() };
            if uid == 0 {
                return Err("refusing a writable document grant as root".into());
            }
            let home = account_home(uid)?;
            let relative = path
                .strip_prefix(&home)
                .map_err(|_| "choose an existing file in your account home")?;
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
            let pin = open_beneath(
                &File::open(&home)?,
                relative,
                libc::O_PATH | libc::O_NOFOLLOW,
            )?;
            let chosen = WritableSelection { file: pin, path };
            chosen.check()?;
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
                path: chosen.path,
            })
        }),
    )
}

pub(crate) fn add_writable(first: bool, app: &str, selected: WritableSelection) -> Result<()> {
    // Bound the portal commit while publisher and scope are locked. Neither
    // lock is held for the user interaction.
    bus::run(Duration::from_secs(12), commit_writable(first, app, selected))
        .map_err(|e| format!("writable document export not confirmed ({e}); inspect or revoke this build's writable grants before retrying").into())
}

async fn commit_writable(first: bool, app: &str, selected: WritableSelection) -> Result<()> {
    let conn = bus::connect().await?;
    let owner = activate(&conn, DOCUMENTS).await?;
    needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 2).await?;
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
        selected.check()?;
        Ok(selected)
    })
    .await?;
    let args = (
        vec![Fd::from(&selected.file)],
        3u32,
        app,
        Selection::WritableFile.rights(),
    );
    let reply = bus::call(&conn, &owner, DOC_PATH, DOCUMENTS, "AddFull", &args).await?;
    let (ids, _): (Vec<String>, Results) = reply.body().deserialize()?;
    let [id] = ids.as_slice() else {
        return Err("expected one portal entry".into());
    };
    if !printable_id(id) {
        return Err("invalid portal entry".into());
    }
    if let Err(error) = confirm_export(&conn, &owner, app, id, &selected.path, mount).await {
        // AddFull(reuse_existing) can return an ID we already held. An
        // ambiguous confirmation of an additional selection must never
        // withdraw existing access. Roll back only a genuinely new grant.
        if !previous.contains(id) {
            revoke_rights(&conn, &owner, app, id, Selection::WritableFile).await?;
        }
        return Err(error);
    }
    println!("Document: {id}");
    Ok(())
}

async fn verified_mount(conn: &Connection, owner: &str) -> Result<PathBuf> {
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
    // Never expose the host path or another recipient's permission map.
    let info = bus::call(conn, owner, DOC_PATH, DOCUMENTS, "Info", &id).await?;
    let (host, perms): (Vec<u8>, HashMap<String, Vec<String>>) = info.body().deserialize()?;
    let allowed = perms.get(app).is_some_and(|v| {
        v.len() == 2 && v.iter().any(|x| x == "read") && v.iter().any(|x| x == "write")
    });
    if !allowed || host.strip_suffix(&[0]) != Some(expected.as_os_str().as_bytes()) {
        return Err("portal returned a different document or rights".into());
    }
    let recipient = app.to_owned();
    filesystem(move || pin_writable_view(&mount, &recipient)).await?;
    if bus::owner(conn, DOCUMENTS).await? != owner {
        return Err("documents portal changed".into());
    }
    Ok(())
}

fn open_beneath(dir: &File, path: &Path, flags: libc::c_int) -> Result<File> {
    use std::os::fd::FromRawFd;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the extensible open_how ABI requires zeroed unused fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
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
fn pin_writable_view(mount: &Path, app: &str) -> Result<File> {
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
        return Err("writable documents require the XDG Documents Portal FUSE mount".into());
    }
    open_beneath(
        &root,
        &Path::new("by-app").join(app),
        libc::O_PATH | libc::O_DIRECTORY,
    )
}

pub(crate) fn writable_view(app: &str) -> Result<File> {
    bus::run(Duration::from_secs(60), async {
        let conn = bus::connect().await?;
        let owner = activate(&conn, DOCUMENTS).await?;
        needs_version(&conn, &owner, DOC_PATH, DOCUMENTS, 2).await?;
        let mount = verified_mount(&conn, &owner).await?;
        let id = app.to_owned();
        let fd = filesystem(move || pin_writable_view(&mount, &id)).await?;
        if bus::owner(&conn, DOCUMENTS).await? != owner {
            return Err("documents portal changed".into());
        }
        Ok(fd)
    })
}

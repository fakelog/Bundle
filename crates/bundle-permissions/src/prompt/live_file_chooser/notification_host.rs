//! Trusted, inert desktop identity for the text-only notification lane.
//! Registry is host-only and MUST be the first portal method on this exact
//! connection. Never register a caller's manifest id or fall back to the
//! legacy notification daemon. Notifications share host suppression settings;
//! the broker supplies provenance and an unguessable per-notification key.
use super::{DESKTOP, SERVICE};
use crate::{
    bus::{self, Context, EndpointEpoch},
    documents::writable::selected::copy_source::media::LocalHomeProof,
    system_profile::{
        DirStamp, FileStamp, Identity, User, guarded_proc_open_exact, route_directory_at,
    },
};
use bundle_core::Result;
use std::{
    collections::HashMap,
    ffi::{CStr, CString, OsStr},
    fs::File,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt},
        },
    },
    path::Path,
    time::Duration,
};
use zbus::{Connection, Message, Variant};

const ID: &str = "io.github.fakelog.Bundle.Notifications";
const ENTRY: &CStr = c"io.github.fakelog.Bundle.Notifications.desktop";
const TEMPLATE: &[u8] = include_bytes!(
    "../../../../../packaging/bundle-portal/io.github.fakelog.Bundle.Notifications.desktop"
);
const IFACE: &str = "org.freedesktop.portal.Notification";
const REGISTRY: &str = "org.freedesktop.host.portal.Registry";
const TIME: Duration = Duration::from_secs(5);

// Return whether /usr/local/share precedes /usr/share. Extra absolute paths
// after /usr/share cannot shadow an entry already present there. Do not walk
// them. Refuse unknown higher-priority roots and malformed search lists.
fn local_precedes_system(dirs: Option<&OsStr>) -> Option<bool> {
    let bytes = dirs.map(OsStr::as_bytes).unwrap_or_default();
    if bytes.is_empty() {
        return Some(true);
    }
    if bytes.len() > 8192 {
        return None;
    }
    let mut parts = bytes.split(|b| *b == b':');
    let local = match parts.next()? {
        b"/usr/share" => false,
        b"/usr/local/share" if parts.next()? == b"/usr/share" => true,
        _ => return None,
    };
    if !parts.all(|path| path.starts_with(b"/")) {
        return None;
    }
    Some(local)
}

// Refuse symlink components, foreign accounts, group/other writers, nonlocal
// launch authorities, and aliasing an already leased digest inode. When a
// higher priority desktop directory is absent, no file is created there.
fn walk(path: &Path, uid: u32, lease: Identity) -> Result<Option<File>> {
    let mut dir = route_directory_at(libc::AT_FDCWD, c"/", Some(lease))?;
    DirStamp::read_profile_route(&dir)?.require(0, false, None)?;
    for part in path.strip_prefix("/")?.iter() {
        let name = CString::new(part.as_bytes())?;
        let Some(stamp) = DirStamp::at(&dir, &name)? else {
            return Ok(None);
        };
        let next = route_directory_at(dir.as_raw_fd(), &name, Some(lease))?;
        if DirStamp::read_profile_route(&next)?.require_route_ancestor(uid)? != stamp
            || DirStamp::at(&dir, &name)? != Some(stamp)
        {
            return Err("notification desktop route changed".into());
        }
        dir = next;
    }
    Ok(Some(dir))
}

fn identity(ctx: Context) -> Result<()> {
    let lease = ctx
        .exclusion()
        .ok_or("notification requires a managed launch")?
        .identity();
    let user = User::read()?;
    let home = LocalHomeProof::open(user, lease.inode_pair())?;
    let xdg = home.path().join(".local/share");
    if std::env::var_os("HOME").as_deref() != Some(home.path().as_os_str())
        || std::env::var_os("XDG_DATA_HOME").is_some_and(|s| !s.is_empty() && s != xdg.as_os_str())
    {
        return Err("notification desktop requires default host data lookup".into());
    }
    let local = local_precedes_system(std::env::var_os("XDG_DATA_DIRS").as_deref())
        .ok_or("unsupported notification desktop search precedence")?;
    for (path, uid) in std::iter::once((xdg.join("applications"), user.uid))
        .chain(local.then(|| ("/usr/local/share/applications".into(), 0)))
    {
        if let Some(dir) = walk(&path, uid, lease)?
            && FileStamp::at(&dir, ENTRY)?.is_some()
        {
            return Err("overridden notification desktop identity".into());
        }
    }
    let dir = walk(Path::new("/usr/share/applications"), 0, lease)?
        .ok_or("missing system notification desktop directory")?;
    let stamp =
        FileStamp::at(&dir, ENTRY)?.ok_or("install the Bundle Notifications desktop identity")?;
    // Only open verified ordinary files, no FUSE, FIFO, links, devices.
    if stamp.uid != 0
        || stamp.links != 1
        || stamp.id.kind != libc::S_IFREG
        || stamp.id.mount != Identity::read(&dir)?.mount
    {
        return Err("unsafe system notification desktop entry".into());
    }
    let file = guarded_proc_open_exact(
        dir.as_raw_fd(),
        ENTRY,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        libc::S_IFREG,
        Some(lease),
        Some(stamp.id),
    )?;
    let meta = file.metadata()?;
    if meta.len() != TEMPLATE.len() as u64
        || meta.mode() & 0o7022 != 0
        || FileStamp::read(&file)? != stamp
    {
        return Err("invalid system notification desktop entry".into());
    }
    let mut data = vec![0; TEMPLATE.len()];
    file.read_exact_at(&mut data, 0)?;
    if data != TEMPLATE
        || FileStamp::read(&file)? != stamp
        || FileStamp::at(&dir, ENTRY)? != Some(stamp)
    {
        return Err("unexpected system notification desktop entry".into());
    }
    Ok(())
}

async fn verify_identity(ctx: Context) -> Result<()> {
    if !tokio::task::spawn_blocking(move || identity(ctx).is_ok())
        .await
        .map_err(|_| "notification identity unavailable")?
    {
        return Err("notification desktop identity unavailable".into());
    }
    Ok(())
}

fn empty(reply: Message) -> Result<()> {
    let b = reply.body();
    if !b.is_empty() || reply.header().unix_fds().unwrap_or(0) != 0 {
        return Err("unexpected notification reply".into());
    }
    b.validate()?;
    b.deserialize::<()>()?;
    Ok(())
}

fn valid_key(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(super) struct Host {
    conn: Connection,
    epoch: EndpointEpoch,
    ctx: Context,
}
impl Host {
    pub(super) async fn connect(ctx: Context) -> Result<Self> {
        tokio::time::timeout(Duration::from_secs(10), async {
            verify_identity(ctx).await?;
            let proof = bus::session_proof_in(ctx).await?;
            let conn = bus::connect_pinned_with_timeout(&proof, TIME).await?;
            let activation = bus::call(
                &conn,
                bus::DBUS,
                bus::BUS_PATH,
                bus::DBUS,
                "StartServiceByName",
                &(SERVICE, 0u32),
            )
            .await?;
            let b = activation.body();
            if b.len() != 4
                || b.signature() != &zbus::signature!("u")
                || activation.header().unix_fds().unwrap_or(0) != 0
            {
                return Err("invalid desktop activation reply".into());
            }
            b.validate()?;
            if !matches!(b.deserialize::<u32>()?, 1 | 2) {
                return Err("desktop activation failed".into());
            }
            let owner = bus::strict_owner(&conn, SERVICE).await?;
            let epoch = EndpointEpoch::capture(proof, &conn, SERVICE, &owner).await?;
            if !epoch.matches_context(ctx) {
                return Err("notification epoch changed".into());
            }
            let options = HashMap::<&str, Variant<'_>>::new();
            empty(bus::call(&conn, &owner, DESKTOP, REGISTRY, "Register", &(ID, options)).await?)?;
            epoch.current(&conn).await?;
            Ok(Self { conn, epoch, ctx })
        })
        .await
        .map_err(|_| "notification host setup timed out")?
    }

    pub(super) async fn add(
        &self,
        id: &str,
        title: &str,
        body: Option<&str>,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if !valid_key(id) {
            return Err("invalid host notification key".into());
        }
        tokio::time::timeout(TIME, async {
            verify_identity(self.ctx).await?;
            self.epoch.current(&self.conn).await?;
            let mut fields = HashMap::from([("title", Variant::from(title))]);
            if let Some(body) = body {
                fields.insert("body", Variant::from(body));
            }
            authorize()?;
            empty(
                bus::call(
                    &self.conn,
                    self.epoch.owner(),
                    DESKTOP,
                    IFACE,
                    "AddNotification",
                    &(id, fields),
                )
                .await?,
            )?;
            self.epoch.current(&self.conn).await
        })
        .await
        .map_err(|_| "notification dispatch not confirmed")?
    }

    // Reduction only: no discovery, activation, re-registration, fallback,
    // or switching to a replacement portal even if the grant is now revoked.
    pub(super) async fn remove(&self, id: &str) -> Result<()> {
        if !valid_key(id) {
            return Err("invalid host notification key".into());
        }
        tokio::time::timeout(TIME, async {
            self.epoch.current(&self.conn).await?;
            empty(
                bus::call(
                    &self.conn,
                    self.epoch.owner(),
                    DESKTOP,
                    IFACE,
                    "RemoveNotification",
                    &id,
                )
                .await?,
            )?;
            self.epoch.current(&self.conn).await
        })
        .await
        .map_err(|_| "notification removal not confirmed")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_identity_is_inert_and_no_user_id_reaches_registry() {
        assert_eq!(ENTRY.to_str().unwrap(), format!("{ID}.desktop"));
        assert_eq!(
            std::str::from_utf8(TEMPLATE)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            [
                "[Desktop Entry]",
                "Type=Application",
                "Name=Bundle Notifications",
                "NoDisplay=true",
                "Terminal=false",
                "DBusActivatable=false",
                "Exec=/usr/bin/false"
            ]
        );
        assert_eq!(local_precedes_system(None), Some(true));
        for dirs in ["/usr/share", "/usr/share:/var/lib/flatpak/exports/share"] {
            assert_eq!(local_precedes_system(Some(OsStr::new(dirs))), Some(false));
        }
        assert_eq!(
            local_precedes_system(Some(OsStr::new("/usr/local/share:/usr/share:/extra"))),
            Some(true)
        );
        for dirs in [
            "/tmp:/usr/share",
            "/usr/local/share:/extra:/usr/share",
            "/usr/share:relative",
        ] {
            assert_eq!(local_precedes_system(Some(OsStr::new(dirs))), None);
        }
    }
    #[test]
    fn only_empty_success_bodies_are_accepted() {
        let msg = |value: Option<u32>| {
            let b = Message::method_call(DESKTOP, "Test");
            match value {
                Some(v) => b.build(&v).unwrap(),
                None => b.build(&()).unwrap(),
            }
        };
        empty(msg(None)).unwrap();
        assert!(empty(msg(Some(0))).is_err());
    }
    #[test]
    fn legacy_or_unleased_context_is_refused_before_identity_lookup() {
        for ctx in [Context::host(), Context::profile_v2_host()] {
            assert!(
                identity(ctx)
                    .unwrap_err()
                    .to_string()
                    .contains("managed launch")
            );
        }
    }
    #[test]
    fn host_keys_not_caller_paths() {
        assert!(valid_key(&"af01".repeat(8)));
        for key in ["", "update", "../foo", &"A".repeat(32), &"f".repeat(33)] {
            assert!(!valid_key(key));
        }
    }
}

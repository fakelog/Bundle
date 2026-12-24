//! Copy-only source and chooser. Reuse the narrowly reviewed exact-file
//! source pinning/lease exclusions, but never the writable portal export,
//! recipient, SaveFile, Documents activation or stale-rights flow.
use super::{
    CHANGED, INVALID, WriteSource, fd_access, filesystem, fs_kind, hex32,
    owner_uid, runtime_lease_preflight, safe_basename, selected_uri, validate_path,
};
use crate::{
    documents::{
        DESKTOP, DESKTOP_PATH, REQUEST, activate, bus, bus_id, needs_version, read,
    },
    session_bus::SessionBusProof,
    system_profile::{FileStamp, User, reopen_regular},
};
use bundle_core::Result;
use futures_util::StreamExt;
use std::{
    collections::HashMap,
    ffi::CString,
    fs::{File, Permissions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::{FileExt, MetadataExt, PermissionsExt}},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use zbus::{Connection, MessageStream, OwnedObjectPath, Variant};

const MAX_BYTES: u64 = 64 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
const SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const UNSUPPORTED: &str = "copy selection requires an ordinary local account file (at most 64 MiB)";
const DEADLINE: &str = "file copy deadline exceeded";

type Inode = (u64, u64);

// Linux uapi/linux/magic.h. Opt in only to these local filesystem families on
// the actual held HOME mount. Distinct nested mounts, FUSE, overlay, network
// and other filesystems are not content sources in this capability.
const EXT: libc::c_long = 0x0000_ef53_u32 as libc::c_long;
const BTRFS: libc::c_long = 0x9123_683e_u32 as libc::c_long;
const XFS: libc::c_long = 0x5846_5342_u32 as libc::c_long;
const F2FS: libc::c_long = 0xf2f5_2010_u32 as libc::c_long;
const TMPFS: libc::c_long = 0x0102_1994_u32 as libc::c_long;

fn allowed_fs(file: &File) -> Result<libc::c_long> {
    let kind = fs_kind(file)?;
    if !matches!(kind, EXT | BTRFS | XFS | F2FS | TMPFS) {
        return Err(UNSUPPORTED.into());
    }
    Ok(kind)
}

// Keep exactly one host Desktop file chooser epoch. The Documents Portal is
// deliberately not started, queried or used to export the selected source.
struct DesktopEpoch {
    proof: Arc<SessionBusProof>,
    desktop: String,
    bus_id: String,
    server_guid: String,
    uid: u32,
    profile: Inode,
}
impl DesktopEpoch {
    async fn check(&self, conn: &Connection) -> Result<()> {
        self.proof.check_local()?;
        let (uid, profile) = (self.uid, self.profile);
        // The existing canonical bus helpers may reopen runtime ancestors.
        // Preflight the held digest's mount-independent identity first.
        filesystem(move || runtime_lease_preflight(uid, profile)).await?;
        bus::recheck_pinned(&self.proof).await?;
        if self.proof.uid() != self.uid || conn.server_guid().as_str() != self.server_guid
            || bus_id(conn).await? != self.bus_id
            || bus::owner(conn, DESKTOP).await? != self.desktop
        {
            return Err(CHANGED.into());
        }
        owner_uid(conn, &self.desktop, self.uid).await?;
        if bus::owner(conn, DESKTOP).await? != self.desktop {
            return Err(CHANGED.into());
        }
        self.proof.check_local()?;
        Ok(())
    }
}

fn unique_owner(name: &str) -> bool {
    let Some(tail) = name.strip_prefix(':') else { return false; };
    name.len() <= 255 && tail.contains('.') && tail.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

pub(crate) async fn pick_once(label: &str, profile: Inode) -> Result<(PathBuf, User)> {
    pick(label, profile, None, None).await
}

async fn pick(
    label: &str, profile: Inode, hint: Option<&Path>, expected_user: Option<User>,
) -> Result<(PathBuf, User)> {
    let user = User::read()?;
    if expected_user.is_some_and(|expected| expected != user) {
        return Err(CHANGED.into());
    }
    let uid = user.uid;
    filesystem(move || runtime_lease_preflight(uid, profile)).await?;
    let proof = bus::session_proof().await?;
    if proof.uid() != uid {
        return Err(CHANGED.into());
    }
    filesystem(move || runtime_lease_preflight(uid, profile)).await?;
    let conn = bus::connect_pinned(&proof).await?;
    let desktop = activate(&conn, DESKTOP).await?;
    if !unique_owner(&desktop) || User::read()? != user {
        return Err(CHANGED.into());
    }
    owner_uid(&conn, &desktop, uid).await?;
    let bus_id = bus_id(&conn).await?;
    let server_guid = conn.server_guid().as_str().to_owned();
    if !hex32(&bus_id) || !hex32(&server_guid) {
        return Err(CHANGED.into());
    }
    let epoch = DesktopEpoch { proof, desktop, bus_id, server_guid, uid, profile };
    epoch.check(&conn).await?;
    needs_version(&conn, &epoch.desktop, DESKTOP_PATH, "org.freedesktop.portal.FileChooser", 3).await?;
    epoch.check(&conn).await?;

    let token = format!("bundle_{}", bus::token()?);
    let caller = conn.unique_name().ok_or(INVALID)?;
    let sender = caller.as_str().trim_start_matches(':').replace('.', "_");
    let request = format!("{DESKTOP_PATH}/request/{sender}/{token}");
    let mut messages = MessageStream::from(&conn);
    bus::subscribe(&conn, &format!(
        "type='signal',sender='{}',interface='{REQUEST}',member='Response',path='{request}'",
        epoch.desktop,
    )).await?;
    epoch.check(&conn).await?;

    // Explicit warning: no continuing host right or live file reference,
    // but the recipient is allowed to retain this particular copy.
    let title = if hint.is_some() {
        format!(
            "Bundle: подтвердите именно ранее указанный файл; другой выбор отменит передачу. Приложение сможет сохранить одну копию до 64 МиБ ({label})"
        )
    } else {
        format!(
            "Bundle: передать одну копию файла до 64 МиБ. Приложение сможет сохранить эту копию ({label})"
        )
    };
    let mut options = HashMap::from([
        ("handle_token", Variant::from(token.as_str())),
        ("accept_label", Variant::from("Передать копию один раз")),
        ("multiple", Variant::from(false)),
        ("directory", Variant::from(false)),
    ]);
    if let Some(parent) = hint {
        // Only a raw, NUL-terminated parent directory hint. Never send a
        // current_file/current_name, auto-select a basename or use SaveFile.
        // The host chooser remains the sole source of explicit acceptance.
        let mut bytes = parent.as_os_str().as_bytes().to_vec();
        if !parent.is_absolute() || bytes.is_empty() || bytes.contains(&0) || bytes.len() > 4096 {
            return Err(INVALID.into());
        }
        bytes.push(0);
        options.insert("current_folder", Variant::from(bytes));
    }
    let reply = bus::call(
        &conn, &epoch.desktop, DESKTOP_PATH, "org.freedesktop.portal.FileChooser", "OpenFile",
        &("", title, options),
    ).await?;
    let body = reply.body();
    if body.len() > 64 * 1024 {
        return Err(INVALID.into());
    }
    body.validate()?;
    if body.deserialize::<OwnedObjectPath>()?.as_str() != request {
        return Err(CHANGED.into());
    }
    epoch.check(&conn).await?;

    while let Some(message) = messages.next().await {
        let message = message?;
        // Shared strict single URI parser: exact authenticated signal,
        // bounded body, unique dictionary keys, local URI <= 16 KiB.
        if let Some(uri) = selected_uri(&message, &epoch.desktop, &request)? {
            let path = read::local_uri(&uri)?;
            validate_path(&path)?;
            epoch.check(&conn).await?;
            if User::read()? != user {
                return Err(CHANGED.into());
            }
            return Ok((path, user));
        }
    }
    Err("copy file chooser disconnected".into())
}

/// Prepared source owns only O_PATH source/ancestor metadata pins. No data
/// descriptor exists until the caller's *next* authority check permits seal.
pub(crate) struct CopySource {
    source: WriteSource,
    stamp: FileStamp,
    length: u64,
    fs: libc::c_long,
    basename: String,
}
impl CopySource {
    pub(crate) fn prepare(
        path: PathBuf, state_root: PathBuf, profile: Inode, chosen_user: User,
    ) -> Result<Self> {
        if User::read()? != chosen_user {
            return Err(CHANGED.into());
        }
        let source = WriteSource::open_checked(path, state_root, profile, |home| {
            allowed_fs(home).map(|_| ())
        })?;
        if source.user != chosen_user {
            return Err(CHANGED.into());
        }
        let fs = allowed_fs(&source.home.end().0)?;
        let stamp = FileStamp::read(&source.export)?;
        let length = source.export.metadata()?.len();
        if length > MAX_BYTES || FileStamp::read(&source.export)? != stamp {
            return Err(UNSUPPORTED.into());
        }
        let basename = safe_basename(&source.path)?.to_owned();
        let prepared = Self { source, stamp, length, fs, basename };
        prepared.check()?;
        Ok(prepared)
    }

    /// Confirm this same held source using a fresh host OpenFile chooser.
    /// The response path is only lexically decoded, never opened. Compare its
    /// exact raw bytes and current User before any source observation.
    pub(crate) async fn confirm(self, label: &str) -> Result<Self> {
        let parent = self.source.path.parent().ok_or(INVALID)?;
        let (path, user) = pick(
            label, self.source.profile, Some(parent), Some(self.source.user),
        ).await?;
        if path.as_os_str().as_bytes() != self.source.path.as_os_str().as_bytes()
            || user != self.source.user
        {
            return Err(CHANGED.into());
        }
        Ok(self)
    }

    /// Revalidate only the original complete source proof after exact
    /// confirmation. This does not create a new source observation or read
    /// data: all original inode/stamp/ancestor/exclusion pins must still agree.
    pub(crate) fn recheck_proposed(self) -> Result<Self> {
        self.check()?;
        Ok(self)
    }

    fn check(&self) -> Result<()> {
        // This is the original lease-safe metadata proof, not its writable
        // faccessat2 branch. We have no write consent and require none.
        self.source.check(false)?;
        let home = &self.source.home.end().0;
        if allowed_fs(home)? != self.fs || allowed_fs(&self.source.export)? != self.fs
            || self.source.parents.iter().any(|(_, p)| allowed_fs(p).ok() != Some(self.fs))
        {
            return Err(CHANGED.into());
        }
        let parent = self.source.parents.last().map(|(_, p)| p).unwrap_or(home);
        let leaf = CString::new(self.source.leaf.as_os_str().as_bytes())?;
        if FileStamp::read(&self.source.export)? != self.stamp
            || FileStamp::at(parent, &leaf)? != Some(self.stamp)
            || self.source.export.metadata()?.len() != self.length
            || FileStamp::read(&self.source.export)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    pub(crate) fn seal(self, deadline: Instant) -> Result<CopySnapshot> {
        self.check()?;
        within(deadline)?;
        fd_access(&self.source.export, libc::R_OK)?;
        within(deadline)?;
        // Authenticate the genuine numeric procfd link, follow only the
        // existing classified regular inode, and verify the full stamp
        // before/after opening O_RDONLY|O_NONBLOCK|O_CLOEXEC.
        let input = reopen_regular(&self.source.export, self.stamp, libc::O_RDONLY)?;
        self.check()?;
        self.check_input(&input)?;
        within(deadline)?;
        let memfd = anonymous()?;

        // Read exactly the initially classified logical length, in bounded
        // chunks. Never probe another byte beyond that bound. A short read,
        // source stamp drift, I/O error or overdue operation refuses launch.
        // A kernel-blocked pread itself cannot be forcibly interrupted by
        // the worker's cooperative deadline.
        let mut buffer = vec![0u8; CHUNK];
        let mut offset = 0u64;
        while offset < self.length {
            within(deadline)?;
            let wanted = (self.length - offset).min(CHUNK as u64) as usize;
            let got = input.read_at(&mut buffer[..wanted], offset)?;
            within(deadline)?;
            if got != wanted {
                return Err(CHANGED.into());
            }
            // Offset-based writes leave the snapshot's shared OFD position
            // at zero. No seek/reset or data path is given to the app.
            memfd.write_all_at(&buffer[..wanted], offset)?;
            offset += wanted as u64;
        }

        self.check_input(&input)?;
        self.check()?;
        self.check_input(&input)?;
        within(deadline)?;
        memfd.set_permissions(Permissions::from_mode(0o400))?;
        // SAFETY: fresh anonymous writable memfd; fixed seal mask; no mappings.
        if unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let seal_mask = observed_seals(&memfd)?;
        let stamp = FileStamp::read(&memfd)?;

        // A returned receipt is entirely independent of the source/portal:
        // close both the content FD and all original path/ancestor pins.
        let user = self.source.user;
        let length = self.length;
        let basename = self.basename;
        drop(input);
        drop(self.source);
        let snapshot = CopySnapshot { file: memfd, basename, stamp, seal_mask, user, length };
        within(deadline)?;
        snapshot.revalidate()?;
        Ok(snapshot)
    }

    fn check_input(&self, input: &File) -> Result<()> {
        // SAFETY: read-only descriptor status queries.
        let flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & libc::O_NONBLOCK == 0 || flags & libc::O_PATH != 0
            || fd_flags < 0 || fd_flags & libc::FD_CLOEXEC == 0
            || FileStamp::read(input)? != self.stamp || allowed_fs(input)? != self.fs
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn within(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(DEADLINE.into());
    }
    Ok(())
}

fn anonymous() -> Result<File> {
    // SAFETY: constant, nonsensitive name, supported flags, no disk fallback.
    let fd = unsafe {
        libc::memfd_create(c"bundle-document-copy".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    // Avoid colliding with closed inherited standard descriptors.
    let file = if fd < 3 {
        let dup = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err(io::Error::last_os_error().into());
        }
        unsafe { File::from_raw_fd(dup) }
    } else {
        file
    };
    // Only this unnamed inode is modified. No host file permissions or
    // content are changed. Remove execute bits before writing the copy.
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
}

fn observed_seals(file: &File) -> Result<libc::c_int> {
    // SAFETY: read-only query on the live memfd.
    let mask = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if mask < 0 || mask & SEALS != SEALS {
        return Err(CHANGED.into());
    }
    Ok(mask)
}

/// Sole exported authority: one immutable anonymous copy plus its visible
/// safe basename. No source FD, host pathname, portal identity or permission
/// marker survives in this receipt.
pub(crate) struct CopySnapshot {
    file: File,
    basename: String,
    stamp: FileStamp,
    seal_mask: libc::c_int,
    user: User,
    length: u64,
}
impl CopySnapshot {
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    pub(crate) fn basename(&self) -> &str {
        &self.basename
    }

    /// Short metadata-only recheck of this exact sealed copy. In particular
    /// do not reset the OFD position (a clone may share it), read file bytes,
    /// or consult the original source, account name service, or portal.
    pub(crate) fn revalidate(&self) -> Result<()> {
        let m = self.file.metadata()?;
        if User::read()? != self.user || !m.is_file() || m.uid() != self.user.uid
            || m.gid() != self.user.gid || m.nlink() != 0 || m.mode() & 0o7777 != 0o400
            || m.len() != self.length || self.length > MAX_BYTES
            || fs_kind(&self.file)? != TMPFS || FileStamp::read(&self.file)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        let fd = self.file.as_raw_fd();
        // SAFETY: read-only flags/seals/position on the exact classified
        // anonymous regular inode, never a replacement or source name.
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let offset = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
        if observed_seals(&self.file)? != self.seal_mask
            || fd_flags < 0 || fd_flags & libc::FD_CLOEXEC == 0
            || flags < 0 || flags & libc::O_ACCMODE != libc::O_RDWR
            || flags & libc::O_PATH != 0 || offset != 0
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

//! Direct editing of exactly one existing user-approved document. This is
//! neither Save As nor the old whole writable-recipient view. The source FD
//! and host path never escape this module; only a selected portal ID directory
//! and its exact virtual file may be staged by the sandbox.
pub(crate) mod copy_source;
use super::safe_basename;
use crate::{
    account_home_path,
    documents::{
        self as portal, DESKTOP, DESKTOP_PATH, DOC_PATH, DOCUMENTS, REQUEST, Results, Selection,
        activate, bus, bus_id, filesystem, needs_version, printable_id,
    },
    managed_data_home,
    protected_paths::{components, pin_child},
    session_bus::SessionBusProof,
    system_profile::{DirStamp, Identity, Proc, User, directory, open_at, read_link, require_proc},
};
use bundle_core::Result;
use futures_util::StreamExt;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::{CStr, CString, OsString},
    fmt,
    fs::{self, File},
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zbus::{
    Connection, Fd, Message, MessageStream, OwnedObjectPath, OwnedVariant, Signature, Type,
    Variant, message::Type as MessageType,
};

const SHORT: Duration = Duration::from_secs(12);
const PROBE: Duration = Duration::from_secs(60);
const MAX_PATH: usize = 4096;
const MAX_IDS: usize = 256;
const MAX_LIST: usize = 2 * 1024 * 1024;
const MAX_INFO: usize = 1024 * 1024;
const MAX_URI: usize = 16 * 1024;
const MAX_MOUNTINFO: u64 = 8 * 1024 * 1024;
const FUSE_MAGIC: libc::c_long = 0x65735546;
const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const SAFE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
const FAILED: &str = "selected writable document not confirmed; inspect or revoke this build's documents before retrying";
const CHANGED: &str = "selected file or portal session changed";
const INVALID: &str = "unsafe existing writable file selection";

fn invalid() -> io::Error {
    io::Error::other(INVALID)
}

/// Lexical validation only; nothing is opened, resolved or read.
pub fn validate_path(path: &Path) -> Result<()> {
    let raw = path.as_os_str().as_bytes();
    if raw.len() > MAX_PATH {
        return Err(INVALID.into());
    }
    let parts = components(raw.strip_prefix(b"/").ok_or(INVALID)?, true)?;
    for part in parts {
        safe_basename(Path::new(&part))?;
    }
    Ok(())
}
fn down(parent: &File, name: &CStr, flags: i32, cross: bool) -> Result<File> {
    // SAFETY: zeroed unused Linux open_how fields, live descriptor/string.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = SAFE | if cross { 0 } else { libc::RESOLVE_NO_XDEV };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful openat2 returns a fresh owned FD.
    Ok(unsafe { File::from_raw_fd(fd as _) })
}
fn fd_access(file: &File, mode: i32) -> Result<()> {
    // SAFETY: AT_EMPTY_PATH selects the held exact inode. No data open,
    // content read/write, creation, truncation or metadata mutation.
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
        return Err(INVALID.into());
    }
    Ok(())
}
fn fs_kind(file: &File) -> Result<libc::c_long> {
    let mut s = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: successful fstatfs fills the record for this live FD.
    if unsafe { libc::fstatfs(file.as_raw_fd(), s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { s.assume_init() }.f_type as libc::c_long)
}
fn native(file: &File) -> Result<()> {
    if fs_kind(file)? == FUSE_MAGIC {
        return Err(INVALID.into());
    }
    Ok(())
}

type Inode = (u64, u64);

// Metadata-only exclusion for this lane. Generic Protection's directory
// anchor opens/close are unsuitable while this process holds a POSIX digest
// lease: even a harmless O_PATH close on that inode would drop the lease.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Location {
    inode: Inode,
    mount: u64,
    kind: u32,
}
impl Location {
    fn at(parent: libc::c_int, name: &CStr, flags: i32) -> Result<Self> {
        let mut s = MaybeUninit::<libc::statx>::zeroed();
        let mask = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_TYPE;
        // SAFETY: statx observes only name/descriptor metadata (no open).
        if unsafe {
            libc::statx(
                parent,
                name.as_ptr(),
                flags | libc::AT_NO_AUTOMOUNT | libc::AT_SYMLINK_NOFOLLOW,
                mask,
                s.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let s = unsafe { s.assume_init() };
        if s.stx_mask & mask != mask {
            return Err(INVALID.into());
        }
        Ok(Self {
            inode: (libc::makedev(s.stx_dev_major, s.stx_dev_minor), s.stx_ino),
            mount: s.stx_mnt_id,
            kind: u32::from(s.stx_mode) & libc::S_IFMT,
        })
    }
    fn path(path: &Path) -> Result<Self> {
        Self::at(
            libc::AT_FDCWD,
            &CString::new(path.as_os_str().as_bytes())?,
            0,
        )
    }
    fn fd(file: &File) -> Result<Self> {
        Self::at(file.as_raw_fd(), c"", libc::AT_EMPTY_PATH)
    }
}

#[derive(Eq, PartialEq)]
struct Exclusion {
    configured: PathBuf,
    prefix: PathBuf,
    real: PathBuf,
    stamp: Location,
    missing: Vec<OsString>,
}
impl Exclusion {
    // Like the general protected-path helper, peel only actual ENOENT, not
    // dangling symlinks, permission failures or ambiguous path components.
    // Unlike that helper, do not open the canonical nearest existing anchor.
    fn read(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path.as_os_str().as_bytes().len() > MAX_PATH
            || path.components().count() > 128
        {
            return Err(INVALID.into());
        }
        let mut prefix = path;
        let mut missing = Vec::new();
        loop {
            match fs::canonicalize(prefix) {
                Ok(real) => {
                    if real.components().count() + missing.len() > 128 {
                        return Err(INVALID.into());
                    }
                    let stamp = Location::path(&real)?;
                    if stamp.kind != libc::S_IFDIR
                        || fs::canonicalize(prefix)? != real
                        || Location::path(&real)? != stamp
                    {
                        return Err(CHANGED.into());
                    }
                    missing.reverse();
                    return Ok(Self {
                        configured: path.to_owned(),
                        prefix: prefix.to_owned(),
                        real,
                        stamp,
                        missing,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    match fs::symlink_metadata(prefix) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        _ => return Err(INVALID.into()),
                    }
                    if missing.len() >= 128 {
                        return Err(INVALID.into());
                    }
                    missing.push(prefix.file_name().ok_or(INVALID)?.to_owned());
                    prefix = prefix.parent().ok_or(INVALID)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn check_current(&self) -> Result<()> {
        if Self::read(&self.configured)? != *self {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn check_path(&self, selected: &Path) -> Result<()> {
        let target = self
            .missing
            .iter()
            .fold(self.real.clone(), |p, n| p.join(n));
        let overlaps = |other: &Path| selected.starts_with(other) || other.starts_with(selected);
        if overlaps(&self.configured) || overlaps(&target) {
            return Err(INVALID.into());
        }
        Ok(())
    }
    fn deny_entry(&self, candidate: Location) -> Result<()> {
        // An existing protected tree must never be entered, even through
        // alternate case or a bind alias of its root inode.
        if self.missing.is_empty() && self.stamp.inode == candidate.inode {
            return Err(INVALID.into());
        }
        Ok(())
    }
    fn excludes(
        &self,
        home: &File,
        parents: &[(OsString, File)],
        leaf: &OsString,
        selected: &Path,
    ) -> Result<()> {
        self.check_current()?;
        self.check_path(selected)?;
        let root = Location::fd(home)?;
        if root.inode.0 == self.stamp.inode.0 && root.mount != self.stamp.mount {
            return Err(INVALID.into());
        }
        let names: Vec<_> = parents
            .iter()
            .map(|(s, _)| s.as_os_str())
            .chain(std::iter::once(leaf.as_os_str()))
            .collect();
        for (i, file) in std::iter::once(home)
            .chain(parents.iter().map(|(_, f)| f))
            .enumerate()
        {
            if Location::fd(file)?.inode == self.stamp.inode {
                // Missing routes may be casefolded or Unicode-normalized.
                // Do not claim safe separation for ambiguous sibling names.
                let possible_equal = |a: &std::ffi::OsStr, b: &std::ffi::OsStr| {
                    let (a, b) = (a.as_bytes(), b.as_bytes());
                    a.eq_ignore_ascii_case(b) || !a.is_ascii() || !b.is_ascii()
                };
                if names[i..]
                    .iter()
                    .zip(&self.missing)
                    .all(|(a, b)| possible_equal(a, b))
                {
                    return Err(INVALID.into());
                }
            }
        }
        self.check_current()
    }
}

// One stable pre/post-check for every source/account-home directory open.
// Under the trusted-same-UID/admin model, a raced exact lease inode is still
// not closed by this process: abort and preserve only that descriptor until
// exit, rather than silently surrendering the caller's existing POSIX lease.
fn guarded_dir(
    parent: &File,
    name: &CStr,
    cross: bool,
    profile: Inode,
    excluded: &[Exclusion],
) -> Result<File> {
    let before = Location::at(parent.as_raw_fd(), name, 0)?;
    if before.kind != libc::S_IFDIR || before.inode == profile {
        return Err(INVALID.into());
    }
    for e in excluded {
        e.check_current()?;
        e.deny_entry(before)?;
    }
    let file = down(parent, name, PIN | libc::O_DIRECTORY, cross)?;
    let after = match Location::fd(&file) {
        Ok(mark) if mark.inode != profile => mark,
        _ => {
            // This one FD could name the leased inode. Never close it here.
            std::mem::forget(file);
            return Err(CHANGED.into());
        }
    };
    if before != after {
        return Err(CHANGED.into());
    }
    for e in excluded {
        e.deny_entry(after)?;
        e.check_current()?;
    }
    Ok(file)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct SourceMark {
    identity: Identity,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
}
impl SourceMark {
    fn read(file: &File, user: User) -> Result<Self> {
        native(file)?;
        let identity = Identity::read(file)?;
        let p = file.metadata()?;
        if !p.is_file()
            || p.uid() != user.uid
            || p.nlink() != 1
            || p.mode() & 0o6111 != 0
            || identity.kind != libc::S_IFREG
        {
            return Err(INVALID.into());
        }
        Ok(Self {
            identity,
            uid: p.uid(),
            gid: p.gid(),
            mode: p.mode(),
            links: p.nlink(),
        })
    }
}
struct HomePins {
    home: PathBuf,
    names: Vec<CString>,
    dirs: Vec<(File, DirStamp)>,
}
impl HomePins {
    fn open(user: User, profile: Inode, excluded: &[Exclusion]) -> Result<Self> {
        let home = account_home_path(user.uid)?;
        validate_path(&home)?;
        let raw = home
            .as_os_str()
            .as_bytes()
            .strip_prefix(b"/")
            .ok_or(INVALID)?;
        let names: Vec<CString> = components(raw, true)?
            .iter()
            .map(|n| CString::new(n.as_os_str().as_bytes()))
            .collect::<std::result::Result<_, _>>()?;
        // Root cannot be this non-root private digest inode, but check
        // anyway before holding another source FD.
        if Location::path(Path::new("/"))?.inode == profile {
            return Err(INVALID.into());
        }
        let root = directory(libc::AT_FDCWD, c"/")?;
        let stamp = DirStamp::read(&root)?.require(0, false, None)?;
        let mut dirs = vec![(root, stamp)];
        let mut reached_user = false;
        for (i, n) in names.iter().enumerate() {
            let f = guarded_dir(
                &dirs.last().ok_or(INVALID)?.0,
                n,
                !reached_user,
                profile,
                excluded,
            )?;
            let uid = f.metadata()?.uid();
            if (i + 1 == names.len() && uid != user.uid)
                || (uid != 0 && uid != user.uid)
                || (reached_user && uid != user.uid)
            {
                return Err(INVALID.into());
            }
            reached_user |= uid == user.uid;
            let stamp = DirStamp::read(&f)?.require(uid, false, None)?;
            dirs.push((f, stamp));
        }
        Ok(Self { home, names, dirs })
    }
    fn end(&self) -> &(File, DirStamp) {
        self.dirs.last().expect("account home pinned")
    }
    fn check(&self, user: User, profile: Inode, excluded: &[Exclusion]) -> Result<()> {
        let fresh = Self::open(user, profile, excluded)?;
        if fresh.home.as_os_str() != self.home.as_os_str()
            || fresh.names != self.names
            || fresh.dirs.len() != self.dirs.len()
        {
            return Err(CHANGED.into());
        }
        for ((file, mark), (other, now)) in self.dirs.iter().zip(&fresh.dirs) {
            if mark != now || DirStamp::read(file)? != *mark || DirStamp::read(other)? != *mark {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
}

/// Verified source and all ancestor pins. None of these are a grant. The
/// original O_PATH source remains held through the actual host chooser.
struct WriteSource {
    user: User,
    proc: Proc,
    home: HomePins,
    parents: Vec<(OsString, File)>,
    parent_stamps: Vec<DirStamp>,
    leaf: OsString,
    path: PathBuf,
    export: File,
    mark: SourceMark,
    excluded: [Exclusion; 2],
    store_path: PathBuf,
    profile: Inode,
}
fn source_link(
    proc: &Proc,
    file: &File,
    path: &Path,
    mark: SourceMark,
    user: User,
) -> Result<File> {
    proc.revalidate_proc()?;
    let mount = Some(proc.mount_id());
    let dir = proc.fd_dir()?;
    let dir_id = require_proc(&dir, mount, libc::S_IFDIR)?;
    let name = CString::new(file.as_raw_fd().to_string())?;
    let link = proc.link(&dir, &name)?;
    let id = require_proc(&link, mount, libc::S_IFLNK)?;
    if read_link(&link)? != path.as_os_str().as_bytes() {
        return Err(CHANGED.into());
    }
    // Portal rejects O_NOFOLLOW on the sent descriptor. Follow only the
    // authenticated numeric kernel FD link, and only with O_PATH.
    let actual = open_at(dir.as_raw_fd(), &name, libc::O_PATH)?;
    let again = proc.link(&dir, &name)?;
    if SourceMark::read(file, user)? != mark
        || SourceMark::read(&actual, user)? != mark
        || require_proc(&again, mount, libc::S_IFLNK)? != id
        || read_link(&again)? != path.as_os_str().as_bytes()
        || read_link(&link)? != path.as_os_str().as_bytes()
        || require_proc(&proc.fd_dir()?, mount, libc::S_IFDIR)? != dir_id
    {
        return Err(CHANGED.into());
    }
    proc.revalidate_proc()?;
    Ok(actual)
}
impl WriteSource {
    fn open(path: PathBuf, state_root: PathBuf, profile: Inode) -> Result<Self> {
        Self::open_checked(path, state_root, profile, |_| Ok(()))
    }
    // Copy-only callers may refuse the actual HOME mount before descending
    // below it. The existing writer uses the original no-op check.
    fn open_checked(
        path: PathBuf,
        state_root: PathBuf,
        profile: Inode,
        home_check: impl FnOnce(&File) -> Result<()>,
    ) -> Result<Self> {
        validate_path(&path)?;
        let user = User::read()?;
        let proc = Proc::open()?;
        proc.full_maps()?;
        let store_path = managed_data_home()?.join("bundle-store");
        let excluded = [Exclusion::read(&state_root)?, Exclusion::read(&store_path)?];
        for e in &excluded {
            e.check_path(&path)?;
        }
        let home = HomePins::open(user, profile, &excluded)?;
        let relative = path
            .as_os_str()
            .as_bytes()
            .strip_prefix(home.home.as_os_str().as_bytes())
            .and_then(|p| p.strip_prefix(b"/"))
            .ok_or(INVALID)?;
        let mut parts = components(relative, true)?;
        let leaf = parts.pop().ok_or(INVALID)?;
        let (home_dir, home_stamp) = home.end();
        home_check(home_dir)?;
        let mut parents: Vec<(OsString, File)> = Vec::new();
        let mut parent_stamps = Vec::new();
        for name in parts {
            let parent = parents.last().map(|p| &p.1).unwrap_or(home_dir);
            let pin = guarded_dir(
                parent,
                &CString::new(name.as_os_str().as_bytes())?,
                false,
                profile,
                &excluded,
            )?;
            let stamp =
                DirStamp::read(&pin)?.require(user.uid, false, Some(home_stamp.id.mount))?;
            parents.push((name, pin));
            parent_stamps.push(stamp);
        }
        let parent = parents.last().map(|p| &p.1).unwrap_or(home_dir);
        for e in &excluded {
            e.excludes(home_dir, &parents, &leaf, &path)?;
        }
        let pin = open_leaf(parent, &leaf, profile)?;
        let mark = SourceMark::read(&pin, user)?;
        if mark.identity.mount != home_stamp.id.mount {
            return Err(INVALID.into());
        }
        let export = source_link(&proc, &pin, &path, mark, user)?;
        let source = Self {
            user,
            proc,
            home,
            parents,
            parent_stamps,
            leaf,
            path,
            export,
            mark,
            excluded,
            store_path,
            profile,
        };
        source.check(false)?;
        Ok(source)
    }
    fn check(&self, consented: bool) -> Result<()> {
        if User::read()? != self.user
            || managed_data_home()?.join("bundle-store").as_os_str() != self.store_path.as_os_str()
        {
            return Err(CHANGED.into());
        }
        self.proc.revalidate_proc()?;
        self.proc.full_maps()?;
        self.home.check(self.user, self.profile, &self.excluded)?;
        let (home, root_stamp) = self.home.end();
        let mut parent = home;
        for ((name, pin), stamp) in self.parents.iter().zip(&self.parent_stamps) {
            let fresh = guarded_dir(
                parent,
                &CString::new(name.as_os_str().as_bytes())?,
                false,
                self.profile,
                &self.excluded,
            )?;
            if DirStamp::read(&fresh)?.require(self.user.uid, false, Some(root_stamp.id.mount))?
                != *stamp
                || DirStamp::read(pin)? != *stamp
            {
                return Err(CHANGED.into());
            }
            parent = pin;
        }
        for e in &self.excluded {
            e.excludes(home, &self.parents, &self.leaf, &self.path)?;
        }
        let current = open_leaf(parent, &self.leaf, self.profile)?;
        if SourceMark::read(&current, self.user)? != self.mark
            || SourceMark::read(&self.export, self.user)? != self.mark
        {
            return Err(CHANGED.into());
        }
        source_link(&self.proc, &self.export, &self.path, self.mark, self.user)?;
        if consented {
            fd_access(&self.export, libc::R_OK | libc::W_OK)?;
        }
        if SourceMark::read(&self.export, self.user)? != self.mark || User::read()? != self.user {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}
fn open_leaf(parent: &File, name: &OsString, profile: Inode) -> Result<File> {
    let component = CString::new(name.as_os_str().as_bytes())?;
    let before = Location::at(parent.as_raw_fd(), &component, 0)?;
    if before.kind != libc::S_IFREG || before.inode == profile {
        return Err(INVALID.into());
    }
    let file = pin_child(parent, name)?;
    let after = match Location::fd(&file) {
        Ok(mark) if mark.inode != profile => mark,
        _ => {
            // See guarded_dir: do not close a possible leased digest FD.
            std::mem::forget(file);
            return Err(CHANGED.into());
        }
    };
    if before != after {
        return Err(CHANGED.into());
    }
    Ok(file)
}

// One complete authenticated local portal/bus epoch across chooser, commit,
// confirmation and launch. Reconnect only through the original held proof.
struct PickerEpoch {
    proof: Arc<SessionBusProof>,
    bus_id: String,
    server_guid: String,
    documents_owner: String,
    uid: u32,
    profile: Inode,
}
fn hex32(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
// Before calling helpers that acquire the native session-bus directory
// chain, rule out an exact leased profile bind alias without opening it.
fn runtime_lease_preflight(uid: u32, profile: Inode) -> Result<()> {
    if User::read()?.uid != uid {
        return Err(CHANGED.into());
    }
    let runtime = format!("/run/user/{uid}");
    for path in ["/", "/run", "/run/user", runtime.as_str()] {
        let mark = Location::path(Path::new(path))?;
        if mark.kind != libc::S_IFDIR || mark.inode == profile {
            return Err(INVALID.into());
        }
    }
    Ok(())
}
async fn owner_uid(conn: &Connection, owner: &str, uid: u32) -> Result<()> {
    let actual: u32 = bus::call(
        conn,
        bus::DBUS,
        bus::BUS_PATH,
        bus::DBUS,
        "GetConnectionUnixUser",
        &owner,
    )
    .await?
    .body()
    .deserialize()?;
    if actual != uid {
        return Err(CHANGED.into());
    }
    Ok(())
}
impl PickerEpoch {
    async fn transport(&self, conn: &Connection) -> Result<()> {
        self.proof.check_local()?;
        if self.proof.uid() != self.uid
            || conn.server_guid().as_str() != self.server_guid
            || bus_id(conn).await? != self.bus_id
            || bus::owner(conn, DOCUMENTS).await? != self.documents_owner
        {
            return Err(CHANGED.into());
        }
        owner_uid(conn, &self.documents_owner, self.uid).await?;
        self.proof.check_local()?;
        Ok(())
    }
    async fn preflight(&self) -> Result<()> {
        let (uid, profile) = (self.uid, self.profile);
        filesystem(move || runtime_lease_preflight(uid, profile)).await
    }
    async fn current(&self, conn: &Connection) -> Result<()> {
        self.transport(conn).await?;
        self.preflight().await?;
        bus::recheck_pinned(&self.proof).await?;
        self.transport(conn).await
    }
    async fn connection(&self) -> Result<Connection> {
        self.preflight().await?;
        let conn = bus::connect_pinned(&self.proof).await?;
        self.current(&conn).await?;
        Ok(conn)
    }
}
// Unlike the legacy chooser, preserve duplicate-key detection and the
// strict authenticated Response body bound in this exact-file contract.
struct PickerResults(HashMap<String, OwnedVariant>);
impl Type for PickerResults {
    const SIGNATURE: &'static Signature = <Results as Type>::SIGNATURE;
}
impl<'de> Deserialize<'de> for PickerResults {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PickerResults;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded exact file chooser results")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = HashMap::new();
                while let Some(key) = map.next_key::<&str>()? {
                    if key.len() > 255 || values.len() >= 64 || values.contains_key(key) {
                        return Err(A::Error::custom("invalid file chooser results"));
                    }
                    values.insert(key.to_owned(), map.next_value::<OwnedVariant>()?);
                }
                Ok(PickerResults(values))
            }
        }
        de.deserialize_map(V)
    }
}
fn selected_uri(message: &Message, owner: &str, request: &str) -> Result<Option<String>> {
    let header = message.header();
    if !bus::authentic(message, MessageType::Signal, owner)
        || header.path().is_none_or(|p| p.as_str() != request)
        || header.interface().is_none_or(|i| i.as_str() != REQUEST)
        || header.member().is_none_or(|m| m.as_str() != "Response")
    {
        return Ok(None);
    }
    let body = message.body();
    if body.len() > 64 * 1024 {
        return Err(INVALID.into());
    }
    body.validate()?;
    let (code, mut results): (u32, PickerResults) = body.deserialize()?;
    if code != 0 {
        return Err("existing file selection was not approved".into());
    }
    let uris = Vec::<String>::try_from(results.0.remove("uris").ok_or(INVALID)?)?;
    let [uri]: [String; 1] = uris.try_into().map_err(|_| invalid())?;
    if uri.len() > MAX_URI {
        return Err(INVALID.into());
    }
    Ok(Some(uri))
}

async fn picker(
    label: &str,
    hint: Option<&Path>,
    profile: Inode,
) -> Result<(PathBuf, Arc<PickerEpoch>)> {
    let uid = User::read()?.uid;
    filesystem(move || runtime_lease_preflight(uid, profile)).await?;
    let proof = bus::session_proof().await?;
    if proof.uid() != uid {
        return Err(CHANGED.into());
    }
    filesystem(move || runtime_lease_preflight(uid, profile)).await?;
    let conn = bus::connect_pinned(&proof).await?;
    let desktop = activate(&conn, DESKTOP).await?;
    owner_uid(&conn, &desktop, uid).await?;
    needs_version(
        &conn,
        &desktop,
        DESKTOP_PATH,
        "org.freedesktop.portal.FileChooser",
        3,
    )
    .await?;
    let documents = activate(&conn, DOCUMENTS).await?;
    owner_uid(&conn, &documents, uid).await?;
    needs_version(&conn, &documents, DOC_PATH, DOCUMENTS, 2).await?;
    let bus_id = bus_id(&conn).await?;
    let server_guid = conn.server_guid().as_str().to_owned();
    if !hex32(&bus_id) || !hex32(&server_guid) {
        return Err(CHANGED.into());
    }
    let epoch = Arc::new(PickerEpoch {
        proof,
        bus_id,
        server_guid,
        documents_owner: documents,
        uid,
        profile,
    });
    epoch.current(&conn).await?;
    let token = format!("bundle_{}", bus::token()?);
    let caller = conn.unique_name().ok_or(INVALID)?;
    let sender = caller.as_str().trim_start_matches(':').replace('.', "_");
    let request = format!("{DESKTOP_PATH}/request/{sender}/{token}");
    let mut messages = MessageStream::from(&conn);
    bus::subscribe(&conn, &format!(
        "type='signal',sender='{desktop}',interface='{REQUEST}',member='Response',path='{request}'"
    )).await?;
    if bus::owner(&conn, DESKTOP).await? != desktop {
        return Err(CHANGED.into());
    }
    owner_uid(&conn, &desktop, uid).await?;
    epoch.transport(&conn).await?;
    let mut options = HashMap::from([
        ("handle_token", Variant::from(token.as_str())),
        (
            "accept_label",
            Variant::from("Разрешить постоянное изменение файла"),
        ),
    ]);
    if let Some(parent) = hint {
        let mut bytes = parent.as_os_str().as_bytes().to_vec();
        if !parent.is_absolute() || bytes.contains(&0) || bytes.len() > MAX_PATH {
            return Err(INVALID.into());
        }
        bytes.push(0);
        options.insert("current_folder", Variant::from(bytes));
    }
    let title = format!(
        "Bundle: подтвердите существующий файл. Эта сборка сможет постоянно читать, изменять, заменять или удалять именно его ({label})"
    );
    // Host manager, never recipient registration; SaveFile is the edit
    // warning/consent surface only. New names are rejected by source proof.
    let reply = bus::call(
        &conn,
        &desktop,
        DESKTOP_PATH,
        "org.freedesktop.portal.FileChooser",
        "SaveFile",
        &("", title, options),
    )
    .await?;
    if reply.body().deserialize::<OwnedObjectPath>()?.as_str() != request {
        return Err(CHANGED.into());
    }
    while let Some(message) = messages.next().await {
        let message = message?;
        if let Some(uri) = selected_uri(&message, &desktop, &request)? {
            let path = portal::read::local_uri(&uri)?;
            validate_path(&path)?;
            if bus::owner(&conn, DESKTOP).await? != desktop {
                return Err(CHANGED.into());
            }
            owner_uid(&conn, &desktop, uid).await?;
            epoch.current(&conn).await?;
            return Ok((path, epoch));
        }
    }
    Err("file chooser disconnected".into())
}

pub(crate) struct Selected {
    source: Arc<WriteSource>,
    epoch: Arc<PickerEpoch>,
}
pub(crate) fn select(
    label: &str,
    state_root: PathBuf,
    exact: Option<&Path>,
    profile: (u64, u64),
) -> Result<Selected> {
    let chosen = || -> Result<Selected> {
        let original = if let Some(path) = exact {
            validate_path(path)?;
            let path = path.to_owned();
            let state = state_root.clone();
            Some(Arc::new(bus::run(
                PROBE,
                filesystem(move || WriteSource::open(path, state, profile)),
            )?))
        } else {
            None
        };
        let hint = original.as_ref().and_then(|source| source.path.parent());
        let (path, epoch) = bus::run(Duration::from_secs(300), picker(label, hint, profile))?;
        let source = if let Some(original) = original {
            // Exact bytes only; do not even open a substitute picker path.
            if path.as_os_str() != original.path.as_os_str() {
                return Err(CHANGED.into());
            }
            original
        } else {
            Arc::new(bus::run(
                PROBE,
                filesystem(move || WriteSource::open(path, state_root, profile)),
            )?)
        };
        if source.user.uid != epoch.uid {
            return Err(CHANGED.into());
        }
        let check = Arc::clone(&source);
        bus::run(PROBE, filesystem(move || check.check(true)))?;
        Ok(Selected { source, epoch })
    };
    chosen().map_err(|_| "file selection cancelled, unsafe or changed; nothing exported".into())
}

// Strict bussed inventory decoding: no silent duplicate-key collapse.
// Bounds restrict decoding, not the transport's initial wire allocation.
struct Listed(BTreeMap<String, Vec<u8>>);
impl Type for Listed {
    const SIGNATURE: &'static Signature = <HashMap<String, Vec<u8>> as Type>::SIGNATURE;
}
impl<'de> Deserialize<'de> for Listed {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Listed;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded exact document inventory")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Listed, A::Error> {
                let mut values = BTreeMap::new();
                while let Some(id) = map.next_key::<&str>()? {
                    if values.len() == MAX_IDS || !printable_id(id) || values.contains_key(id) {
                        return Err(A::Error::custom("invalid document inventory"));
                    }
                    let raw: &[u8] = map.next_value()?;
                    let bytes = host_bytes(raw)
                        .ok_or_else(|| A::Error::custom("invalid document inventory path"))?;
                    values.insert(id.to_owned(), bytes.to_vec());
                }
                Ok(Listed(values))
            }
        }
        de.deserialize_map(V)
    }
}
struct PermissionsMap(BTreeMap<String, Vec<String>>);
impl Type for PermissionsMap {
    const SIGNATURE: &'static Signature = <HashMap<String, Vec<String>> as Type>::SIGNATURE;
}
impl<'de> Deserialize<'de> for PermissionsMap {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PermissionsMap;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded document permission map")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<PermissionsMap, A::Error> {
                let mut values = BTreeMap::new();
                while let Some(app) = map.next_key::<&str>()? {
                    if values.len() >= 1024 || app.len() > 512 || values.contains_key(app) {
                        return Err(A::Error::custom("invalid recipient map"));
                    }
                    let rights: Vec<String> = map.next_value()?;
                    if rights.len() > 16 || rights.iter().any(|r| r.len() > 64) {
                        return Err(A::Error::custom("oversized recipient rights"));
                    }
                    values.insert(app.to_owned(), rights);
                }
                Ok(PermissionsMap(values))
            }
        }
        de.deserialize_map(V)
    }
}
fn host_bytes(raw: &[u8]) -> Option<&[u8]> {
    let bytes = raw.strip_suffix(&[0])?;
    (bytes.starts_with(b"/") && bytes.len() <= MAX_PATH && !bytes.contains(&0)).then_some(bytes)
}
#[derive(Clone, Eq, PartialEq)]
struct Entry {
    host: Vec<u8>,
    rights: Vec<String>,
}
type Inventory = BTreeMap<String, Entry>;
fn valid_rights(rights: &mut [String]) -> Result<()> {
    if rights.is_empty()
        || rights.iter().any(|r| {
            !matches!(
                r.as_str(),
                "read" | "write" | "grant-permissions" | "delete"
            )
        })
    {
        return Err(INVALID.into());
    }
    rights.sort_unstable();
    if rights.windows(2).any(|w| w[0] == w[1]) {
        return Err(INVALID.into());
    }
    Ok(())
}
fn rw(entry: &Entry) -> bool {
    entry.rights == ["read", "write"]
}
fn check_recipient(app: &str) -> Result<()> {
    if !app
        .strip_prefix("os.medusa.Bundle.w")
        .is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(INVALID.into());
    }
    Ok(())
}
struct Session {
    conn: Connection,
    epoch: Arc<PickerEpoch>,
}
impl Session {
    async fn open(epoch: &Arc<PickerEpoch>) -> Result<Self> {
        let conn = epoch.connection().await?;
        Ok(Self {
            conn,
            epoch: Arc::clone(epoch),
        })
    }
    // Transport-only epoch proof. Inventory, owner/epoch checks and source
    // proofs are outside the publisher guard; only one mutating method call
    // may run under that guard at a time.
    async fn current(&self) -> Result<()> {
        self.epoch.transport(&self.conn).await
    }
    async fn full(&self) -> Result<()> {
        self.epoch.current(&self.conn).await
    }
    async fn list(&self, app: &str) -> Result<BTreeMap<String, Vec<u8>>> {
        let reply = bus::call(
            &self.conn,
            &self.epoch.documents_owner,
            DOC_PATH,
            DOCUMENTS,
            "List",
            &app,
        )
        .await?;
        let body = reply.body();
        if body.len() > MAX_LIST {
            return Err(INVALID.into());
        }
        body.validate()?;
        Ok(body.deserialize::<Listed>()?.0)
    }
    async fn info(&self, app: &str, id: &str, listed: &[u8]) -> Result<Entry> {
        let reply = bus::call(
            &self.conn,
            &self.epoch.documents_owner,
            DOC_PATH,
            DOCUMENTS,
            "Info",
            &id,
        )
        .await?;
        let body = reply.body();
        if body.len() > MAX_INFO {
            return Err(INVALID.into());
        }
        body.validate()?;
        let (host, mut perms): (Vec<u8>, PermissionsMap) = body.deserialize()?;
        if host_bytes(&host) != Some(listed) {
            return Err(CHANGED.into());
        }
        let mut rights = perms.0.remove(app).ok_or(INVALID)?;
        valid_rights(&mut rights)?;
        Ok(Entry {
            host: listed.to_vec(),
            rights,
        })
    }
    async fn inventory(&self, app: &str) -> Result<Inventory> {
        self.current().await?;
        let listed = self.list(app).await?;
        let mut records = BTreeMap::new();
        for (id, host) in &listed {
            records.insert(id.clone(), self.info(app, id, host).await?);
        }
        if self.list(app).await? != listed {
            return Err(CHANGED.into());
        }
        self.current().await?;
        Ok(records)
    }
    // Only the authenticated method and its bounded reply. The caller must
    // establish and recheck the exact epoch/inventory outside the publisher
    // guard. A deadline does not prove that the withdrawal had no effect.
    async fn revoke_call(&self, app: &str, id: &str, rights: &[String]) -> Result<()> {
        let reply = tokio::time::timeout(
            SHORT,
            bus::call(
                &self.conn,
                &self.epoch.documents_owner,
                DOC_PATH,
                DOCUMENTS,
                "RevokePermissions",
                &(id, app, rights),
            ),
        )
        .await??;
        if !reply.body().is_empty() {
            return Err(CHANGED.into());
        }
        reply.body().deserialize::<()>()?;
        Ok(())
    }
    async fn revoke(&self, app: &str, id: &str, rights: &[String]) -> Result<()> {
        self.current().await?;
        self.revoke_call(app, id, rights).await?;
        self.current().await
    }
    async fn mount(&self) -> Result<Vec<u8>> {
        self.current().await?;
        let reply = bus::call(
            &self.conn,
            &self.epoch.documents_owner,
            DOC_PATH,
            DOCUMENTS,
            "GetMountPoint",
            &(),
        )
        .await?;
        if reply.body().len() > 16 * 1024 {
            return Err(INVALID.into());
        }
        let bytes: Vec<u8> = reply.body().deserialize()?;
        self.current().await?;
        Ok(bytes)
    }
}

// Pin only the literal native runtime route and the genuine documents FUSE
// mount at its own mount root. A same-named directory, bind of a subordinate
// directory, alternate mountpoint or another FUSE filesystem is not enough.
struct PortalRoot {
    user: User,
    proc: Proc,
    path: PathBuf,
    profile: Inode,
    native: Vec<(File, DirStamp)>,
    root: File,
    id: Identity,
}
impl PortalRoot {
    fn open(uid: u32, advertised: &[u8], profile: Inode) -> Result<Self> {
        let user = User::read()?;
        if user.uid != uid {
            return Err(CHANGED.into());
        }
        let path = PathBuf::from(format!("/run/user/{uid}/doc"));
        if advertised.strip_suffix(&[0]) != Some(path.as_os_str().as_bytes()) {
            return Err(INVALID.into());
        }
        let proc = Proc::open()?;
        proc.full_maps()?;
        let root = directory(libc::AT_FDCWD, c"/")?;
        let root_stamp = DirStamp::read(&root)?.require(0, false, None)?;
        let run = guarded_dir(&root, c"run", true, profile, &[])?;
        let run_stamp = DirStamp::read(&run)?.require(0, false, None)?;
        let users = guarded_dir(&run, c"user", false, profile, &[])?;
        let users_stamp = DirStamp::read(&users)?.require(0, false, Some(run_stamp.id.mount))?;
        let name = CString::new(uid.to_string())?;
        let runtime = guarded_dir(&users, &name, true, profile, &[])?;
        let runtime_stamp = DirStamp::read(&runtime)?.require(uid, true, None)?;
        let doc = guarded_dir(&runtime, c"doc", true, profile, &[])?;
        let id = Identity::read(&doc)?;
        if fs_kind(&doc)? != FUSE_MAGIC
            || id.kind != libc::S_IFDIR
            || id.mount == runtime_stamp.id.mount
            || doc.metadata()?.uid() != uid
        {
            return Err(INVALID.into());
        }
        let observed = Self {
            user,
            proc,
            path,
            profile,
            native: vec![
                (root, root_stamp),
                (run, run_stamp),
                (users, users_stamp),
                (runtime, runtime_stamp),
            ],
            root: doc,
            id,
        };
        observed.mount_record()?;
        Ok(observed)
    }

    fn mount_record(&self) -> Result<()> {
        self.proc.revalidate_proc()?;
        let mount = Some(self.proc.mount_id());
        let fds = self.proc.fd_dir()?;
        let process = directory(fds.as_raw_fd(), c"..")?;
        require_proc(&process, mount, libc::S_IFDIR)?;
        // The kernel's genuine regular file in the held process directory.
        let file = down(
            &process,
            c"mountinfo",
            libc::O_RDONLY | libc::O_NONBLOCK,
            false,
        )?;
        require_proc(&file, mount, libc::S_IFREG)?;
        let mut bytes = Vec::new();
        file.take(MAX_MOUNTINFO + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MOUNTINFO || !bytes.ends_with(b"\n") {
            return Err(INVALID.into());
        }
        let dev = self.root.metadata()?.dev();
        let tuple = format!("{}:{}", libc::major(dev), libc::minor(dev));
        let mut found = false;
        let mut ids = BTreeSet::new();
        for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let fields: Vec<_> = line.split(|&b| b == b' ').collect();
            if fields.len() < 10 {
                return Err(INVALID.into());
            }
            let mid = std::str::from_utf8(fields[0])?.parse::<u64>()?;
            if !ids.insert(mid) {
                return Err(INVALID.into());
            }
            if mid != self.id.mount {
                continue;
            }
            let dash = fields.iter().position(|f| *f == b"-").ok_or(INVALID)?;
            if found
                || dash < 6
                || dash + 3 >= fields.len()
                || fields[2] != tuple.as_bytes()
                || fields[3] != b"/"
                || fields[4] != self.path.as_os_str().as_bytes()
                || fields[dash + 1] != b"fuse.portal"
                || fields[dash + 2] != b"portal"
            {
                return Err(INVALID.into());
            }
            found = true;
        }
        if !found || Identity::read(&self.root)? != self.id || fs_kind(&self.root)? != FUSE_MAGIC {
            return Err(CHANGED.into());
        }
        self.proc.revalidate_proc()?;
        Ok(())
    }

    fn check(&self, advertised: &[u8]) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        let fresh = Self::open(self.user.uid, advertised, self.profile)?;
        if fresh.path != self.path
            || fresh.id != self.id
            || Identity::read(&self.root)? != self.id
            || fs_kind(&self.root)? != FUSE_MAGIC
            || fresh.native.len() != self.native.len()
        {
            return Err(CHANGED.into());
        }
        for ((old, mark), (new, current)) in self.native.iter().zip(&fresh.native) {
            if mark != current || DirStamp::read(old)? != *mark || DirStamp::read(new)? != *mark {
                return Err(CHANGED.into());
            }
        }
        self.proc.full_maps()?;
        self.mount_record()
    }
}

struct VirtualPins {
    by_app: File,
    recipient: File,
    id_dir: File,
    file: File,
    identities: [Identity; 4],
}
fn virtual_id(root: &PortalRoot, file: &File, kind: u32) -> Result<Identity> {
    let id = Identity::read(file)?;
    let meta = file.metadata()?;
    if id.kind != kind
        || id.mount != root.id.mount
        || fs_kind(file)? != FUSE_MAGIC
        || meta.nlink() == 0
        || meta.uid() != root.user.uid
    {
        return Err(CHANGED.into());
    }
    Ok(id)
}
impl VirtualPins {
    fn open(root: &PortalRoot, app: &str, id: &str, name: &str) -> Result<Self> {
        check_recipient(app)?;
        if !printable_id(id) || safe_basename(Path::new(name))? != name {
            return Err(INVALID.into());
        }
        let by_app = down(&root.root, c"by-app", PIN | libc::O_DIRECTORY, false)?;
        let by_app_id = virtual_id(root, &by_app, libc::S_IFDIR)?;
        let recipient = down(&by_app, &CString::new(app)?, PIN | libc::O_DIRECTORY, false)?;
        let recipient_id = virtual_id(root, &recipient, libc::S_IFDIR)?;
        let id_dir = down(
            &recipient,
            &CString::new(id)?,
            PIN | libc::O_DIRECTORY,
            false,
        )?;
        let dir_id = virtual_id(root, &id_dir, libc::S_IFDIR)?;
        let file = down(&id_dir, &CString::new(name)?, PIN, false)?;
        let file_id = virtual_id(root, &file, libc::S_IFREG)?;
        fd_access(&file, libc::R_OK | libc::W_OK)?;
        Ok(Self {
            by_app,
            recipient,
            id_dir,
            file,
            identities: [by_app_id, recipient_id, dir_id, file_id],
        })
    }
    fn check(&self, root: &PortalRoot, app: &str, id: &str, name: &str) -> Result<()> {
        let current = Self::open(root, app, id, name)?;
        if current.identities != self.identities {
            return Err(CHANGED.into());
        }
        for ((held, kind), mark) in [
            (&self.by_app, libc::S_IFDIR),
            (&self.recipient, libc::S_IFDIR),
            (&self.id_dir, libc::S_IFDIR),
            (&self.file, libc::S_IFREG),
        ]
        .into_iter()
        .zip(self.identities)
        {
            if virtual_id(root, held, kind)? != mark {
                return Err(CHANGED.into());
            }
        }
        fd_access(&self.file, libc::R_OK | libc::W_OK)
    }
}

fn selected_entry(source: &WriteSource, entry: Option<&Entry>) -> Result<()> {
    if !entry.is_some_and(|e| rw(e) && e.host == source.path.as_os_str().as_bytes()) {
        return Err(CHANGED.into());
    }
    Ok(())
}
fn delta(source: &WriteSource, before: &Inventory, after: &Inventory, id: &str) -> Result<()> {
    selected_entry(source, after.get(id))?;
    if before
        .iter()
        .any(|(key, prior)| after.get(key) != Some(prior))
        || after
            .iter()
            .any(|(key, _)| !before.contains_key(key) && key != id)
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

async fn check_source_mount(
    session: &Session,
    source: &Arc<WriteSource>,
    root: &Arc<PortalRoot>,
) -> Result<()> {
    let advertised = session.mount().await?;
    let source = Arc::clone(source);
    let root = Arc::clone(root);
    filesystem(move || {
        source.check(true)?;
        root.check(&advertised)?;
        source.check(true)
    })
    .await?;
    session.full().await
}

// Prepare and confirm all filesystem proofs outside the short publisher
// guard. The held source is never sent anywhere except the one AddFull call.
async fn prepare(selected: &Selected, app: &str) -> Result<(Arc<PortalRoot>, Inventory)> {
    let session = Session::open(&selected.epoch).await?;
    let advertised = session.mount().await?;
    let source = Arc::clone(&selected.source);
    let uid = selected.epoch.uid;
    let root = Arc::new(
        filesystem(move || {
            source.check(true)?;
            let root = PortalRoot::open(uid, &advertised, source.profile)?;
            source.check(true)?;
            Ok(root)
        })
        .await?,
    );
    session.full().await?;
    let prior = session.inventory(app).await?;
    Ok((root, prior))
}

// The disabled recipient must not silently reactivate any stale writable
// grants. Only after exact consent, clear this recipient's recorded rights,
// verify every removal, and stop on an ambiguous result. No Delete or retry.
async fn clear_stale(
    selected: &Selected,
    root: &Arc<PortalRoot>,
    app: &str,
    prior: &Inventory,
    before_commit: &impl Fn() -> Result<()>,
    authorize: &impl Fn() -> Result<File>,
) -> Result<()> {
    let session = Session::open(&selected.epoch).await?;
    let mut remaining = session.inventory(app).await?;
    if remaining != *prior {
        return Err(CHANGED.into());
    }
    for (id, entry) in prior {
        // The scope/picker guards still serialize Bundle-managed changes.
        // Reprove the exact source, mount, owner and admission before EACH
        // withdrawal, outside the publisher lock. Only the bounded mutating
        // method itself may retain that lock, never an inventory loop.
        check_source_mount(&session, &selected.source, root).await?;
        before_commit()?;
        {
            let _publisher = authorize()?;
            session.revoke_call(app, id, &entry.rights).await?;
        }
        remaining.remove(id);
        if session.inventory(app).await? != remaining {
            return Err(CHANGED.into());
        }
        session.full().await?;
    }
    if !remaining.is_empty() || !session.inventory(app).await?.is_empty() {
        return Err(CHANGED.into());
    }
    session.full().await
}

struct Acknowledged {
    id: String,
    // New *recipient* grant, not a promise that a global portal ID is new.
    // Even an ID in the original stale inventory is conservatively excluded.
    new: bool,
}
#[allow(clippy::too_many_arguments)] // Keep the source, portal identity, epoch and authorization inputs explicit.
async fn add_once(
    selected: &Selected,
    root: &Arc<PortalRoot>,
    app: &str,
    prior: &Inventory,
    original: &Inventory,
    ack: &mut Option<Acknowledged>,
    before_commit: &impl Fn() -> Result<()>,
    authorize: &impl Fn() -> Result<File>,
) -> Result<Inventory> {
    let session = Session::open(&selected.epoch).await?;
    if session.inventory(app).await? != *prior {
        return Err(CHANGED.into());
    }
    check_source_mount(&session, &selected.source, root).await?;
    before_commit()?;
    let id;
    {
        let _publisher = authorize()?;
        let args = (
            vec![Fd::from(&selected.source.export)],
            3u32,
            app,
            Selection::WritableExistingExplicit.rights(),
        );
        let reply = tokio::time::timeout(
            SHORT,
            bus::call(
                &session.conn,
                &session.epoch.documents_owner,
                DOC_PATH,
                DOCUMENTS,
                "AddFull",
                &args,
            ),
        )
        .await??;
        let body = reply.body();
        if body.len() > 64 * 1024 {
            return Err(CHANGED.into());
        }
        body.validate()?;
        let (ids, _): (Vec<String>, Results) = body.deserialize()?;
        let [returned_id]: [String; 1] = ids.try_into().map_err(|_| invalid())?;
        id = returned_id;
        if !printable_id(&id) {
            return Err(CHANGED.into());
        }
        // Record an authentic unambiguous ID immediately, before additional
        // awaits. Timeout or ambiguous method result with no ID is never
        // retried, inventoried into a guessed ID or treated as no mutation.
        *ack = Some(Acknowledged {
            new: !prior.contains_key(&id) && !original.contains_key(&id),
            id: id.clone(),
        });
    }
    // Drop the publisher guard immediately after the single reply/ID capture.
    // Any failed confirmation is an uncertain outcome, not permission to
    // retry or to guess an ID. A known-new receipt may be safely reduced.
    let after = session.inventory(app).await?;
    delta(&selected.source, prior, &after, &id)?;
    session.full().await?;
    Ok(after)
}

// A receipt contains exact original pins, not a fresh path to be reopened by
// the sandbox. The receipt binds the host source and exact portal recipient
// and file name with a confirmed inventory/epoch. No host path is exposed.
pub(crate) struct Export {
    source: Arc<WriteSource>,
    epoch: Arc<PickerEpoch>,
    root: Arc<PortalRoot>,
    recipient: String,
    id: String,
    relative: PathBuf,
    name: String,
    new: bool,
    pins: Arc<VirtualPins>,
}

#[allow(clippy::too_many_arguments)] // Keep the source, portal identity, epoch and authorization inputs explicit.
async fn confirm(
    source: &Arc<WriteSource>,
    epoch: &Arc<PickerEpoch>,
    root: &Arc<PortalRoot>,
    recipient: &str,
    id: &str,
    name: &str,
    expected: Option<&Inventory>,
    original: Option<&Arc<VirtualPins>>,
) -> Result<Arc<VirtualPins>> {
    let session = Session::open(epoch).await?;
    let inventory = session.inventory(recipient).await?;
    if expected.is_some_and(|e| e != &inventory) {
        return Err(CHANGED.into());
    }
    selected_entry(source, inventory.get(id))?;
    let advertised = session.mount().await?;
    let (source, root) = (Arc::clone(source), Arc::clone(root));
    let (app, id_copy, name) = (recipient.to_owned(), id.to_owned(), name.to_owned());
    let original = original.cloned();
    let pins = filesystem(move || {
        source.check(true)?;
        root.check(&advertised)?;
        let pins = if let Some(pins) = original {
            pins.check(&root, &app, &id_copy, &name)?;
            pins
        } else {
            let pins = Arc::new(VirtualPins::open(&root, &app, &id_copy, &name)?);
            pins.check(&root, &app, &id_copy, &name)?;
            pins
        };
        source.check(true)?;
        root.check(&advertised)?;
        Ok(pins)
    })
    .await?;
    session.full().await?;
    let after = session.inventory(recipient).await?;
    if inventory != after {
        return Err(CHANGED.into());
    }
    session.current().await?;
    Ok(pins)
}

async fn rollback_known(
    source: &Arc<WriteSource>,
    epoch: &Arc<PickerEpoch>,
    root: &Arc<PortalRoot>,
    app: &str,
    ack: &Acknowledged,
) -> Result<()> {
    if !ack.new {
        return Ok(());
    }
    let session = Session::open(epoch).await?;
    check_source_mount(&session, source, root).await?;
    let mut before = session.inventory(app).await?;
    if !before.contains_key(&ack.id) {
        // Authenticated absence is already the desired reduction.
        session.current().await?;
        return Ok(());
    }
    selected_entry(source, before.get(&ack.id))?;
    let entry = before.remove(&ack.id).ok_or(CHANGED)?;
    session.revoke(app, &ack.id, &entry.rights).await?;
    if session.inventory(app).await? != before {
        return Err(CHANGED.into());
    }
    session.full().await
}

pub(crate) fn commit(
    app: &str,
    first: bool,
    selected: Selected,
    before_commit: impl Fn() -> Result<()>,
    authorize: impl Fn() -> Result<File>,
) -> Result<Export> {
    check_recipient(app)?;
    let name = safe_basename(&selected.source.path)?.to_owned();
    let (root, original) = bus::run(PROBE, prepare(&selected, app)).map_err(|_| FAILED)?;
    let mut prior = original.clone();
    if first && !prior.is_empty() {
        bus::run(
            PROBE,
            clear_stale(&selected, &root, app, &prior, &before_commit, &authorize),
        )
        .map_err(|_| FAILED)?;
        prior.clear();
    } else if !prior.values().all(rw) {
        return Err(FAILED.into());
    }

    // The caller's system admission recheck is intentionally outside the
    // publisher guard. That guard is acquired afresh only at mutation time,
    // after the full bounded source/portal checks.
    let mut ack = None;
    let after = bus::run(
        PROBE,
        add_once(
            &selected,
            &root,
            app,
            &prior,
            &original,
            &mut ack,
            &before_commit,
            &authorize,
        ),
    );
    let finished = (|| -> Result<Export> {
        let after = after?;
        let acknowledged = ack.as_ref().ok_or(CHANGED)?;
        let pins = bus::run(
            PROBE,
            confirm(
                &selected.source,
                &selected.epoch,
                &root,
                app,
                &acknowledged.id,
                &name,
                Some(&after),
                None,
            ),
        )?;
        Ok(Export {
            source: Arc::clone(&selected.source),
            epoch: Arc::clone(&selected.epoch),
            root: Arc::clone(&root),
            recipient: app.to_owned(),
            id: acknowledged.id.clone(),
            relative: PathBuf::from(&acknowledged.id).join(&name),
            name,
            new: acknowledged.new,
            pins,
        })
    })();
    if finished.is_err() {
        if let Some(ack) = &ack
            && ack.new
        {
            // Only an authenticated returned ID known absent before AddFull
            // is eligible; exact epoch, path and rights must still match.
            let _ = bus::run(
                PROBE,
                rollback_known(&selected.source, &selected.epoch, &root, app, ack),
            );
        }
        return Err(FAILED.into());
    }
    finished
}

impl Export {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn relative_path(&self) -> &Path {
        &self.relative
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        bus::run(
            PROBE,
            confirm(
                &self.source,
                &self.epoch,
                &self.root,
                &self.recipient,
                &self.id,
                &self.name,
                None,
                Some(&self.pins),
            ),
        )
        .map(|_| ())
        .map_err(|_| FAILED.into())
    }
    pub(crate) fn launch_view(&self) -> Result<(File, File)> {
        self.revalidate()?;
        let result =
            (|| -> Result<_> { Ok((self.pins.id_dir.try_clone()?, self.pins.file.try_clone()?)) })(
            );
        result.map_err(|_| FAILED.into())
    }
    /// Compensate only a definite pre-publication local marker failure. The
    /// caller must not use this on ambiguous marker publication or after a
    /// committed grant merely because sandbox staging/spawn later failed.
    pub(crate) fn rollback(&self) -> Result<()> {
        let ack = Acknowledged {
            id: self.id.clone(),
            new: self.new,
        };
        bus::run(
            PROBE,
            rollback_known(&self.source, &self.epoch, &self.root, &self.recipient, &ack),
        )
        .map_err(|_| FAILED.into())
    }
}

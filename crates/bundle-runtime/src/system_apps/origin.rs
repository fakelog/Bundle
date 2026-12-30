//! The system-app route is an assertion about the kernel's actual executable
//! and administrator-owned files, not argv[0], a caller-chosen path or XDG.
//! No symlink traversal is allowed in either administrator-owned path. Only
//! the authenticated procfs self/exe magic links are deliberately followed.
mod inventory;
use super::policy::MAX_POLICY_BYTES;
use bundle_core::{Result, validate_id};
pub(crate) use inventory::reopen_anonymous_inspection_snapshot;
pub(super) use inventory::{
    ObservedSlot, SlotFailure, list_slots, open_observed_slot, validate_slot_id,
};
pub use inventory::{SlotList, SlotRow};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::FileExt},
};

const SLOT_PREFIX: &[u8] = b"/usr/lib/bundle/system-apps/";
const UNSAFE: &str = "cannot authenticate system application origin";
const CHANGED: &str = "system application origin or policy changed";
use bundle_deploy::native::{
    IDENTITY_MASK, Identity, InputPin, MODE_MASK, NAME_MAX, Stamp, directory, open_at,
    proc_anchors, read_link, reject_fuse, require_proc, same_anchors, stat,
};
pub(super) use bundle_deploy::native::{open_candidate_input, open_service_candidate_input};
pub(crate) use bundle_deploy::native::{open_inspection_input, reopen_inspection_input};

fn trusted_leaf(stamp: Stamp) -> Result<()> {
    if stamp.identity.kind != libc::S_IFREG
        || stamp.uid != 0
        || stamp.links != 1
        || stamp.mode & (0o022 | libc::S_ISUID | libc::S_ISGID) != 0
    {
        return Err(UNSAFE.into());
    }
    Ok(())
}

/// Reopen the exact O_PATH pin for data access, never the original leaf name.
/// An administrator can replace the slot/policy between validation and open;
/// even a special-file replacement must not receive an I/O open by name.
fn reopen_pin(pin: &File, stamp: Stamp) -> Result<File> {
    let anchors = proc_anchors()?;
    let (process, process_id) = &anchors[3];
    let mount = Some(process_id.mount);
    let fd_dir = directory(process.as_raw_fd(), c"fd")?;
    let dir_id = require_proc(&fd_dir, mount, libc::S_IFDIR)?;
    let name = CString::new(pin.as_raw_fd().to_string())?;
    let link = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let link_id = require_proc(&link, mount, libc::S_IFLNK)?;
    let path = read_link(&link)?;
    // The numeric entry in the actual process's procfs FD directory is a
    // kernel magic link to the live descriptor. Only this link is followed.
    let file = open_at(fd_dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let again = open_at(fd_dir.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let current_dir = directory(process.as_raw_fd(), c"fd")?;
    if require_proc(&current_dir, mount, libc::S_IFDIR)? != dir_id
        || require_proc(&again, mount, libc::S_IFLNK)? != link_id
        || read_link(&again)? != path
        || read_link(&link)? != path
        || Stamp::read(pin)? != stamp
        || Stamp::read(&file)? != stamp
    {
        return Err(CHANGED.into());
    }
    same_anchors(&anchors, &proc_anchors()?)?;
    Ok(file)
}

struct ProcPin {
    // These handles keep the actual path components and magic links pinned;
    // a bind mount of a fake file over one of them cannot pass mount equality.
    anchors: Vec<(File, Identity)>,
    actual: File,
    path: Vec<u8>,
}

impl ProcPin {
    fn open(executable: &File) -> Result<Self> {
        let mut anchors = proc_anchors()?;
        let (process, process_id) = &anchors[3];
        let mount = Some(process_id.mount);
        let exe_link = open_at(process.as_raw_fd(), c"exe", libc::O_PATH | libc::O_NOFOLLOW)?;
        let exe_id = require_proc(&exe_link, mount, libc::S_IFLNK)?;
        let path = read_link(&exe_link)?;
        if !path.starts_with(b"/") || path.contains(&0) {
            return Err(UNSAFE.into());
        }
        // Deliberately follow this *authenticated procfs* magic link. Using
        // O_PATH here avoids opening an arbitrary pathname as executable data.
        let actual = open_at(process.as_raw_fd(), c"exe", libc::O_PATH)?;
        let again = open_at(process.as_raw_fd(), c"exe", libc::O_PATH | libc::O_NOFOLLOW)?;
        if require_proc(&again, mount, libc::S_IFLNK)? != exe_id
            || read_link(&again)? != path
            || read_link(&exe_link)? != path
            || Identity::read(&actual)? != Identity::read(executable)?
        {
            return Err(UNSAFE.into());
        }
        same_anchors(&anchors, &proc_anchors()?)?;
        anchors.push((exe_link, exe_id));
        Ok(Self {
            anchors,
            actual,
            path,
        })
    }

    fn same(&self, fresh: &Self) -> Result<()> {
        if self.path != fresh.path
            || self.anchors.len() != fresh.anchors.len()
            || Identity::read(&self.actual)? != Identity::read(&fresh.actual)?
        {
            return Err(CHANGED.into());
        }
        same_anchors(&self.anchors, &fresh.anchors)
    }

    fn full_identity_map(&self, name: &CStr) -> Result<()> {
        full_identity_map(&self.anchors, name)
    }

    fn user(&self) -> Result<User> {
        let user = User::read()?;
        self.full_identity_map(c"uid_map")?;
        self.full_identity_map(c"gid_map")?;
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        Ok(user)
    }
}

fn full_identity_map(anchors: &[(File, Identity)], name: &CStr) -> Result<()> {
    let (process, id) = &anchors[3];
    let file = open_at(
        process.as_raw_fd(),
        name,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW,
    )?;
    require_proc(&file, Some(id.mount), libc::S_IFREG)?;
    let mut bytes = Vec::new();
    file.take(257).read_to_end(&mut bytes)?;
    if bytes.len() > 256
        || std::str::from_utf8(&bytes)?
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            != ["0", "0", "4294967295"]
    {
        return Err("system application requires full identity UID and GID maps".into());
    }
    Ok(())
}

fn full_user_maps(input: &InputPin) -> Result<()> {
    full_identity_map(input.anchors(), c"uid_map")?;
    full_identity_map(input.anchors(), c"gid_map")
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct User {
    uid: libc::uid_t,
    gid: libc::gid_t,
}
impl User {
    fn read() -> Result<Self> {
        let (mut uid, mut euid, mut suid) = (0, 0, 0);
        let (mut gid, mut egid, mut sgid) = (0, 0, 0);
        // SAFETY: all six argument pointers refer to writable uid/gid values.
        if unsafe { libc::getresuid(&mut uid, &mut euid, &mut suid) } != 0
            || unsafe { libc::getresgid(&mut gid, &mut egid, &mut sgid) } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if uid == 0 || uid != euid || uid != suid || gid != egid || gid != sgid {
            return Err(
                "system application requires an unprivileged unchanged user identity".into(),
            );
        }
        Ok(Self { uid, gid })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DirectoryStamp {
    id: Identity,
    uid: u32,
    gid: u32,
    mode: u32,
}
impl DirectoryStamp {
    fn read(file: &File) -> Result<Self> {
        reject_fuse(file)?;
        let info = stat(file, MODE_MASK)?;
        let stamp = Self {
            id: Identity::from_stat(&info),
            uid: info.stx_uid,
            gid: info.stx_gid,
            mode: u32::from(info.stx_mode),
        };
        if stamp.id.kind != libc::S_IFDIR || stamp.uid != 0 || stamp.mode & 0o022 != 0 {
            return Err(UNSAFE.into());
        }
        Ok(stamp)
    }
}

// Private stable witness framing for the conditional required-right retry.
// Only the final digest leaves this module; do not mix in proc/PID/FD
// identity, raw paths, or process-dependent values. The caller binds the
// exact requested app ID, artifact and policy hashes independently.
struct RetryWitness(Sha256);
impl RetryWitness {
    fn new(domain: &[u8]) -> Self {
        let mut hash = Self(Sha256::new());
        hash.field(domain);
        hash
    }
    fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }
    fn u32(&mut self, value: u32) {
        self.field(&value.to_be_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.field(&value.to_be_bytes());
    }
    fn i64(&mut self, value: i64) {
        self.field(&value.to_be_bytes());
    }
    fn identity(&mut self, identity: Identity) {
        self.u64(identity.mount);
        self.u32(identity.dev.0);
        self.u32(identity.dev.1);
        self.u64(identity.ino);
        self.u32(identity.kind);
    }
    fn directory(&mut self, stamp: DirectoryStamp) {
        self.identity(stamp.id);
        self.u32(stamp.uid);
        self.u32(stamp.gid);
        self.u32(stamp.mode);
    }
    fn file(&mut self, stamp: Stamp) {
        self.identity(stamp.identity);
        self.u32(stamp.uid);
        self.u32(stamp.gid);
        self.u32(stamp.mode);
        self.u32(stamp.links);
        self.u64(stamp.bytes);
        self.i64(stamp.mtime.0);
        self.u32(stamp.mtime.1);
        self.i64(stamp.ctime.0);
        self.u32(stamp.ctime.1);
    }
    fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

fn no_caps(file: &File) -> Result<()> {
    // SAFETY: the file FD is open, the xattr name is NUL-terminated and size 0
    // requests only the attribute size; any present attribute is disallowed.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size >= 0 {
        return Err("system application file capabilities are forbidden".into());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
        return Err(error.into());
    }
    Ok(())
}

fn executable_access(file: &File) -> Result<()> {
    // SAFETY: faccessat2 checks X_OK on the pinned FD with effective IDs;
    // no pathname traversal or mutating operation is involved.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::X_OK,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    Slot,
    Policy,
}
impl Kind {
    fn dirs(self) -> &'static [&'static CStr] {
        match self {
            Self::Slot => &[c"usr", c"lib", c"bundle", c"system-apps"],
            Self::Policy => &[c"etc", c"bundle", c"system-apps"],
        }
    }
    fn suffix(self) -> &'static str {
        match self {
            Self::Slot => ".bundle",
            Self::Policy => ".json",
        }
    }
}

fn checked_id(id: &str) -> Result<()> {
    validate_id(id)?;
    if id.len() + Kind::Slot.suffix().len() > NAME_MAX
        || id.len() + Kind::Policy.suffix().len() > NAME_MAX
    {
        return Err("system application ID is too long for its slot or policy name".into());
    }
    Ok(())
}

struct RootLeaf {
    directories: Vec<(File, DirectoryStamp)>,
    file: File,
    stamp: Stamp,
    kind: Kind,
}

impl RootLeaf {
    // Use only the exact held leaf and the ordered verified directory
    // stamps. The fixed path kind and framed count disambiguate chains
    // without adding pathname strings to the witness.
    fn append_retry_witness(&self, hash: &mut RetryWitness) {
        hash.field(match self.kind {
            Kind::Slot => b"slot",
            Kind::Policy => b"policy",
        });
        hash.u64(self.directories.len() as u64);
        for (_, stamp) in &self.directories {
            hash.directory(*stamp);
        }
        hash.file(self.stamp);
    }

    fn open(id: &str, kind: Kind) -> Result<Self> {
        checked_id(id)?;
        let mut directories = Vec::new();
        let mut current = directory(libc::AT_FDCWD, c"/")?;
        for name in kind.dirs() {
            let stamp = DirectoryStamp::read(&current)?;
            let next = directory(current.as_raw_fd(), name)?;
            directories.push((current, stamp));
            current = next;
        }
        let dir_stamp = DirectoryStamp::read(&current)?;
        let name = CString::new(format!("{id}{}", kind.suffix()))?;
        // Check type and ownership on an O_PATH pin before opening any data.
        // No symlink is followed and no special file is opened for I/O.
        let pin = open_at(current.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
        let stamp = Stamp::read(&pin)?;
        trusted_leaf(stamp)?;
        let file = reopen_pin(&pin, stamp)?;
        no_caps(&file)?;
        if matches!(kind, Kind::Slot) {
            executable_access(&file)?;
        }
        if Stamp::read(&file)? != stamp {
            return Err(CHANGED.into());
        }
        directories.push((current, dir_stamp));
        Ok(Self {
            directories,
            file,
            stamp,
            kind,
        })
    }

    fn current(&self) -> Result<()> {
        for (dir, stamp) in &self.directories {
            if DirectoryStamp::read(dir)? != *stamp {
                return Err(CHANGED.into());
            }
        }
        if Stamp::read(&self.file)? != self.stamp {
            return Err(CHANGED.into());
        }
        no_caps(&self.file)?;
        if matches!(self.kind, Kind::Slot) {
            executable_access(&self.file)?;
        }
        if Stamp::read(&self.file)? != self.stamp {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    /// The final spawn checkpoint must not read policy bytes or perform a
    /// fresh I/O open of either leaf while the publisher guard is held.
    /// Reopen only the fixed path components with O_PATH, compare the pinned
    /// chain and leaf stamp, and confirm caps/access on the original read FD.
    fn revalidate_metadata(&self, id: &str) -> Result<()> {
        checked_id(id)?;
        self.current()?;
        let root = directory(libc::AT_FDCWD, c"/")?;
        let mut chain = vec![root];
        if self.directories.len() != self.kind.dirs().len() + 1 {
            return Err(CHANGED.into());
        }
        for (index, name) in self.kind.dirs().iter().enumerate() {
            let current = &chain[index];
            if DirectoryStamp::read(current)? != self.directories[index].1 {
                return Err(CHANGED.into());
            }
            let next = directory(current.as_raw_fd(), name)?;
            chain.push(next);
        }
        let parent = chain.last().ok_or(CHANGED)?;
        if DirectoryStamp::read(parent)? != self.directories[chain.len() - 1].1 {
            return Err(CHANGED.into());
        }
        let name = CString::new(format!("{id}{}", self.kind.suffix()))?;
        let leaf = open_at(parent.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
        if Stamp::read(&leaf)? != self.stamp {
            return Err(CHANGED.into());
        }
        for (current, (_, stamp)) in chain.iter().zip(&self.directories) {
            if DirectoryStamp::read(current)? != *stamp {
                return Err(CHANGED.into());
            }
        }
        self.current()
    }

    fn revalidate(&self, id: &str) -> Result<()> {
        self.current()?;
        let fresh = Self::open(id, self.kind)?;
        if self.stamp != fresh.stamp || self.directories.len() != fresh.directories.len() {
            return Err(CHANGED.into());
        }
        for ((_, before), (_, after)) in self.directories.iter().zip(&fresh.directories) {
            if before != after {
                return Err(CHANGED.into());
            }
        }
        fresh.current()?;
        self.current()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum InputKind {
    Outside,
    Unknown,
    Malformed,
    Reserved,
}

/// Read-only diagnostic witness. It cannot be used as an Origin or Admission
/// and does not assert that a future execution will use this slot/runtime.
pub(crate) struct InspectionInput {
    pub(super) kind: InputKind,
    pub(super) id: Option<String>,
    pub(super) issue: Option<&'static str>,
    input: Option<InputPin>,
    slot: Option<RootLeaf>,
}

impl InspectionInput {
    pub(super) fn prepare(file: &File) -> Self {
        let Ok(input) = InputPin::open(file) else {
            return Self {
                kind: InputKind::Unknown,
                id: None,
                issue: Some("system_input_location_unverified"),
                input: None,
                slot: None,
            };
        };
        let path = input.path();
        let leaf = path.strip_prefix(SLOT_PREFIX);
        if leaf.is_none()
            && path != b"/usr/lib/bundle/system-apps"
            && path != b"/usr/lib/bundle/system-apps (deleted)"
        {
            return Self {
                kind: InputKind::Outside,
                id: None,
                issue: None,
                input: Some(input),
                slot: None,
            };
        }
        let id = leaf
            .and_then(|leaf| std::str::from_utf8(leaf).ok())
            .and_then(|leaf| leaf.strip_suffix(Kind::Slot.suffix()))
            .filter(|id| checked_id(id).is_ok())
            .map(str::to_owned);
        let Some(id) = id else {
            return Self {
                kind: InputKind::Malformed,
                id: None,
                issue: Some("system_reserved_target_malformed"),
                input: Some(input),
                slot: None,
            };
        };
        let mut observation = Self {
            kind: InputKind::Reserved,
            id: Some(id.clone()),
            issue: None,
            input: Some(input),
            slot: None,
        };
        let input = observation.input.as_ref().expect("classified input");
        if full_user_maps(input).is_err() {
            observation.issue = Some("system_inspector_identity_maps_unverified");
            return observation;
        }
        match RootLeaf::open(&id, Kind::Slot) {
            Ok(slot) => {
                if Stamp::read(file).ok() == Some(slot.stamp)
                    && Stamp::read(input.actual()).ok() == Some(slot.stamp)
                {
                    observation.slot = Some(slot);
                    if observation.revalidate(file).is_err() {
                        observation.slot = None;
                        observation.issue = Some("system_slot_observation_changed");
                    }
                } else {
                    observation.issue = Some("system_slot_input_mismatch");
                }
            }
            Err(error) => {
                observation.issue = Some(
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                    {
                        "system_slot_missing"
                    } else {
                        "system_slot_unavailable_or_unsafe"
                    },
                );
            }
        }
        observation
    }

    pub(super) fn authenticated(&self) -> bool {
        self.input.is_some()
    }

    pub(super) fn slot_matched(&self) -> bool {
        self.slot.is_some()
    }

    /// Repeat after the immutable verification and after local observation.
    /// Revalidate the independently pinned slot, not the CLI executable.
    pub(super) fn revalidate(&self, file: &File) -> Result<()> {
        let original = self.input.as_ref().ok_or(UNSAFE)?;
        let fresh = InputPin::open(file)?;
        original.same(&fresh)?;
        if let Some(slot) = &self.slot {
            full_user_maps(&fresh)?;
            slot.revalidate(self.id.as_deref().ok_or(UNSAFE)?)?;
            if Stamp::read(file)? != slot.stamp
                || Stamp::read(fresh.actual())? != slot.stamp
                || Stamp::read(original.actual())? != slot.stamp
            {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
}

pub(super) struct Origin {
    id: String,
    user: User,
    proc: ProcPin,
    slot: RootLeaf,
}

impl Origin {
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn revalidate_metadata(&self, executable: &File) -> Result<()> {
        self.slot.revalidate_metadata(&self.id)?;
        let proc = ProcPin::open(executable)?;
        self.proc.same(&proc)?;
        // Full UID/GID mappings were checked immediately before acquiring
        // the publisher guard. Here recheck effective process identities and
        // the already pinned proc/executable witnesses; no policy data read.
        if User::read()? != self.user
            || Stamp::read(&proc.actual)? != self.slot.stamp
            || Stamp::read(executable)? != self.slot.stamp
            || Stamp::read(&self.proc.actual)? != self.slot.stamp
        {
            return Err(CHANGED.into());
        }
        self.slot.revalidate_metadata(&self.id)
    }

    pub(super) fn revalidate(&self, executable: &File) -> Result<()> {
        self.slot.revalidate(&self.id)?;
        let proc = ProcPin::open(executable)?;
        self.proc.same(&proc)?;
        if proc.user()? != self.user
            || Stamp::read(&proc.actual)? != self.slot.stamp
            || Stamp::read(executable)? != self.slot.stamp
            || Stamp::read(&self.proc.actual)? != self.slot.stamp
        {
            return Err(CHANGED.into());
        }
        self.slot.revalidate(&self.id)
    }
}

pub(super) fn classify(executable: &File) -> Result<Option<Origin>> {
    let proc = ProcPin::open(executable)?;
    if proc.path == b"/usr/lib/bundle/system-apps"
        || proc.path == b"/usr/lib/bundle/system-apps (deleted)"
    {
        return Err(UNSAFE.into());
    }
    let Some(leaf) = proc.path.strip_prefix(SLOT_PREFIX) else {
        // An ordinary executable retains the ordinary portable path. Verify
        // actual origin even here; uncertainty is not authority to fall back.
        proc.same(&ProcPin::open(executable)?)?;
        return Ok(None);
    };
    // Any malformed entry below the reserved path, including a deleted slot
    // or nested path, is an error, not an ordinary portable application.
    let id = std::str::from_utf8(leaf)?
        .strip_suffix(Kind::Slot.suffix())
        .ok_or(UNSAFE)?;
    checked_id(id)?;
    let id = id.to_owned();
    let user = proc.user()?;
    let slot = RootLeaf::open(&id, Kind::Slot)?;
    let origin = Origin {
        id,
        user,
        proc,
        slot,
    };
    origin.revalidate(executable)?;
    Ok(Some(origin))
}

pub(super) struct PolicyPin {
    id: String,
    leaf: RootLeaf,
}

pub(super) fn open_policy(id: &str) -> Result<PolicyPin> {
    let leaf = RootLeaf::open(id, Kind::Policy)?;
    if leaf.stamp.bytes > MAX_POLICY_BYTES as u64 {
        return Err("system application policy exceeds 128 KiB".into());
    }
    let pin = PolicyPin {
        id: id.to_owned(),
        leaf,
    };
    pin.leaf.revalidate(id)?;
    Ok(pin)
}

impl PolicyPin {
    pub(super) fn retry_witness(&self, id: &str, expected: &[u8]) -> Result<[u8; 32]> {
        self.revalidate(id, expected)?;
        let mut hash = RetryWitness::new(b"bundle-system-required-retry-policy/v1");
        self.leaf.append_retry_witness(&mut hash);
        hash.field(&Sha256::digest(expected));
        self.revalidate(id, expected)?;
        Ok(hash.finish())
    }

    pub(super) fn read_bytes(&self) -> Result<Vec<u8>> {
        self.leaf.revalidate(&self.id)?;
        let mut bytes = vec![0; self.leaf.stamp.bytes as usize];
        self.leaf.file.read_exact_at(&mut bytes, 0)?;
        self.leaf.revalidate(&self.id)?;
        Ok(bytes)
    }

    pub(super) fn revalidate_metadata(&self, id: &str) -> Result<()> {
        if id != self.id {
            return Err(CHANGED.into());
        }
        self.leaf.revalidate_metadata(id)
    }

    pub(super) fn revalidate(&self, id: &str, expected: &[u8]) -> Result<()> {
        if id != self.id || self.read_bytes()? != expected {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

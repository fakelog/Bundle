//! Read-only observation of the administrator-controlled slot namespace.
//! Reuse the existing origin/leaf authority checks, but no Origin or
//! Admission is constructed here. Neither a directory entry nor the
//! selected metadata witness verifies package bytes or grants permissions.
use super::{
    CHANGED, DirectoryStamp, IDENTITY_MASK, Identity, InputKind, InputPin, InspectionInput, Kind,
    NAME_MAX, RetryWitness, RootLeaf, SLOT_PREFIX, Stamp, UNSAFE, User, checked_id, directory,
    full_identity_map, full_user_maps, open_at, proc_anchors, same_anchors, trusted_leaf,
};
use bundle_core::Result;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::File,
    io,
    mem::MaybeUninit,
    os::fd::AsRawFd,
};

const MAX_RAW: usize = 1024;
const MAX_SLOTS: usize = 256;
const READ_BUFFER: usize = 16 * 1024;
const ROOT_MISSING: &str = "system_slot_root_missing";
const ROOT_UNVERIFIED: &str = "system_slot_root_unverified";
const USER_UNVERIFIED: &str = "system_inspector_identity_maps_unverified";
const LIST_UNVERIFIED: &str = "system_slot_inventory_unverified";
const SLOT_MISSING: &str = "system_slot_missing";
const SLOT_UNSAFE: &str = "system_slot_unavailable_or_unsafe";
const SLOT_CHANGED: &str = "system_slot_observation_changed";

/// Public path-free list metadata. Only validated application IDs and sizes
/// of individually authenticated slots are exposed, never raw name bytes.
#[derive(Serialize)]
pub struct SlotRow {
    pub id: String,
    pub slot_status: &'static str,
    pub bytes: Option<u64>,
}

#[derive(Serialize)]
pub struct SlotList {
    pub schema: u32,
    pub operation: &'static str,
    pub status: &'static str,
    pub slots: Option<Vec<SlotRow>>,
    pub invalid_slot_names: Option<u32>,
    pub other_entries: Option<u32>,
    pub reason_code: Option<&'static str>,
}
impl SlotList {
    fn unknown(reason: &'static str) -> Self {
        Self {
            schema: 1,
            operation: "list",
            status: "unknown",
            slots: None,
            invalid_slot_names: None,
            other_entries: None,
            reason_code: Some(reason),
        }
    }
    fn absent() -> Self {
        Self {
            schema: 1,
            operation: "list",
            status: "absent",
            slots: Some(Vec::new()),
            invalid_slot_names: Some(0),
            other_entries: Some(0),
            reason_code: Some(ROOT_MISSING),
        }
    }
}

/// Pin the actual user and genuine procfs process anchors and verify both
/// complete identity maps. No UID from environment or caller input.
struct ProcessWitness {
    user: User,
    anchors: Vec<(File, Identity)>,
}
impl ProcessWitness {
    fn read() -> Result<Self> {
        let user = User::read()?;
        let anchors = proc_anchors()?;
        let witness = Self { user, anchors };
        witness.check()?;
        Ok(witness)
    }
    // Short retry checkpoint only: full UID/GID maps are read by the
    // surrounding full proof outside the global publisher guard. Here
    // compare the same genuine proc anchors and current actual credentials.
    fn check_retry_metadata(&self) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        same_anchors(&self.anchors, &proc_anchors()?)?;
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn check(&self) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        same_anchors(&self.anchors, &proc_anchors()?)?;
        full_identity_map(&self.anchors, c"uid_map")?;
        full_identity_map(&self.anchors, c"gid_map")?;
        same_anchors(&self.anchors, &proc_anchors()?)?;
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn same_directory_stamp(full: Stamp, dir: DirectoryStamp) -> bool {
    full.identity == dir.id
        && full.uid == dir.uid
        && full.gid == dir.gid
        && full.mode == dir.mode
        && full.links != 0
}

/// A negative named observation is allowed only for genuine ENOENT from
/// the exact held directory and component, not a dangling symlink,
/// non-directory, denied access or another uncertain error.
fn absent_at(parent: &File, name: &CStr) -> Result<bool> {
    let mut info = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: live pinned parent, NUL-terminated single component and
    // appropriately sized result. Never follow a leaf symlink.
    if unsafe {
        libc::statx(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            IDENTITY_MASK,
            info.as_mut_ptr(),
        )
    } == 0
    {
        return Ok(false);
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::NotFound {
        Ok(true)
    } else {
        Err(e.into())
    }
}

/// Exact native root-owned path (or protected existing prefix of a
/// genuinely missing fixed path). Keep every O_PATH ancestor pinned. The
/// final directory, or the actual parent of the absent component, carries
/// the full immutable comparison stamp including m/ctime, size and links.
struct SlotRoot {
    dirs: Vec<(File, DirectoryStamp)>,
    stamp: Stamp,
    missing: Option<usize>,
}
impl SlotRoot {
    fn read() -> Result<Self> {
        let root = directory(libc::AT_FDCWD, c"/")?;
        let root_stamp = DirectoryStamp::read(&root)?;
        let mut dirs = vec![(root, root_stamp)];
        for (index, name) in Kind::Slot.dirs().iter().enumerate() {
            let (parent, parent_mode) = dirs.last().ok_or(UNSAFE)?;
            let before = Stamp::read(parent)?;
            if !same_directory_stamp(before, *parent_mode) {
                return Err(CHANGED.into());
            }
            match directory(parent.as_raw_fd(), name) {
                Ok(child) => {
                    let child_stamp = DirectoryStamp::read(&child)?;
                    if DirectoryStamp::read(parent)? != *parent_mode {
                        return Err(CHANGED.into());
                    }
                    dirs.push((child, child_stamp));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if !absent_at(parent, name)? || Stamp::read(parent)? != before {
                        return Err(CHANGED.into());
                    }
                    let missing = Self {
                        dirs,
                        stamp: before,
                        missing: Some(index),
                    };
                    missing.current()?;
                    return Ok(missing);
                }
                Err(e) => return Err(e.into()),
            }
        }
        let (last, dir_stamp) = dirs.last().ok_or(UNSAFE)?;
        let stamp = Stamp::read(last)?;
        if !same_directory_stamp(stamp, *dir_stamp) {
            return Err(CHANGED.into());
        }
        let present = Self {
            dirs,
            stamp,
            missing: None,
        };
        present.current()?;
        Ok(present)
    }

    fn last(&self) -> &File {
        &self
            .dirs
            .last()
            .expect("pinned root or protected existing parent")
            .0
    }

    fn present(&self) -> bool {
        self.missing.is_none()
    }

    fn current(&self) -> Result<()> {
        let expected = self
            .missing
            .map_or(Kind::Slot.dirs().len() + 1, |index| index + 1);
        if self.dirs.len() != expected {
            return Err(CHANGED.into());
        }
        for (file, stamp) in &self.dirs {
            if DirectoryStamp::read(file)? != *stamp {
                return Err(CHANGED.into());
            }
        }
        if Stamp::read(self.last())? != self.stamp {
            return Err(CHANGED.into());
        }
        if let Some(index) = self.missing {
            let name = Kind::Slot.dirs().get(index).ok_or(UNSAFE)?;
            if !absent_at(self.last(), name)? || Stamp::read(self.last())? != self.stamp {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }

    fn check(&self) -> Result<()> {
        self.current()?;
        let fresh = Self::read()?;
        if self.stamp != fresh.stamp
            || self.missing != fresh.missing
            || self.dirs.len() != fresh.dirs.len()
        {
            return Err(CHANGED.into());
        }
        for ((_, old), (_, new)) in self.dirs.iter().zip(&fresh.dirs) {
            if old != new {
                return Err(CHANGED.into());
            }
        }
        fresh.current()?;
        self.current()
    }

    fn compare_leaf(&self, leaf: &RootLeaf) -> Result<()> {
        if !self.present()
            || !matches!(leaf.kind, Kind::Slot)
            || self.dirs.len() != leaf.directories.len()
        {
            return Err(CHANGED.into());
        }
        for ((file, original), (other, observed)) in self.dirs.iter().zip(&leaf.directories) {
            if original != observed
                || DirectoryStamp::read(file)? != *original
                || DirectoryStamp::read(other)? != *original
            {
                return Err(CHANGED.into());
            }
        }
        if Stamp::read(&leaf.directories.last().ok_or(UNSAFE)?.0)? != self.stamp {
            return Err(CHANGED.into());
        }
        self.current()
    }
}

fn access(file: &File, mode: libc::c_int) -> Result<()> {
    // SAFETY: check effective-user access on this exact held descriptor.
    // No pathname traversal, content read, or mutation.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            mode,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn slot_name(id: &str) -> Result<CString> {
    checked_id(id)?;
    Ok(CString::new(format!("{id}{}", Kind::Slot.suffix()))?)
}

fn canonical_slot_path(id: &str) -> Result<Vec<u8>> {
    checked_id(id)?;
    let mut path = SLOT_PREFIX.to_vec();
    path.extend_from_slice(id.as_bytes());
    path.extend_from_slice(Kind::Slot.suffix().as_bytes());
    Ok(path)
}

// The named object is only O_PATH-classified here. A genuine ENOENT must
// additionally be confirmed at the original trusted final directory.
fn pin_named(root: &SlotRoot, id: &str) -> Result<Option<(File, Stamp)>> {
    if !root.present() {
        return Err(UNSAFE.into());
    }
    root.current()?;
    let name = slot_name(id)?;
    match open_at(
        root.last().as_raw_fd(),
        &name,
        libc::O_PATH | libc::O_NOFOLLOW,
    ) {
        Ok(pin) => {
            let stamp = Stamp::read(&pin)?;
            root.current()?;
            Ok(Some((pin, stamp)))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !absent_at(root.last(), &name)? {
                return Err(CHANGED.into());
            }
            root.current()?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

fn exact_absence(root: &SlotRoot, process: &ProcessWitness, id: &str) -> Result<bool> {
    root.check()?;
    process.check()?;
    if pin_named(root, id)?.is_some() {
        return Ok(false);
    }
    root.check()?;
    process.check()?;
    let absent = pin_named(root, id)?.is_none();
    process.check()?;
    root.check()?;
    Ok(absent)
}

fn exact_leaf(root: &SlotRoot, process: &ProcessWitness, leaf: &RootLeaf, id: &str) -> Result<()> {
    root.compare_leaf(leaf)?;
    trusted_leaf(leaf.stamp)?;
    leaf.revalidate_metadata(id)?;
    access(&leaf.file, libc::R_OK | libc::X_OK)?;
    // Observe the actual numeric procfd link of this exact regular read
    // descriptor, not the original supplied spelling or the CLI executable.
    let proc = InputPin::open(&leaf.file)?;
    same_anchors(&process.anchors, &proc.anchors()[..4])?;
    if proc.path() != canonical_slot_path(id)?
        || Stamp::read(&leaf.file)? != leaf.stamp
        || Stamp::read(proc.actual())? != leaf.stamp
        || User::read()? != process.user
    {
        return Err(CHANGED.into());
    }
    leaf.revalidate_metadata(id)?;
    access(&leaf.file, libc::R_OK | libc::X_OK)?;
    root.compare_leaf(leaf)
}

// Parse Linux linux_dirent64 records with their native-endian u16 reclen.
// The d_type and d_ino fields are deliberately not consulted: only the
// complete raw observed names count, and any actual slot is independently
// opened and classified with the existing trusted RootLeaf proof.
fn raw_names(root: &SlotRoot) -> Result<BTreeSet<Vec<u8>>> {
    if !root.present() {
        return Err(UNSAFE.into());
    }
    root.check()?;
    access(root.last(), libc::R_OK | libc::X_OK)?;
    let reader = open_at(
        root.last().as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    if Stamp::read(&reader)? != root.stamp {
        return Err(CHANGED.into());
    }
    access(&reader, libc::R_OK | libc::X_OK)?;
    let mut names = BTreeSet::new();
    let mut dot = false;
    let mut dotdot = false;
    let mut buf = [0u8; READ_BUFFER];
    loop {
        // SAFETY: getdents64 receives the live exact directory reader and
        // a bounded initialized buffer. No other directory is traversed.
        let count = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                reader.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let n = count as usize;
        if n == 0 {
            break;
        }
        if n > buf.len() {
            return Err(UNSAFE.into());
        }
        let mut offset = 0usize;
        while offset < n {
            let remaining = &buf[offset..n];
            // linux_dirent64: u64 ino, i64 off, u16 reclen, u8 d_type,
            // followed by a NUL-terminated name. Kernel pads to 8 bytes.
            if remaining.len() < 20 {
                return Err(UNSAFE.into());
            }
            let length = u16::from_ne_bytes([remaining[16], remaining[17]]) as usize;
            if length < 20 || !length.is_multiple_of(8) || length > remaining.len() {
                return Err(UNSAFE.into());
            }
            let name_field = &remaining[19..length];
            let end = name_field
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(UNSAFE)?;
            let name = &name_field[..end];
            if name.is_empty() || name.len() > NAME_MAX || name.contains(&b'/') {
                return Err(UNSAFE.into());
            }
            match name {
                b"." if !dot => dot = true,
                b".." if !dotdot => dotdot = true,
                b"." | b".." => return Err(UNSAFE.into()),
                _ => {
                    if names.len() >= MAX_RAW || !names.insert(name.to_vec()) {
                        return Err(UNSAFE.into());
                    }
                }
            }
            offset += length;
        }
    }
    if Stamp::read(&reader)? != root.stamp {
        return Err(CHANGED.into());
    }
    access(&reader, libc::R_OK | libc::X_OK)?;
    root.check()?;
    Ok(names)
}

fn observe_list(root: &SlotRoot, process: &ProcessWitness) -> Result<SlotList> {
    let before = raw_names(root)?;
    let mut ids = Vec::new();
    let mut invalid = 0u32;
    let mut other = 0u32;
    for raw in &before {
        if let Some(stem) = raw.strip_suffix(Kind::Slot.suffix().as_bytes()) {
            match std::str::from_utf8(stem)
                .ok()
                .filter(|id| checked_id(id).is_ok())
            {
                Some(id) => {
                    if ids.len() >= MAX_SLOTS {
                        return Err(UNSAFE.into());
                    }
                    ids.push(id.to_owned());
                }
                None => invalid += 1,
            }
        } else {
            other += 1;
        }
    }
    ids.sort_unstable();
    let mut slots = Vec::with_capacity(ids.len());
    for id in ids {
        // Only one actual leaf read FD at a time (metadata/xattr/access
        // observation only). Nothing is reported as verified bytes/signature.
        let bytes = (|| -> Result<u64> {
            let leaf = RootLeaf::open(&id, Kind::Slot)?;
            exact_leaf(root, process, &leaf, &id)?;
            Ok(leaf.stamp.bytes)
        })()
        .ok();
        slots.push(SlotRow {
            id,
            slot_status: if bytes.is_some() {
                "metadata_observed"
            } else {
                "unsafe_or_unavailable"
            },
            bytes,
        });
    }
    // Full independent enumeration from a new reader, not just a count.
    // Any root/name/identity uncertainty invalidates the entire report.
    if raw_names(root)? != before {
        return Err(CHANGED.into());
    }
    process.check()?;
    root.check()?;
    Ok(SlotList {
        schema: 1,
        operation: "list",
        status: "observed",
        slots: Some(slots),
        invalid_slot_names: Some(invalid),
        other_entries: Some(other),
        reason_code: None,
    })
}

pub(in crate::system_apps) fn list_slots() -> SlotList {
    let Ok(process) = ProcessWitness::read() else {
        return SlotList::unknown(USER_UNVERIFIED);
    };
    let Ok(root) = SlotRoot::read() else {
        return SlotList::unknown(ROOT_UNVERIFIED);
    };
    if !root.present() {
        // Only an independently repeated, exact ENOENT beneath the same
        // trusted existing prefix is an absent root. Never guess from errors.
        return if root
            .check()
            .and_then(|_| process.check())
            .and_then(|_| root.check())
            .is_ok()
        {
            SlotList::absent()
        } else {
            SlotList::unknown(ROOT_UNVERIFIED)
        };
    }
    observe_list(&root, &process).unwrap_or_else(|_| SlotList::unknown(LIST_UNVERIFIED))
}

pub(in crate::system_apps) fn validate_slot_id(id: &str) -> Result<()> {
    checked_id(id)
}

pub(in crate::system_apps) struct SlotFailure {
    pub(in crate::system_apps) status: &'static str,
    pub(in crate::system_apps) reason_code: &'static str,
}
impl SlotFailure {
    fn missing() -> Self {
        Self {
            status: "missing",
            reason_code: SLOT_MISSING,
        }
    }
    fn unsafe_slot() -> Self {
        Self {
            status: "unsafe_or_unavailable",
            reason_code: SLOT_UNSAFE,
        }
    }
    fn changed() -> Self {
        Self {
            status: "changed",
            reason_code: SLOT_CHANGED,
        }
    }
    fn unknown(reason: &'static str) -> Self {
        Self {
            status: "unknown",
            reason_code: reason,
        }
    }
}

/// A selected slot metadata witness with the original exact read FD. The
/// calling inventory diagnostic can inspect an immutable snapshot from that
/// FD, not a new path lookup. It remains a diagnostic InputKind::Reserved,
/// never an executable Origin or authorization.
pub(in crate::system_apps) struct ObservedSlot {
    id: String,
    process: ProcessWitness,
    root: SlotRoot,
    leaf: RootLeaf,
    input: InspectionInput,
}
impl ObservedSlot {
    pub(in crate::system_apps) fn file(&self) -> &File {
        &self.leaf.file
    }
    pub(in crate::system_apps) fn file_mut(&mut self) -> &mut File {
        &mut self.leaf.file
    }
    pub(in crate::system_apps) fn input(&self) -> &InspectionInput {
        &self.input
    }
    pub(in crate::system_apps) fn bytes(&self) -> u64 {
        self.leaf.stamp.bytes
    }
    // The exact slot content is already verified through the immutable
    // snapshot by the caller. Frame the held source/ancestry plus the
    // independent final slot-directory stamp, never the procfd proof's
    // process-specific metadata. Both brackets revalidate the same pins.
    pub(in crate::system_apps) fn retry_witness(&self) -> Result<[u8; 32]> {
        self.revalidate()?;
        let mut hash = RetryWitness::new(b"bundle-system-required-retry-slot/v1");
        self.leaf.append_retry_witness(&mut hash);
        hash.field(b"slot-directory");
        hash.file(self.root.stamp);
        self.revalidate()?;
        Ok(hash.finish())
    }

    /// Positive retry's short checkpoint while holding the publisher
    /// guard. Recheck the original authenticated procfd observation,
    /// fixed root path and pinned stamps using O_PATH and metadata only.
    /// No map contents, fresh regular read leaf, policy bytes, or scratch
    /// topology. Full `revalidate` brackets this outside the guard.
    pub(in crate::system_apps) fn retry_metadata(&self) -> Result<()> {
        self.process.check_retry_metadata()?;
        self.root.compare_leaf(&self.leaf)?;
        trusted_leaf(self.leaf.stamp)?;
        self.leaf.revalidate_metadata(&self.id)?;
        access(&self.leaf.file, libc::R_OK | libc::X_OK)?;
        if self.input.kind != InputKind::Reserved
            || self.input.id.as_deref() != Some(self.id.as_str())
            || self.input.issue.is_some()
            || !self.input.slot_matched()
        {
            return Err(CHANGED.into());
        }
        let input = self.input.input.as_ref().ok_or(CHANGED)?;
        let matched = self.input.slot.as_ref().ok_or(CHANGED)?;
        // Compare the original independent pinned slot and its exact
        // numeric procfd (fresh O_PATH only) with the already verified
        // current fixed root leaf. Do not invoke the full InspectionInput
        // revalidation here: it reads identity maps and reopens slot I/O.
        self.root.compare_leaf(matched)?;
        matched.current()?;
        let fresh = InputPin::open(&self.leaf.file)?;
        input.same(&fresh)?;
        same_anchors(&self.process.anchors, &fresh.anchors()[..4])?;
        if input.path() != canonical_slot_path(&self.id)?
            || Stamp::read(&self.leaf.file)? != self.leaf.stamp
            || Stamp::read(input.actual())? != self.leaf.stamp
            || Stamp::read(fresh.actual())? != self.leaf.stamp
            || matched.stamp != self.leaf.stamp
        {
            return Err(CHANGED.into());
        }
        self.leaf.revalidate_metadata(&self.id)?;
        self.root.compare_leaf(&self.leaf)?;
        self.process.check_retry_metadata()?;
        self.root.current()
    }

    pub(in crate::system_apps) fn revalidate(&self) -> Result<()> {
        self.process.check()?;
        self.root.check()?;
        exact_leaf(&self.root, &self.process, &self.leaf, &self.id)?;
        if self.input.kind != InputKind::Reserved
            || self.input.id.as_deref() != Some(self.id.as_str())
            || self.input.issue.is_some()
            || !self.input.slot_matched()
        {
            return Err(CHANGED.into());
        }
        let input = self.input.input.as_ref().ok_or(CHANGED)?;
        let matched = self.input.slot.as_ref().ok_or(CHANGED)?;
        if input.path() != canonical_slot_path(&self.id)?
            || Stamp::read(input.actual())? != self.leaf.stamp
            || matched.stamp != self.leaf.stamp
        {
            return Err(CHANGED.into());
        }
        same_anchors(&self.process.anchors, &input.anchors()[..4])?;
        self.root.compare_leaf(matched)?;
        // Existing diagnostic proof independently observes the original
        // numeric procfd and the actual fixed slot. No bytes are read here.
        self.input.revalidate(&self.leaf.file)?;
        exact_leaf(&self.root, &self.process, &self.leaf, &self.id)?;
        self.process.check()?;
        self.root.check()
    }
}

pub(in crate::system_apps) fn open_observed_slot(
    id: &str,
) -> std::result::Result<ObservedSlot, SlotFailure> {
    checked_id(id).map_err(|_| SlotFailure::unsafe_slot())?;
    let process = ProcessWitness::read().map_err(|_| SlotFailure::unknown(USER_UNVERIFIED))?;
    let root = SlotRoot::read().map_err(|_| SlotFailure::unknown(ROOT_UNVERIFIED))?;
    if !root.present() {
        return if root
            .check()
            .and_then(|_| process.check())
            .and_then(|_| root.check())
            .is_ok()
        {
            Err(SlotFailure::missing())
        } else {
            Err(SlotFailure::unknown(ROOT_UNVERIFIED))
        };
    }
    let first = match pin_named(&root, id) {
        Ok(value) => value,
        Err(_) if root.check().and_then(|_| process.check()).is_ok() => {
            return Err(SlotFailure::unsafe_slot());
        }
        Err(_) => return Err(SlotFailure::unknown(ROOT_UNVERIFIED)),
    };
    let Some((pin, original)) = first else {
        return if exact_absence(&root, &process, id).is_ok_and(|absent| absent) {
            Err(SlotFailure::missing())
        } else {
            Err(SlotFailure::changed())
        };
    };
    // Check any unavailable observation against the same named object and
    // root/process evidence. Stable unsafe metadata is not a missing slot,
    // and uncertainty after an initial pin is not a confirmed observation.
    let unchanged = || -> Result<bool> {
        root.check()?;
        process.check()?;
        let same = Stamp::read(&pin)? == original
            && pin_named(&root, id)?.is_some_and(|(_, current)| current == original);
        process.check()?;
        root.check()?;
        Ok(same)
    };
    let unavailable = || {
        if unchanged().is_ok_and(|same| same) {
            SlotFailure::unsafe_slot()
        } else {
            SlotFailure::changed()
        }
    };
    if trusted_leaf(original).is_err() {
        return Err(unavailable());
    }
    let leaf = match RootLeaf::open(id, Kind::Slot) {
        Ok(leaf) => leaf,
        Err(_) => {
            // A stable named leaf may simply be unsafe/unreadable. Do not
            // classify a raced disappearance/replacement as a known absence.
            return Err(unavailable());
        }
    };
    if leaf.stamp != original || Stamp::read(&pin).ok() != Some(original) {
        return Err(SlotFailure::changed());
    }
    if root.compare_leaf(&leaf).is_err() {
        return Err(SlotFailure::changed());
    }
    if access(&leaf.file, libc::R_OK | libc::X_OK).is_err() {
        return Err(unavailable());
    }
    exact_leaf(&root, &process, &leaf, id).map_err(|_| SlotFailure::changed())?;
    let input = InspectionInput::prepare(&leaf.file);
    let result = ObservedSlot {
        id: id.to_owned(),
        process,
        root,
        leaf,
        input,
    };
    result.revalidate().map_err(|_| SlotFailure::changed())?;
    Ok(result)
}

/// Read-only reopen of the exact *anonymous* snapshot selected by the
/// independent diagnostic verifier. This avoids the inherited textual
/// /proc/self/fd reopen for this lane; never guess a path or use a fallback.
pub(crate) fn reopen_anonymous_inspection_snapshot(file: &File) -> Result<File> {
    let process = ProcessWitness::read()?;
    let stamp = Stamp::read(file)?;
    if stamp.identity.kind != libc::S_IFREG || stamp.links != 0 || stamp.uid != process.user.uid {
        return Err(UNSAFE.into());
    }
    let input = InputPin::open(file)?;
    same_anchors(&process.anchors, &input.anchors()[..4])?;
    full_user_maps(&input)?;
    if Stamp::read(input.actual())? != stamp || Stamp::read(file)? != stamp {
        return Err(CHANGED.into());
    }
    let reopened = input.reopen(file)?;
    let fresh = InputPin::open(&reopened)?;
    same_anchors(&input.anchors()[..5], &fresh.anchors()[..5])?;
    full_user_maps(&fresh)?;
    if fresh.path() != input.path()
        || Stamp::read(fresh.actual())? != stamp
        || Stamp::read(&reopened)? != stamp
        || Stamp::read(file)? != stamp
    {
        return Err(CHANGED.into());
    }
    // SAFETY: read-only flag and current-offset observation on the exact
    // classified regular anonymous reopened descriptor.
    let status_flags = unsafe { libc::fcntl(reopened.as_raw_fd(), libc::F_GETFL) };
    let fd_flags = unsafe { libc::fcntl(reopened.as_raw_fd(), libc::F_GETFD) };
    let offset = unsafe { libc::lseek(reopened.as_raw_fd(), 0, libc::SEEK_CUR) };
    if status_flags < 0
        || status_flags & libc::O_ACCMODE != libc::O_RDONLY
        || status_flags & libc::O_NONBLOCK == 0
        || status_flags & libc::O_PATH != 0
        || fd_flags < 0
        || fd_flags & libc::FD_CLOEXEC == 0
        || offset != 0
    {
        return Err(UNSAFE.into());
    }
    process.check()?;
    input.same(&InputPin::open(file)?)?;
    if Stamp::read(&reopened)? != stamp || Stamp::read(file)? != stamp {
        return Err(CHANGED.into());
    }
    Ok(reopened)
}

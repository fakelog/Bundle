//! One explicit selection of an existing writable file. The caller never
//! receives a host pathname or a source descriptor. This proof is neither
//! serializable nor reusable independently of its verified Policy/Manifest.
use super::PublisherStamp;
use crate::{
    DocumentScope, Policy, digest_key,
    documents::writable::{safe_basename, selected},
    system_profile::{DirStamp, FileStamp, Identity, User, checked_lock_stamp, reopen_regular},
};
use bundle_core::{Manifest, Permission, Result};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const SCOPE: Permission = Permission::DocumentsWrite;
const PICKER: &str = "documents-write-picker.lock";
const LOCK: &str = DocumentScope::Write.lock();
const CHOICES: &str = "permission-choices.lock";
const COPY_LOCK: &str = DocumentScope::Read.lock();
const NOT_CONFIRMED: &str = "selected writable grant not confirmed; inspect or revoke this build's writable grants before retrying";

/// Non-cloneable proof for this exact explicit write selection. The marker
/// pin survives the release/reacquisition of the two document locks so a
/// withdrawal followed by a new grant cannot revive an older receipt.
pub struct SelectedWritable<'p> {
    pub(super) policy: &'p Policy,
    pub(super) manifest: &'p Manifest,
    pub(super) publisher: [u8; 32],
    pub(super) stamp: PublisherStamp,
    pub(super) export: selected::Export,
    digest: [u8; 32],
    marker: File,
    native_marker: Option<crate::document_markers::MarkerWitness>,
    sandbox_path: PathBuf,
}

impl SelectedWritable<'_> {
    pub(super) fn sandbox_path(&self) -> &Path {
        &self.sandbox_path
    }

    /// Compare the exact selected managed receipt with its final staged
    /// view. Only the opaque portal ID and existing virtual path are exposed,
    /// never a host path, source descriptor, or authority to construct one.
    #[doc(hidden)]
    pub fn selected_identity(&self) -> (&str, &Path) {
        (self.export.id(), self.sandbox_path())
    }

    pub(super) fn check_receipt(&self) -> Result<()> {
        if self.policy.document_binding.is_profile_v2() {
            self.native_marker
                .as_ref()
                .ok_or("missing exact writable marker witness")?
                .validate(self.policy)?;
        }
        if self.digest != self.policy.digest
            || self.manifest.id != self.policy.app_id
            || self.export.recipient_id()
                != self
                    .policy
                    .document_binding
                    .for_scope(DocumentScope::Write)?
                    .id()
            || virtual_path(&self.export)? != self.sandbox_path
        {
            return Err("writable receipt does not match the selected export".into());
        }
        Ok(())
    }

    /// Only local metadata checks. The full portal/source proof is checked
    /// separately, without retaining the publisher guard.
    // The launch transaction already proves the held profile and both exact
    // lock names. Repeat only metadata of those held objects and marker.
    pub(super) fn check_launch_local(&self, choices: &File, lock: &File) -> Result<()> {
        let recipient = self
            .policy
            .document_binding
            .for_scope(DocumentScope::Write)?;
        check_launch_selected(
            self.policy,
            CHOICES,
            choices,
            LOCK,
            lock,
            recipient.marker_leaf(),
            Some(&self.marker),
        )
    }
}

fn virtual_path(export: &selected::Export) -> Result<PathBuf> {
    let id = export.id();
    let path = export
        .relative_path()
        .to_str()
        .ok_or("invalid writable receipt")?;
    let (first, name) = path.split_once('/').ok_or("invalid writable receipt")?;
    if first != id
        || id.is_empty()
        || id.len() > 255
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || name.contains('/')
        || safe_basename(Path::new(name))? != name
    {
        return Err("invalid writable receipt".into());
    }
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    Ok(PathBuf::from(format!(
        "/run/user/{uid}/bundle-writable-documents/{path}"
    )))
}

fn profile(policy: &Policy) -> Result<(&File, DirStamp)> {
    let held = policy
        .profile
        .as_ref()
        .ok_or("missing held writable permission profile")?;
    let uid = User::read()?.uid;
    // Native private profile, with no reopen/close of the leased directory.
    let stamp = DirStamp::read(held)?.require(uid, true, None)?;
    policy.validate_held_profile(held)?;
    if policy.system.is_none() {
        let parent = policy
            .profile_parent
            .as_ref()
            .ok_or("missing held writable permission parent")?;
        let root = DirStamp::read(parent)?.require(uid, true, None)?;
        let name = CString::new(digest_key(&policy.digest))?;
        if stamp.id.mount != root.id.mount
            || stamp.id == root.id
            || DirStamp::at(parent, &name)? != Some(stamp)
        {
            return Err("writable permission profile changed or crosses a mount".into());
        }
    }
    if DirStamp::read(held)? != stamp {
        return Err("writable permission profile changed".into());
    }
    Ok((held, stamp))
}

fn open_at(dir: &File, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
    // Never traverse a nested mount or any symlink below the exact native
    // profile. O_PATH is used to classify an existing leaf; only O_EXCL
    // creation or authenticated procfd reopen receives read/write access.
    // SAFETY: zero unused fields of the extensible Linux openat2 record.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: initialized record, live directory FD, NUL-terminated leaf.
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
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as _) })
}

fn pin_named(dir: &File, name: &CStr) -> io::Result<File> {
    // openat2 rejects flags incompatible with O_PATH; it never opens for data.
    open_at(dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0)
}

fn empty_stamp(file: &File, mount: u64) -> Result<FileStamp> {
    let id = Identity::read(file)?;
    if id.kind != libc::S_IFREG || id.mount != mount {
        return Err("writable permission leaf is not native regular storage".into());
    }
    checked_lock_stamp(file, User::read()?.uid, mount)
}

fn named_empty(dir: &File, mount: u64, name: &CStr, file: &File) -> Result<FileStamp> {
    let stamp = empty_stamp(file, mount)?;
    // Recheck both the exact named entry and held inode without reopening
    // any directory or following a potentially replaced leaf.
    if FileStamp::at(dir, name)? != Some(stamp) || empty_stamp(file, mount)? != stamp {
        return Err("writable permission leaf changed".into());
    }
    Ok(stamp)
}

fn validate_lock(policy: &Policy, name: &str, lock: &File) -> Result<()> {
    let (dir, profile_stamp) = profile(policy)?;
    let leaf = CString::new(name)?;
    named_empty(dir, profile_stamp.id.mount, &leaf, lock)?;
    policy.validate_lock(name, lock)
}

fn strict_lock(policy: &Policy, name: &str, wait: bool) -> Result<File> {
    if !matches!(name, PICKER | LOCK | CHOICES | COPY_LOCK) {
        return Err("invalid selected writable lock".into());
    }
    if policy.document_binding.is_no_documents() {
        return Err("document recipient unavailable".into());
    }
    if policy.document_binding.is_profile_v2() {
        let file = policy.private_lock_file(name)?;
        if wait {
            file.lock()?;
        } else {
            file.try_lock()
                .map_err(|_| "selected writable permission or picker is busy")?;
        }
        validate_lock(policy, name, &file)?;
        return Ok(file);
    }
    let (dir, profile_stamp) = profile(policy)?;
    let leaf = CString::new(name)?;
    let reopen = |pin: File| -> Result<File> {
        let stamp = named_empty(dir, profile_stamp.id.mount, &leaf, &pin)?;
        reopen_regular(&pin, stamp, libc::O_RDWR)
    };
    let file = match pin_named(dir, &leaf) {
        Ok(pin) => reopen(pin)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match open_at(
                dir,
                &leaf,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                0o600,
            ) {
                Ok(file) => {
                    // An exclusive new inode only; never chmod an old lock.
                    let id = Identity::read(&file)?;
                    if id.kind != libc::S_IFREG || id.mount != profile_stamp.id.mount {
                        return Err("invalid new writable permission lock".into());
                    }
                    let stamp = FileStamp::read(&file)?;
                    let meta = file.metadata()?;
                    if stamp.id != id
                        || stamp.uid != User::read()?.uid
                        || stamp.links != 1
                        || meta.len() != 0
                        || meta.mode() & 0o7777 & !0o600 != 0
                        || FileStamp::at(dir, &leaf)? != Some(stamp)
                        || FileStamp::read(&file)? != stamp
                    {
                        return Err("invalid new writable permission lock".into());
                    }
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    file
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    reopen(pin_named(dir, &leaf)?)?
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) => return Err(e.into()),
    };
    validate_lock(policy, name, &file)?;
    if wait {
        // Choices is acquired before any publisher guard, just as before.
        file.lock()?;
    } else {
        file.try_lock()
            .map_err(|_| "selected writable permission or picker is busy")?;
    }
    validate_lock(policy, name, &file)?;
    Ok(file)
}

pub(super) fn lock_documents(policy: &Policy) -> Result<File> {
    strict_lock(policy, LOCK, false)
}

fn bound_marker(policy: &Policy, name: &CStr) -> bool {
    [DocumentScope::Read, DocumentScope::Write]
        .into_iter()
        .any(|scope| {
            policy
                .document_binding
                .for_scope(scope)
                .is_ok_and(|r| r.marker_leaf() == name)
        })
}

fn marker_pin_named(policy: &Policy, name: &CStr) -> Result<Option<File>> {
    if !bound_marker(policy, name) {
        return Err("invalid selected document marker".into());
    }
    if policy.document_binding.is_profile_v2() {
        return crate::document_markers::pin_marker(policy, name.to_str()?);
    }
    let (dir, profile_stamp) = profile(policy)?;
    let pin = match pin_named(dir, name) {
        Ok(pin) => {
            named_empty(dir, profile_stamp.id.mount, name, &pin)?;
            Some(pin)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if FileStamp::at(dir, name)?.is_some() {
                return Err("writable permission marker changed".into());
            }
            None
        }
        Err(e) => return Err(e.into()),
    };
    if DirStamp::read(dir)? != profile_stamp {
        return Err("writable permission profile changed".into());
    }
    Ok(pin)
}

fn marker_pin(policy: &Policy) -> Result<Option<File>> {
    let recipient = policy.document_binding.for_scope(DocumentScope::Write)?;
    marker_pin_named(policy, recipient.marker_leaf())
}

fn same_marker_named(policy: &Policy, name: &CStr, expected: Option<&File>) -> Result<()> {
    if !bound_marker(policy, name) {
        return Err("invalid selected document marker".into());
    }
    // Keep the original held marker authoritative. Do not open any possibly
    // replaced entry (including a directory alias) during launch validation.
    let (dir, stamp) = profile(policy)?;
    match expected {
        Some(old) => {
            named_empty(dir, stamp.id.mount, name, old)?;
        }
        None if FileStamp::at(dir, name)?.is_none() => {}
        None => return Err("document marker changed; reopen the package".into()),
    }
    policy.validate_held_profile(dir)
}

pub(super) fn check_launch_selected(
    policy: &Policy,
    choices_name: &str,
    choices: &File,
    lock_name: &str,
    lock: &File,
    marker: &CStr,
    expected: Option<&File>,
) -> Result<()> {
    if !bound_marker(policy, marker) {
        return Err("invalid selected marker".into());
    }
    let dir = policy
        .profile
        .as_deref()
        .ok_or("missing held selected profile")?;
    let mount = DirStamp::read(dir)?.id.mount;
    // Exact selected-write/copy legacy lock contract remains 0600.
    named_empty(dir, mount, &CString::new(choices_name)?, choices)?;
    named_empty(dir, mount, &CString::new(lock_name)?, lock)?;
    match expected {
        Some(old) => {
            named_empty(dir, mount, marker, old)?;
        }
        None if FileStamp::at(dir, marker)?.is_none() => {}
        None => return Err("selected marker changed".into()),
    }
    Ok(())
}

pub(super) fn check_launch_copy(
    policy: &Policy,
    choices: &File,
    lock: &File,
    marker: Option<&File>,
) -> Result<()> {
    let recipient = policy.document_binding.for_scope(DocumentScope::Read)?;
    check_launch_selected(
        policy,
        CHOICES,
        choices,
        COPY_LOCK,
        lock,
        recipient.marker_leaf(),
        marker,
    )
}

fn same_marker(policy: &Policy, expected: Option<&File>) -> Result<()> {
    let recipient = policy.document_binding.for_scope(DocumentScope::Write)?;
    same_marker_named(policy, recipient.marker_leaf(), expected)
}

// These narrow wrappers share the audited native leaf/lock classification
// with the ephemeral file-copy flow. Its only marker observation is
// documents (presence or absence); it never calls the writer's publication
// or rollback logic. The existing write/picker contract is unchanged.
pub(super) fn lock_copy_documents(policy: &Policy) -> Result<File> {
    strict_lock(policy, COPY_LOCK, false)
        .map_err(|_| "selected document copy scope busy or unavailable".into())
}

pub(super) fn copy_marker_pin(policy: &Policy) -> Result<Option<File>> {
    let recipient = policy.document_binding.for_scope(DocumentScope::Read)?;
    marker_pin_named(policy, recipient.marker_leaf())
        .map_err(|_| "selected document copy marker not confirmed".into())
}

pub(super) fn check_copy_marker(policy: &Policy, lock: &File, marker: Option<&File>) -> Result<()> {
    let recipient = policy.document_binding.for_scope(DocumentScope::Read)?;
    validate_lock(policy, COPY_LOCK, lock)
        .and_then(|()| same_marker_named(policy, recipient.marker_leaf(), marker))
        .map_err(|_| "selected document copy lock or marker changed; reopen the package".into())
}

pub(super) fn copy_profile_inode(policy: &Policy) -> Result<(u64, u64)> {
    // Derive only from the already-held original digest profile FD. Never
    // open or close a duplicate of the snapshot-lease inode for this check.
    let meta = profile(policy)?.0.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

struct SelectionGuard {
    picker: File,
    documents: File,
    stamp: PublisherStamp,
    marker: Option<File>,
    native_marker: Option<crate::document_markers::MarkerWitness>,
}

impl SelectionGuard {
    fn check_locks(&self, policy: &Policy) -> Result<()> {
        validate_lock(policy, PICKER, &self.picker)?;
        validate_lock(policy, LOCK, &self.documents)
    }

    fn check_local(&self, policy: &Policy) -> Result<()> {
        self.check_locks(policy)?;
        if policy.document_binding.is_profile_v2() {
            self.native_marker
                .as_ref()
                .ok_or("missing exact writable marker witness")?
                .validate(policy)?;
        }
        same_marker(policy, self.marker.as_ref())
    }

    fn check_published(&self, policy: &Policy, marker: &File) -> Result<()> {
        self.check_locks(policy)?;
        same_marker(policy, Some(marker))
    }

    fn authorize(&self, policy: &Policy, publisher: &[u8; 32]) -> Result<File> {
        // Reverse of the initial publisher -> try document-lock order.
        // Never wait for publisher trust while holding the picker/scope lock.
        let guard = policy.selection_publisher_guard(&self.stamp, Some(publisher))?;
        self.check_local(policy)?;
        Ok(guard)
    }

    fn authorize_reduction(&self, policy: &Policy, publisher: &[u8; 32]) -> Result<Option<File>> {
        if policy.document_binding.is_profile_v2() {
            self.authorize(policy, publisher).map(Some)
        } else {
            Ok(None)
        }
    }
}

// Prepare the exact private empty marker out of public view. A single
// fd-relative NOREPLACE is the sole publication attempt. Afterwards only
// sync/confirm the held directory and exact inode: no rollback or destructor
// unlinks a name after an indeterminate publication. Never repair the old marker.
struct MarkerStage {
    name: CString,
    file: File,
}

impl MarkerStage {
    fn prepare(policy: &Policy, guard: &SelectionGuard) -> Result<Self> {
        guard.check_local(policy)?;
        if guard.marker.is_some() {
            return Err("writable permission already enabled".into());
        }
        let (dir, parent) = profile(policy)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| "cannot prepare writable permission marker")?;
        let name = CString::new(format!(
            ".bundle-writable-marker-{:032x}",
            u128::from_be_bytes(random)
        ))?;
        let file = open_at(
            dir,
            &name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )?;
        if policy.document_binding.is_profile_v2()
            && !matches!(Identity::read(&file), Ok(id) if !id.same_inode(parent.id))
        {
            std::mem::forget(file);
            return Err(NOT_CONFIRMED.into());
        }
        let stage = Self { name, file };
        let prepared = (|| -> Result<()> {
            stage
                .file
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
            stage.file.sync_all()?;
            stage.check(policy)?;
            // Make the containing digest entry durable in its exact held
            // parent before publishing authority. Reuse the same profile FD
            // and parent-sync protocol as required decisions; never reopen
            // the leased digest directory. Slow sync is outside publisher lock.
            policy.sync_required_directory(profile(policy)?.0)?;
            stage.check(policy)?;
            guard.check_local(policy)
        })();
        if let Err(error) = prepared {
            stage.discard(policy, guard);
            return Err(error);
        }
        Ok(stage)
    }

    fn check(&self, policy: &Policy) -> Result<()> {
        let (dir, stamp) = profile(policy)?;
        named_empty(dir, stamp.id.mount, &self.name, &self.file)?;
        Ok(())
    }

    fn discard(&self, policy: &Policy, guard: &SelectionGuard) {
        // Only before any publication attempt and with the unchanged local
        // authority. If identity cannot be proven, retain the private name.
        // Like other user-local permission writers, this assumes the account
        // itself is not racing malicious namespace changes.
        if guard.check_local(policy).is_err() {
            return;
        }
        let discard = || -> Result<()> {
            let (dir, parent) = profile(policy)?;
            let id = Identity::read(&self.file)?;
            if id.kind != libc::S_IFREG || id.mount != parent.id.mount {
                return Err("prepared writable permission marker changed".into());
            }
            let stamp = FileStamp::read(&self.file)?;
            let meta = self.file.metadata()?;
            // Permit the originally exclusive empty stage to have a more
            // restrictive mode if preparation failed at fchmod. Never
            // unlink an unclassified leaf, nested mount or changed inode.
            if stamp.id != id
                || stamp.uid != User::read()?.uid
                || stamp.links != 1
                || meta.len() != 0
                || meta.mode() & 0o7777 & !0o600 != 0
                || FileStamp::at(dir, &self.name)? != Some(stamp)
                || FileStamp::read(&self.file)? != stamp
            {
                return Err("prepared writable permission marker changed".into());
            }
            // SAFETY: same held directory and known single leaf. No recursion.
            if unsafe { libc::unlinkat(dir.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        };
        let _ = discard();
    }

    fn publish(
        self,
        policy: &Policy,
        guard: &SelectionGuard,
        attempted: &mut bool,
    ) -> Result<(File, bool)> {
        let checked = (|| -> Result<_> {
            guard.check_local(policy)?;
            self.check(policy)?;
            let dir = profile(policy)?.0;
            let recipient = policy.document_binding.for_scope(DocumentScope::Write)?;
            Ok((dir, recipient))
        })();
        let (dir, recipient) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                self.discard(policy, guard);
                return Err(error);
            }
        };
        *attempted = true;
        // SAFETY: exact held directory and two known single leaves. Never
        // overwrite a marker or retry an uncertain rename. The caller
        // must not roll back any portal rights after this attempt, even if
        // the subsequent sync or exact marker confirmation fails.
        let acknowledged = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                self.name.as_ptr(),
                dir.as_raw_fd(),
                recipient.marker_leaf().as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0;
        // Retain the original inode even after a nonzero/ambiguous return.
        // A safe post-attempt sync/observation cannot turn that into a
        // successful publication claim. Do not retry or unlink either name.
        Ok((self.file, acknowledged))
    }
}

impl Policy {
    /// The user's host chooser confirms one existing writable file, including
    /// the exact supplied file when present. No implied consent, broad picker
    /// result, or host directory is accepted. Only an explicitly declared
    /// optional write scope of the exact signed trusted build is eligible.
    pub fn choose_writable_selected<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        exact: Option<&Path>,
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedWritable<'p>> {
        // SAFETY: credential queries take no arguments.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        manifest.validate()?;
        if uid == 0
            || uid != euid
            || self.app_id != manifest.id
            || &self.digest != digest
            || !manifest
                .permission
                .as_ref()
                .is_some_and(|r| r.optional.documents_write)
            || manifest.required(SCOPE)
            || !self.requested.contains(&SCOPE)
            || self.required.iter().any(|name| name == SCOPE.name())
        {
            return Err("selected write requires the verified signed non-root build's optional documents-write scope".into());
        }
        if let Some(path) = exact {
            selected::validate_path(path)?;
        }
        self.revalidate_system_profile()?;
        let before_commit = || {
            self.validate_document_root()?;
            before_commit()
        };
        before_commit()?;
        let recipient = self.document_binding.for_permission(SCOPE)?;
        let literal = self
            .system
            .as_ref()
            .map_or(self.base.as_path(), |proof| proof.base());
        let state_root = literal.parent().ok_or("missing profile root")?.to_owned();
        // The legacy choose/reserve operations use this same picker lock.
        // This explicit exact-file path additionally holds the write-scope
        // lock throughout selection, making withdrawals report busy rather
        // than allowing a delayed consent to re-enable revoked access.
        let acquire = |stamp| -> Result<SelectionGuard> {
            profile(self)?;
            let picker = strict_lock(self, PICKER, false)?;
            let documents = lock_documents(self)?;
            Ok(SelectionGuard {
                picker,
                documents,
                stamp,
                marker: marker_pin(self)?,
                native_marker: if self.document_binding.is_profile_v2() {
                    Some(crate::document_markers::MarkerWitness::capture(
                        self,
                        recipient.marker(),
                    )?)
                } else {
                    None
                },
            })
        };
        let mut guard = if self.document_binding.is_profile_v2() {
            let stamp = self.with_captured_publisher(Some(publisher), Ok)?;
            let guard = acquire(stamp)?;
            drop(guard.authorize(self, publisher)?);
            guard
        } else {
            self.with_captured_publisher(Some(publisher), acquire)?
        };
        let label = format!(
            "{} · Доверенный издатель SHA-256: {} · Сборка SHA-256: {}",
            self.app_id,
            digest_key(publisher),
            digest_key(digest)
        );
        // No publisher lock during user interaction or full system admission.
        before_commit()?;
        guard.check_local(self)?;
        // The selected source/exclusion walker must never open a duplicate
        // of our POSIX snapshot-lease inode, even through a different mount.
        let leased = profile(self)?.0.metadata()?;
        let source = selected::select(
            &label,
            state_root,
            exact,
            (leased.dev(), leased.ino()),
            self.bus_context()?,
        )?;
        drop(guard.authorize(self, publisher)?);
        let export = selected::commit(
            recipient.id(),
            guard.marker.is_none(),
            source,
            || {
                before_commit()?;
                guard.check_local(self)
            },
            || guard.authorize(self, publisher),
            || guard.authorize_reduction(self, publisher),
        )?;
        // Construct all paths and revalidate the source/portal before
        // publishing the local marker. No slow work under publisher lock.
        let mut marker_stage = None;
        let mut attempted = false;
        let result = (|| -> Result<_> {
            let path = virtual_path(&export)?;
            export.revalidate(&|| {
                before_commit()?;
                guard.check_local(self)
            })?;
            if self.document_binding.is_profile_v2() {
                let authority = guard.authorize(self, publisher)?;
                let original = guard
                    .native_marker
                    .as_ref()
                    .ok_or("missing exact writable marker")?;
                let published = if original.enabled() {
                    None
                } else {
                    attempted = true;
                    Some(original.publish(self)?)
                };
                drop(authority);
                if let Some(marker) = &published {
                    marker.sync_published(self)?;
                }
                before_commit()?;
                let _authority = self.selection_publisher_guard(&guard.stamp, Some(publisher))?;
                guard.check_locks(self)?;
                let witness = published.as_ref().unwrap_or(original);
                let marker = witness.clone_pin(self)?;
                let witness = match published {
                    Some(witness) => witness,
                    None => guard.native_marker.take().ok_or("missing marker witness")?,
                };
                return Ok((path, marker, Some(witness)));
            }
            if guard.marker.is_none() {
                marker_stage = Some(MarkerStage::prepare(self, &guard)?);
            }
            before_commit()?;
            let authority = guard.authorize(self, publisher)?;
            let (marker, acknowledged) = if let Some(existing) = &guard.marker {
                (existing.try_clone()?, true)
            } else {
                marker_stage
                    .take()
                    .ok_or("missing prepared writable marker")?
                    .publish(self, &guard, &mut attempted)?
            };
            drop(authority);
            if attempted {
                // The syscall result alone is not a durable and confirmed
                // choice. The original picker/document locks remain held;
                // never wait on disk under the publisher guard. Even an
                // ambiguous attempt may be synced/observed, never retried
                // or promoted to success on the basis of that observation.
                guard.check_locks(self)?;
                if acknowledged {
                    guard.check_published(self, &marker)?;
                }
                profile(self)?.0.sync_all()?;
                guard.check_published(self, &marker)?;
                if !acknowledged {
                    return Err(NOT_CONFIRMED.into());
                }
                before_commit()?;
                let _authority = self.selection_publisher_guard(&guard.stamp, Some(publisher))?;
                guard.check_published(self, &marker)?;
            }
            Ok((path, marker, None))
        })();
        let (sandbox_path, marker, native_marker) = match result {
            Ok(value) => value,
            Err(_) => {
                if !attempted {
                    if let Some(stage) = &marker_stage {
                        stage.discard(self, &guard);
                    }
                    // Definite pre-publication failure: only the known-new
                    // exact recipient entry may be rolled back by the backend.
                    // If local authority changed, preserve it for inspection.
                    if guard.check_local(self).is_ok() {
                        let _ = export.rollback(
                            || {
                                before_commit()?;
                                guard.check_local(self)
                            },
                            || guard.authorize_reduction(self, publisher),
                        );
                    }
                }
                // An ambiguous marker publication, old or reused grant is
                // never removed to guess at an earlier state.
                return Err(NOT_CONFIRMED.into());
            }
        };
        Ok(SelectedWritable {
            policy: self,
            manifest,
            publisher: *publisher,
            stamp: guard.stamp,
            export,
            digest: *digest,
            marker,
            native_marker,
            sandbox_path,
        })
    }
}

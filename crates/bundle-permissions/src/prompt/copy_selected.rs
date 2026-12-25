//! One explicit, launch-local read-only file copy. No Documents Portal export,
//! saved grant, marker, or profile data is created by this consent. Only the
//! anonymous sealed snapshot survives the picker/source phase.
use super::{PublisherStamp, writable_selected as native};
use crate::{
    Policy, digest_key,
    documents::{read_copy, writable::safe_basename},
    system_profile::Identity,
};
use bundle_core::{Manifest, Permission, Result};
use std::{
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

const SCOPE: Permission = Permission::Documents;
const MAX_COPIES: usize = 16;

/// Non-cloneable authority for the exact verified build and one sealed copy.
/// The optional marker pin witnesses the existing local Documents decision,
/// not a source of authority: a missing marker is valid and remains missing.
/// No raw source or portal descriptor is retained in this proof.
pub struct SelectedCopy<'p> {
    pub(super) policy: &'p Policy,
    pub(super) manifest: &'p Manifest,
    pub(super) publisher: [u8; 32],
    pub(super) stamp: PublisherStamp,
    digest: [u8; 32],
    marker: Option<File>,
    native_marker: Option<crate::document_markers::MarkerWitness>,
    snapshot: read_copy::CopySnapshot,
    sandbox_path: PathBuf,
}

impl SelectedCopy<'_> {
    /// Read-only virtual identity of this exact opaque selected copy.
    #[doc(hidden)]
    pub fn sandbox_path(&self) -> &Path {
        &self.sandbox_path
    }

    pub(super) fn check_receipt(&self) -> Result<()> {
        if self.policy.document_binding.is_profile_v2() {
            self.native_marker
                .as_ref()
                .ok_or("missing exact copy marker witness")?
                .validate(self.policy)?;
        }
        if self.digest != self.policy.digest
            || self.manifest.id != self.policy.app_id
            || !self
                .manifest
                .permission
                .as_ref()
                .is_some_and(|r| r.optional.documents)
            || self.manifest.required(SCOPE)
            || virtual_path(&self.snapshot)? != self.sandbox_path
        {
            return Err("copy receipt does not match the selected file or verified package".into());
        }
        // Metadata, seals and current offset of an already anonymous memfd.
        // No source, portal, content read or user interaction.
        self.snapshot.revalidate()
    }

    pub(super) fn check_launch_local(&self, choices: &File, lock: &File) -> Result<()> {
        native::check_launch_copy(self.policy, choices, lock, self.marker.as_ref())
    }

    pub(super) fn verified_file(&self) -> Result<File> {
        self.check_receipt()?;
        let file = self.snapshot.file().try_clone()?;
        self.check_staged(&file)?;
        Ok(file)
    }

    pub(super) fn check_staged(&self, staged: &File) -> Result<()> {
        self.check_receipt()?;
        check_snapshot_stage(&self.snapshot, staged)
    }
}

/// Ordered, separately sealed copies for a single explicit launch. No
/// snapshot, path or partial subset is exposed until the entire receipt has
/// been checked. As for a single copy, saved Documents is only a witness.
pub struct SelectedCopies<'p> {
    pub(super) policy: &'p Policy,
    pub(super) manifest: &'p Manifest,
    pub(super) publisher: [u8; 32],
    pub(super) stamp: PublisherStamp,
    digest: [u8; 32],
    marker: Option<File>,
    native_marker: Option<crate::document_markers::MarkerWitness>,
    snapshots: Vec<read_copy::CopySnapshot>,
    sandbox_paths: Vec<PathBuf>,
}

impl SelectedCopies<'_> {
    /// Read-only ordered virtual identities of the complete opaque batch.
    #[doc(hidden)]
    pub fn sandbox_paths(&self) -> &[PathBuf] {
        &self.sandbox_paths
    }

    pub(super) fn check_receipts(&self) -> Result<()> {
        if self.policy.document_binding.is_profile_v2() {
            self.native_marker
                .as_ref()
                .ok_or("missing exact copy marker witness")?
                .validate(self.policy)?;
        }
        if self.digest != self.policy.digest
            || self.manifest.id != self.policy.app_id
            || !self
                .manifest
                .permission
                .as_ref()
                .is_some_and(|r| r.optional.documents)
            || self.manifest.required(SCOPE)
            || !(1..=MAX_COPIES).contains(&self.snapshots.len())
            || self.snapshots.len() != self.sandbox_paths.len()
        {
            return Err("copies receipt does not match the complete verified selection".into());
        }
        // The backend verifies the complete count, aggregate logical length,
        // distinct sealed memfd/FD identities, current user and exact offsets.
        // This is bounded metadata only, not any original source access.
        read_copy::validate_snapshots(&self.snapshots)?;
        for (index, (snapshot, path)) in self.snapshots.iter().zip(&self.sandbox_paths).enumerate()
        {
            if numbered_virtual_path(index, snapshot)?.as_os_str() != path.as_os_str() {
                return Err("numbered copy receipt changed or reordered".into());
            }
        }
        Ok(())
    }

    pub(super) fn check_launch_local(&self, choices: &File, lock: &File) -> Result<()> {
        native::check_launch_copy(self.policy, choices, lock, self.marker.as_ref())
    }

    pub(super) fn verified_files(&self) -> Result<(File, Vec<File>)> {
        self.check_receipts()?;
        let files = self
            .snapshots
            .iter()
            .map(|snapshot| snapshot.file().try_clone())
            .collect::<std::io::Result<Vec<File>>>()?;
        let mut files = files.into_iter();
        let first = files.next().ok_or("empty staged copy set")?;
        let tail: Vec<File> = files.collect();
        self.check_staged(&first, &tail)?;
        Ok((first, tail))
    }

    pub(super) fn check_staged(&self, first: &File, tail: &[File]) -> Result<()> {
        self.check_receipts()?;
        // Never let zip truncate a missing or extra staged FD. Every
        // position must be the direct clone of that exact original memfd.
        if tail.len().checked_add(1) != Some(self.snapshots.len()) {
            return Err("incomplete staged document copy set".into());
        }
        for (snapshot, file) in self
            .snapshots
            .iter()
            .zip(std::iter::once(first).chain(tail))
        {
            check_batch_snapshot_stage(snapshot, file)?;
        }
        Ok(())
    }
}

fn check_snapshot_stage(snapshot: &read_copy::CopySnapshot, staged: &File) -> Result<()> {
    let original = snapshot.file();
    let a = original.metadata()?;
    let b = staged.metadata()?;
    // The staged descriptor is a clone of the exact sealed snapshot, not
    // a fresh name lookup. Compare the same metadata and mount identity.
    if Identity::read(original)? != Identity::read(staged)?
        || (
            a.dev(),
            a.ino(),
            a.len(),
            a.mode(),
            a.nlink(),
            a.uid(),
            a.gid(),
        ) != (
            b.dev(),
            b.ino(),
            b.len(),
            b.mode(),
            b.nlink(),
            b.uid(),
            b.gid(),
        )
    {
        return Err("staged document copy changed".into());
    }
    // SAFETY: live regular memfd, fd flags and SEEK_CUR only. No reset or
    // read of the shared open-file offset. The snapshot's revalidation
    // already confirms the seals on this identical inode.
    let flags = unsafe { libc::fcntl(staged.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || flags & libc::FD_CLOEXEC == 0
        || unsafe { libc::lseek(staged.as_raw_fd(), 0, libc::SEEK_CUR) } != 0
    {
        return Err("staged document copy descriptor changed".into());
    }
    Ok(())
}

fn check_batch_snapshot_stage(snapshot: &read_copy::CopySnapshot, staged: &File) -> Result<()> {
    check_snapshot_stage(snapshot, staged)?;
    let original = snapshot.file();
    if staged.as_raw_fd() == original.as_raw_fd() {
        return Err("staged document copy is not a separate descriptor".into());
    }
    // SAFETY: both FDs already denote the same exact sealed regular memfd.
    // These are constant-size read-only status/seal queries, not byte I/O.
    let original_flags = unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GETFL) };
    let staged_flags = unsafe { libc::fcntl(staged.as_raw_fd(), libc::F_GETFL) };
    let original_seals = unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GET_SEALS) };
    let staged_seals = unsafe { libc::fcntl(staged.as_raw_fd(), libc::F_GET_SEALS) };
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if staged_flags < 0
        || original_flags != staged_flags
        || staged_flags & libc::O_ACCMODE != libc::O_RDWR
        || staged_flags & libc::O_PATH != 0
        || staged_seals < 0
        || original_seals != staged_seals
        || staged_seals & required != required
    {
        return Err("staged document copy status or seals changed".into());
    }
    Ok(())
}

fn virtual_path(snapshot: &read_copy::CopySnapshot) -> Result<PathBuf> {
    let name = snapshot.basename();
    if name.contains('/') || safe_basename(Path::new(name))? != name {
        return Err("invalid virtual document copy name".into());
    }
    // SAFETY: geteuid takes no arguments. The selected snapshot also checks
    // the current non-root account identity.
    let uid = unsafe { libc::geteuid() };
    Ok(PathBuf::from(format!(
        "/run/user/{uid}/bundle-file-copy/{name}"
    )))
}

fn numbered_virtual_path(index: usize, snapshot: &read_copy::CopySnapshot) -> Result<PathBuf> {
    if index >= MAX_COPIES {
        return Err("invalid document copy number".into());
    }
    let name = snapshot.basename();
    if name.contains('/') || safe_basename(Path::new(name))? != name {
        return Err("invalid virtual document copy name".into());
    }
    // SAFETY: geteuid takes no arguments; snapshot validation separately
    // binds the actual non-root user. Each response position is unique even
    // if two different accepted files have the same visible basename.
    let uid = unsafe { libc::geteuid() };
    Ok(PathBuf::from(format!(
        "/run/user/{uid}/bundle-file-copy/{:02}/{name}",
        index + 1
    )))
}

struct SelectionGuard {
    lock: File,
    marker: Option<File>,
    native_marker: Option<crate::document_markers::MarkerWitness>,
    stamp: PublisherStamp,
}

impl SelectionGuard {
    fn acquire(policy: &Policy, publisher: &[u8; 32]) -> Result<Self> {
        // Publisher -> try exact documents scope. Retain the scope over the
        // interaction and source copy, not the publisher guard.
        let acquire = |stamp| -> Result<Self> {
            let lock = native::lock_copy_documents(policy)?;
            let marker = native::copy_marker_pin(policy)?;
            let native_marker = if policy.document_binding.is_profile_v2() {
                Some(crate::document_markers::MarkerWitness::capture(
                    policy,
                    policy.document_binding.for_permission(SCOPE)?.marker(),
                )?)
            } else {
                None
            };
            Ok(Self {
                lock,
                marker,
                native_marker,
                stamp,
            })
        };
        if policy.document_binding.is_profile_v2() {
            let stamp = policy.with_captured_publisher(Some(publisher), Ok)?;
            let guard = acquire(stamp)?;
            drop(guard.authorize(policy, publisher)?);
            Ok(guard)
        } else {
            policy.with_captured_publisher(Some(publisher), acquire)
        }
    }

    fn authorize(&self, policy: &Policy, publisher: &[u8; 32]) -> Result<File> {
        // Reverse of normal publisher -> try scope acquisition: never wait
        // on trust while retaining the document selection lock.
        let guard = policy.selection_publisher_guard(&self.stamp, Some(publisher))?;
        native::check_copy_marker(policy, &self.lock, self.marker.as_ref())?;
        if policy.document_binding.is_profile_v2() {
            self.native_marker
                .as_ref()
                .ok_or("missing exact copy marker witness")?
                .validate(policy)?;
        }
        Ok(guard)
    }
}

impl Policy {
    fn validate_copy_request(&self, manifest: &Manifest, digest: &[u8; 32]) -> Result<()> {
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
                .is_some_and(|r| r.optional.documents)
            || manifest.required(SCOPE)
            || !self.requested.contains(&SCOPE)
            || self.required.iter().any(|name| name == SCOPE.name())
        {
            return Err(
                "document copy requires the exact signed non-root build's optional documents scope"
                    .into(),
            );
        }
        self.revalidate_system_profile()
    }

    fn copy_state_root(&self) -> Result<PathBuf> {
        let literal = self
            .system
            .as_ref()
            .map_or(self.base.as_path(), |proof| proof.base());
        Ok(literal.parent().ok_or("missing profile root")?.to_owned())
    }

    /// One explicit picker selection authorizes only a bounded read-only
    /// copy for this launch. It needs the grouped optional Documents
    /// declaration, a signed locally trusted exact build, and unchanged
    /// local scope witness. It never changes saved permission state.
    pub fn choose_copy_document<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopy<'p>> {
        self.choose_copy_document_inner(manifest, digest, publisher, None, before_commit)
    }

    /// A proposed path is not consent. Pin its metadata before the separate
    /// host chooser and require that the user confirms the exact same file.
    /// The public bare picker retains its existing behavior.
    pub fn choose_copy_document_path<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        exact: &Path,
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopy<'p>> {
        self.choose_copy_document_inner(manifest, digest, publisher, Some(exact), before_commit)
    }

    fn choose_copy_document_inner<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        exact: Option<&Path>,
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopy<'p>> {
        // Reject an invalid proposal lexically before policy, profile or lock
        // work even when a direct library caller bypasses runtime parsing.
        if let Some(path) = exact {
            read_copy::validate_exact_copy_path(path)?;
        }
        self.validate_copy_request(manifest, digest)?;
        before_commit()?;
        let state_root = self.copy_state_root()?;
        let guard = SelectionGuard::acquire(self, publisher)?;
        let profile_inode = native::copy_profile_inode(self)?;
        let label = format!(
            "{} · Только чтение одной копии (до 64 МиБ) · Доверенный издатель SHA-256: {} · Сборка SHA-256: {}",
            self.app_id,
            digest_key(publisher),
            digest_key(digest)
        );
        // System admission and the exact trust/marker witness are rechecked
        // before either showing the bare chooser or pinning a proposal.
        // Neither publisher guard nor full system check spans source I/O.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        let prepared = if let Some(path) = exact {
            // Metadata-only pin of the exact proposed file before any chooser.
            // The backend's next step checks that the accepted URI names
            // this very path and the same original verified source, without
            // opening for data or looking up an alternative selected file.
            let proposed =
                read_copy::prepare_proposed(path, state_root, profile_inode, self.bus_context()?)?;
            before_commit()?;
            drop(guard.authorize(self, publisher)?);
            // The backend uses distinct explicit confirmation wording for
            // the proposed path, in addition to the same build identity.
            read_copy::confirm_proposed(&label, proposed, self.bus_context()?)?
        } else {
            let picked = read_copy::select(&label, profile_inode, self.bus_context()?)?;
            read_copy::prepare(picked, state_root)?
        };

        // The accepted source is now only a pinned metadata observation.
        // Recheck the same system admission, publisher stamp and local
        // marker immediately before allowing any open/read of file contents.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        let snapshot = read_copy::seal(prepared)?;
        let sandbox_path = virtual_path(&snapshot)?;
        snapshot.revalidate()?;

        // No original source or host pathname survives seal. A changed
        // publisher or marker aborts without copying data into the profile,
        // granting any portal entry or replaying a previous consent.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        Ok(SelectedCopy {
            policy: self,
            manifest,
            publisher: *publisher,
            stamp: guard.stamp,
            digest: *digest,
            marker: guard.marker,
            native_marker: guard.native_marker,
            snapshot,
            sandbox_path,
        })
    }

    /// A single explicit native media file, already mounted in the narrow
    /// protected account volume path. No host mount, persistent document
    /// grant or raw media file handle enters the launch receipt.
    pub fn choose_media_copy_document<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopy<'p>> {
        self.choose_media_copy_document_inner(manifest, digest, publisher, None, before_commit)
    }

    /// Propose exactly one media file before the independent chooser. The
    /// same pinned original proof must be explicitly confirmed; no fallback
    /// to the HOME copy or generic Documents Portal export.
    pub fn choose_media_copy_document_path<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        exact: &Path,
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopy<'p>> {
        self.choose_media_copy_document_inner(
            manifest,
            digest,
            publisher,
            Some(exact),
            before_commit,
        )
    }

    fn choose_media_copy_document_inner<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        exact: Option<&Path>,
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopy<'p>> {
        if let Some(path) = exact {
            read_copy::validate_exact_media_copy_path(path)?;
        }
        crate::system_profile::User::read()?;
        // Reuse the existing exact signed verified grouped optional
        // Documents consent, not a new persistent media permission.
        self.validate_copy_request(manifest, digest)?;
        before_commit()?;
        let state_root = self.copy_state_root()?;
        let guard = SelectionGuard::acquire(self, publisher)?;
        let profile_inode = native::copy_profile_inode(self)?;
        let label = format!(
            "{} · Только чтение одной копии с уже смонтированного FAT/exFAT носителя (до 64 МиБ) · Доверенный издатель SHA-256: {} · Сборка SHA-256: {}",
            self.app_id,
            digest_key(publisher),
            digest_key(digest)
        );
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        let prepared = if let Some(path) = exact {
            // Metadata-only pin of the original native mount/source before
            // the chooser. The selected path must be the same raw path.
            let proposed = read_copy::prepare_proposed_media(
                path,
                state_root,
                profile_inode,
                self.bus_context()?,
            )?;
            before_commit()?;
            drop(guard.authorize(self, publisher)?);
            read_copy::confirm_proposed_media(&label, proposed, self.bus_context()?)?
        } else {
            let picked = read_copy::select_media(&label, profile_inode, self.bus_context()?)?;
            read_copy::prepare_media(picked, state_root)?
        };

        // Only after explicit independent acceptance and a fresh exact
        // root/trust/marker check can the typed original be opened for
        // content. The two-pass read and mount checks hold no publisher lock.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        let snapshot = read_copy::seal_media(prepared)?;
        let sandbox_path = virtual_path(&snapshot)?;
        snapshot.revalidate()?;

        // The media source and its path/volume/account pins have been
        // consumed. Authorize only the original sealed snapshot receipt;
        // the normal launch path also rechecks these same local guards.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        Ok(SelectedCopy {
            policy: self,
            manifest,
            publisher: *publisher,
            stamp: guard.stamp,
            digest: *digest,
            marker: guard.marker,
            native_marker: guard.native_marker,
            snapshot,
            sandbox_path,
        })
    }

    /// One explicit multi-file chooser, one selection in response order,
    /// and an all-or-nothing bounded set of anonymous read-only copies.
    /// No path proposals, permanent portal grants or permission writes.
    pub fn choose_copy_documents<'p>(
        &'p self,
        manifest: &'p Manifest,
        digest: &[u8; 32],
        publisher: &[u8; 32],
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<SelectedCopies<'p>> {
        self.validate_copy_request(manifest, digest)?;
        before_commit()?;
        let state_root = self.copy_state_root()?;
        let guard = SelectionGuard::acquire(self, publisher)?;
        let profile_inode = native::copy_profile_inode(self)?;
        let label = format!(
            "{} · Только чтение 1–16 копий (всего до 64 МиБ) · Доверенный издатель SHA-256: {} · Сборка SHA-256: {}",
            self.app_id,
            digest_key(publisher),
            digest_key(digest)
        );
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        let picked = read_copy::select_many(&label, profile_inode, self.bus_context()?)?;
        let prepared = read_copy::prepare_many(picked, state_root)?;

        // The entire selection is now metadata-pinned and bounded before
        // opening any source for content. A single fresh root/trust/marker
        // check authorizes the complete copy; no slow operation under it.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        let snapshots = read_copy::seal_many(prepared)?;
        read_copy::validate_snapshots(&snapshots)?;
        if !(1..=MAX_COPIES).contains(&snapshots.len()) {
            return Err("invalid complete selected copy set".into());
        }
        let sandbox_paths = snapshots
            .iter()
            .enumerate()
            .map(|(index, snapshot)| numbered_virtual_path(index, snapshot))
            .collect::<Result<Vec<_>>>()?;

        // Every original source is gone. A failed final trust/marker check
        // drops the whole sealed vector without a partial receipt or grant.
        before_commit()?;
        drop(guard.authorize(self, publisher)?);
        Ok(SelectedCopies {
            policy: self,
            manifest,
            publisher: *publisher,
            stamp: guard.stamp,
            digest: *digest,
            marker: guard.marker,
            native_marker: guard.native_marker,
            snapshots,
            sandbox_paths,
        })
    }
}

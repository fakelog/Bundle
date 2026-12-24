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
    snapshot: read_copy::CopySnapshot,
    sandbox_path: PathBuf,
}

impl SelectedCopy<'_> {
    pub(super) fn sandbox_path(&self) -> &Path {
        &self.sandbox_path
    }

    pub(super) fn check_receipt(&self) -> Result<()> {
        if self.digest != self.policy.digest
            || self.manifest.id != self.policy.app_id
            || !self.manifest.permission.as_ref().is_some_and(|r| r.optional.documents)
            || self.manifest.required(SCOPE)
            || virtual_path(&self.snapshot)? != self.sandbox_path
        {
            return Err("copy receipt does not match the selected file or verified package".into());
        }
        // Metadata, seals and current offset of an already anonymous memfd.
        // No source, portal, content read or user interaction.
        self.snapshot.revalidate()
    }

    pub(super) fn check_local(&self, choices: &File, lock: &File) -> Result<()> {
        native::check_copy_choices(self.policy, choices)?;
        native::check_copy_marker(self.policy, lock, self.marker.as_ref())
    }

    pub(super) fn verified_file(&self) -> Result<File> {
        self.check_receipt()?;
        let file = self.snapshot.file().try_clone()?;
        self.check_staged(&file)?;
        Ok(file)
    }

    pub(super) fn check_staged(&self, staged: &File) -> Result<()> {
        self.check_receipt()?;
        let original = self.snapshot.file();
        let a = original.metadata()?;
        let b = staged.metadata()?;
        // The staged descriptor is a clone of the exact sealed snapshot, not
        // a fresh name lookup. Compare the same metadata and mount identity.
        if Identity::read(original)? != Identity::read(staged)?
            || (a.dev(), a.ino(), a.len(), a.mode(), a.nlink(), a.uid(), a.gid())
                != (b.dev(), b.ino(), b.len(), b.mode(), b.nlink(), b.uid(), b.gid())
        {
            return Err("staged document copy changed".into());
        }
        // SAFETY: live regular memfd, fd flags and SEEK_CUR only. No reset or
        // read of the shared open-file offset. The snapshot's revalidation
        // already confirms the seals on this identical inode.
        let flags = unsafe { libc::fcntl(staged.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 || flags & libc::FD_CLOEXEC == 0
            || unsafe { libc::lseek(staged.as_raw_fd(), 0, libc::SEEK_CUR) } != 0
        {
            return Err("staged document copy descriptor changed".into());
        }
        Ok(())
    }
}

fn virtual_path(snapshot: &read_copy::CopySnapshot) -> Result<PathBuf> {
    let name = snapshot.basename();
    if name.contains('/') || safe_basename(Path::new(name))? != name {
        return Err("invalid virtual document copy name".into());
    }
    // SAFETY: geteuid takes no arguments. The selected snapshot also checks
    // the current non-root account identity.
    let uid = unsafe { libc::geteuid() };
    Ok(PathBuf::from(format!("/run/user/{uid}/bundle-file-copy/{name}")))
}

struct SelectionGuard {
    lock: File,
    marker: Option<File>,
    stamp: PublisherStamp,
}

impl SelectionGuard {
    fn authorize(&self, policy: &Policy, publisher: &[u8; 32]) -> Result<File> {
        // Reverse of normal publisher -> try scope acquisition: never wait
        // on trust while retaining the document selection lock.
        let guard = policy.selection_publisher_guard(&self.stamp, Some(publisher))?;
        native::check_copy_marker(policy, &self.lock, self.marker.as_ref())?;
        Ok(guard)
    }
}

impl Policy {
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
        // SAFETY: credential queries take no arguments.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        manifest.validate()?;
        if uid == 0 || uid != euid
            || self.app_id != manifest.id || &self.digest != digest
            || !manifest.permission.as_ref().is_some_and(|r| r.optional.documents)
            || manifest.required(SCOPE)
            || !self.requested.contains(&SCOPE)
            || self.required.iter().any(|name| name == SCOPE.name())
        {
            return Err("document copy requires the exact signed non-root build's optional documents scope".into());
        }
        self.revalidate_system_profile()?;
        before_commit()?;
        let literal = self.system.as_ref().map_or(self.base.as_path(), |proof| proof.base());
        let state_root = literal.parent().ok_or("missing profile root")?.to_owned();
        // Publisher -> try exact documents scope. Hold only this scope across
        // the chooser and complete copy. No prompt/source I/O under publisher.
        let guard = self.with_launch_publisher(Some(publisher), false, || {
            let lock = native::lock_copy_documents(self)?;
            let marker = native::copy_marker_pin(self)?;
            let stamp = PublisherStamp::read(self, Some(publisher))?;
            Ok(SelectionGuard { lock, marker, stamp })
        })?;
        let profile_inode = native::copy_profile_inode(self)?;
        let label = format!(
            "{} · Только чтение одной копии (до 64 МиБ) · Доверенный издатель SHA-256: {} · Сборка SHA-256: {}",
            self.app_id, digest_key(publisher), digest_key(digest)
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
            let proposed = read_copy::prepare_proposed(path, state_root, profile_inode)?;
            before_commit()?;
            drop(guard.authorize(self, publisher)?);
            // The backend uses distinct explicit confirmation wording for
            // the proposed path, in addition to the same build identity.
            read_copy::confirm_proposed(&label, proposed)?
        } else {
            let picked = read_copy::select(&label, profile_inode)?;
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
            policy: self, manifest, publisher: *publisher, stamp: guard.stamp,
            digest: *digest, marker: guard.marker, snapshot, sandbox_path,
        })
    }
}

//! Proof of the actual native local profile route and its held descriptors.
//! The root name participates in recipient identity, never in a grant decision.
//! No new opening of the digest directory, even through an alias.
use crate::{
    Policy, digest_key,
    profile_route::Route,
    system_profile::{DirStamp, Proc, User},
};
use bundle_core::Result;
use std::{
    ffi::CString,
    fs::File,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

const CHANGED: &str = "document profile authority changed or unavailable";

pub(super) struct DocumentRootProof {
    user: User,
    logical_root: PathBuf,
    route: Route,
    root: DirStamp,
    profile: Option<DirStamp>,
    digest: [u8; 32],
    digest_leaf: CString,
    proc: Proc,
    system: bool,
}

impl DocumentRootProof {
    fn profile_parent(policy: &Policy) -> Result<&File> {
        if let Some(system) = &policy.system {
            Ok(system.document_profile_parent())
        } else {
            policy
                .profile_parent
                .as_deref()
                .ok_or_else(|| CHANGED.into())
        }
    }

    /// A launcher may already have published a POSIX snapshot lease.
    /// Borrow its original held directory and distinct root; every route
    /// and proc open excludes that inode before opening and again before
    /// retaining or dropping the new descriptor.
    pub(super) fn for_policy(policy: &Policy) -> Result<Self> {
        let user = User::read()?;
        let held = policy.profile.as_deref().ok_or(CHANGED)?;
        let leased = DirStamp::read_profile_route(held)?.launch_private(user.uid, None)?;
        let root = Self::profile_parent(policy)?;
        let literal = if let Some(system) = &policy.system {
            if !std::ptr::eq(held, system.profile().as_ref()) {
                return Err(CHANGED.into());
            }
            system.revalidate_metadata()?;
            system.base()
        } else {
            policy.base.as_path()
        };
        let literal_root = literal.parent().ok_or(CHANGED)?;
        let configured = match &policy.system {
            Some(_) => literal_root.parent().ok_or(CHANGED)?.to_owned(),
            None => Policy::state_home()?,
        };
        let proc = Proc::open_for_launch(leased.id)?;
        proc.full_maps()?;
        proc.revalidate_proc()?;
        let route = Route::open_existing(&configured, user, Some(leased.id))?;
        let mut proof = Self::from_existing(user, route, root, Some(held), &policy.digest, proc)?;
        proof.system = policy.system.is_some();
        // The logical stack must agree with the already selected profile.
        // Policy::root's old path is only an equality check, never the input
        // to the v2 recipient hash.
        if literal_root != proof.logical_root.as_path()
            || literal
                .file_name()
                .is_none_or(|name| name.as_bytes() != proof.digest_leaf.as_bytes())
        {
            return Err(CHANGED.into());
        }
        proof.validate_policy(policy)?;
        Ok(proof)
    }

    /// Host management obtains the configured existing route first, then
    /// independently pins the literal canonical state/root/profile chain.
    /// Root must actually exist; profile absence is a distinct observation,
    /// not failure and not evidence that the remote recipient has no rights.
    pub(super) fn from_existing(
        user: User,
        route: Route,
        root: &File,
        profile: Option<&File>,
        digest: &[u8; 32],
        proc: Proc,
    ) -> Result<Self> {
        route.validate_existing()?;
        let (_, state) = route.endpoint();
        let root_stamp =
            DirStamp::read_profile_route(root)?.launch_private(user.uid, Some(state.id.mount))?;
        let profile_stamp = profile
            .map(|held| {
                DirStamp::read_profile_route(held)?
                    .launch_private(user.uid, Some(root_stamp.id.mount))
            })
            .transpose()?;
        let logical_root = route.resolved_state()?.join("bundle");
        let proof = Self {
            user,
            logical_root,
            route,
            root: root_stamp,
            profile: profile_stamp,
            digest: *digest,
            digest_leaf: CString::new(digest_key(digest))?,
            proc,
            system: false,
        };
        proof.validate(root, profile)?;
        proof.revalidate(root, profile)?;
        Ok(proof)
    }

    // Before publishing a POSIX lease, transfer the already pinned route to
    // the launcher and replace the host-only Proc with a lease-disjoint
    // proof. No profile directory is opened again. The previous proc pins
    // drop now, before the kernel record lock exists.
    pub(super) fn into_lease_safe(mut self, root: &File, profile: &File) -> Result<Self> {
        self.revalidate(root, Some(profile))?;
        let mark = self.profile.ok_or(CHANGED)?;
        self.route.require_disjoint(mark.id)?;
        let proc = Proc::open_for_launch(mark.id)?;
        proc.full_maps()?;
        proc.revalidate_proc()?;
        self.proc = proc;
        self.revalidate(root, Some(profile))?;
        Ok(self)
    }

    pub(super) fn logical_root(&self) -> &Path {
        &self.logical_root
    }

    pub(super) fn base(&self) -> PathBuf {
        self.logical_root.join(digest_key(&self.digest))
    }

    /// Expose only internally for a hash derived from the observed root.
    /// Compare the verified package digest, not an arbitrary caller string.
    pub(super) fn identity(&self, digest: &[u8; 32]) -> Result<(u32, &[u8])> {
        if &self.digest != digest {
            return Err(CHANGED.into());
        }
        Ok((self.user.uid, self.logical_root.as_os_str().as_bytes()))
    }

    pub(super) fn configured_state(&self) -> Result<&Path> {
        self.route.configured_state()
    }

    /// Lightweight local witness at the actual cutover. No fresh walks,
    /// opens, canonicalize, full maps or environment re-resolution.
    /// Borrow the already authenticated proc authority. No new proc route
    /// selection in a publisher-guarded native choice transaction.
    pub(super) fn reopen_choice(
        &self,
        file: &File,
        stamp: crate::system_profile::FileStamp,
        flags: i32,
    ) -> Result<File> {
        self.proc.verify_named_anchors()?;
        crate::system_profile::reopen_regular_with_proc(&self.proc, file, stamp, flags)
    }

    pub(super) fn validate(&self, root: &File, profile: Option<&File>) -> Result<()> {
        if User::read()? != self.user {
            return Err(CHANGED.into());
        }
        self.proc.verify_named_anchors()?;
        self.route.validate_existing()?;
        let (state_fd, state) = self.route.endpoint();
        if DirStamp::read_profile_route(root)? != self.root
            || DirStamp::at(state_fd, c"bundle")? != Some(self.root)
            || self.root.id.same_inode(state.id)
        {
            return Err(CHANGED.into());
        }
        match (self.profile, profile) {
            (Some(stamp), Some(held)) => {
                if stamp.id.same_inode(state.id)
                    || stamp.id.same_inode(self.root.id)
                    || DirStamp::read_profile_route(held)? != stamp
                    || DirStamp::at(root, &self.digest_leaf)? != Some(stamp)
                {
                    return Err(CHANGED.into());
                }
            }
            (None, None) if DirStamp::at(root, &self.digest_leaf)?.is_none() => {}
            _ => return Err(CHANGED.into()),
        }
        self.route.validate_existing()?;
        self.proc.verify_named_anchors()
    }

    /// Explicit host provisioning only: after an absent digest leaf was
    /// observed on this exact held native root, bind the newly retained
    /// directory. No fresh state-root selection, no recipient/key changes.
    pub(super) fn bind_created_profile(&mut self, root: &File, profile: &File) -> Result<()> {
        if self.system || self.profile.is_some() {
            return Err(CHANGED.into());
        }
        let mark = DirStamp::read_profile_route(profile)?
            .launch_private(self.user.uid, Some(self.root.id.mount))?;
        if mark.id.same_inode(self.root.id) {
            return Err(CHANGED.into());
        }
        self.profile = Some(mark);
        self.validate(root, Some(profile))
    }

    /// Long-form proof stays outside the short publisher guard.
    pub(super) fn revalidate(&self, root: &File, profile: Option<&File>) -> Result<()> {
        self.validate(root, profile)?;
        self.proc.revalidate_proc()?;
        self.proc.full_maps()?;
        self.proc.revalidate_proc()?;
        self.validate(root, profile)
    }

    pub(super) fn validate_policy(&self, policy: &Policy) -> Result<()> {
        if self.digest != policy.digest || self.system != policy.system.is_some() {
            return Err(CHANGED.into());
        }
        // The existing canonical proof checks its own literal account
        // environment. An ordinary proof compares the captured choice,
        // without resolving it again or deriving another recipient.
        if !self.system && Policy::state_home()?.as_os_str() != self.configured_state()?.as_os_str()
        {
            return Err(CHANGED.into());
        }
        if let Some(system) = &policy.system {
            system.revalidate_metadata()?;
        }
        self.validate(Self::profile_parent(policy)?, policy.profile.as_deref())
    }

    pub(super) fn revalidate_policy(&self, policy: &Policy) -> Result<()> {
        self.validate_policy(policy)?;
        self.revalidate(Self::profile_parent(policy)?, policy.profile.as_deref())?;
        self.validate_policy(policy)
    }
}

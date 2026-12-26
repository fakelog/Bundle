//! Exact distribution-installed host guard source, authenticated without
//! executing it. The same original native RO descriptor, actual route,
//! executable mount and bytes are retained through the definition proof.
use super::super::Witness;
use super::{
    Admin, CHANGED, Identity, Route, Stamp, digest_file, held_mount_flags, held_regular, native,
    no_acl,
};
use bundle_core::Result;
use bundle_format::service::{MAX_SERVICE_GUARD_BYTES, check_static_service_guard};
use std::fs::File;

const DOMAIN: &[u8] = b"Bundle.ServiceGuardAuthority.v1\0";
const GUARD: &std::ffi::CStr = c"bundle-service-guard";

pub(in crate::service::store) struct GuardPin {
    route: Route,
    root_identity: Identity,
    file: File,
    stamp: Stamp,
    mount_flags: u64,
    sha256: [u8; 32],
    authority_sha256: [u8; 32],
}
impl GuardPin {
    pub(in crate::service::store) fn capture(admin: &Admin) -> Result<Self> {
        let original = admin.root_anchor()?.try_clone()?;
        let root_identity = admin.root_id;
        let route = Route::open_from(original, &["usr", "lib", "bundle"], false, false)?;
        let (file, stamp) = held_regular(
            admin,
            route.end(),
            GUARD,
            0,
            Some(0),
            Some(0o755),
            MAX_SERVICE_GUARD_BYTES,
        )?;
        let mount_flags = Self::executable_flags(&file)?;
        let sha256 = digest_file(&file, stamp.bytes)?;
        let authority_sha256 = witness(&route, stamp, mount_flags, &sha256);
        let pin = Self {
            route,
            root_identity,
            file,
            stamp,
            mount_flags,
            sha256,
            authority_sha256,
        };
        pin.current(admin)?;
        Ok(pin)
    }
    fn executable_flags(file: &File) -> Result<u64> {
        native(file)?;
        let flags = held_mount_flags(file)?;
        if flags & libc::ST_NOEXEC != 0 {
            return Err("service guard source mount forbids execution".into());
        }
        Ok(flags as u64)
    }
    fn route_current(&self, admin: &Admin) -> Result<()> {
        admin.check()?;
        if admin.root_id != self.root_identity
            || self.route.dirs[0].1.id != self.root_identity
            || Stamp::fd(&self.route.dirs[0].0)?.id != self.root_identity
        {
            return Err(CHANGED.into());
        }
        self.route.current()?;
        for (dir, stamp) in &self.route.dirs {
            let now = Stamp::fd(dir)?.dir(0, Some(0), None, None)?;
            if !stamp.dir_authority(now) {
                return Err(CHANGED.into());
            }
            no_acl(dir, true)?;
        }
        self.route.current()
    }
    pub(in crate::service::store) fn current(&self, admin: &Admin) -> Result<()> {
        self.current_custody(admin)?;
        if digest_file(&self.file, self.stamp.bytes)? != self.sha256 {
            return Err(CHANGED.into());
        }
        check_static_service_guard(&self.file, self.stamp.bytes)?;
        self.current_custody(admin)
    }
    /// Short original named+held native file/stamp/access/mount proof,
    /// after a full content check in the same transaction. Not standalone
    /// guard authorization and never a replacement for current().
    pub(in crate::service::store) fn current_custody(&self, admin: &Admin) -> Result<()> {
        self.route_current(admin)?;
        self.stamp.regular(
            0,
            Some(0),
            Some(0o755),
            Stamp::fd(self.route.end())?.id.mount,
            MAX_SERVICE_GUARD_BYTES,
        )?;
        self.stamp
            .check_named(self.route.end(), GUARD, &self.file)?;
        if self.stamp.bytes < 64 || Self::executable_flags(&self.file)? != self.mount_flags {
            return Err(CHANGED.into());
        }
        no_acl(&self.file, false)?;
        self.stamp
            .check_named(self.route.end(), GUARD, &self.file)?;
        if Self::executable_flags(&self.file)? != self.mount_flags
            || self.witness() != self.authority_sha256
        {
            return Err(CHANGED.into());
        }
        self.route_current(admin)?;
        self.stamp.check_named(self.route.end(), GUARD, &self.file)
    }
    /// Actual original classified native backing stamp for the selected
    /// guard-vs-payload proc-executable observation, not a pathname.
    pub(in crate::service::store) fn stamp(&self) -> Stamp {
        self.stamp
    }
    pub(in crate::service::store) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub(in crate::service::store) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
    fn witness(&self) -> [u8; 32] {
        witness(&self.route, self.stamp, self.mount_flags, &self.sha256)
    }
}
fn witness(route: &Route, stamp: Stamp, mount_flags: u64, sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Witness::with_domain(DOMAIN);
    for stamp in route.stamps() {
        h.dir(stamp);
    }
    h.u64(mount_flags);
    h.file(stamp);
    h.field(sha256);
    h.finish_bytes()
}

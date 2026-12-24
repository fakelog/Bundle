//! A read-only witness for one literal grant/decision leaf. The caller already
//! holds the choices lock and the leased digest directory; neither is reopened.
use super::{
    CHANGED, DirMark, FileMark, INVALID, PIN, Proc, RECORD_MAX, down, legacy_private,
    reopen_regular,
};
use crate::system_profile::{FileStamp, Identity, LaunchDataUnavailable, reopen_launch_regular};
use bundle_core::Result;
use std::{ffi::CString, fs::File, os::unix::fs::FileExt};

pub(crate) struct LaunchLeaf {
    name: CString,
    profile: DirMark,
    mark: Option<FileMark>,
    pin: Option<File>,
    limit: usize,
}

impl LaunchLeaf {
    pub(crate) fn capture(profile: &File, name: &str, limit: usize) -> Result<Self> {
        if name.is_empty()
            || name.len() > 255
            || limit > RECORD_MAX
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'='))
        {
            return Err(INVALID.into());
        }
        let name = CString::new(name)?;
        // SAFETY: geteuid has no preconditions. Never trust a uid from a leaf.
        let dir = legacy_private(DirMark::read(profile)?, unsafe { libc::geteuid() }, None)?;
        let mark = FileMark::at(profile, &name)?;
        let pin = if let Some(m) = mark
            && m.id.kind() == libc::S_IFREG
            && m.id.mount == dir.mount
        {
            if m.id.same_inode(dir) {
                return Err(CHANGED.into());
            }
            // No data-capable open of a name, even for regular zero-byte markers.
            let pin = down(profile, &name, PIN, false)?;
            // A swap to the digest inode must never cause a close of that
            // descriptor: any close on the inode drops process-owned leases.
            match DirMark::read(&pin) {
                Ok(held) if !held.same_inode(dir) => {}
                _ => {
                    std::mem::forget(pin);
                    return Err(CHANGED.into());
                }
            }
            if FileMark::read(&pin)? != m {
                return Err(CHANGED.into());
            }
            Some(pin)
        } else {
            // Absent, foreign-mount or nonregular: never open one to classify
            // it. Keep its exact named state; never interpret it as a grant.
            None
        };
        let leaf = Self {
            name,
            profile: dir,
            mark,
            pin,
            limit,
        };
        leaf.validate(profile)?;
        Ok(leaf)
    }

    pub(crate) fn exists(&self) -> bool {
        self.mark.is_some()
    }

    /// Historical plain marker: zero-length regular file, not a symlink.
    /// A mount substitution is not an authenticated marker in this profile.
    pub(crate) fn empty_regular(&self) -> bool {
        self.pin.is_some() && self.mark.is_some_and(|m| m.bytes == 0)
    }

    /// Named grant record / selected-path fresh decision: exact 0600, one link,
    /// same mount, real user owner and bounded size. Invalid is not absence.
    pub(crate) fn strict_regular(&self) -> bool {
        self.pin.is_some()
            && self.mark.is_some_and(|m| {
                m.regular(self.profile.uid, self.profile.mount, self.limit)
                    .is_ok()
            })
    }

    /// Only outside global publisher custody. The data FD is reopened from the
    /// authenticated numeric proc link to our O_PATH regular file, never by name.
    pub(crate) fn read_bytes(&self, profile: &File) -> Result<Option<Vec<u8>>> {
        self.validate(profile)?;
        if !self.strict_regular() {
            return Err(INVALID.into());
        }
        let pin = self.pin.as_ref().ok_or(INVALID)?;
        let mark = self.mark.ok_or(INVALID)?;
        let stamp = FileStamp::read(pin)?;
        if FileMark::read(pin)? != mark {
            return Err(CHANGED.into());
        }
        let file = match reopen_launch_regular(pin, stamp, libc::O_RDONLY, Identity::read(profile)?)
        {
            Ok(file) => file,
            Err(e) if e.is::<LaunchDataUnavailable>() => {
                self.validate(profile)?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let mut bytes = vec![0; usize::try_from(mark.bytes)?];
        let readable = file.read_exact_at(&mut bytes, 0).is_ok();
        if FileMark::read(&file)? != mark {
            return Err(CHANGED.into());
        }
        self.validate(profile)?;
        Ok(readable.then_some(bytes))
    }

    /// Bounded metadata only, including original pin and current named leaf.
    /// Replacement of an equal-content grant still invalidates this launch.
    pub(crate) fn validate(&self, profile: &File) -> Result<()> {
        if DirMark::read(profile)? != self.profile
            || FileMark::at(profile, &self.name)? != self.mark
        {
            return Err(CHANGED.into());
        }
        if let Some(pin) = &self.pin
            && Some(FileMark::read(pin)?) != self.mark
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

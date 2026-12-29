//! Passive, separately pinned local Store observations for rollback-review.
//! No root flock is cloned; the exact original root identity is held by the
//! caller's StoreIdentity. Here only objects and literal leaves are pinned.
use super::{
    DirStamp, FileStamp, MountStamp, at, directory_at, managed_review, open_at, reopen_repair,
    stat, verify_observed, verify_observed_memory_signature,
};
use bundle_core::Result;
use bundle_format::Package;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
};

const STALE: &str = "rollback review changed or cannot be rechecked; rerun the review";
fn stale() -> Box<dyn std::error::Error> {
    STALE.into()
}

// A nonregular leaf still has a named identity worth pinning. Never turn a
// symlink/FIFO/device into a data FD merely to describe its unavailability.
#[derive(Clone, Copy, PartialEq, Eq)]
struct NodeStamp {
    dev: u64,
    ino: u64,
    rdev: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    size: i64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl NodeStamp {
    fn from_stat(s: &libc::stat) -> Self {
        Self {
            dev: super::stat_number(s.st_dev),
            ino: super::stat_number(s.st_ino),
            rdev: super::stat_number(s.st_rdev),
            mode: super::stat_number(s.st_mode),
            uid: s.st_uid,
            gid: s.st_gid,
            links: super::stat_number(s.st_nlink),
            size: super::stat_number(s.st_size),
            mtime: (
                super::stat_number(s.st_mtime),
                super::stat_number(s.st_mtime_nsec),
            ),
            ctime: (
                super::stat_number(s.st_ctime),
                super::stat_number(s.st_ctime_nsec),
            ),
        }
    }
    fn read(file: &File) -> io::Result<Self> {
        Ok(Self::from_stat(&stat(file)?))
    }
    fn named(parent: &File, name: &CStr) -> io::Result<Option<Self>> {
        Ok(at(parent, name)?.as_ref().map(Self::from_stat))
    }
    fn regular(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
    }
}

enum NameObservation {
    Absent,
    Held { pin: File, stamp: NodeStamp },
    // No pin means identity continuity CANNOT be asserted. Only report an
    // unavailable/incomplete observation; if it becomes observable, abort.
    Unpinned { named: Option<NodeStamp> },
}
impl NameObservation {
    fn capture(parent: &File, name: &CStr) -> Result<Self> {
        let stamp = match NodeStamp::named(parent, name) {
            Ok(None) => return Ok(Self::Absent),
            Ok(Some(stamp)) => stamp,
            Err(_) => return Ok(Self::Unpinned { named: None }),
        };
        let pin = match open_at(parent, name, libc::O_PATH, 0) {
            Ok(pin) => pin,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(stale()),
            Err(_) => {
                if NodeStamp::named(parent, name).map_err(|_| stale())? != Some(stamp) {
                    return Err(stale());
                }
                return Ok(Self::Unpinned { named: Some(stamp) });
            }
        };
        let value = Self::Held { pin, stamp };
        value.check(parent, name)?;
        Ok(value)
    }
    fn check(&self, parent: &File, name: &CStr) -> Result<()> {
        match self {
            Self::Absent => {
                if NodeStamp::named(parent, name)
                    .map_err(|_| stale())?
                    .is_some()
                {
                    return Err(stale());
                }
            }
            Self::Held { pin, stamp } => {
                if NodeStamp::read(pin).map_err(|_| stale())? != *stamp
                    || NodeStamp::named(parent, name).map_err(|_| stale())? != Some(*stamp)
                {
                    return Err(stale());
                }
            }
            Self::Unpinned { named: None } => {
                // Initial name metadata itself was unobservable. Do not
                // claim it was absent or unchanged if that now succeeds.
                if NodeStamp::named(parent, name).is_ok() {
                    return Err(stale());
                }
            }
            Self::Unpinned { named: Some(stamp) } => {
                if NodeStamp::named(parent, name).map_err(|_| stale())? != Some(*stamp) {
                    return Err(stale());
                }
                match open_at(parent, name, libc::O_PATH, 0) {
                    Ok(_) => return Err(stale()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(stale()),
                    Err(_) => (),
                }
                if NodeStamp::named(parent, name).map_err(|_| stale())? != Some(*stamp) {
                    return Err(stale());
                }
            }
        }
        Ok(())
    }
    fn regular_pin(&self) -> Option<&File> {
        match self {
            Self::Held { pin, stamp } if stamp.regular() => Some(pin),
            _ => None,
        }
    }
    fn private_directory(&self) -> Option<DirStamp> {
        match self {
            Self::Held { pin, .. } => DirStamp::read(pin).ok()?.private().ok(),
            _ => None,
        }
    }
}

pub(in crate::app::store) struct ReviewObjects {
    observed: ObjectObservation,
}
enum ObjectObservation {
    Absent,
    Directory { file: File, mark: DirStamp },
    Unavailable(NameObservation),
}
impl ReviewObjects {
    fn open_directory(
        root: &File,
        observation: &NameObservation,
    ) -> Result<Option<(File, DirStamp)>> {
        let Some(expected) = observation.private_directory() else {
            return Ok(None);
        };
        let opened = directory_at(root, c"objects", true, false);
        match opened {
            Ok((file, mark)) => {
                if mark != expected {
                    return Err(stale());
                }
                observation.check(root, c"objects")?;
                Ok(Some((file, mark)))
            }
            Err(_) => {
                observation.check(root, c"objects")?;
                Ok(None)
            }
        }
    }
    pub(in crate::app::store) fn capture(root: &File) -> Result<Self> {
        let observed = NameObservation::capture(root, c"objects")?;
        let value = match observed {
            NameObservation::Absent => ObjectObservation::Absent,
            observed => match Self::open_directory(root, &observed)? {
                Some((file, mark)) => ObjectObservation::Directory { file, mark },
                None => ObjectObservation::Unavailable(observed),
            },
        };
        Ok(Self { observed: value })
    }
    /// Strict managed lane: O_PATH only, native mount and owner checked
    /// before any leaf observation. The passive classifier above is unchanged.
    pub(in crate::app::store) fn capture_managed(root: &File) -> Result<Self> {
        let (file, mark, _) =
            managed_review::pin_directory(root, c"objects", true)?.ok_or(STALE)?;
        let value = Self {
            observed: ObjectObservation::Directory { file, mark },
        };
        value.check(root)?;
        Ok(value)
    }
    pub(in crate::app::store) fn directory(&self) -> Option<&File> {
        match &self.observed {
            ObjectObservation::Directory { file, .. } => Some(file),
            _ => None,
        }
    }
    pub(in crate::app::store) fn missing(&self) -> bool {
        matches!(self.observed, ObjectObservation::Absent)
    }
    pub(in crate::app::store) fn check(&self, root: &File) -> Result<()> {
        match &self.observed {
            ObjectObservation::Absent => NameObservation::Absent.check(root, c"objects"),
            ObjectObservation::Directory { file, mark } => {
                if DirStamp::read(file).map_err(|_| stale())? != *mark
                    || DirStamp::named(root, c"objects").map_err(|_| stale())? != Some(*mark)
                {
                    return Err(stale());
                }
                Ok(())
            }
            ObjectObservation::Unavailable(observed) => {
                observed.check(root, c"objects")?;
                if Self::open_directory(root, observed)?.is_some() {
                    return Err(stale());
                }
                Ok(())
            }
        }
    }
}

/// Explicit signature transport selection. The existing rollback reviewer
/// uses its original verifier; only the installed permissions observation
/// requires anonymous signature inputs. No fallback between modes.
pub(in crate::app::store) enum ReviewVerifier {
    Legacy,
    MemorySignature,
}

struct Readable {
    file: File,
    mark: FileStamp,
    location: MountStamp,
}
pub(in crate::app::store) struct ReviewLeaf {
    name: CString,
    observed: NameObservation,
    data: Option<Readable>,
}
impl ReviewLeaf {
    fn open_regular(
        parent: &File,
        name: &CStr,
        observed: &NameObservation,
    ) -> Result<Option<Readable>> {
        let Some(pin) = observed.regular_pin() else {
            return Ok(None);
        };
        let mark = FileStamp::read(pin).map_err(|_| stale())?;
        let Ok(location) = MountStamp::read(pin) else {
            return Ok(None);
        };
        let same_mount = || -> Result<bool> {
            match MountStamp::named(parent, name) {
                Ok(named) if named == Some(location) => Ok(true),
                Ok(_) => Err(stale()),
                Err(_) => Ok(false),
            }
        };
        if !same_mount()? {
            return Ok(None);
        }
        // Same exact regular O_PATH pin, same mount, genuine procfs. Failure
        // to qualify the data reopen makes it unavailable, never a device open.
        let opened = reopen_repair(pin, mark, location);
        observed.check(parent, name)?;
        if !same_mount()? {
            return Ok(None);
        }
        match opened {
            Ok(file) => {
                mark.check(parent, name, &file).map_err(|_| stale())?;
                if MountStamp::read(&file).map_err(|_| stale())? != location {
                    return Err(stale());
                }
                Ok(Some(Readable {
                    file,
                    mark,
                    location,
                }))
            }
            Err(_) => Ok(None),
        }
    }
    pub(in crate::app::store) fn capture(parent: &File, digest: &str) -> Result<Self> {
        let name = CString::new(digest.as_bytes())?;
        let observed = NameObservation::capture(parent, &name)?;
        let data = Self::open_regular(parent, &name, &observed)?;
        Ok(Self {
            name,
            observed,
            data,
        })
    }
    /// Unlike the passive view, qualify the actual private regular object
    /// and its same-native-objects mount BEFORE any data descriptor reopen.
    /// A foreign owner, wrong mode, hard link, alias mount, special/missing
    /// name or changed stamp never reaches the authenticated procfd reopen.
    pub(in crate::app::store) fn capture_managed(parent: &File, digest: &str) -> Result<Self> {
        managed_review::native(parent)?;
        let name = CString::new(digest.as_bytes())?;
        let mark = FileStamp::named(parent, &name)?.ok_or(STALE)?;
        mark.repair_private()?;
        let location = MountStamp::named(parent, &name)?.ok_or(STALE)?;
        if location.kind != libc::S_IFREG || !location.on(MountStamp::read(parent)?) {
            return Err(stale());
        }
        let pin = open_at(parent, &name, libc::O_PATH, 0)?;
        mark.check(parent, &name, &pin)?;
        if MountStamp::read(&pin)? != location
            || MountStamp::named(parent, &name)? != Some(location)
        {
            return Err(stale());
        }
        managed_review::native(&pin)?;
        let stamp = NodeStamp::read(&pin)?;
        let observed = NameObservation::Held { pin, stamp };
        observed.check(parent, &name)?;
        let original = observed.regular_pin().ok_or(STALE)?;
        // Recheck the original stamp and exact retained pin immediately
        // before following our qualified regular procfd link.
        mark.check(parent, &name, original)?;
        if MountStamp::read(original)? != location
            || MountStamp::named(parent, &name)? != Some(location)
        {
            return Err(stale());
        }
        let file = reopen_repair(original, mark, location)?;
        let value = Self {
            name,
            observed,
            data: Some(Readable {
                file,
                mark,
                location,
            }),
        };
        value.managed_marks(parent)?;
        Ok(value)
    }
    pub(in crate::app::store) fn missing(&self) -> bool {
        matches!(self.observed, NameObservation::Absent)
    }
    pub(in crate::app::store) fn check(&self, parent: &File) -> Result<()> {
        self.observed.check(parent, &self.name)?;
        if let Some(data) = &self.data {
            data.mark
                .check(parent, &self.name, &data.file)
                .map_err(|_| stale())?;
            if MountStamp::read(&data.file).map_err(|_| stale())? != data.location
                || MountStamp::named(parent, &self.name).map_err(|_| stale())?
                    != Some(data.location)
            {
                return Err(stale());
            }
        } else if Self::open_regular(parent, &self.name, &self.observed)?.is_some() {
            // Earlier unreadable regular object became observable. Do not
            // report an old unavailable state as if it were unchanged.
            return Err(stale());
        }
        self.observed.check(parent, &self.name)
    }
    /// New reduction authority only: the original readable object must be
    /// a private 0400 regular file with one link on the actual objects mount.
    /// Unlike the passive view, an unavailable leaf never participates.
    pub(in crate::app::store) fn managed_marks(
        &self,
        parent: &File,
    ) -> Result<(FileStamp, MountStamp)> {
        let data = self.data.as_ref().ok_or(STALE)?;
        data.mark.repair_private()?;
        if !data.location.on(MountStamp::read(parent)?) {
            return Err(stale());
        }
        self.check(parent)?;
        Ok((data.mark, data.location))
    }
    // Called only after release of the Store shared flock. Keep a verification
    // failure separate from stale/identity failure; check even after an error.
    pub(in crate::app::store) fn verify(
        &mut self,
        parent: &File,
        verifier: ReviewVerifier,
    ) -> Result<Option<Result<Package>>> {
        if self.data.is_none() {
            return Ok(None);
        }
        self.check(parent)?;
        let data = self.data.as_mut().ok_or(STALE)?;
        let result = match verifier {
            ReviewVerifier::Legacy => verify_observed(&mut data.file, data.mark),
            ReviewVerifier::MemorySignature => {
                verify_observed_memory_signature(&mut data.file, data.mark)
            }
        };
        self.check(parent)?;
        Ok(Some(result))
    }
}

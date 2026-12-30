//! A journal entry is visible only after the complete private inode was locked,
//! written and synced. Locks are flock on the receipt, never POSIX locks or a
//! second open of the profile directory. Records are not app-visible state.
use super::{Lane, format_hex};
use crate::system_profile::{FileStamp, Identity, open_at, reopen_regular};
use bundle_core::Result;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    sync::Arc,
};

pub(super) const SLOTS: u8 = 64;
const MAGIC: &[u8; 8] = b"BNDLCR01";
const LENGTH: usize = 8 + 1 + 1 + 32 + 16 + 32 + 32 + 1 + 16;
const GENERATION: usize = LENGTH - 16;
const PENDING: usize = GENERATION - 1;
const BAD: &str = "live recovery record unavailable or changed";
fn leaf(slot: u8) -> CString {
    CString::new(format!("live-recovery-v1-{slot:02}")).expect("synthetic slot name")
}
fn random() -> Result<[u8; 16]> {
    let mut b = [0; 16];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}
fn lock(file: &File) -> io::Result<bool> {
    // SAFETY: a valid FD and a nonblocking exclusive flock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}
fn derive(
    base: &str,
    lane: Lane,
    slot: u8,
    nonce: &[u8],
    file: &File,
    profile: &File,
) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"fakelog.Bundle.JournalLiveRecipient.v1\0");
    hash.update([lane as u8, slot]);
    hash.update(base.as_bytes());
    hash.update(nonce);
    for f in [profile, file] {
        let m = f.metadata()?;
        hash.update(m.dev().to_le_bytes());
        hash.update(m.ino().to_le_bytes());
    }
    Ok(hash.finalize().into())
}
pub(super) struct Record {
    profile: Arc<File>,
    file: File,
    slot: u8,
    stamp: FileStamp,
    pub(super) lane: Lane,
    pub(super) app: String,
    pub(super) data: [u8; LENGTH],
}
pub(super) enum Slot {
    Missing,
    Busy,
    Owned(Box<Record>),
}
impl Record {
    pub(super) fn create(
        profile: Arc<File>,
        digest: &[u8; 32],
        lane: Lane,
        base: &str,
        epoch: &[u8; 32],
    ) -> Result<Self> {
        // O_TMPFILE cannot link an incomplete inode on crash. The application
        // is not launched until file and directory sync both finish.
        let f = open_at(profile.as_raw_fd(), c".", libc::O_TMPFILE | libc::O_RDWR)?;
        let m = f.metadata()?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.nlink() != 0
            || m.mode() & 0o7777 != 0o600
            || m.dev() != profile.metadata()?.dev()
            || !lock(&f)?
        {
            return Err(BAD.into());
        }
        let nonce = random()?;
        for slot in 0..SLOTS {
            let name = leaf(slot);
            if FileStamp::at(&profile, &name)?.is_some() {
                continue;
            }
            let seal = derive(base, lane, slot, &nonce, &f, &profile)?;
            let mut data = [0; LENGTH];
            data[..8].copy_from_slice(MAGIC);
            data[8] = lane as u8;
            data[9] = slot;
            data[10..42].copy_from_slice(digest);
            data[42..58].copy_from_slice(&nonce);
            data[58..90].copy_from_slice(&seal);
            data[90..122].copy_from_slice(epoch);
            data[GENERATION..].copy_from_slice(&random()?);
            f.write_all_at(&data, 0)?;
            f.sync_all()?;
            // SAFETY: Linux O_TMPFILE; link only this owned anonymous inode to
            // the fixed, *absent* entry in the already acquired native profile.
            if unsafe {
                libc::linkat(
                    f.as_raw_fd(),
                    c"".as_ptr(),
                    profile.as_raw_fd(),
                    name.as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            } != 0
            {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(e.into());
            }
            profile.sync_all()?;
            let stamp = FileStamp::read(&f)?;
            let r = Self {
                profile,
                file: f,
                slot,
                stamp,
                lane,
                app: format!("{}{}", lane.prefix(), format_hex(&seal)),
                data,
            };
            r.check()?;
            return Ok(r);
        }
        Err("live recovery journal full: review inactive records before launching".into())
    }
    pub(super) fn open(
        profile: Arc<File>,
        digest: &[u8; 32],
        slot: u8,
        base: impl Fn(Lane) -> Result<String>,
        writable: bool,
    ) -> Result<Slot> {
        if slot >= SLOTS {
            return Err(BAD.into());
        }
        let name = leaf(slot);
        let Some(before) = FileStamp::at(&profile, &name)? else {
            return Ok(Slot::Missing);
        };
        let id = Identity::read(&profile)?;
        // Preclassify (including mount/type) and pin before any IO-capable open.
        before.launch_regular(unsafe { libc::geteuid() }, id.mount, LENGTH as u64)?;
        let pin = crate::protected_paths::pin_child(&profile, name.as_c_str().to_str()?.as_ref())?;
        if FileStamp::read(&pin)? != before || pin.metadata()?.mode() & 0o7777 != 0o600 {
            return Err(BAD.into());
        }
        let file = reopen_regular(
            &pin,
            before,
            if writable {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            },
        )?;
        if !lock(&file)? {
            return Ok(Slot::Busy);
        }
        let mut data = [0u8; LENGTH];
        file.read_exact_at(&mut data, 0)?;
        if data[..8] != MAGIC[..] || data[9] != slot || &data[10..42] != digest || data[PENDING] > 1
        {
            return Err(BAD.into());
        }
        let lane = Lane::parse(data[8])?;
        let seal = derive(&base(lane)?, lane, slot, &data[42..58], &file, &profile)?;
        if data[58..90] != seal {
            return Err(BAD.into());
        }
        let r = Self {
            profile,
            file,
            slot,
            stamp: before,
            lane,
            app: format!("{}{}", lane.prefix(), format_hex(&seal)),
            data,
        };
        r.check()?;
        Ok(Slot::Owned(Box::new(r)))
    }
    pub(super) fn epoch(&self) -> &[u8] {
        &self.data[90..122]
    }
    pub(super) fn handle(&self) -> String {
        format_hex(&self.data[58..74])
    }
    pub(super) fn check(&self) -> Result<()> {
        let s = FileStamp::read(&self.file)?.launch_regular(
            unsafe { libc::geteuid() },
            Identity::read(&self.profile)?.mount,
            LENGTH as u64,
        )?;
        if self.stamp != s
            || FileStamp::at(&self.profile, &leaf(self.slot))? != Some(s)
            || self.file.metadata()?.mode() & 0o7777 != 0o600
        {
            return Err(BAD.into());
        }
        Ok(())
    }
    pub(super) fn pending(&self) -> bool {
        self.data[PENDING] != 0
    }
    pub(super) fn set_pending(&mut self, pending: bool) -> Result<()> {
        self.check()?;
        if self.pending() == pending {
            return Err("recovery export transition not confirmed".into());
        }
        let byte = u8::from(pending);
        self.file.write_all_at(&[byte], PENDING as u64)?;
        self.file.sync_all()?;
        self.data[PENDING] = byte;
        let mut got = [0; LENGTH];
        self.file.read_exact_at(&mut got, 0)?;
        if got != self.data {
            return Err(BAD.into());
        }
        self.stamp = FileStamp::read(&self.file)?;
        self.check()
    }
    pub(super) fn consume_review(&mut self) -> Result<()> {
        self.check()?;
        let g = random()?;
        self.file.write_all_at(&g, GENERATION as u64)?;
        self.file.sync_all()?;
        self.data[GENERATION..].copy_from_slice(&g);
        let mut got = [0; LENGTH];
        self.file.read_exact_at(&mut got, 0)?;
        if self.data != got {
            return Err(BAD.into());
        }
        self.stamp = FileStamp::read(&self.file)?;
        self.check()
    }
    // Only after a confirmed empty inventory while still holding the slot
    // lock. No Drop cleanup: on crash or uncertainty retain the receipt.
    pub(super) fn remove(&self) -> Result<()> {
        self.check()?;
        if self.pending() {
            return Err("possibly in-flight export; keep exact recovery receipt".into());
        }
        let name = leaf(self.slot);
        // SAFETY: exact pinned parent + fixed leaf, locked against all journal
        // writers. Creation is always no-replace. Never use a raw input path.
        if unsafe { libc::unlinkat(self.profile.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        self.profile.sync_all()?;
        if self.file.metadata()?.nlink() != 0 {
            return Err(BAD.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DIGEST: [u8; 32] = [9; 32];
    const EPOCH: [u8; 32] = [7; 32];
    fn private() -> Result<(tempfile::TempDir, Arc<File>)> {
        let t = tempfile::tempdir()?;
        let d = Arc::new(File::open(t.path())?);
        Ok((t, d))
    }
    #[test]
    fn live_recovery_publication_is_durable_and_orphan_not_removed_on_drop() -> Result<()> {
        let (t, d) = private()?;
        let r = Record::create(d.clone(), &DIGEST, Lane::Read, "fixture", &EPOCH)?;
        let handle = r.handle();
        let app = r.app.clone();
        assert_eq!(handle.len(), 32);
        assert!(app.starts_with("io.github.fakelog.Bundle.h2"));
        assert_eq!(std::fs::read_dir(t.path())?.count(), 1);
        let other = File::open(t.path().join(leaf(r.slot).to_str()?))?;
        assert!(!lock(&other)?, "active supervisor receipt must be locked");
        drop(r);
        assert!(
            lock(&other)?,
            "kernel releases the lock when supervisor dies"
        );
        assert!(std::fs::metadata(t.path().join(leaf(0).to_str()?))?.is_file());
        drop(other);
        let Slot::Owned(mut orphan) =
            Record::open(d.clone(), &DIGEST, 0, |_| Ok("fixture".into()), true)?
        else {
            panic!("missing orphan")
        };
        assert_eq!(orphan.handle(), handle);
        assert_eq!(orphan.app, app);
        let old = orphan.data;
        orphan.consume_review()?;
        assert_ne!(old[GENERATION..], orphan.data[GENERATION..]);
        assert_eq!(&old[..GENERATION], &orphan.data[..GENERATION]);
        orphan.remove()?;
        assert_eq!(std::fs::read_dir(t.path())?.count(), 0);
        Ok(())
    }
    #[test]
    fn live_recovery_rejects_wrong_scope_build_slot_replaced_inode_and_extra_links() -> Result<()> {
        let (t, d) = private()?;
        let r = Record::create(d.clone(), &DIGEST, Lane::Write, "fixture", &EPOCH)?;
        let name = t.path().join(leaf(r.slot).to_str()?);
        let bytes = std::fs::read(&name)?;
        let extra = t.path().join("extra");
        std::fs::hard_link(&name, &extra)?;
        assert!(r.check().is_err());
        std::fs::remove_file(extra)?;
        drop(r);
        assert!(Record::open(d.clone(), &[0; 32], 0, |_| Ok("fixture".into()), false).is_err());
        assert!(Record::open(d.clone(), &DIGEST, 0, |_| Ok("other".into()), false).is_err());
        std::fs::rename(&name, t.path().join("old-inode"))?;
        let mut o = std::fs::OpenOptions::new();
        use std::os::unix::fs::OpenOptionsExt;
        o.write(true)
            .create_new(true)
            .mode(0o600)
            .open(&name)?
            .write_all_at(&bytes, 0)?;
        assert!(
            Record::open(d.clone(), &DIGEST, 0, |_| Ok("fixture".into()), false).is_err(),
            "copied receipt is not a capability"
        );
        std::fs::rename(name, t.path().join(leaf(1).to_str()?))?;
        assert!(Record::open(d, &DIGEST, 1, |_| Ok("fixture".into()), false).is_err());
        Ok(())
    }
    #[test]
    fn live_recovery_rejects_symlink_or_directory_before_io_open() -> Result<()> {
        let (t, d) = private()?;
        std::os::unix::fs::symlink("/", t.path().join(leaf(0).to_str()?))?;
        std::fs::create_dir(t.path().join(leaf(1).to_str()?))?;
        for i in 0..2 {
            assert!(Record::open(d.clone(), &DIGEST, i, |_| Ok("x".into()), true).is_err());
        }
        Ok(())
    }
    #[test]
    fn live_recovery_siblings_remain_independent_and_slots_not_replaced() -> Result<()> {
        let (_t, d) = private()?;
        let a = Record::create(d.clone(), &DIGEST, Lane::Read, "base", &EPOCH)?;
        let b = Record::create(d.clone(), &DIGEST, Lane::Read, "base", &EPOCH)?;
        assert_ne!(a.app, b.app);
        assert_ne!(a.handle(), b.handle());
        assert_ne!(a.slot, b.slot);
        a.remove()?;
        b.check()?;
        let c = Record::create(d, &DIGEST, Lane::Write, "other", &EPOCH)?;
        assert_eq!(a.slot, c.slot);
        assert_ne!(a.handle(), c.handle());
        assert!(a.check().is_err());
        b.check()?;
        Ok(())
    }
}

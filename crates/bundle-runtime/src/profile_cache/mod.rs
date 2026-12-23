//! Explicit per-build cache lifecycle. Nothing is rotated or deleted upon launch.
mod tree;
mod usage;

pub use usage::{Usage, usage as cache_usage};

use crate::{
    profile_transfer::{fd_path, pin_child},
    shared::has_live_reader,
};
use bundle_core::Result;
use bundle_format::Package;
use bundle_permissions::{Policy, try_with_publisher_policy};
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}},
    path::PathBuf,
};
use tree::Plan;

const HOLD_ROOT: &str = ".cache-hold-v1";
const CACHE: &str = "cache";

fn valid_id(id: &str) -> bool {
    id.strip_prefix("hold-").is_some_and(|s| {
        s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn check_id(id: &str) -> Result<()> {
    if !valid_id(id) {
        return Err("expected a generated cache hold ID from data usage".into());
    }
    Ok(())
}

fn nonroot() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err("manage cache as the target non-root user".into());
    }
    Ok(())
}

fn private(m: &Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && private(a) && private(b)
}

struct Profile {
    file: File,
    state: File,
    state_path: PathBuf,
    parent: File,
    key: String,
}

impl Profile {
    fn open(p: &Package) -> Result<Option<Self>> {
        let Some(path) = Policy::existing_profile(&p.digest)
            .map_err(|_| "profile location unavailable or not private")? else {
            return Ok(None);
        };
        // State home may itself be on a different volume or selected through
        // a symlink. After that chosen base, enforce no symlink/mount crossings
        // for both the private Bundle directory and the exact digest component.
        let state_path = path.parent().and_then(|p| p.parent())
            .ok_or("missing state directory")?.to_path_buf();
        let state = OpenOptions::new().read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(state_path.canonicalize()?)?;
        let parent = directory(&state, "bundle")?.ok_or("profile parent disappeared")?;
        let key = p.key();
        let file = directory(&parent, &key)?.ok_or("profile disappeared")?;
        let profile = Self { file, state, state_path, parent, key };
        profile.current()?;
        Ok(Some(profile))
    }

    fn lock(p: &Package) -> Result<Option<Self>> {
        let Some(profile) = Self::open(p)? else { return Ok(None) };
        profile.file.try_lock().map_err(|e| format!("profile busy or unavailable: {e}"))?;
        profile.ready()?;
        Ok(Some(profile))
    }

    fn current(&self) -> Result<()> {
        let a = self.state.metadata()?;
        let b = fs::metadata(&self.state_path)?;
        if !b.is_dir() || a.dev() != b.dev() || a.ino() != b.ino() {
            return Err("state directory identity changed; inspect again".into());
        }
        linked(&self.state, "bundle", &self.parent)?;
        linked(&self.parent, &self.key, &self.file)?;
        Ok(())
    }

    fn ready(&self) -> Result<()> {
        self.current()?;
        if has_live_reader(&self.file)? {
            return Err("application is running; close it before changing cache".into());
        }
        Ok(())
    }
}

// O_PATH first: never open a special file and never traverse another mount.
// Reopening the pinned directory produces a descriptor usable for fsync.
fn directory(parent: &File, name: &str) -> Result<Option<File>> {
    let pin = match pin_child(parent, OsStr::new(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !private(&pin.metadata()?) {
        return Err("cache, hold and hold-container roots must be private owned directories".into());
    }
    Ok(Some(File::open(fd_path(&pin))?))
}

fn linked(parent: &File, name: &str, expected: &File) -> Result<()> {
    let now = pin_child(parent, OsStr::new(name))?;
    if !same(&now.metadata()?, &expected.metadata()?) {
        return Err("cache directory identity changed; inspect again".into());
    }
    Ok(())
}

fn mkdir(parent: &File, name: &str) -> io::Result<()> {
    let name = CString::new(name)?;
    // SAFETY: name is a single checked component and both arguments outlive the call.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    let mut dst = bytes.as_mut_slice();
    while !dst.is_empty() {
        // SAFETY: the buffer has dst.len() writable bytes.
        let n = unsafe { libc::getrandom(dst.as_mut_ptr().cast(), dst.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::other("no random bytes for a new hold ID"));
        }
        dst = &mut dst[n as usize..];
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("hold-{hex}"))
}

fn new_slot(parent: &File) -> Result<(String, File)> {
    for _ in 0..8 {
        let id = random_id()?;
        match mkdir(parent, &id) {
            Ok(()) => {
                let slot = directory(parent, &id)?.ok_or("new cache hold disappeared")?;
                return Ok((id, slot));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err("could not reserve a unique cache hold ID".into())
}

fn new_container(profile: &Profile) -> Result<File> {
    if let Some(existing) = directory(&profile.file, HOLD_ROOT)? {
        return Ok(existing);
    }
    match mkdir(&profile.file, HOLD_ROOT) {
        Ok(()) => (),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    directory(&profile.file, HOLD_ROOT)?.ok_or_else(|| "cache hold container disappeared".into())
}

fn rename(from: &File, old: &str, to: &File, new: &str, flags: u32) -> io::Result<()> {
    let (old, new) = (CString::new(old)?, CString::new(new)?);
    // SAFETY: both directory descriptors and component C strings stay live.
    let rc = unsafe {
        libc::syscall(libc::SYS_renameat2, from.as_raw_fd(), old.as_ptr(), to.as_raw_fd(),
                      new.as_ptr(), flags)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn empty(dir: &File) -> io::Result<bool> {
    Ok(fs::read_dir(fd_path(dir))?.next().transpose()?.is_none())
}

fn sync_names(profile: &Profile, holds: &File) -> Result<()> {
    holds.sync_all()?;
    profile.file.sync_all()?;
    Ok(())
}

fn published_error(id: &str, error: impl std::fmt::Display) -> String {
    format!("cache name switch already occurred for {id}; final state or persistence not confirmed: {error}; inspect data usage before any further action")
}

/// Atomically replace an existing nonempty cache with an empty one, retaining
/// its former inode tree under a generated hold ID. No exporter or trust change.
pub fn reset_cache(p: &Package) -> Result<Option<String>> {
    nonroot()?;
    let Some(profile) = Profile::lock(p)? else { return Ok(None) };
    let Some(active) = directory(&profile.file, CACHE)? else { return Ok(None) };
    let plan = Plan::inspect(&active)?;
    if plan.empty() {
        return Ok(None);
    }
    profile.ready()?;
    linked(&profile.file, CACHE, &active)?;
    let holds = new_container(&profile)?;
    let (id, slot) = new_slot(&holds)?;
    // No deletion guard owns this slot, even on a post-exchange failure.
    let prepare = || -> Result<()> {
        slot.sync_all()?;
        sync_names(&profile, &holds)?;
        plan.unchanged(&active)?;
        profile.ready()?;
        linked(&profile.file, HOLD_ROOT, &holds)?;
        linked(&profile.file, CACHE, &active)?;
        linked(&holds, &id, &slot)?;
        if !empty(&slot)? {
            return Err("reserved cache placeholder is not empty".into());
        }
        rename(&profile.file, CACHE, &holds, &id, libc::RENAME_EXCHANGE)?;
        Ok(())
    };
    prepare().map_err(|e| format!("cache switch did not complete for {id}: {e}; inspect data usage"))?;
    let post = || -> Result<()> {
        linked(&profile.file, HOLD_ROOT, &holds)?;
        linked(&profile.file, CACHE, &slot)?;
        linked(&holds, &id, &active)?;
        sync_names(&profile, &holds)
    };
    post().map_err(|e| published_error(&id, e))?;
    Ok(Some(id))
}

/// Restore exactly one same-profile hold. This changes what an app sees, so
/// publisher policy must remain valid, unlike disposal of a revoked app's cache.
pub fn restore_cache(p: &Package, id: &str) -> Result<()> {
    nonroot()?;
    check_id(id)?;
    crate::require_trust(p)?;
    let profile = Profile::lock(p)?.ok_or("profile does not exist")?;
    let holds = directory(&profile.file, HOLD_ROOT)?.ok_or("no cache holds")?;
    let held = directory(&holds, id)?.ok_or("cache hold does not exist")?;
    let plan = Plan::inspect(&held)?;
    let active = directory(&profile.file, CACHE)?;
    if let Some(active) = &active {
        if !Plan::inspect(active)?.empty() {
            return Err("active cache is populated; reset it separately before restoring".into());
        }
    }
    // Only the final name switch needs publisher policy serialization. All
    // traversal stays under the profile lock. Never wait for a publisher lock
    // while holding a profile: other callers may acquire them in reverse order.
    plan.unchanged(&held)?;
    try_with_publisher_policy(&p.manifest.id, p.publisher.as_ref(), || {
        profile.ready()?;
        linked(&profile.file, HOLD_ROOT, &holds)?;
        linked(&holds, id, &held)?;
        plan.root_unchanged(&held)?;
        let flags = if let Some(active) = &active {
            linked(&profile.file, CACHE, active)?;
            if !empty(active)? {
                return Err("active cache changed; nothing was restored".into());
            }
            libc::RENAME_EXCHANGE
        } else {
            libc::RENAME_NOREPLACE
        };
        rename(&holds, id, &profile.file, CACHE, flags)?;
        Ok(())
    })?;
    let finish = || -> Result<()> {
        profile.current()?;
        linked(&profile.file, HOLD_ROOT, &holds)?;
        linked(&profile.file, CACHE, &held)?;
        if let Some(former) = &active {
            linked(&holds, id, former)?;
            if !empty(former)? {
                return Err("former active cache gained entries; preserved its hold".into());
            }
            let name = CString::new(id)?;
            // SAFETY: name is a generated hold ID; AT_REMOVEDIR never
            // removes populated directories, follows symlinks or unlinks files.
            if unsafe { libc::unlinkat(holds.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        sync_names(&profile, &holds)
    };
    finish().map_err(|e| published_error(id, e))?;
    Ok(())
}

/// Irreversibly discard exactly the reviewed held tree. The CLI also requires
/// --confirm; no code calls this automatically. Counts include the hold directory.
pub fn purge_cache(p: &Package, expected: &str, id: &str) -> Result<u64> {
    nonroot()?;
    if p.key() != expected {
        return Err("verified package digest does not match required purge digest".into());
    }
    check_id(id)?;
    let profile = Profile::lock(p)?.ok_or("profile does not exist")?;
    let holds = directory(&profile.file, HOLD_ROOT)?.ok_or("no cache holds")?;
    let held = directory(&holds, id)?.ok_or("cache hold does not exist")?;
    let plan = Plan::inspect(&held).map_err(|e| {
        format!("purge preflight refused {id}; removed=0, remaining=unknown: {e}")
    })?;
    let anchor = || -> Result<()> {
        profile.ready()?;
        linked(&profile.file, HOLD_ROOT, &holds)
    };
    anchor()?;
    linked(&holds, id, &held)?;
    let mut removed = 0;
    if let Err(e) = plan.erase(&holds, OsStr::new(id), &mut removed, &anchor) {
        return Err(format!(
            "purge stopped for {id}; removed={removed}, remaining=unknown: {e}; inspect data usage; do not retry automatically"
        ).into());
    }
    sync_names(&profile, &holds).map_err(|e| format!(
        "purged {id}; removed={removed}, remaining=0 at completion, persistence not confirmed: {e}; inspect data usage"
    ))?;
    Ok(removed)
}

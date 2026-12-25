//! The tree-v1 small payload transport: sealed per-file setup copies into
//! one fresh private Bubblewrap tmpfs. This module has no host extraction,
//! no archive tool, no persistent cache and no FUSE fallback.
use bundle_core::Result;
use bundle_fs::tree::{self, Plan};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt},
        },
    },
    process::Command,
};

pub(super) const TMPFS_BYTES: u64 = 167_772_160;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const INVALID: &str = "tree-v1 snapshot or staging authority changed";
const MAX_FD_WINDOW: u64 = 4096;
const PREPARE_RESERVE: u64 = 256;
const FINAL_RESERVE: u64 = 64;
const MAX_COMMAND_BYTES: usize = 256 * 1024;
const MAX_COMMAND_WORDS: usize = 8192;

fn fs_kind(file: &File) -> io::Result<libc::c_long> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: initialized live descriptor and statfs output.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() }.f_type as _)
}
fn sealed(file: &File, size: u64) -> Result<()> {
    let m = file.metadata()?;
    // Only our anonymous, fully sealed regular shmem copy, with exact length.
    if !m.is_file()
        || m.nlink() != 0
        || m.uid() != unsafe { libc::geteuid() }
        || m.len() != size
        || fs_kind(file)? != libc::TMPFS_MAGIC
    {
        return Err(INVALID.into());
    }
    // SAFETY: inspect seals on a live memfd without changing it.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & SEALS != SEALS {
        return Err(INVALID.into());
    }
    Ok(())
}

fn cloexec_flags(file: &File) -> Result<i32> {
    // SAFETY: metadata-only descriptor flag query.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err(INVALID.into());
    }
    Ok(flags)
}
fn sealed_setup_mode(file: &File, size: u64) -> Result<()> {
    sealed(file, size)?;
    if file.metadata()?.mode() & 0o7777 != 0o400 {
        return Err(INVALID.into());
    }
    Ok(())
}
fn setup_ready(file: &File, size: u64) -> Result<()> {
    sealed_setup_mode(file, size)?;
    cloexec_flags(file)?;
    // SAFETY: inspect offset without modifying the open description.
    if file.as_raw_fd() < 3 || unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) } != 0 {
        return Err(INVALID.into());
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct SnapshotStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    flags: i32,
    fd_flags: i32,
    fs: libc::c_long,
}
impl SnapshotStamp {
    fn sample(meta: &Metadata, flags: i32, fd_flags: i32, fs: libc::c_long) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            links: meta.nlink(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            flags,
            fd_flags,
            fs,
        }
    }
    fn read(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        let fs = fs_kind(file)?;
        // SAFETY: query actual open-file description.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        let fd_flags = cloexec_flags(file)?;
        if flags < 0
            || !meta.is_file()
            || meta.nlink() != 0
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(INVALID.into());
        }
        if fs != libc::TMPFS_MAGIC || flags & libc::O_PATH != 0 {
            return Err(INVALID.into());
        }
        // All tree-v1 images, including the larger bounded packages, use
        // a fully sealed runtime snapshot. A regular unlinked disk file
        // is NOT the authority for this explicit backend.
        sealed(file, meta.len())?;
        let stamp = Self::sample(&meta, flags, fd_flags, fs);
        if Self::sample(
            &file.metadata()?,
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) },
            cloexec_flags(file)?,
            fs,
        ) != stamp
        {
            return Err(INVALID.into());
        }
        Ok(stamp)
    }
}

/// Position-independent bounded view: never move the shared snapshot's
/// open-file-description cursor, and never read the enclosing metadata.
struct Section<'a> {
    file: &'a File,
    at: u64,
    left: u64,
}
impl Read for Section<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let cap = usize::try_from(self.left.min(buf.len() as u64)).map_err(io::Error::other)?;
        if cap == 0 {
            return Ok(0);
        }
        let n = self.file.read_at(&mut buf[..cap], self.at)?;
        self.at = self
            .at
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other(INVALID))?;
        self.left = self
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| io::Error::other(INVALID))?;
        Ok(n)
    }
}

/// Pre-UI structural observation of the actual runtime-created verified
/// snapshot. All sizes require an anonymous regular shmem file with the
/// complete irreversible write/grow/shrink/seal set; disk snapshots never
/// qualify. Seals prove immutability, not signature/trust. Keep the
/// *original* runtime-verified File, section and trust authority through
/// consent and the final launch.
pub struct TreePreflight<'a> {
    source: &'a File,
    stamp: SnapshotStamp,
    offset: u64,
    plan: Plan,
    entry: String,
}
impl<'a> TreePreflight<'a> {
    pub fn open(source: &'a File, bounds: (u64, u64), entry: &str) -> Result<Self> {
        let stamp = SnapshotStamp::read(source)?;
        tree::check_layout(bounds.0, bounds.1, stamp.len)?;
        let end = bounds.0.checked_add(bounds.1).ok_or(INVALID)?;
        if end > stamp.len {
            return Err(INVALID.into());
        }
        let mut section = Section {
            file: source,
            at: bounds.0,
            left: bounds.1,
        };
        let plan = tree::check_image(&mut section, bounds.1)?.into_plan();
        if section.left != 0 || section.at != end {
            return Err(INVALID.into());
        }
        plan.require_entry(entry)?;
        let this = Self {
            source,
            stamp,
            offset: bounds.0,
            plan,
            entry: entry.to_owned(),
        };
        this.current(source)?;
        this.preflight_capacity()?;
        Ok(this)
    }
    pub(super) fn entry(&self) -> &str {
        &self.entry
    }
    pub(super) fn current(&self, source: &File) -> Result<()> {
        if !std::ptr::eq(self.source, source) || SnapshotStamp::read(source)? != self.stamp {
            return Err(INVALID.into());
        }
        Ok(())
    }
    /// Short final held-descriptor checkpoint under the existing cutover.
    /// Full filesystem kind/seals/data checks ran outside the publisher
    /// guard; no new file, path traversal or filesystem probe here.
    pub(super) fn current_metadata(&self, source: &File) -> Result<()> {
        // SAFETY: inspect the same held open file description.
        let flags = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_GETFL) };
        if !std::ptr::eq(self.source, source)
            || flags < 0
            || SnapshotStamp::sample(
                &source.metadata()?,
                flags,
                cloexec_flags(source)?,
                self.stamp.fs,
            ) != self.stamp
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
    fn preflight_capacity(&self) -> Result<()> {
        fd_headroom(self.plan.file_count() as u64 + 1 + PREPARE_RESERVE)?;
        // Reserve half the available argument budget for ordinary sandbox
        // resources/manifest/application argv. Check every actual final
        // command separately, including pointer tables and env.
        let tree_bytes = self.plan.entries().iter().try_fold(0usize, |sum, e| {
            sum.checked_add(e.path().len())
                .and_then(|s| s.checked_add(128))
                .ok_or(INVALID)
        })?;
        if tree_bytes > command_limit()? / 2 {
            return Err("tree-v1 setup argument budget exceeded".into());
        }
        Ok(())
    }
    pub(super) fn prepare(&self) -> Result<PreparedTree> {
        self.current(self.source)?;
        self.preflight_capacity()?;
        let mut files = Vec::with_capacity(self.plan.file_count());
        let mut inodes = BTreeSet::new();
        for entry in self.plan.entries() {
            let Some(range) = entry.file() else {
                continue;
            };
            self.current(self.source)?;
            let at = self.offset.checked_add(range.offset()).ok_or(INVALID)?;
            let end = at.checked_add(range.len()).ok_or(INVALID)?;
            if end > self.stamp.len {
                return Err(INVALID.into());
            }
            let mut section = Section {
                file: self.source,
                at,
                left: range.len(),
            };
            let (file, copied) = seal_copy(&mut section, range.len())?;
            if copied != *range.digest() || section.left != 0 || section.at != end {
                return Err("tree-v1 staged file content differs from verified image".into());
            }
            let m = file.metadata()?;
            if !inodes.insert((m.dev(), m.ino())) {
                return Err(INVALID.into());
            }
            files.push(file);
            self.current(self.source)?;
        }
        let exact_index = self.plan.header_index();
        let intended: [u8; 32] = Sha256::digest(exact_index).into();
        let (index, actual) = seal_copy(&mut &exact_index[..], exact_index.len() as u64)?;
        if actual != intended {
            return Err("tree-v1 sealed metadata differs from exact verified index".into());
        }
        let m = index.metadata()?;
        if !inodes.insert((m.dev(), m.ino())) || files.len() != self.plan.file_count() {
            return Err(INVALID.into());
        }
        self.current(self.source)?;
        Ok(PreparedTree { files, index })
    }
}

fn seal_copy(input: &mut dyn Read, size: u64) -> Result<(File, [u8; 32])> {
    if size > tree::MAX_DATA_BYTES {
        return Err(INVALID.into());
    }
    // SAFETY: create a fresh anonymous shmem file. Never open a host path.
    let fd = unsafe {
        libc::memfd_create(
            c"bundle-tree-setup".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    // Remove ordinary write-mode access before copying any bytes. The
    // original private descriptor can still write until sealing; readback
    // of the irreversible sealed bytes remains the actual authority.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    cloexec_flags(&file)?;
    let mut left = size;
    let mut buffer = [0u8; 64 * 1024];
    let mut hash = Sha256::new();
    while left != 0 {
        let n = usize::try_from(left.min(buffer.len() as u64))?;
        input.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        file.write_all(&buffer[..n])?;
        left -= n as u64;
    }
    let mut tail = [0; 1];
    if input.read(&mut tail)? != 0 {
        return Err(INVALID.into());
    }
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    file.seek(SeekFrom::Start(0))?;
    sealed_setup_mode(&file, size)?;
    // Only this distinct setup duplicate, numbered above stdio, survives
    // into bwrap. The original sealed memfd descriptor is dropped here. We
    // duplicate a newly created regular shmem object, never a profile FD.
    let setup = super::bwrap::dup_setup(&file)?;
    let a = file.metadata()?;
    let b = setup.metadata()?;
    if a.dev() != b.dev() || a.ino() != b.ino() || a.len() != b.len() {
        return Err(INVALID.into());
    }
    setup_ready(&setup, size)?;
    let copied: [u8; 32] = hash.finalize().into();
    // Independently read back the actual sealed setup descriptor, not the
    // unsealed write stream or a second copy of the original package. The
    // same bounded check also covers the canonical metadata-only stdin.
    // pread preserves the offset zero required by Bubblewrap --file.
    verify_sealed_bytes(&setup, size, &copied)?;
    setup_ready(&setup, size)?;
    Ok((setup, copied))
}

fn verify_sealed_bytes(file: &File, size: u64, expected: &[u8; 32]) -> Result<()> {
    if size > tree::MAX_DATA_BYTES {
        return Err(INVALID.into());
    }
    setup_ready(file, size)?;
    let mut bytes = [0u8; 64 * 1024];
    let mut offset = 0u64;
    let mut hash = Sha256::new();
    while offset < size {
        let count = usize::try_from((size - offset).min(bytes.len() as u64))?;
        file.read_exact_at(&mut bytes[..count], offset)?;
        hash.update(&bytes[..count]);
        offset = offset.checked_add(count as u64).ok_or(INVALID)?;
    }
    let mut tail = [0u8; 1];
    let actual: [u8; 32] = hash.finalize().into();
    if file.read_at(&mut tail, size)? != 0 || &actual != expected {
        return Err("tree-v1 sealed setup readback differs from verified bytes".into());
    }
    setup_ready(file, size)
}

pub(super) struct PreparedTree {
    files: Vec<File>,
    index: File,
}
impl PreparedTree {
    /// All paths come exclusively from the verified codec. No links or
    /// arbitrary bind sources: generated destinations cannot escape /app.
    /// One tmpfs, regular --file (not nested --ro-bind-data) for every file,
    /// then final remount-ro. The helper independently verifies every byte.
    pub(super) fn append(
        self,
        command: &mut Command,
        preflight: &TreePreflight<'_>,
    ) -> Result<File> {
        preflight.current(preflight.source)?;
        command.args([
            "--size",
            &TMPFS_BYTES.to_string(),
            "--perms",
            "0755",
            "--tmpfs",
            "/app",
        ]);
        let mut files = self.files.into_iter();
        for entry in preflight.plan.entries() {
            let dest = format!("/app/{}", entry.path());
            if let Some(range) = entry.file() {
                let file = files.next().ok_or(INVALID)?;
                setup_ready(&file, range.len())?;
                let mode = if range.executable() { "0755" } else { "0644" };
                command.args([
                    "--perms",
                    mode,
                    "--file",
                    &file.as_raw_fd().to_string(),
                    &dest,
                ]);
                super::mount::inherit(command, file);
            } else {
                command.args(["--perms", "0755", "--dir", &dest]);
            }
        }
        if files.next().is_some() {
            return Err(INVALID.into());
        }
        command.args(["--remount-ro", "/app"]);
        setup_ready(&self.index, preflight.plan.header_index().len() as u64)?;
        preflight.current(preflight.source)?;
        Ok(self.index)
    }
}

/// Prove actual descriptor headroom without walking procfs or opening any
/// new descriptor after the runtime may have acquired its POSIX lease.
/// RLIMIT_NOFILE bounds the permitted FD *number*; free low-numbered slots
/// stay usable regardless of inherited high-numbered descriptors. All real
/// staging FDs have been allocated by the final check. Never raise limits.
fn fd_headroom(required: u64) -> Result<()> {
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: metadata-only limit query.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let window = unsafe { limit.assume_init() }.rlim_cur.min(MAX_FD_WINDOW);
    if required > window {
        return Err("tree-v1 setup descriptor budget exhausted".into());
    }
    let mut free = 0u64;
    for fd in 0..window {
        let flags = unsafe { libc::fcntl(fd as i32, libc::F_GETFD) };
        if flags < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error.into());
            }
            free += 1;
        }
    }
    if free < required {
        return Err("tree-v1 setup descriptor budget exhausted".into());
    }
    Ok(())
}
fn command_limit() -> Result<usize> {
    let argmax = unsafe { libc::sysconf(libc::_SC_ARG_MAX) };
    if argmax <= 0 {
        return Err("tree-v1 cannot establish system argv budget".into());
    }
    // Kernel overhead/stack constraints are not an exact userspace API.
    // Leave conservative margin beyond the exact counted argv/env storage.
    Ok(MAX_COMMAND_BYTES.min(usize::try_from(argmax)? / 2))
}

/// Full argv/environment storage including terminating NULs and pointer
/// tables. The same pinned Bubblewrap seal_exec deliberately supplies no
/// ambient environment (only an optional explicit probe LC_ALL).
pub(super) fn check_command_budget(command: &Command) -> Result<()> {
    fd_headroom(FINAL_RESERVE)?;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err("tree-v1 cannot establish per-argument budget".into());
    }
    let max_word = usize::try_from(page)?.checked_mul(32).ok_or(INVALID)?;
    let mut words = 0usize;
    let mut bytes = 0usize;
    let mut count = |len: usize| -> Result<()> {
        let len = len.checked_add(1).ok_or(INVALID)?;
        if len > max_word {
            return Err("tree-v1 argument exceeds Linux word budget".into());
        }
        words = words.checked_add(1).ok_or(INVALID)?;
        bytes = bytes.checked_add(len).ok_or(INVALID)?;
        if words > MAX_COMMAND_WORDS || bytes > MAX_COMMAND_BYTES {
            return Err("tree-v1 complete setup argument budget exceeded".into());
        }
        Ok(())
    };
    for word in std::iter::once(command.get_program()).chain(command.get_args()) {
        if word.as_bytes().contains(&0) {
            return Err(INVALID.into());
        }
        count(word.as_bytes().len())?;
    }
    for (key, value) in command.get_envs() {
        if let Some(value) = value {
            if key.as_bytes().contains(&0) || value.as_bytes().contains(&0) {
                return Err(INVALID.into());
            }
            count(
                key.as_bytes()
                    .len()
                    .checked_add(1)
                    .and_then(|n| n.checked_add(value.as_bytes().len()))
                    .ok_or(INVALID)?,
            )?;
        }
    }
    let pointers = words
        .checked_add(2)
        .and_then(|n| n.checked_mul(std::mem::size_of::<*const libc::c_char>()))
        .ok_or(INVALID)?;
    if bytes.checked_add(pointers).ok_or(INVALID)? > command_limit()? {
        return Err("tree-v1 complete setup argument budget exceeded".into());
    }
    Ok(())
}

/// The outer tree helper gets only the actual canonical header+index of
/// the verified source, in a separate sealed anonymous stdin file. It
/// cannot reinterpret a truncated pseudo-image as a verified full image.
pub(super) fn helper_plan(entry: &str) -> Result<Plan> {
    // SAFETY: fixed helper stdin exclusively owns the metadata transfer.
    let input = unsafe { File::from_raw_fd(libc::STDIN_FILENO) };
    let len = input.metadata()?.len();
    let maximum = (tree::HEADER_LEN + tree::MAX_INDEX_BYTES) as u64;
    if !(tree::HEADER_LEN as u64..=maximum).contains(&len) {
        return Err(INVALID.into());
    }
    sealed_setup_mode(&input, len)?;
    let mut bytes = vec![0; usize::try_from(len)?];
    input.read_exact_at(&mut bytes, 0)?;
    let mut tail = [0; 1];
    if input.read_at(&mut tail, len)? != 0 {
        return Err(INVALID.into());
    }
    sealed_setup_mode(&input, len)?;
    let plan = tree::parse_header_index(&bytes)?;
    plan.require_entry(entry)?;
    Ok(plan)
}

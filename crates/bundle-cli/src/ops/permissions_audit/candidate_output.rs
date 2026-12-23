//! Single local file, never an update-in-place. Keep both the parent and the
//! candidate inode open across exclusive publication and reconciliation. An
//! anonymous stage removes source-name races: there is no pathname to replace
//! before publication, and no pathname to unlink on failure.
use super::candidate_paths::{Scratch, Topology};
use crate::ops::kit;
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const OUTPUT: &str = "output_unavailable_or_unsafe";
const STAGE: &str = "candidate_stage_failed";

pub(super) enum Publication {
    Created,
    /// The requested name was observed to contain the exact candidate. Never retry.
    DurabilityUnknown,
    /// Neither success nor non-publication can be certified. Preserve evidence.
    Unknown,
}

pub(super) struct Destination<'a> {
    parent: File,
    topology: &'a Topology,
    scratch: Option<&'a Scratch>,
    // Reopen exactly the originally requested parent, not just /proc/self/fd/N.
    requested_parent: PathBuf,
    anchor: PathBuf,
    name: OsString,
    inputs: Vec<PathBuf>,
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or failure mode.
    unsafe { libc::geteuid() }
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn private(m: &Metadata, links: u64) -> bool {
    m.is_file() && m.uid() == uid() && m.nlink() == links && m.mode() & 0o7777 == 0o600
}

fn anonymous(parent: &File) -> io::Result<File> {
    // SAFETY: the directory descriptor stays live and c"." is a valid C
    // string. O_TMPFILE allocates a new unnamed inode; O_EXCL would prevent
    // the subsequent publication by linkat. No named-file fallback.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returns a newly owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn link(parent: &File, source: &CString, target: &CString) -> io::Result<()> {
    // SAFETY: both C strings and the parent FD remain live. Follow the
    // procfs descriptor link on the source side only (no capability needed
    // for AT_EMPTY_PATH). linkat never replaces an existing destination.
    let rc = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            parent.as_raw_fd(),
            target.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn entry(parent: &File, name: &OsStr) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(kit::fd_path(parent).join(name)) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Does not allocate a temporary file or create a missing parent.
pub(super) fn prepare<'a>(
    out: &Path,
    inputs: &[PathBuf],
    topology: &'a Topology,
    scratch: Option<&'a Scratch>,
) -> Result<Destination<'a>, &'static str> {
    let (requested_parent, name) = kit::parent_path(out).map_err(|_| OUTPUT)?;
    // Path::components normalizes a trailing slash or `/.`. Do not silently
    // turn a request for a directory into publication of a regular file.
    if uid() == 0
        || out.as_os_str().as_bytes().rsplit(|b| *b == b'/').next() != Some(name.as_bytes())
    {
        return Err(OUTPUT);
    }
    topology.check_current()?;
    let (parent, name) = kit::open_output(out).map_err(|_| OUTPUT)?;
    let anchor = kit::fd_path(&parent).canonicalize().map_err(|_| OUTPUT)?;
    let dest = Destination {
        parent,
        topology,
        scratch,
        requested_parent: requested_parent.to_owned(),
        anchor,
        name,
        inputs: inputs.to_vec(),
    };
    dest.ready()?;
    Ok(dest)
}

impl Destination<'_> {
    fn parent_current(&self) -> Result<(), &'static str> {
        self.topology.check_current()?;
        let current = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.requested_parent)
            .map_err(|_| OUTPUT)?;
        let pin = self.parent.metadata().map_err(|_| OUTPUT)?;
        let found = current.metadata().map_err(|_| OUTPUT)?;
        if !same(&pin, &found)
            || pin.uid() != uid()
            || pin.mode() & 0o022 != 0
            || kit::fd_path(&self.parent)
                .canonicalize()
                .map_err(|_| OUTPUT)?
                != self.anchor
            || kit::fd_path(&current).canonicalize().map_err(|_| OUTPUT)? != self.anchor
        {
            return Err(OUTPUT);
        }
        self.topology.check_pin(&self.parent, &self.anchor)?;
        self.topology.check_pin(&current, &self.anchor)?;
        self.topology
            .reject_persistent(&self.anchor.join(&self.name))?;
        self.topology.check_current()
    }

    fn ready(&self) -> Result<(), &'static str> {
        self.parent_current()?;
        if entry(&self.parent, &self.name)
            .map_err(|_| OUTPUT)?
            .is_some()
        {
            return Err(OUTPUT);
        }
        let target = self.anchor.join(&self.name);
        if let Some(scratch) = self.scratch {
            scratch.check(self.topology)?;
            // The actual pinned scratch root, not a guessed TMPDIR child.
            if self.topology.overlaps(&target, scratch.anchor())? {
                return Err(OUTPUT);
            }
        }
        for input in &self.inputs {
            let input = input
                .canonicalize()
                .map_err(|_| "input_unavailable_for_output_check")?;
            if self.topology.overlaps(&target, &input)? {
                return Err(OUTPUT);
            }
        }
        self.topology.check_current()
    }

    /// Verify both the pinned file and its relationship to the output name.
    /// Do not approve even a byte-identical replacement inode.
    fn owned(&self, file: &File, linked: bool) -> io::Result<bool> {
        let pin = file.metadata()?;
        if linked {
            Ok(private(&pin, 1)
                && entry(&self.parent, &self.name)?
                    .is_some_and(|m| private(&m, 1) && same(&m, &pin)))
        } else {
            let source = fs::metadata(kit::fd_path(file))?;
            Ok(private(&pin, 0) && private(&source, 0) && same(&pin, &source))
        }
    }

    fn exact(&self, file: &File, bytes: &[u8], linked: bool) -> bool {
        let inspect = || -> io::Result<bool> {
            let before = kit::FileStamp::read(file)?;
            if before.len() != bytes.len() as u64 || !self.owned(file, linked)? {
                return Ok(false);
            }
            let mut actual = vec![0; bytes.len()];
            file.read_exact_at(&mut actual, 0)?;
            Ok(actual == bytes
                && kit::FileStamp::read(file)? == before
                && self.owned(file, linked)?)
        };
        inspect().unwrap_or(false)
    }

    pub(super) fn publish(self, bytes: &[u8]) -> Result<Publication, &'static str> {
        if bytes.is_empty() || bytes.len() > 256 * 1024 {
            return Err("candidate_size_invalid");
        }
        self.ready()?;
        let mut file =
            anonymous(&self.parent).map_err(|_| "candidate_anonymous_stage_unavailable")?;
        let pin = file.metadata().map_err(|_| STAGE)?;
        if !pin.is_file() || pin.uid() != uid() || pin.nlink() != 0 || pin.mode() & 0o7177 != 0 {
            return Err(STAGE);
        }
        // A restrictive umask may have narrowed mode at creation. Restore
        // mode 0600 on our own anonymous inode, then check the exact mode.
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| STAGE)?;
        if !self.owned(&file, false).map_err(|_| STAGE)? {
            return Err(STAGE);
        }
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| STAGE)?;
        let source = CString::new(kit::fd_path(&file).as_os_str().as_bytes()).map_err(|_| STAGE)?;
        let target = CString::new(self.name.as_os_str().as_bytes()).map_err(|_| OUTPUT)?;
        self.ready()?;
        if !self.exact(&file, bytes, false) {
            return Err(STAGE);
        }
        self.topology.check_current()?;

        // Exactly one fd-sourced, fd-relative atomic no-replace publication.
        // No path guard, unlink, fallback, or retry can affect other files.
        let link_ok = link(&self.parent, &source, &target).is_ok();
        let published = || {
            self.parent_current().is_ok()
                && self.exact(&file, bytes, true)
                && self.topology.check_current().is_ok()
        };
        if published() {
            // Persist the link metadata as well as the containing directory;
            // attempt both fsyncs even if either one fails.
            let file_synced = file.sync_all().is_ok();
            let parent_synced = self.parent.sync_all().is_ok();
            if !published() {
                return Ok(Publication::Unknown);
            }
            return Ok(if link_ok && file_synced && parent_synced {
                Publication::Created
            } else {
                Publication::DurabilityUnknown
            });
        }
        if !link_ok
            && self.parent_current().is_ok()
            && matches!(entry(&self.parent, &self.name), Ok(None))
            && self.exact(&file, bytes, false)
            && self.topology.check_current().is_ok()
        {
            // The destination is absent and the exact inode is still
            // unlinked. No pathname needs to be cleaned.
            return Err("candidate_not_published");
        }
        // Conflicting name, uncertain lookup, moved parent, unexpected link
        // count, or other ambiguous outcome. Never change any named entry.
        Ok(Publication::Unknown)
    }
}

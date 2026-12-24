//! Candidate-only local path guard. A canonical pathname does NOT identify
//! the underlying directory through a bind mount of a protected subdirectory.
//! Conservatively compare filesystem coordinates from Linux mountinfo as
//! well as lexical ancestry and the kit writer's existing inode checks.
//! Nothing in this module is used as application/resource inventory.
use crate::ops::kit;
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{ErrorKind, Read},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStringExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const UNSAFE: &str = "mount_topology_unavailable_or_unsafe";
const MAX_TOPOLOGY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_LOCATIONS: usize = 4096;

#[derive(Clone)]
struct Location {
    device: (u32, u32),
    path: PathBuf,
}

struct Mount {
    id: u64,
    point: PathBuf,
    root: Location,
}

pub(super) struct Topology {
    bytes: Vec<u8>,
    mounts: Vec<Mount>,
}

fn bounded(path: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|_| UNSAFE)?;
    if bytes.len() as u64 > limit || bytes.is_empty() {
        return Err(UNSAFE);
    }
    Ok(bytes)
}

fn number<T: std::str::FromStr>(bytes: &[u8]) -> Result<T> {
    std::str::from_utf8(bytes)
        .map_err(|_| UNSAFE)?
        .parse()
        .map_err(|_| UNSAFE)
}

fn mount_path(mut bytes: &[u8]) -> Result<PathBuf> {
    let mut path = Vec::with_capacity(bytes.len());
    while let Some((&first, rest)) = bytes.split_first() {
        bytes = rest;
        if first != b'\\' {
            path.push(first);
            continue;
        }
        let code = bytes.get(..3).ok_or(UNSAFE)?;
        path.push(match code {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err(UNSAFE),
        });
        bytes = &bytes[3..];
    }
    if path.ends_with(b" (deleted)") || path.contains(&0) {
        return Err(UNSAFE);
    }
    let path = PathBuf::from(OsString::from_vec(path));
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(UNSAFE);
    }
    Ok(path)
}

impl Topology {
    pub(super) fn read() -> Result<Self> {
        let bytes = bounded("/proc/self/mountinfo", MAX_TOPOLOGY_BYTES)?;
        if !bytes.ends_with(b"\n") {
            return Err(UNSAFE);
        }
        let mut mounts = Vec::new();
        let mut ids = BTreeSet::new();
        for line in bytes[..bytes.len() - 1].split(|&b| b == b'\n') {
            let mut fields = line.split(|&b| b == b' ');
            let id = number(fields.next().ok_or(UNSAFE)?)?;
            let _: u64 = number(fields.next().ok_or(UNSAFE)?)?;
            let mut device = fields.next().ok_or(UNSAFE)?.split(|&b| b == b':');
            let major = number(device.next().ok_or(UNSAFE)?)?;
            let minor = number(device.next().ok_or(UNSAFE)?)?;
            let root = mount_path(fields.next().ok_or(UNSAFE)?)?;
            let point = mount_path(fields.next().ok_or(UNSAFE)?)?;
            if device.next().is_some() || !ids.insert(id) || !fields.any(|field| field == b"-") {
                return Err(UNSAFE);
            }
            mounts.push(Mount {
                id,
                point,
                root: Location {
                    device: (major, minor),
                    path: root,
                },
            });
        }
        if !mounts.iter().any(|mount| mount.point == Path::new("/")) {
            return Err(UNSAFE);
        }
        Ok(Self { bytes, mounts })
    }

    pub(super) fn check_current(&self) -> Result<()> {
        if bounded("/proc/self/mountinfo", MAX_TOPOLOGY_BYTES)? != self.bytes {
            return Err(UNSAFE);
        }
        Ok(())
    }

    /// Check the actual mount identity of a pinned directory, including
    /// shadowed mounts with the same mount point. Unknown identity is unsafe.
    pub(super) fn check_pin(&self, file: &File, canonical: &Path) -> Result<()> {
        self.check_current()?;
        let info = bounded(format!("/proc/self/fdinfo/{}", file.as_raw_fd()), 64 * 1024)?;
        let mut ids = info
            .split(|&b| b == b'\n')
            .filter_map(|line| line.strip_prefix(b"mnt_id:"));
        let field = ids.next().ok_or(UNSAFE)?;
        let id: u64 = number(
            std::str::from_utf8(field)
                .map_err(|_| UNSAFE)?
                .trim()
                .as_bytes(),
        )?;
        if ids.next().is_some() {
            return Err(UNSAFE);
        }
        let mount = self
            .mounts
            .iter()
            .find(|mount| mount.id == id)
            .ok_or(UNSAFE)?;
        let meta = file.metadata().map_err(|_| UNSAFE)?;
        if !meta.is_dir()
            || !canonical.starts_with(&mount.point)
            || (libc::major(meta.dev()), libc::minor(meta.dev())) != mount.root.device
            || kit::fd_path(file).canonicalize().map_err(|_| UNSAFE)? != canonical
        {
            return Err(UNSAFE);
        }
        self.check_current()
    }

    // Include every covering mount, even a shadowed one (over-rejection is
    // acceptable), and roots of mounts nested under the protected tree.
    // The latter prevents an alias of a separate filesystem nested *within*
    // an XDG directory from escaping the check.
    fn locations(&self, path: &Path) -> Result<Vec<Location>> {
        if !path.is_absolute() {
            return Err(UNSAFE);
        }
        let mut out = Vec::new();
        for mount in &self.mounts {
            if let Ok(relative) = path.strip_prefix(&mount.point) {
                out.push(Location {
                    device: mount.root.device,
                    path: mount.root.path.join(relative),
                });
            } else if mount.point.starts_with(path) {
                out.push(mount.root.clone());
            }
            if out.len() > MAX_LOCATIONS {
                return Err(UNSAFE);
            }
        }
        if out.is_empty() {
            return Err(UNSAFE);
        }
        Ok(out)
    }

    pub(super) fn overlaps(&self, a: &Path, b: &Path) -> Result<bool> {
        if kit::overlaps(a, b).map_err(|_| UNSAFE)? {
            return Ok(true);
        }
        let a = self.locations(a)?;
        let b = self.locations(b)?;
        Ok(a.iter().any(|a| {
            b.iter().any(|b| {
                a.device == b.device && (a.path.starts_with(&b.path) || b.path.starts_with(&a.path))
            })
        }))
    }

    /// Existing XDG dirs and future roots with a missing suffix both receive
    /// a mount-coordinate comparison. Pin their nearest existing ancestor so
    /// silently mismatched mount topology never becomes proof of non-overlap.
    fn protected_root(&self, path: &Path) -> Result<PathBuf> {
        let resolved = kit::resolved_path(path, 32).map_err(|_| UNSAFE)?;
        for ancestor in resolved.ancestors() {
            let file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(ancestor)
            {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(_) => return Err(UNSAFE),
            };
            self.check_pin(&file, ancestor)?;
            if kit::resolved_path(path, 32).map_err(|_| UNSAFE)? != resolved {
                return Err(UNSAFE);
            }
            return Ok(resolved);
        }
        Err(UNSAFE)
    }

    pub(super) fn reject_persistent(&self, destination: &Path) -> Result<()> {
        let absolute = |name| {
            env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let home = absolute("HOME");
        for (var, fallback) in [
            ("XDG_DATA_HOME", ".local/share"),
            ("XDG_STATE_HOME", ".local/state"),
            ("XDG_CONFIG_HOME", ".config"),
            ("XDG_CACHE_HOME", ".cache"),
            ("XDG_RUNTIME_DIR", ""),
        ] {
            let root = absolute(var)
                .or_else(|| {
                    if fallback.is_empty() {
                        // SAFETY: geteuid has no preconditions.
                        Some(PathBuf::from(format!("/run/user/{}", unsafe {
                            libc::geteuid()
                        })))
                    } else {
                        home.as_ref().map(|home| home.join(fallback))
                    }
                })
                .ok_or(UNSAFE)?;
            if self.overlaps(destination, &self.protected_root(&root)?)? {
                return Err("protected_destination");
            }
        }
        self.check_current()
    }
}

/// Only the explicit pinned /var/tmp directory may back a large anonymous
/// verifier snapshot. Small snapshots and signature inputs stay in memfd;
/// TMPDIR, arbitrary HOME paths and named scratch files are not used.
pub(super) struct Scratch {
    file: File,
    anchor: PathBuf,
}

fn open_dir(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| UNSAFE)
}

fn reject_fuse(file: &File) -> Result<()> {
    // Linux uapi/linux/magic.h (covers fuseblk). Do not trust userspace
    // filesystem ownership metadata for a protected scratch directory.
    const FUSE_SUPER_MAGIC: libc::c_long = 0x65735546;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the supplied struct on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(UNSAFE);
    }
    // SAFETY: fstatfs succeeded.
    if unsafe { info.assume_init() }.f_type as libc::c_long == FUSE_SUPER_MAGIC {
        return Err(UNSAFE);
    }
    Ok(())
}

impl Scratch {
    pub(super) fn prepare(topology: &Topology) -> Result<Self> {
        let anchor = Path::new("/var/tmp").canonicalize().map_err(|_| UNSAFE)?;
        let file = open_dir(&anchor)?;
        let scratch = Self { file, anchor };
        scratch.check(topology)?;
        Ok(scratch)
    }

    pub(super) fn check(&self, topology: &Topology) -> Result<()> {
        topology.check_pin(&self.file, &self.anchor)?;
        reject_fuse(&self.file)?;
        // Don't allow another unprivileged user (or the target user) to
        // rename the scratch directory under the pinned descriptor.
        let meta = self.file.metadata().map_err(|_| UNSAFE)?;
        if meta.uid() != 0 || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0) {
            return Err(UNSAFE);
        }
        for ancestor in self.anchor.ancestors().skip(1) {
            let pin = open_dir(ancestor)?;
            topology.check_pin(&pin, ancestor)?;
            reject_fuse(&pin)?;
            let meta = pin.metadata().map_err(|_| UNSAFE)?;
            if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(UNSAFE);
            }
        }
        topology.reject_persistent(&self.anchor.join(".bundle-anonymous-snapshot"))?;
        if Path::new("/var/tmp").canonicalize().map_err(|_| UNSAFE)? != self.anchor {
            return Err(UNSAFE);
        }
        topology.check_current()
    }

    pub(super) fn file(&self) -> &File {
        &self.file
    }

    pub(super) fn anchor(&self) -> &Path {
        &self.anchor
    }
}

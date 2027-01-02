use bundle_core::{Manifest, Permission, Result};
use bundle_permissions::{Directory, LaunchAccess};
use std::{
    fs::File,
    io::Write,
    os::fd::AsRawFd,
    os::unix::process::{CommandExt, ExitStatusExt},
    path::Path,
    process::{Command, Stdio},
};

/// Early witness of the caller's original output descriptors. Capturing
/// duplicates before package/profile setup avoids inheriting a newly opened
/// internal descriptor if an original standard stream was closed. Only a
/// typed serial launch uses this witness; no relay or device ioctl is used.
pub struct SerialStdio {
    stdout: Option<File>,
    stderr: Option<File>,
}
impl SerialStdio {
    pub fn capture() -> Self {
        Self {
            stdout: super::serial::capture_fd(libc::STDOUT_FILENO),
            stderr: super::serial::capture_fd(libc::STDERR_FILENO),
        }
    }
    fn qualify(self) -> QualifiedSerialStdio {
        let stdout = self
            .stdout
            .as_ref()
            .and_then(|f| super::serial::safe_output(f.as_raw_fd()));
        let stderr = self
            .stderr
            .as_ref()
            .and_then(|f| super::serial::safe_output(f.as_raw_fd()));
        let warning_tty = if stderr.is_none() {
            self.stderr
                .as_ref()
                .and_then(|f| super::serial::safe_warning_tty(f.as_raw_fd()))
        } else {
            None
        };
        // Drop both unqualified original duplicates before staging any app.
        QualifiedSerialStdio {
            stdout,
            stderr,
            warning_tty,
        }
    }
}
#[derive(Default)]
struct QualifiedSerialStdio {
    stdout: Option<File>,
    stderr: Option<File>,
    warning_tty: Option<File>,
}
impl QualifiedSerialStdio {
    fn warn(&self, message: &str) {
        // Never write a host warning to an arbitrary inherited character
        // device (e.g. a real serial port) or socket. If no safe stderr
        // sink exists, suppress the warning rather than invent a relay.
        if let Some(mut sink) = self.stderr.as_ref().or(self.warning_tty.as_ref()) {
            let _ = writeln!(sink, "{message}");
        }
    }
    fn apply(self, command: &mut Command) {
        if self.stdout.is_none() || self.stderr.is_none() {
            self.warn("serial: unsafe or missing output stream redirected to null; use an ordinary local log file or pipe");
        }
        command.stdout(self.stdout.map(Stdio::from).unwrap_or_else(Stdio::null));
        command.stderr(self.stderr.map(Stdio::from).unwrap_or_else(Stdio::null));
        // warning_tty is host-only and drops here before any spawn.
    }
}

fn available<T>(result: Result<T>, optional: bool) -> Result<Option<T>> {
    match result {
        Err(error) if optional => {
            eprintln!("optional resource unavailable: {error}");
            Ok(None)
        }
        other => other.map(Some),
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum WaylandError {
    RuntimeMissing,
    NameInvalid,
    Missing,
    Metadata,
    NotSocket,
    OwnerMismatch,
}

impl WaylandError {
    pub(super) fn diagnostic(self) -> (&'static str, &'static str) {
        match self {
            Self::RuntimeMissing => ("xdg_runtime_missing", "XDG_RUNTIME_DIR missing"),
            Self::NameInvalid => (
                "wayland_name_invalid",
                "expected a Wayland socket name in XDG_RUNTIME_DIR",
            ),
            Self::Missing => ("wayland_socket_missing", "Wayland socket not found"),
            Self::Metadata => (
                "wayland_metadata_unavailable",
                "cannot inspect Wayland socket metadata",
            ),
            Self::NotSocket => ("wayland_not_socket", "Wayland candidate is not a socket"),
            Self::OwnerMismatch => (
                "wayland_owner_mismatch",
                "Wayland socket must belong to the current user",
            ),
        }
    }
}
impl std::fmt::Display for WaylandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for WaylandError {}

fn wayland_socket_path(
    dir: &Path,
    display: Option<&Path>,
) -> std::result::Result<std::path::PathBuf, WaylandError> {
    let display = display.unwrap_or(Path::new("wayland-0"));
    let name = display
        .file_name()
        // Cutefish uses cutefish-N for the compositor and separate
        // cutefish-N-shell.control sockets. Never select the latter.
        .filter(|name| {
            name.to_str().is_some_and(|s| {
                s.starts_with("wayland-")
                    || s.strip_prefix("cutefish-").is_some_and(|index| {
                        !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
                    })
            })
        })
        .ok_or(WaylandError::NameInvalid)?;
    let socket = dir.join(name);
    // Compare the original spelling; Path equality normalizes some components.
    if !dir.is_absolute()
        || (display.as_os_str() != name && display.as_os_str() != socket.as_os_str())
    {
        return Err(WaylandError::NameInvalid);
    }
    Ok(socket)
}

pub(super) fn wayland_socket() -> std::result::Result<std::path::PathBuf, WaylandError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let dir = std::env::var_os("XDG_RUNTIME_DIR").ok_or(WaylandError::RuntimeMissing)?;
    let display = std::env::var_os("WAYLAND_DISPLAY");
    let socket = wayland_socket_path(Path::new(&dir), display.as_deref().map(Path::new))?;
    let metadata = socket
        .symlink_metadata()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => WaylandError::Missing,
            _ => WaylandError::Metadata,
        })?;
    if !metadata.file_type().is_socket() {
        return Err(WaylandError::NotSocket);
    }
    // SAFETY: geteuid has no arguments or preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(WaylandError::OwnerMismatch);
    }
    Ok(socket)
}

/// Is an unavailable *granted* resource omitted rather than fatal? Legacy
/// declarations do not request mandatory consent, but only audio is best effort.
pub fn resource_optional(manifest: &Manifest, permission: Permission) -> bool {
    (permission == Permission::Audio || manifest.permission.is_some())
        && !manifest.required(permission)
}

/// Independently qualify the entire ordered batch before any resource stage.
/// Inputs are already receipt-bound sealed snapshots, never host data paths.
fn check_copy_batch(copies: &[(&File, &Path)], uid: u32, gid: u32, runtime: &str) -> Result<()> {
    use std::{collections::BTreeSet, mem::MaybeUninit};
    const MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
    const REQUIRED_SEALS: libc::c_int =
        libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    const ID_MASK: u32 = libc::STATX_TYPE
        | libc::STATX_MODE
        | libc::STATX_INO
        | libc::STATX_NLINK
        | libc::STATX_UID
        | libc::STATX_GID
        | libc::STATX_SIZE
        | libc::STATX_MNT_ID;
    const TMPFS: libc::c_long = 0x0102_1994;
    let invalid = "invalid complete sealed file-copy batch";
    if !(1..=16).contains(&copies.len()) {
        return Err(invalid.into());
    }
    let root = Path::new(runtime).join("bundle-file-copy");
    let mut inodes = BTreeSet::new();
    let mut total = 0u64;
    for (index, (file, path)) in copies.iter().enumerate() {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(invalid)?;
        if name.trim().is_empty()
            || name.starts_with('.')
            || name.len() > 255
            || !name.chars().all(|c| {
                c == ' ' || c.is_ascii_graphic() || c.escape_debug().eq(std::iter::once(c))
            })
            || path.as_os_str()
                != root
                    .join(format!("{:02}", index + 1))
                    .join(name)
                    .as_os_str()
        {
            return Err(invalid.into());
        }
        let fd = file.as_raw_fd();
        let mut stat = MaybeUninit::<libc::statx>::zeroed();
        let mut fs = MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: these only query the exact live FD, not a pathname. No
        // data read, offset reset, or file mutation; statx/fstatfs fill records.
        if unsafe {
            libc::statx(
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                ID_MASK,
                stat.as_mut_ptr(),
            )
        } != 0
            || unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } != 0
        {
            return Err(invalid.into());
        }
        let s = unsafe { stat.assume_init() };
        let kind = unsafe { fs.assume_init() }.f_type as libc::c_long;
        if s.stx_mask & ID_MASK != ID_MASK
            || kind != TMPFS
            || u32::from(s.stx_mode) != (libc::S_IFREG | 0o400)
            || s.stx_nlink != 0
            || s.stx_uid != uid
            || s.stx_gid != gid
            || !inodes.insert((s.stx_dev_major, s.stx_dev_minor, s.stx_ino))
        {
            // Treat repeat device/inode as duplicate, even if statx recorded
            // a different mount. The receipt also checks the exact pinned
            // mount ID of every staged clone against its original snapshot.
            return Err(invalid.into());
        }
        // SAFETY: the preceding metadata check classified this exact FD as
        // an anonymous native regular file. Query only flags/seals/offset.
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if seals < 0
            || seals & REQUIRED_SEALS != REQUIRED_SEALS
            || flags < 0
            || flags & libc::O_PATH != 0
            || flags & libc::O_ACCMODE != libc::O_RDWR
            || fd_flags < 0
            || fd_flags & libc::FD_CLOEXEC == 0
            || unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) } != 0
        {
            return Err(invalid.into());
        }
        total = total
            .checked_add(s.stx_size)
            .filter(|n| *n <= MAX_BATCH_BYTES)
            .ok_or(invalid)?;
    }
    Ok(())
}

pub fn launch(
    bwrap: &super::CheckedBwrap,
    kind: super::FuseKind,
    image: File,
    original: (&File, &File),
    bounds: (u64, u64),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
) -> Result<i32> {
    launch_checked(
        bwrap,
        kind,
        image,
        original,
        bounds,
        access,
        args,
        None,
        || Ok(()),
        || Ok(()),
    )
}

/// Preserve the staged launch and its consent locks. Full observations run
/// before the short publisher guard; the final hook checks only the pinned
/// metadata witnesses immediately before the actual spawn.
#[allow(clippy::too_many_arguments)] // Preserve the explicit launch inputs and independent authorization hooks.
pub fn launch_checked(
    bwrap: &super::CheckedBwrap,
    kind: super::FuseKind,
    image: File,
    original: (&File, &File),
    bounds: (u64, u64),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
    required_signer: Option<&[u8; 32]>,
    before_publisher: impl FnOnce() -> Result<()>,
    before_spawn: impl FnOnce() -> Result<()>,
) -> Result<i32> {
    launch_checked_with_serial_stdio(
        bwrap,
        kind,
        image,
        original,
        bounds,
        access,
        args,
        required_signer,
        // A compatibility wrapper cannot know when its caller acquired
        // this access token or reused a previously closed output FD. Do not
        // capture late; typed serial outputs fail closed to null.
        None,
        before_publisher,
        before_spawn,
    )
}

/// Runtime entry can supply the early output witness, taken before the
/// package/profile setup. An absent witness fails closed to null if a typed
/// serial stage is actually selected.
#[allow(clippy::too_many_arguments)] // The early serial witness remains distinct from the launch authorization hooks.
pub fn launch_checked_with_serial_stdio(
    bwrap: &super::CheckedBwrap,
    kind: super::FuseKind,
    image: File,
    original: (&File, &File),
    bounds: (u64, u64),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
    required_signer: Option<&[u8; 32]>,
    serial_stdio: Option<SerialStdio>,
    before_publisher: impl FnOnce() -> Result<()>,
    before_spawn: impl FnOnce() -> Result<()>,
) -> Result<i32> {
    launch_payload(
        bwrap,
        LaunchPayload::Fuse {
            kind,
            image,
            bounds,
        },
        original,
        access,
        args,
        serial_stdio,
        LaunchChecks {
            required_signer,
            before_publisher,
            before_spawn,
        },
    )
}

/// Signer requirement and independently timed checks for a single guarded launch.
pub struct LaunchChecks<'a, P, S> {
    pub required_signer: Option<&'a [u8; 32]>,
    pub before_publisher: P,
    pub before_spawn: S,
}

/// Explicit small tree-v1 backend. This shares the complete existing
/// permission, receipt, resource staging and guarded launch path.
pub fn launch_tree_checked_with_serial_stdio(
    bwrap: &super::CheckedBwrap,
    tree: super::TreePreflight<'_>,
    original: (&File, &File),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
    serial_stdio: Option<SerialStdio>,
    checks: LaunchChecks<'_, impl FnOnce() -> Result<()>, impl FnOnce() -> Result<()>>,
) -> Result<i32> {
    // This new backend never runs without an exact locally trusted signer.
    // Keep the same staged checks as the legacy common launch, but fail
    // before any resource or payload staging if the caller omitted it.
    checks
        .required_signer
        .ok_or("tree-v1 launch requires an exact trusted signer")?;
    launch_payload(
        bwrap,
        LaunchPayload::Tree(tree),
        original,
        access,
        args,
        serial_stdio,
        checks,
    )
}

enum LaunchPayload<'a> {
    Fuse {
        kind: super::FuseKind,
        image: File,
        bounds: (u64, u64),
    },
    Tree(super::TreePreflight<'a>),
}

fn check_private_portal_network(shared_network: bool, effective: bool) -> Result<()> {
    match (shared_network, effective) {
        (true, false) => {
            Err("shared-network FileChooser requires effective host network consent".into())
        }
        (false, true) => Err("private portal conflicts with effective network".into()),
        _ => Ok(()),
    }
}

fn launch_payload(
    bwrap: &super::CheckedBwrap,
    payload: LaunchPayload<'_>,
    original: (&File, &File),
    access: LaunchAccess<'_>,
    args: &[std::ffi::OsString],
    serial_stdio: Option<SerialStdio>,
    checks: LaunchChecks<'_, impl FnOnce() -> Result<()>, impl FnOnce() -> Result<()>>,
) -> Result<i32> {
    let LaunchChecks {
        required_signer,
        before_publisher,
        before_spawn,
    } = checks;
    // SAFETY: identity queries have no preconditions. Map these IDs in a
    // fresh user namespace so D-Bus EXTERNAL uses the actual peer identity.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Err("refusing root execution".into());
    }
    let runtime = format!("/run/user/{uid}");
    // Driver qualification occurs after Shared has published its POSIX
    // snapshot lease. Borrow that exact original descriptor, never reopen
    // or duplicate the leased directory. All new driver opens are checked
    // against its inode, including authenticated procfs reopens.
    let (driver, image, bounds, tree) = match payload {
        LaunchPayload::Fuse {
            kind,
            image,
            bounds,
        } => (
            Some(super::fuse_driver::CheckedFuseDriver::open(
                kind,
                Some(original.0),
            )?),
            Some(image),
            Some(bounds),
            None,
        ),
        LaunchPayload::Tree(tree) => {
            bwrap.require_tree()?;
            tree.current(original.1)?;
            (None, None, None, Some(tree))
        }
    };
    // This is a structural host projection, not an app ABI/readiness test.
    // Pin it before resource staging and retain through the outer helper.
    let abi = super::abi_layout::HostAbiLayout::open()?;
    let manifest = access.manifest();
    let explicit = access.explicit_optional_scope();
    // The exact explicit selection and local portal choices must be valid
    // even before staging the first setup-only sealed-copy duplicate.
    access.validate_portal_local()?;
    let live_file_chooser = manifest.live_file_chooser_directory_write_v1();
    let live_files = manifest.live_file_chooser_files_v1();
    let private_portal = manifest.private_portal_enabled();
    if private_portal {
        // A dedicated isolated bus/recipient pair is not an aggregate grant,
        // a previously selected workspace, or a proxy for the host session.
        // Validate the exact launch lane even if a caller bypassed manifest
        // parsing, and reject effective conflicts before resource staging.
        manifest.validate()?;
        if required_signer.is_none()
            || !access.requires_native_local_profile()
            || (manifest.live_file_chooser_enabled() && !access.document_recipient_profile_v2())
            || explicit.is_some()
            || access.selected_document_view().is_some()
            || access.selected_folder().is_some()
            || access.selected_workspace().is_some()
            || access.selected_writable().is_some()
            || access.selected_copy().is_some()
            || access.selected_copies().is_some()
        {
            return Err("private portal requires a signed ordinary native-profile launch without another selection".into());
        }
        check_private_portal_network(
            manifest.live_file_chooser_shared_network_v1(),
            access.allows(Permission::Network)?,
        )?;
        for conflict in [
            Permission::X11,
            Permission::Notifications,
            Permission::Documents,
            Permission::DocumentFolders,
            Permission::DocumentsWrite,
            Permission::DocumentFoldersWrite,
        ] {
            if access.allows(conflict)? {
                return Err(format!(
                    "private portal conflicts with effective {}",
                    conflict.name()
                )
                .into());
            }
        }
    }
    // No payload copy or setup descriptor preparation until the common
    // consent/selection path has returned with the exact entry authority.
    let prepared_tree = match tree.as_ref() {
        Some(tree) => {
            if tree.entry() != manifest.entrypoint.as_str() {
                return Err("tree-v1 exact entry binding changed".into());
            }
            Some(tree.prepare()?)
        }
        None => None,
    };
    let selected_copies = access.selected_copies();
    let copy_setup = if let Some(copies) = selected_copies.as_deref() {
        if explicit.is_some()
            || !args.is_empty()
            || access.selected_copy().is_some()
            || access.selected_document_view().is_some()
            || access.selected_folder().is_some()
            || access.selected_writable().is_some()
        {
            return Err(
                "explicit file-copy batch accepts no other action or application arguments".into(),
            );
        }
        check_copy_batch(copies, uid, gid, &runtime)?;
        // All setup-only duplicates must exist before adding any batch
        // staging arguments. Failure drops the complete vector, never a
        // prefix/subset; the receipt retains the exact original clones.
        copies
            .iter()
            .map(|(file, _)| super::bwrap::dup_setup(file))
            .collect::<std::io::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let optional = |p| resource_optional(manifest, p) && explicit != Some(p);
    let network = access.allows(Permission::Network)?;
    let serial_declaration = manifest
        .devices()
        .find(|(_, selector, _)| selector.is_serial());
    // Merely capturing the original FDs earlier did not inspect any
    // filesystem or device. Qualify outputs only for typed declarations.
    let serial_stdio = if serial_declaration.is_some() {
        serial_stdio.map(SerialStdio::qualify)
    } else {
        drop(serial_stdio);
        None
    };
    let serial = if let Some((name, _, required)) = serial_declaration {
        if required
            || manifest.devices().count() != 1
            || manifest.builtins().any(|p| p == Permission::DeviceDri)
        {
            return Err(
                "typed serial cannot be required or mixed with another hardware selector".into(),
            );
        }
        let key = format!("device={name}");
        match access.device_mode(&key) {
            Ok(bundle_permissions::DeviceGrantMode::None) => None,
            Ok(bundle_permissions::DeviceGrantMode::SelectedPaths(paths)) => {
                let candidate: Result<super::serial::Selection> = if !access
                    .serial_has_signed_publisher()
                {
                    Err("serial_signed_publisher_required: typed serial needs a signed, locally trusted publisher".into())
                } else if network {
                    Err("serial_network_conflict: effective host networking conflicts with typed serial".into())
                } else if access.allows(Permission::X11)? {
                    Err(
                        "serial_x11_conflict: effective X11 access conflicts with typed serial"
                            .into(),
                    )
                } else {
                    super::serial::Selection::open(&paths)
                        .map_err(|_| "serial_selected_paths_unavailable: complete typed serial selection cannot be authenticated".into())
                };
                // Serial is exclusively an optional exact saved selection;
                // no fallback to a broad profile or individual substitutes.
                match candidate {
                    Ok(selection) => Some(selection),
                    Err(error) => {
                        if let Some(stdio) = &serial_stdio {
                            stdio.warn(&format!("optional serial omitted: {error}"));
                        }
                        None
                    }
                }
            }
            Ok(bundle_permissions::DeviceGrantMode::AllMatching) | Err(_) => {
                if let Some(stdio) = &serial_stdio {
                    stdio.warn("serial_selection_invalid: optional typed serial omitted; select exact paths or revoke");
                }
                None
            }
        }
    } else {
        None
    };
    // Release original-stream duplicates for every launch not using the
    // typed profile. No changes to ordinary app stdio are made.
    let serial_stdio = if serial.is_some() {
        serial_stdio
    } else {
        drop(serial_stdio);
        None
    };
    // A host network grant would also expose the host's abstract AF_UNIX
    // sockets, defeating the exact filesystem X11 socket boundary. Preserve
    // both saved choices; never silently turn off network or use Wayland.
    let x11 = if access.allows(Permission::X11)? {
        let candidate = if network {
            Err("x11: incompatible with effective host network access".into())
        } else if !access.x11_has_signed_publisher() {
            Err("x11: a signed, locally trusted publisher is required".into())
        } else {
            super::x11::Snapshot::prepare(uid).map_err(Into::into)
        };
        available(candidate, optional(Permission::X11))?
    } else {
        None
    };
    // CUPS exposes a broad local scheduler and a minimal account projection.
    // Duplicate every setup descriptor before adding ANY CUPS arguments;
    // ordinary optional failure omits the complete resource, including NSS.
    let cups = if access.allows(Permission::Cups)? {
        let prepare = || -> Result<_> {
            if !access.cups_has_signed_publisher() {
                return Err("cups: a signed, locally trusted publisher is required".into());
            }
            let view = super::cups::Snapshot::prepare(uid, gid)?;
            let duplicate = |file: &File| {
                super::bwrap::dup_setup(file).map_err(|_| "cups: setup descriptors unavailable")
            };
            let socket = duplicate(view.socket())?;
            let passwd = duplicate(view.passwd())?;
            let nss = duplicate(view.nsswitch())?;
            Ok((view, socket, passwd, nss))
        };
        available(prepare(), optional(Permission::Cups))?
    } else {
        None
    };
    // PC/SC is a raw local smart-card daemon interface. Prepare its exact
    // socket and the setup-only duplicate before adding any of its arguments.
    let pcsc = if access.allows(Permission::Pcsc)? {
        let prepare = || -> Result<_> {
            if !access.pcsc_has_signed_publisher() {
                return Err("pcsc: a signed, locally trusted publisher is required".into());
            }
            let view = super::pcsc::Snapshot::prepare(uid, gid)?;
            let socket = super::bwrap::dup_setup(view.socket())
                .map_err(|_| "pcsc: setup descriptor unavailable")?;
            Ok((view, socket))
        };
        available(prepare(), optional(Permission::Pcsc))?
    } else {
        None
    };
    // A single shared proxy implements both narrowly addressed scopes.
    // Stage and pin the output and its setup-only duplicate BEFORE adding
    // any proxy mount/environment arguments. A required failure blocks;
    // when all requested resources are optional, omit the entire proxy.
    let notifications = access.allows(Permission::Notifications)?;
    let settings = access.allows(Permission::DesktopSettings)?;
    // In a live portal instance, the independently effective Settings
    // scope is handled by that instance's typed broker, never the legacy
    // proxy or a second bus mount. Non-live routing stays unchanged.
    let proxy = if !private_portal && (notifications || settings) {
        // A failed profile/lease witness is never an ordinary optional
        // service failure, and must not trigger a host-context fallback.
        let exclusion = access.bus_exclusion()?;
        let prepare = || -> Result<_> {
            let view = if let Some(x) = exclusion {
                super::bus::Proxy::start_with_exclusion(notifications, settings, Some(x))?
            } else {
                super::bus::Proxy::start(notifications, settings)?
            };
            let socket = if let Some(x) = exclusion {
                x.duplicate_setup(view.socket()?)?
            } else {
                super::bwrap::dup_setup(view.socket()?)
                    .map_err(|_| "filtered session proxy setup descriptor unavailable")?
            };
            Ok((view, socket))
        };
        available(
            prepare(),
            (!notifications || optional(Permission::Notifications))
                && (!settings || optional(Permission::DesktopSettings)),
        )?
    } else {
        None
    };
    let live_broker = if private_portal {
        use std::os::unix::fs::FileTypeExt;
        // The dedicated broker creates a fresh empty per-instance recipient,
        // with only its exact authenticated FUSE view and private socket.
        // Duplicate them through the existing snapshot-lease exclusion and
        // consume duplicates only as setup descriptors. No original source
        // directory, host bus, recipient parent, or host runtime path enters
        // either sandbox. This explicit opt-in must never fall back to
        // ordinary host session forwarding or an old saved Documents view.
        let broker = access.prepare_live_file_chooser()?;
        let exclusion = access
            .bus_exclusion()?
            .ok_or("missing private portal snapshot lease")?;
        if !broker.socket().metadata()?.file_type().is_socket()
            || broker
                .view()
                .map(|v| v.metadata())
                .transpose()?
                .is_some_and(|m| !m.is_dir())
            || broker.view().is_some() != live_file_chooser
        {
            return Err("invalid private portal staging descriptors".into());
        }
        let read_expected = live_files && manifest.builtins().any(|p| p == Permission::Documents);
        let write_expected =
            live_files && manifest.builtins().any(|p| p == Permission::DocumentsWrite);
        if broker.read_view().is_some() != read_expected
            || broker.write_view().is_some() != write_expected
            || broker
                .read_view()
                .map(|v| v.metadata())
                .transpose()?
                .is_some_and(|m| !m.is_dir())
            || broker
                .write_view()
                .map(|v| v.metadata())
                .transpose()?
                .is_some_and(|m| !m.is_dir())
        {
            return Err("invalid private live file staging descriptors".into());
        }
        let read = broker
            .read_view()
            .map(|v| exclusion.duplicate_setup(v))
            .transpose()?;
        let write = broker
            .write_view()
            .map(|v| exclusion.duplicate_setup(v))
            .transpose()?;
        let socket = exclusion.duplicate_setup(broker.socket())?;
        let view = broker
            .view()
            .map(|file| exclusion.duplicate_setup(file))
            .transpose()?;
        Some((broker, socket, view, read, write))
    } else {
        None
    };
    let (mut command, payload_stdin) = match (driver.as_ref(), image, tree.as_ref(), prepared_tree)
    {
        (Some(driver), Some(image), None, None) => {
            (super::mount_command(bwrap, driver, &abi)?, image)
        }
        (None, None, Some(tree), Some(prepared)) => {
            super::tree_mount_command(bwrap, &abi, tree, prepared)?
        }
        _ => return Err("invalid payload setup".into()),
    };
    // This setup-only duplicate is consumed by Bubblewrap after it verifies
    // the device/inode of the read-only mount. Keep the exec pin CLOEXEC.
    let mount_fd = bwrap.mount_source()?;
    command
        .arg("--ro-bind-fd")
        .arg(mount_fd.as_raw_fd().to_string())
        .arg(super::mount::STAGED_BWRAP);
    super::mount::inherit(&mut command, mount_fd);
    command.args(["--cap-add", "CAP_SETFCAP"]);
    if let Some(view) = &x11 {
        // Only the authenticated socket pin and a sealed one-record copy
        // cross the outer setup boundary. Never pass the host authority path
        // or original credential file descriptor to either Bubblewrap stage.
        let socket = super::bwrap::dup_setup(view.socket())?;
        command.args([
            "--ro-bind-fd",
            &socket.as_raw_fd().to_string(),
            "/bundle-x11-socket",
        ]);
        super::mount::inherit(&mut command, socket);
        let auth = super::bwrap::dup_setup(view.authority())?;
        command.args([
            "--perms",
            "0400",
            "--ro-bind-data",
            &auth.as_raw_fd().to_string(),
            "/bundle-x11-authority",
        ]);
        super::mount::inherit(&mut command, auth);
    }
    let cups = if let Some((view, socket, passwd, nss)) = cups {
        // Only the fixed local socket and distinct, sealed synthetic text
        // files cross into the outer stage; never bind the host account file,
        // parent directories, CUPS configuration, spool or client credentials.
        command.args([
            "--ro-bind-fd",
            &socket.as_raw_fd().to_string(),
            "/bundle-cups-socket",
        ]);
        super::mount::inherit(&mut command, socket);
        for (file, target) in [
            (passwd, "/bundle-cups-passwd"),
            (nss, "/bundle-cups-nsswitch"),
        ] {
            command.args([
                "--perms",
                "0400",
                "--ro-bind-data",
                &file.as_raw_fd().to_string(),
                target,
            ]);
            super::mount::inherit(&mut command, file);
        }
        Some(view)
    } else {
        None
    };
    let pcsc = if let Some((view, socket)) = pcsc {
        command.args([
            "--ro-bind-fd",
            &socket.as_raw_fd().to_string(),
            "/bundle-pcsc-socket",
        ]);
        super::mount::inherit(&mut command, socket);
        Some(view)
    } else {
        None
    };
    let proxy = if let Some((view, socket)) = proxy {
        // Only the checked output socket, not the upstream bus, its parent,
        // runtime directory or a host pathname, crosses the setup boundary.
        command.args(["--ro-bind-fd", &socket.as_raw_fd().to_string(), "/bus"]);
        super::mount::inherit(&mut command, socket);
        Some(view)
    } else {
        None
    };
    let live_broker = if let Some((broker, socket, view, read, write)) = live_broker {
        command.args(["--ro-bind-fd", &socket.as_raw_fd().to_string(), "/bus"]);
        super::mount::inherit(&mut command, socket);
        if let Some(view) = view {
            command.args([
                "--bind-fd",
                &view.as_raw_fd().to_string(),
                "/bundle-live-doc",
            ]);
            super::mount::inherit(&mut command, view);
        }
        if let Some(read) = read {
            command.args([
                "--ro-bind-fd",
                &read.as_raw_fd().to_string(),
                "/bundle-live-read",
            ]);
            super::mount::inherit(&mut command, read);
        }
        if let Some(write) = write {
            command.args([
                "--bind-fd",
                &write.as_raw_fd().to_string(),
                "/bundle-live-write",
            ]);
            super::mount::inherit(&mut command, write);
        }
        Some(broker)
    } else {
        None
    };
    // Reject changed/missing local recipient authority and any mismatched
    // explicit selection before the optional external portal backend calls.
    // available(..., optional) may omit an unavailable remote resource, never
    // an invalid local launch transaction.
    access.validate_portal_local()?;
    let selected = access.selected_document_view();
    let selected_folder = access.selected_folder();
    let selected_workspace = access.selected_workspace();
    if access.allows(Permission::DocumentFoldersWrite)? != selected_workspace.is_some() {
        return Err("workspace requires the exact selected portal directory".into());
    }
    if let Some((pin, path)) = selected_workspace {
        if !access.document_recipient_profile_v2()
            || !manifest.managed_permission_workspace_v1()
            || !args.is_empty()
            || explicit.is_some()
            || !pin.metadata()?.is_dir()
            || path != Path::new(&format!("{runtime}/bundle-workspace"))
        {
            return Err("invalid workspace launch".into());
        }
        let fd = super::bwrap::dup_setup(pin)?;
        command.args([
            "--bind-fd",
            &fd.as_raw_fd().to_string(),
            "/bundle-selected-workspace",
        ]);
        super::mount::inherit(&mut command, fd);
    }
    let selected_writable = access.selected_writable();
    let selected_copy = access.selected_copy();
    if selected_copy.is_some()
        && (selected.is_some()
            || selected_folder.is_some()
            || selected_writable.is_some()
            || !args.is_empty()
            || explicit.is_some())
    {
        return Err(
            "explicit file copy accepts only one sealed copy and no extra action/arguments".into(),
        );
    }
    if selected_writable.is_some()
        && (selected.is_some()
            || selected_folder.is_some()
            || !args.is_empty()
            || explicit.is_some())
    {
        return Err("explicit edit accepts only one confirmed writable document and no extra action/arguments".into());
    }
    let documents = if selected_copy.is_some() || selected_copies.is_some() {
        // A one-launch copy is never interchangeable with live or saved
        // documents. Suppress the h-recipient aggregate even if already
        // granted. Other separately granted scopes keep their own contract.
        false
    } else if let Some(view) = selected {
        // Bind the single verified FUSE view for the entire selection. Explicit
        // open must not fall through to optional best-effort document staging.
        if !args.is_empty() {
            return Err("selected-file launch does not take extra application arguments".into());
        }
        let pin = if access.document_recipient_profile_v2() {
            super::bwrap::dup_setup(view)?
        } else {
            view.try_clone()?
        };
        command.args(["--ro-bind-fd", &pin.as_raw_fd().to_string(), "/documents"]);
        super::mount::inherit(&mut command, pin);
        true
    } else if access.document_recipient_profile_v2() {
        if let Some(view) = available(
            access.pinned_read_portal_view(Permission::Documents),
            optional(Permission::Documents),
        )?
        .flatten()
        {
            let pin = super::bwrap::dup_setup(&view)?;
            command.args(["--ro-bind-fd", &pin.as_raw_fd().to_string(), "/documents"]);
            super::mount::inherit(&mut command, pin);
            true
        } else {
            false
        }
    } else if let Some(dir) =
        available(access.documents(), optional(Permission::Documents))?.flatten()
    {
        command.arg("--ro-bind").arg(dir).arg("/documents");
        true
    } else {
        false
    };
    if let Some((copy, virtual_path)) = selected_copy {
        use std::os::unix::fs::MetadataExt;
        let directory = format!("{runtime}/bundle-file-copy");
        let basename = virtual_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid selected file-copy filename")?;
        if basename.trim().is_empty()
            || basename.starts_with('.')
            || basename.len() > 255
            || !basename.chars().all(|c| {
                c == ' ' || c.is_ascii_graphic() || c.escape_debug().eq(std::iter::once(c))
            })
            || virtual_path.as_os_str() != Path::new(&directory).join(basename).as_os_str()
        {
            return Err("invalid selected file-copy sandbox path".into());
        }
        // Defense in depth at the transfer boundary. Do not consume this
        // sealed descriptor here: the exact setup-only duplicate is read by
        // Bubblewrap from offset zero. The original selected source is gone.
        let meta = copy.metadata()?;
        let required_seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        // SAFETY: both calls only query the live sealed copy descriptor.
        let seals = unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_GET_SEALS) };
        let offset = unsafe { libc::lseek(copy.as_raw_fd(), 0, libc::SEEK_CUR) };
        if !meta.is_file()
            || meta.nlink() != 0
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o400
            || meta.len() > 64 * 1024 * 1024
            || seals < 0
            || seals & required_seals != required_seals
            || offset != 0
        {
            return Err("selected file copy is not a verified sealed snapshot".into());
        }
        let pin = super::bwrap::dup_setup(copy)?;
        command.args([
            "--perms",
            "0400",
            "--ro-bind-data",
            &pin.as_raw_fd().to_string(),
            "/bundle-file-copy",
        ]);
        super::mount::inherit(&mut command, pin);
    }
    if selected_copies.is_some() {
        // A fresh outer private directory contains individually copied,
        // read-only files at fixed numbered names. Only setup duplicates of
        // the exact sealed snapshots are read by bwrap. No host source,
        // source directory, portal recipient or whole batch bind.
        command.args(["--perms", "0700", "--dir", "/bundle-file-copies"]);
        for (index, pin) in copy_setup.into_iter().enumerate() {
            command.args([
                "--perms",
                "0400",
                "--ro-bind-data",
                &pin.as_raw_fd().to_string(),
                &format!("/bundle-file-copies/{:02}", index + 1),
            ]);
            super::mount::inherit(&mut command, pin);
        }
    }
    let folders = if let Some((view, _)) = selected_folder {
        if selected.is_some() || !args.is_empty() {
            return Err("selected-folder launch accepts only the confirmed folder".into());
        }
        // Explicit selection is mandatory, never best-effort. Stage the
        // validated recipient directory, not the host source or its parent.
        let pin = if access.document_recipient_profile_v2() {
            super::bwrap::dup_setup(view)?
        } else {
            view.try_clone()?
        };
        command.args([
            "--ro-bind-fd",
            &pin.as_raw_fd().to_string(),
            "/bundle-folder-view",
        ]);
        super::mount::inherit(&mut command, pin);
        true
    } else if access.document_recipient_profile_v2() {
        if let Some(view) = available(
            access.pinned_read_portal_view(Permission::DocumentFolders),
            optional(Permission::DocumentFolders),
        )?
        .flatten()
        {
            let pin = super::bwrap::dup_setup(&view)?;
            command.args([
                "--ro-bind-fd",
                &pin.as_raw_fd().to_string(),
                "/bundle-folder-view",
            ]);
            super::mount::inherit(&mut command, pin);
            true
        } else {
            false
        }
    } else if let Some(view) =
        available(access.folder_view(), optional(Permission::DocumentFolders))?.flatten()
    {
        command
            .arg("--ro-bind")
            .arg(view)
            .arg("/bundle-folder-view");
        true
    } else {
        false
    };
    // A direct edit receipt is never interchangeable with the aggregate
    // writable by-app view. Transfer ONLY its confirmed document ID dir,
    // allowing portal-mediated edits/replace inside that directory.
    let writable = if let Some((view, id, virtual_path)) = selected_writable {
        bundle_permissions::validate_existing_document_id(id)?;
        let directory = format!("{runtime}/bundle-writable-documents/{id}");
        let basename = virtual_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid selected writable filename")?;
        if basename.trim().is_empty()
            || basename.starts_with('.')
            || basename.len() > 255
            || !basename.chars().all(|c| {
                c == ' ' || c.is_ascii_graphic() || c.escape_debug().eq(std::iter::once(c))
            })
            || virtual_path.as_os_str() != Path::new(&directory).join(basename).as_os_str()
        {
            return Err("invalid selected writable sandbox path".into());
        }
        // No optional fallback after a successful explicit selection. The
        // host source, real parent, aggregate recipient and original FDs
        // never enter either sandbox; bwrap consumes this setup-only dup.
        let pin = super::bwrap::dup_setup(view)?;
        command.args([
            "--bind-fd",
            &pin.as_raw_fd().to_string(),
            "/bundle-writable-selected",
        ]);
        super::mount::inherit(&mut command, pin);
        None
    } else {
        available(
            access.writable_document_view(),
            optional(Permission::DocumentsWrite),
        )?
        .flatten()
    };
    if let Some(view) = &writable {
        // bwrap verifies the mounted inode against the supplied descriptor.
        // Pass only the exact recipient view. No path lookup fallback.
        let fd = view.as_raw_fd();
        command.args(["--bind-fd", &fd.to_string(), "/bundle-writable-view"]);
        // SAFETY: only async-signal-safe fcntl in the child. The File remains
        // live through spawn; bwrap consumes and closes this setup descriptor.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let (nodes, device_pins) = super::devices::collect(&access)?;
    if let Some(selection) = &serial {
        if !nodes.is_empty() || !device_pins.is_empty() || network || x11.is_some() {
            return Err(
                "typed serial stage must not share another hardware or host-session profile".into(),
            );
        }
        command.args(["--dir", "/run/bundle-serial"]);
        for (path, _, _) in selection.nodes() {
            let leaf = path
                .strip_prefix("/dev/")
                .ok_or("invalid typed serial path")?;
            // bwrap has no dev-bind-fd. Retain each O_PATH inode pin and
            // require the exact staged dev/ino/rdev and class plan in the
            // trusted outer helper before mounting any application image.
            command.args(["--dev-bind", path, &format!("/run/bundle-serial/{leaf}")]);
        }
        serial_stdio.unwrap_or_default().apply(&mut command);
    } else {
        super::devices::bind(&mut command, &nodes, true);
    }
    let audio = if access.allows(Permission::Audio)? {
        available(super::audio::socket(), optional(Permission::Audio))?
    } else {
        None
    };
    if let Some(socket) = &audio {
        command.arg("--ro-bind").arg(socket).arg("/pulse-native");
    }
    let gpu = super::gpu::graphics(&nodes);
    super::gpu::bind_metadata(&mut command, &nodes);
    let display = if access.allows(Permission::Wayland)? {
        available(
            wayland_socket().map_err(Into::into),
            optional(Permission::Wayland),
        )?
    } else {
        None
    };
    if let Some(socket) = &display {
        command.args(["--ro-bind", "/etc/fonts", "/etc/fonts"]);
        command.arg("--ro-bind").arg(socket).arg("/display");
    }
    let fonts = if access.allows(Permission::UserFonts)? {
        match super::fonts::Snapshot::prepare(uid, display.is_some()) {
            Ok(None) if explicit == Some(Permission::UserFonts) => {
                return Err("user-fonts: no eligible user fonts available".into());
            }
            Ok(view) => view.map(|view| view.outer(&mut command)),
            Err(_) if explicit == Some(Permission::UserFonts) => {
                return Err("user-fonts: safe font snapshot unavailable".into());
            }
            Err(_) => {
                // Preparation is all-or-nothing. Never print host filenames.
                eprintln!("optional user-fonts snapshot unavailable");
                None
            }
        }
    } else {
        None
    };
    if network {
        command.arg("--share-net");
        for path in ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs"] {
            command.args(["--ro-bind-try", path, path]);
        }
    }
    // The SAME fixed private digest directories, never a host HOME grant.
    // Profile-v2 always uses retained pins; XDG aliases are an independent
    // opt-in. Legacy unset keeps its existing directory/path bind contract.
    let private_home = access.private_home()?;
    let storage_exclusion = if access.requires_native_local_profile() {
        if private_home.is_none() {
            return Err("missing profile-v2 private storage pins".into());
        }
        Some(
            access
                .bus_exclusion()?
                .ok_or("missing private storage lease")?,
        )
    } else {
        None
    };
    for (name, path) in [
        (Directory::Config, "/config"),
        (Directory::Data, "/data"),
        (Directory::Cache, "/cache"),
    ] {
        if let Some(home) = &private_home {
            let pin = if let Some(exclusion) = storage_exclusion {
                exclusion.duplicate_setup(home.directory(name))?
            } else {
                super::bwrap::dup_setup(home.directory(name))?
            };
            command.args(["--bind-fd", &pin.as_raw_fd().to_string(), path]);
            super::mount::inherit(&mut command, pin);
        } else {
            command.arg("--bind").arg(access.directory(name)?).arg(path);
        }
    }
    let device_plan = serial.as_ref().map_or_else(
        || super::devices::identities(&nodes),
        |selection| selection.plan(),
    );
    match (driver.as_ref(), bounds, tree.as_ref()) {
        (Some(driver), Some(bounds), None) => {
            // Preserve the legacy control field ordering exactly.
            super::helper(&mut command, "run")?;
            command
                .arg(bwrap.identity().encode())
                .arg(abi.encode())
                .arg(driver.encode())
                .arg(network.to_string())
                .arg(device_plan)
                .arg(driver.kind().key())
                .arg(bounds.0.to_string())
                .arg(bounds.1.to_string())
                .arg(&manifest.entrypoint);
        }
        (None, None, Some(tree)) => {
            super::helper(&mut command, "run-tree-v1")?;
            command
                .arg(bwrap.identity().encode())
                .arg(abi.encode())
                .arg(network.to_string())
                .arg(device_plan)
                .arg(tree.entry());
        }
        _ => return Err("invalid payload helper binding".into()),
    }
    command
        .args(["--unshare-user", "--disable-userns", "--uid"])
        .arg(uid.to_string())
        .arg("--gid")
        .arg(gid.to_string())
        .args([
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
        ]);
    // The mount helper independently reopens the staged host ABI layout
    // and inserts its exact read-only directory binds and aliases before
    // these arguments. It alone supplies setup descriptors for that layout.
    if driver.is_some() {
        command.args(["--ro-bind", "/app", "/app"]);
    } // the tree helper inserts the actual held verified root itself
    command.args([
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/home/app",
        "--perms",
        "0700",
        "--dir",
        &runtime,
    ]);
    super::gpu::bind_metadata(&mut command, &nodes);
    if let Some(selection) = &serial {
        for (path, _, _) in selection.nodes() {
            let leaf = path
                .strip_prefix("/dev/")
                .ok_or("invalid typed serial path")?;
            command.args(["--dev-bind", &format!("/run/bundle-serial/{leaf}"), path]);
        }
    } else {
        super::devices::bind(&mut command, &nodes, false);
    }
    if let Some(view) = fonts {
        view.bind(&mut command);
    }
    if documents {
        command.args([
            "--ro-bind",
            "/documents",
            &format!("{runtime}/doc"),
            "--setenv",
            "BUNDLE_DOCUMENTS",
            &format!("{runtime}/doc"),
        ]);
    }
    if live_file_chooser {
        command.args([
            "--bind",
            "/bundle-live-doc",
            &format!("{runtime}/bundle-live-doc"),
        ]);
    }
    if live_files && manifest.builtins().any(|p| p == Permission::Documents) {
        command.args([
            "--ro-bind",
            "/bundle-live-read",
            &format!("{runtime}/bundle-live-read"),
        ]);
    }
    if live_files && manifest.builtins().any(|p| p == Permission::DocumentsWrite) {
        command.args([
            "--bind",
            "/bundle-live-write",
            &format!("{runtime}/bundle-live-write"),
        ]);
    }
    if let Some((_, virtual_path)) = selected_copy {
        let root = format!("{runtime}/bundle-file-copy");
        command.args([
            "--perms",
            "0700",
            "--dir",
            &root,
            "--ro-bind",
            "/bundle-file-copy",
        ]);
        command.arg(virtual_path);
        // No BUNDLE_DOCUMENTS or broad recipient mount for this copy.
    }
    if let Some(copies) = selected_copies.as_deref() {
        let root = format!("{runtime}/bundle-file-copy");
        command.args(["--perms", "0700", "--dir", &root]);
        for (index, (_, path)) in copies.iter().enumerate() {
            let number = format!("{:02}", index + 1);
            let directory = format!("{root}/{number}");
            let staged = format!("/bundle-file-copies/{number}");
            command.args(["--perms", "0700", "--dir", &directory, "--ro-bind", &staged]);
            command.arg(path);
        }
        // No BUNDLE_DOCUMENTS, env list or aggregate mount. Only these
        // numbered child dirs and exact read-only copies enter inner root.
    }
    if let Some((_, path)) = selected_workspace {
        command
            .args(["--bind", "/bundle-selected-workspace"])
            .arg(path);
    }
    if folders {
        let target = format!("{runtime}/bundle-folders");
        command.args([
            "--ro-bind",
            "/bundle-folder-view",
            &target,
            "--setenv",
            "BUNDLE_DOCUMENT_FOLDERS",
            &target,
        ]);
    }
    if let Some((_, id, _)) = selected_writable {
        let root = format!("{runtime}/bundle-writable-documents");
        let target = format!("{root}/{id}");
        command.args([
            "--perms",
            "0700",
            "--dir",
            &root,
            "--bind",
            "/bundle-writable-selected",
            &target,
            "--setenv",
            "BUNDLE_WRITABLE_DOCUMENTS",
            &root,
        ]);
    } else if writable.is_some() {
        let target = format!("{runtime}/bundle-writable-documents");
        command.args([
            "--bind",
            "/bundle-writable-view",
            &target,
            "--setenv",
            "BUNDLE_WRITABLE_DOCUMENTS",
            &target,
        ]);
    }
    if audio.is_some() {
        let socket = format!("{runtime}/pulse/native");
        command.args([
            "--ro-bind",
            "/pulse-native",
            &socket,
            "--setenv",
            "PULSE_SERVER",
            &format!("unix:{socket}"),
        ]);
    }
    for name in ["data", "config", "cache"] {
        command.args(["--bind", &format!("/{name}"), &format!("/home/app/{name}")]);
    }
    if private_home.as_ref().is_some_and(|home| home.xdg_v1()) {
        // Fixed relative links in the fresh PRIVATE sandbox HOME. Never
        // create an alias inside a host-mounted directory. The state target
        // is already part of the exact existing data mount, not a fourth
        // store, another inherited FD or a broader home-directory bind.
        command.args([
            "--perms",
            "0700",
            "--dir",
            "/home/app/.local",
            "--symlink",
            "config",
            "/home/app/.config",
            "--symlink",
            "cache",
            "/home/app/.cache",
            "--symlink",
            "../data",
            "/home/app/.local/share",
            "--symlink",
            "../data/.bundle-xdg-state-v1",
            "/home/app/.local/state",
            "--setenv",
            "XDG_STATE_HOME",
            "/home/app/.local/state",
        ]);
    }
    for (key, value) in [
        ("HOME", "/home/app"),
        ("PATH", "/app/bin:/usr/bin"),
        ("XDG_DATA_HOME", "/home/app/data"),
        ("XDG_CONFIG_HOME", "/home/app/config"),
        ("XDG_CACHE_HOME", "/home/app/cache"),
        ("XDG_RUNTIME_DIR", &runtime),
        ("BUNDLE_ROOT", "/app"),
        ("APPDIR", "/app"),
    ] {
        command.args(["--setenv", key, value]);
    }
    if access.allows(Permission::RegionalSettings)? {
        let selected = super::regional::selected();
        if explicit == Some(Permission::RegionalSettings) {
            let (status, reason) = selected.observation();
            if status == "regional_default" {
                return Err(format!("regional-settings: {reason}").into());
            }
            // A locale or timezone alone is useful, but say which part is
            // unavailable without disclosing the user's actual preferences.
            eprintln!("regional-settings: {reason}");
        }
        for (key, value) in selected.environment() {
            command.args(["--setenv", key, value]);
        }
    } else {
        command.args(["--setenv", "LANG", super::regional::DEFAULT_LANG]);
    }
    command.args(["--chdir", "/app"]);
    if proxy.is_some() || live_broker.is_some() {
        command.args([
            "--ro-bind",
            "/bus",
            &format!("{runtime}/bus"),
            "--setenv",
            "DBUS_SESSION_BUS_ADDRESS",
            &format!("unix:path={runtime}/bus"),
        ]);
    }
    if live_broker.is_some() {
        // Only the opted-in toolkit portal path is requested. The private
        // bus advertises the supported FileChooser subset; it cannot route
        // any other desktop service to the host.
        command.args(["--setenv", "GTK_USE_PORTAL", "1"]);
        if manifest.open_uri_https() || manifest.portal_notifications() {
            command.args(["--setenv", "GIO_USE_PORTALS", "1"]);
        }
    }
    if network {
        for path in ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs"] {
            command.args(["--ro-bind-try", path, path]);
        }
    }
    if display.is_some() {
        command.args(["--ro-bind", "/etc/fonts", "/etc/fonts"]);
        command.args([
            "--ro-bind",
            "/display",
            &format!("{runtime}/wayland-0"),
            "--setenv",
            "WAYLAND_DISPLAY",
            "wayland-0",
            "--setenv",
            "QT_QPA_PLATFORM",
            "wayland",
            "--setenv",
            "GDK_BACKEND",
            "wayland",
        ]);
    }
    if let Some(view) = &x11 {
        let socket = format!("/tmp/.X11-unix/X{}", view.number());
        let authority = format!("{runtime}/bundle-x11-authority");
        // The fresh outer network namespace contains no host abstract
        // sockets. The inner filesystem socket is a single read-only bind,
        // and the local Xau record addresses this private UTS hostname.
        command.args([
            "--dir",
            "/tmp/.X11-unix",
            "--ro-bind",
            "/bundle-x11-socket",
            &socket,
            "--ro-bind",
            "/bundle-x11-authority",
            &authority,
            "--hostname",
            super::x11::SANDBOX_HOSTNAME,
            "--setenv",
            "DISPLAY",
            view.display(),
            "--setenv",
            "XAUTHORITY",
            &authority,
            "--setenv",
            "QT_QPA_PLATFORM",
            "xcb",
            "--setenv",
            "GDK_BACKEND",
            "x11",
        ]);
    }
    if let Some(view) = &cups {
        // No host client configuration, HOME, group file, device or extra
        // network/IPC authority. The server itself still decides access and
        // can use its own configuration, backend services and credentials.
        command.args([
            "--dir",
            "/run/cups",
            "--ro-bind",
            "/bundle-cups-socket",
            super::cups::SOCKET_PATH,
            "--ro-bind",
            "/bundle-cups-passwd",
            "/etc/passwd",
            "--ro-bind",
            "/bundle-cups-nsswitch",
            "/etc/nsswitch.conf",
            "--setenv",
            "CUPS_SERVER",
            super::cups::SOCKET_PATH,
            "--setenv",
            "CUPS_USER",
            view.username(),
        ]);
    }
    if pcsc.is_some() {
        // No host pcscd directory, raw USB device, credentials, config or
        // host socket override. The daemon remains the authorization point.
        command.args([
            "--dir",
            "/run/pcscd",
            "--ro-bind",
            "/bundle-pcsc-socket",
            super::pcsc::SOCKET_PATH,
            "--setenv",
            "PCSCLITE_CSOCK_NAME",
            super::pcsc::SOCKET_PATH,
        ]);
    }
    if (display.is_some() || x11.is_some()) && !gpu {
        command.args([
            "--setenv",
            "QT_QUICK_BACKEND",
            "software",
            "--setenv",
            "LIBGL_ALWAYS_SOFTWARE",
            "1",
        ]);
    }
    for (key, value) in &manifest.environment {
        command.args(["--setenv", key, value]);
    }
    command
        .arg("--")
        .arg(format!("/app/{}", manifest.entrypoint))
        .args(&manifest.argv);
    if selected.is_some() {
        // One argv element per portal path, after fixed manifest arguments.
        // No shell parsing, host path, or separate launch for individual files.
        let mut paths = access.selected_document_paths().peekable();
        if paths.peek().is_none() {
            return Err("document selection has no confirmed paths".into());
        }
        if access.selected_document_without_args() {
            // Same exact mandatory view and one confirmed receipt, but the
            // legacy --bundle-choose-file action appends no path to argv.
            if paths.next().is_none() || paths.next().is_some() || !args.is_empty() {
                return Err("legacy document chooser requires one receipt and no arguments".into());
            }
        } else {
            command.args(paths);
        }
    } else if let Some((_, virtual_path)) = selected_workspace {
        command.arg(virtual_path);
    } else if let Some((_, virtual_path)) = selected_folder {
        command.arg(virtual_path);
    } else if let Some((_, _, virtual_path)) = selected_writable {
        // One virtual pathname after the fixed manifest argv. The original
        // proposed host pathname never crosses the application boundary.
        command.arg(virtual_path);
    } else if let Some((_, virtual_path)) = selected_copy {
        // Only one sandbox-local pathname, not the selected host path, a
        // portal mount or any live source descriptor.
        command.arg(virtual_path);
    } else if let Some(copies) = selected_copies.as_deref() {
        // One argv element per confirmed copy, in exact picker response
        // order. Numbered private directories preserve even equal basenames.
        command.args(copies.iter().map(|(_, path)| *path));
    } else {
        command.args(args);
    }
    // The command now owns its argv and setup duplicates. End the borrow
    // of the receipt before consuming access in its final guarded spawn.
    drop(selected_copies);
    command.stdin(payload_stdin);
    if tree.is_some() {
        super::tree_payload::check_command_budget(&command)?;
    }
    super::bwrap::seal_exec(&mut command)?;
    let signals = super::supervisor::Signals::install()?;
    // Run the exact original guarded spawn and supervision while the private
    // live service exists. Its lifetime never outlasts this one application,
    // including a failed pre-spawn witness or failed supervisor wait.
    let live_review_required = manifest.live_file_chooser_files_v1();
    let run = || -> Result<i32> {
        let mut child = access.start_checked(
            required_signer,
            || {
                before_publisher()?;
                // Re-read the exact bounded authority and account outside the short
                // publisher guard. A staged resource that changed is now a launch
                // failure, not an opportunity to silently alter prepared arguments.
                if let Some(view) = &x11 {
                    view.recheck()?;
                }
                if let Some(view) = &cups {
                    view.recheck()?;
                }
                if let Some(view) = &pcsc {
                    view.recheck()?;
                }
                if let Some(selection) = &serial {
                    selection.recheck()?;
                }
                if let Some(view) = &proxy {
                    view.recheck()?;
                }
                if let Some(broker) = &live_broker {
                    broker.recheck()?;
                }
                if let Some(home) = &private_home {
                    home.recheck()?;
                }
                // Last host ABI path/topology checkpoint BEFORE the global
                // publisher guard. Even fixed existing /usr paths may reside on a
                // filesystem with blocking metadata operations. The pinned /usr
                // setup source and immutable plan, not another host pathname
                // traversal under that guard, feed the outer helper. It reopens
                // and compares the exact staged paths before starting the driver
                // and again before constructing/spawning the inner sandbox.
                abi.recheck()?;
                // The selected exact driver, higher-priority absence proofs and
                // authenticated regular ELF/capability observations can involve
                // filesystem I/O. Keep that out of the global publisher guard.
                if let Some(driver) = &driver {
                    driver.recheck()?;
                }
                if let Some(tree) = &tree {
                    tree.current(original.1)?;
                }
                Ok(())
            },
            || {
                bwrap.recheck()?;
                before_spawn()?;
                if let Some(view) = &x11 {
                    view.recheck_metadata()?;
                }
                if let Some(view) = &cups {
                    view.recheck_metadata()?;
                }
                if let Some(view) = &pcsc {
                    view.recheck_metadata()?;
                }
                if let Some(selection) = &serial {
                    selection.recheck_metadata()?;
                }
                if let Some(view) = &proxy {
                    view.recheck_metadata()?;
                }
                if let Some(broker) = &live_broker {
                    broker.recheck_metadata()?;
                    broker.check_serving()?;
                }
                if let Some(home) = &private_home {
                    home.recheck_metadata()?;
                }
                if let Some(tree) = &tree {
                    tree.current_metadata(original.1)?;
                }
                Ok(command.spawn()?)
            },
        )?;
        // Release parent copies of setup descriptors, including sealed fonts,
        // X11 proof/transport, CUPS proof/account records and the PC/SC socket proof.
        drop(command);
        drop(x11);
        drop(cups);
        drop(pcsc);
        if let Some(broker) = &live_broker
            && let Err(error) = broker.check_serving()
        {
            // An app can make its first request immediately. Check before
            // doing even the optional instance-record registration.
            super::supervisor::stop_owned_child(&mut child)?;
            return Err(error);
        }
        // Only a real spawned child can have an instance record, never a
        // consent dialog. The files-v1 broker requires this live review
        // transport before allowing any file requests.
        let registration = if live_review_required {
            bundle_permissions::instances::SupervisorLease::register_live(original.0, original.1)
        } else {
            bundle_permissions::instances::SupervisorLease::register(original.0, original.1)
        };
        let lease = match registration {
            Ok(lease) => Some(lease),
            Err(error) => {
                if live_review_required {
                    super::supervisor::stop_owned_child(&mut child)?;
                    return Err("live file instance lease unavailable".into());
                }
                eprintln!("instance control unavailable: {error}");
                None
            }
        };
        let live_control = if live_review_required {
            let registered = (|| {
                let endpoint = live_broker
                    .as_ref()
                    .and_then(|broker| broker.control_endpoint())
                    .ok_or("missing live file review endpoint")?;
                let profile = live_broker
                    .as_ref()
                    .and_then(|broker| broker.control_profile())
                    .ok_or("missing exact live review profile")?;
                if profile.as_raw_fd() != original.0.as_raw_fd() {
                    return Err("live review profile fd differs".into());
                }
                lease
                    .as_ref()
                    .ok_or("missing live instance lease")?
                    .live_control(profile, endpoint)
            })();
            match registered {
                Ok(server) => Some(server),
                Err(_) => {
                    super::supervisor::stop_owned_child(&mut child)?;
                    return Err("live file review transport unavailable".into());
                }
            }
        } else {
            None
        };
        let status = signals.wait(&mut child, lease, live_review_required, || {
            if let Some(server) = &live_control {
                server.check()?;
            }
            if let Some(broker) = &live_broker {
                broker.check_serving()?;
            }
            Ok(())
        });
        if status.is_err() && live_broker.is_some() {
            // Stop the exact owned child before ending the broker lifetime on
            // a failed wait, including an uncertain request/cleanup or a
            // lost broker. Never keep an unsupervised live recipient mounted.
            super::supervisor::stop_owned_child(&mut child)?;
        }
        drop(live_control);
        let status = status?;
        // Hold proxy control, child, canonical upstream and exact output pins
        // for this application lifetime; Drop terminates the trusted proxy.
        drop(proxy);
        // The outer helper checks the staged mount identities before starting
        // the application. Keep the host pins through supervision (there is no
        // separate staged-ready acknowledgement); they have never been inherited.
        drop(device_pins);
        drop(serial);
        // Retain original private-layout pins through the supervisor lifetime;
        // only setup-only duplicates of data/config/cache reach Bubblewrap.
        drop(private_home);
        drop(abi);
        drop(driver);
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
    };
    if let Some(broker) = &live_broker {
        broker.serve(run)
    } else {
        run()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_network_private_portal_requires_effective_network_only_in_new_mode() {
        assert!(check_private_portal_network(false, false).is_ok());
        assert!(check_private_portal_network(false, true).is_err());
        assert!(check_private_portal_network(true, true).is_ok());
        assert!(check_private_portal_network(true, false).is_err());
    }

    #[test]
    fn wayland_socket_path_accepts_default_and_both_session_spellings() {
        let dir = Path::new("/run/user/1000");
        assert_eq!(
            wayland_socket_path(dir, None).unwrap(),
            dir.join("wayland-0")
        );
        for name in ["wayland-1", "cutefish-0", "cutefish-12"] {
            let absolute = dir.join(name);
            for display in [Path::new(name), absolute.as_path()] {
                assert_eq!(wayland_socket_path(dir, Some(display)).unwrap(), absolute);
            }
        }
    }

    #[test]
    fn wayland_socket_path_requires_an_exact_direct_child() {
        let dir = Path::new("/run/user/1000");
        for display in [
            "",
            "/tmp/wayland-1",
            "/run/user/1000/other",
            "/run/user/1000/sub/wayland-1",
            "/run/user/1000/./wayland-1",
            "sub/wayland-1",
            "wayland-1/",
            "cutefish-",
            "cutefish-0-shell.control",
            "cutefish-0.lock",
            "cutefish-a",
            "cutefish-１",
            "/tmp/cutefish-0",
            "/run/user/1000/sub/cutefish-0",
            "/run/user/1000/./cutefish-0",
            "sub/cutefish-0",
            "./cutefish-0",
            "cutefish-0/",
            "/run/user/1000/bus",
        ] {
            assert!(
                wayland_socket_path(dir, Some(Path::new(display))).is_err(),
                "{display}"
            );
        }
        assert!(wayland_socket_path(Path::new("relative"), None).is_err());
    }
}

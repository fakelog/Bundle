//! Fail-closed qualification of the fixed systemd v257 RootDirectory unit
//! mount topology. Known API masks and standard runtime metadata only; no
//! arbitrary external bind or mount beneath signed code/state/config.
use crate::{Args, Fault, Result, Stage, args::Protocol, native, procfs::Proc};
use std::{cell::Cell, collections::BTreeMap, ffi::CString, fs::File, os::fd::AsRawFd};

#[derive(Debug)]
struct Mount {
    id: u64,
    parent: u64,
    dev: (u32, u32),
    root: String,
    path: String,
    fs: String,
    ro: bool,
    nodev: bool,
    nosuid: bool,
    noexec: bool,
    hidepid_invisible: bool,
}
type Mounts = BTreeMap<String, Mount>;

fn positive(s: &str) -> Result<u64> {
    let v = crate::args::number(s).map_err(|_| Fault::Mounts)?;
    if v == 0 {
        return Err(Fault::Mounts);
    }
    Ok(v)
}
fn decode_path(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let seq = bytes.get(i + 1..i + 4).ok_or(Fault::Mounts)?;
            out.push(match seq {
                b"040" => b' ',
                b"134" => b'\\',
                // A control character in a mount route is unsupported.
                _ => return Err(Fault::Mounts),
            });
            i += 4;
        } else {
            if !bytes[i].is_ascii() || bytes[i].is_ascii_control() {
                return Err(Fault::Mounts);
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| Fault::Mounts)?;
    if !s.starts_with('/')
        || s.len() > 4096
        || (s != "/"
            && s[1..]
                .split('/')
                .any(|part| matches!(part, "" | "." | "..")))
    {
        return Err(Fault::Mounts);
    }
    Ok(s)
}
fn below(parent: &str, path: &str) -> bool {
    parent != path
        && (parent == "/"
            || path
                .strip_prefix(parent)
                .is_some_and(|r| r.starts_with('/')))
}

fn parse(text: &str, stage: &Cell<Stage>) -> Result<Mounts> {
    stage.set(Stage::MountinfoBounds);
    let mut mounts = Mounts::new();
    let mut ids = std::collections::BTreeSet::new();
    if text.is_empty() || text.len() > 512 * 1024 || !text.ends_with('\n') {
        return Err(Fault::Mounts);
    }
    for line in text.lines() {
        stage.set(Stage::MountRowCount);
        if mounts.len() >= 128 {
            return Err(Fault::Mounts);
        }
        stage.set(Stage::MountRowGrammar);
        let (left, right) = line.split_once(" - ").ok_or(Fault::Mounts)?;
        let fields: Vec<_> = left.split_ascii_whitespace().collect();
        let after: Vec<_> = right.split_ascii_whitespace().collect();
        if fields.len() < 6 || after.len() != 3 {
            return Err(Fault::Mounts);
        }
        stage.set(Stage::MountNumeric);
        let id = positive(fields[0])?;
        let parent = positive(fields[1])?;
        let (a, b) = fields[2].split_once(':').ok_or(Fault::Mounts)?;
        let dev = (
            u32::try_from(crate::args::number(a).map_err(|_| Fault::Mounts)?)
                .map_err(|_| Fault::Mounts)?,
            u32::try_from(crate::args::number(b).map_err(|_| Fault::Mounts)?)
                .map_err(|_| Fault::Mounts)?,
        );
        stage.set(Stage::MountRootPath);
        let root = decode_path(fields[3])?;
        stage.set(Stage::MountTargetPath);
        let path = decode_path(fields[4])?;
        stage.set(Stage::MountOptions);
        let opts: Vec<_> = fields[5].split(',').collect();
        if opts.contains(&"ro") == opts.contains(&"rw") || opts.iter().any(|x| x.is_empty()) {
            return Err(Fault::Mounts);
        }
        // The qualified private unit cannot propagate mounts outward.
        // Slave propagation from host manager is allowed, including the
        // exact known /run/systemd/incoming standard v257 path.
        stage.set(Stage::MountPropagation);
        if fields[6..]
            .iter()
            .any(|f| f.starts_with("shared:") || *f == "idmapped" || f.starts_with("idmapped:"))
        {
            return Err(Fault::Mounts);
        }
        stage.set(Stage::MountDuplicateId);
        if !ids.insert(id) {
            return Err(Fault::Mounts);
        }
        stage.set(Stage::MountDuplicatePath);
        if mounts.contains_key(&path) {
            return Err(Fault::Mounts);
        }
        mounts.insert(
            path.clone(),
            Mount {
                id,
                parent,
                dev,
                root,
                path,
                fs: after[0].into(),
                ro: opts.contains(&"ro"),
                nodev: opts.contains(&"nodev"),
                nosuid: opts.contains(&"nosuid"),
                noexec: opts.contains(&"noexec"),
                hidepid_invisible: after[2]
                    .split(',')
                    .any(|v| matches!(v, "hidepid=invisible" | "hidepid=2")),
            },
        );
    }
    stage.set(Stage::MountRootMissing);
    let root = mounts.get("/").ok_or(Fault::Mounts)?;
    stage.set(Stage::MountRootParent);
    if root.id != root.parent && ids.contains(&root.parent) {
        return Err(Fault::Mounts);
    }
    // Every visible nonroot mount must attach to its closest visible
    // ancestor mount. Hidden/overmounted aliases or duplicate IDs fail.
    for row in mounts.values().filter(|m| m.path != "/") {
        stage.set(Stage::MountAncestor);
        let ancestor = mounts
            .values()
            .filter(|m| below(&m.path, &row.path))
            .max_by_key(|m| m.path.len())
            .ok_or(Fault::Mounts)?;
        stage.set(Stage::MountParentMismatch);
        if ancestor.id != row.parent {
            return Err(Fault::Mounts);
        }
    }
    Ok(mounts)
}

fn row<'a>(mounts: &'a Mounts, path: &str) -> Result<&'a Mount> {
    mounts.get(path).ok_or(Fault::Mounts)
}

fn actual(root: &File, m: &Mount) -> Result<(File, native::Stamp)> {
    // Root itself uses the held genuine descriptor; no path reopen for
    // subsequent entry authority. A dup of this unleased O_PATH is safe.
    let file = if m.path == "/" {
        root.try_clone().map_err(|_| Fault::Mounts)?
    } else {
        native::walk_pin(root, &m.path)?
    };
    let stamp = native::Stamp::fd(&file)?;
    let vfs = native::vfs(&file)?;
    if stamp.mount != m.id
        || stamp.dev != m.dev
        || vfs.ro != m.ro
        || vfs.nodev != m.nodev
        || vfs.nosuid != m.nosuid
        || vfs.noexec != m.noexec
    {
        return Err(Fault::Mounts);
    }
    Ok((file, stamp))
}

fn flags(m: &Mount, ro: bool, nodev: bool, nosuid: bool, noexec: bool) -> Result<()> {
    if m.ro != ro || (nodev && !m.nodev) || (nosuid && !m.nosuid) || (noexec && !m.noexec) {
        return Err(Fault::Mounts);
    }
    Ok(())
}
fn require_kind(file: &File, m: &Mount, fs: &str, kind: u32) -> Result<()> {
    if m.fs != fs || native::fs_kind(file)? != kind {
        return Err(Fault::Mounts);
    }
    Ok(())
}
fn directory(stamp: native::Stamp, uid: u32, gid: u32, mode: u32) -> Result<()> {
    if !stamp.dir() || stamp.uid != uid || stamp.gid != gid || stamp.perm() != mode {
        return Err(Fault::Mounts);
    }
    Ok(())
}

fn no_descendants(mounts: &Mounts, path: &str) -> Result<()> {
    if mounts.values().any(|m| below(path, &m.path)) {
        return Err(Fault::Mounts);
    }
    Ok(())
}

// Exact regular/directory inaccessible mount created by systemd v257
// using the host /run/systemd/inaccessible/{dir,reg,...} node. No child
// mounts, no user data; optional absence is handled by the specific lane.
fn mask(root: &File, mounts: &Mounts, path: &str, directory_only: bool) -> Result<()> {
    mask_stamp(root, mounts, path, directory_only, false).map(|_| ())
}

fn mask_stamp(
    root: &File,
    mounts: &Mounts,
    path: &str,
    directory_only: bool,
    exact_stamp: bool,
) -> Result<native::Stamp> {
    let m = row(mounts, path)?;
    let (file, s) = actual(root, m)?;
    let expected = match s.kind() {
        libc::S_IFDIR => "/systemd/inaccessible/dir",
        libc::S_IFREG if !directory_only => "/systemd/inaccessible/reg",
        libc::S_IFCHR if !directory_only && s.rdev == (0, 0) => "/systemd/inaccessible/chr",
        _ => return Err(Fault::Mounts),
    };
    if s.uid != 0 || s.gid != 0 || s.perm() != 0 || !m.root.ends_with(expected) {
        return Err(Fault::Mounts);
    }
    require_kind(&file, m, "tmpfs", native::TMPFS)?;
    flags(m, true, true, true, true)?;
    no_descendants(mounts, path)?;
    if exact_stamp {
        let (_, named) = actual(root, m)?;
        if named != s || native::Stamp::fd(&file)? != s {
            return Err(Fault::Mounts);
        }
    }
    Ok(s)
}

// The v2 unit masks the entire proc/sys subtree before recursively
// binding it, avoiding hidden duplicate kernel mount rows. v1 retains
// the exact earlier read-only proc/sys qualification. The four fixed
// optional sysfs leaves are never accepted as ordinary API mounts.
const V2_OPTIONAL_SYS_MASKS: &[(&str, &[&std::ffi::CStr])] = &[
    ("/sys/kernel/security", &[c"kernel", c"security"]),
    ("/sys/fs/pstore", &[c"fs", c"pstore"]),
    (
        "/sys/fs/fuse/connections",
        &[c"fs", c"fuse", c"connections"],
    ),
    ("/sys/kernel/config", &[c"kernel", c"config"]),
];
fn v2_optional_sys_mask(path: &str) -> bool {
    V2_OPTIONAL_SYS_MASKS
        .iter()
        .any(|(fixed, _)| *fixed == path)
}
#[derive(Debug, Eq, PartialEq)]
enum OptionalSysProof {
    Mask(native::Stamp),
    Absent(native::SysfsAbsence),
}
fn qualify_optional_sys_masks(
    root: &File,
    sys: &File,
    sys_mount: u64,
    mounts: &Mounts,
) -> Result<Vec<OptionalSysProof>> {
    let mut proof = Vec::with_capacity(V2_OPTIONAL_SYS_MASKS.len());
    for &(path, parts) in V2_OPTIONAL_SYS_MASKS {
        no_descendants(mounts, path)?;
        let item = if mounts.contains_key(path) {
            OptionalSysProof::Mask(mask_stamp(root, mounts, path, true, true)?)
        } else {
            OptionalSysProof::Absent(native::sysfs_literal_absent(sys, parts, sys_mount)?)
        };
        proof.push(item);
    }
    Ok(proof)
}

/// v257 creates either a ptmx symlink or a cloned character node. The
/// v2 template masks the latter with the known inaccessible character
/// inode. Require the real zero-device mask and never open device data.
fn ptmx_mask_metadata(kind: u32, rdev: (u32, u32), links: u32) -> bool {
    kind == libc::S_IFCHR && rdev == (0, 0) && links == 1
}
fn masked_ptmx(root: &File, mounts: &Mounts) -> Result<native::Stamp> {
    let s = mask_stamp(root, mounts, "/dev/ptmx", false, true)?;
    if !ptmx_mask_metadata(s.kind(), s.rdev, s.links) {
        return Err(Fault::Mounts);
    }
    Ok(s)
}
#[derive(Debug, Eq, PartialEq)]
enum PtmxProof {
    Symlink {
        link: native::Stamp,
        index: native::Stamp,
    },
    Masked {
        mask: native::Stamp,
        index: native::Stamp,
        index_link: native::Stamp,
    },
}

const PROC_RO: &[&str] = &[
    "/proc/acpi",
    "/proc/apm",
    "/proc/asound",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/latency_stats",
    "/proc/mtrr",
    "/proc/scsi",
    "/proc/sys",
    "/proc/sysrq-trigger",
    "/proc/timer_stats",
];
const MASKS: &[&str] = &[
    "/home",
    "/root",
    "/run/user",
    "/proc/kallsyms",
    "/proc/kcore",
    "/proc/kmsg",
    "/usr/lib/modules",
    "/dev/kmsg",
    "/dev/shm",
    "/dev/pts",
    "/dev/mqueue",
    "/dev/hugepages",
];

/// Retain the installed directory's original O_PATH and readable pins.
/// A prior service may have changed its persistent state metadata; prove
/// expected mode/ownership and ACL absence at admission and again before
/// exec, without inspecting any state/config contents.
struct InstalledDirectory {
    path: &'static str,
    pin: File,
    reader: File,
    expected: native::Stamp,
    ro: bool,
    exec: bool,
}
impl InstalledDirectory {
    fn new(
        root: &File,
        path: &'static str,
        pin: File,
        expected: native::Stamp,
        ro: bool,
        exec: bool,
    ) -> Result<Self> {
        let reader = native::read_directory(&pin)?;
        let result = Self {
            path,
            pin,
            reader,
            expected,
            ro,
            exec,
        };
        result.current(root)?;
        Ok(result)
    }
    fn current(&self, root: &File) -> Result<()> {
        let expected = self.expected;
        let actual = native::Stamp::fd(&self.pin)?;
        if !actual.authority(expected) {
            return Err(Fault::Mounts);
        }
        let named = if self.path == "/" {
            if !native::named_absolute(c"/")?.authority(expected) {
                return Err(Fault::Mounts);
            }
            root.try_clone().map_err(|_| Fault::Mounts)?
        } else {
            native::walk_pin(root, self.path)?
        };
        for file in [&self.pin, &self.reader, &named] {
            if native::Stamp::fd(file)? != actual {
                return Err(Fault::Mounts);
            }
            native::persistent_data(file)?;
            let vfs = native::vfs(file)?;
            if vfs.ro != self.ro || !vfs.nodev || !vfs.nosuid || (self.exec && vfs.noexec) {
                return Err(Fault::Mounts);
            }
        }
        native::no_directory_security_metadata(&self.reader)?;
        // Compare the metadata epoch across this exact ACL observation;
        // this detects observable mode/ACL/metadata edits mid-check.
        if native::Stamp::fd(&self.pin)? != actual
            || native::Stamp::fd(&self.reader)? != actual
            || native::Stamp::fd(&named)? != actual
        {
            return Err(Fault::Mounts);
        }
        // Re-select only a metadata pin, not a data reopen or traversal of
        // any state content. The original readable and O_PATH pins remain.
        let final_named = if self.path == "/" {
            native::named_absolute(c"/")?
        } else {
            native::Stamp::fd(&native::walk_pin(root, self.path)?)?
        };
        if final_named != actual {
            return Err(Fault::Mounts);
        }
        Ok(())
    }
}

/// systemd v257 src/core/main.c setup_os_release creates the root:root
/// 0755 parent and atomically copies /etc (or /usr/lib) os-release as a
/// regular 0644 file. No content access; qualify sole expected metadata
/// and reject a staged substitution/change during guard admission.
struct OsRelease {
    stage: File,
    expected: native::Stamp,
    entry: File,
    entry_stamp: native::Stamp,
}
impl OsRelease {
    fn new(root: &File, stage: File, expected: native::Stamp) -> Result<Self> {
        directory(expected, 0, 0, 0o755)?;
        let entry = native::pin(&stage, c"os-release")?;
        let entry_stamp = native::Stamp::fd(&entry)?;
        let result = Self {
            stage,
            expected,
            entry,
            entry_stamp,
        };
        result.current(root)?;
        Ok(result)
    }
    fn current(&self, root: &File) -> Result<()> {
        let s = self.entry_stamp;
        let named = native::walk_pin(root, "/run/host/.os-release-stage")?;
        if !native::Stamp::fd(&self.stage)?.authority(self.expected)
            || !native::Stamp::fd(&named)?.authority(self.expected)
            || names_text(&self.stage, 2)? != ["os-release"]
            || !s.regular()
            || s.uid != 0
            || s.gid != 0
            || s.perm() != 0o644
            || s.links != 1
            || s.mount != self.expected.mount
            || native::Stamp::fd(&self.entry)? != s
            || native::Stamp::at(&self.stage, c"os-release")? != s
        {
            return Err(Fault::Mounts);
        }
        let vfs = native::vfs(&self.stage)?;
        if !vfs.ro || !vfs.nodev || !vfs.nosuid {
            return Err(Fault::Mounts);
        }
        Ok(())
    }
}

/// Original genuine v2 proc/sys/dev mount authority. Each is reselected
/// by the same fixed root-relative route and compared to the still-held
/// original physical mount/inode/metadata before exact mask reproof.
struct ApiPin {
    file: File,
    stamp: native::Stamp,
}
impl ApiPin {
    fn current(&self, root: &File, m: &Mount, fs: &str, kind: u32) -> Result<()> {
        let (named, now) = actual(root, m)?;
        require_kind(&named, m, fs, kind)?;
        require_kind(&self.file, m, fs, kind)?;
        let held_flags = native::vfs(&self.file)?;
        // Proc root link-count/timestamps may reflect unrelated live
        // processes. Physical original mount/inode/owner/type/mode and
        // flags are the actual authority; fixed mask leaf stamps below
        // are still compared fully.
        if !self.stamp.authority(now)
            || !self.stamp.authority(native::Stamp::fd(&self.file)?)
            || held_flags.ro != m.ro
            || held_flags.nodev != m.nodev
            || held_flags.nosuid != m.nosuid
            || held_flags.noexec != m.noexec
        {
            return Err(Fault::Mounts);
        }
        Ok(())
    }
}

/// Additional v2 proof, retained over the original full mountinfo
/// epoch. Even a kernel-created sysfs directory can appear without a
/// mountinfo change: require the exact original mask or literal absence
/// and same actual ptmx class/index again just before exec.
struct V2Masks {
    mounts: Mounts,
    proc: ApiPin,
    sys: ApiPin,
    dev: ApiPin,
    proc_sys: native::Stamp,
    optional_sys: Vec<OptionalSysProof>,
    pts: native::Stamp,
    ptmx: PtmxProof,
}
impl V2Masks {
    fn current(&self, root: &File, proc: &Proc) -> Result<()> {
        let proc_row = row(&self.mounts, "/proc")?;
        if proc_row.id != proc.mount {
            return Err(Fault::Mounts);
        }
        self.proc.current(root, proc_row, "proc", native::PROC)?;
        let sys = row(&self.mounts, "/sys")?;
        self.sys.current(root, sys, "sysfs", native::SYSFS)?;
        let dev = row(&self.mounts, "/dev")?;
        self.dev.current(root, dev, "tmpfs", native::TMPFS)?;
        if mask_stamp(root, &self.mounts, "/proc/sys", true, true)? != self.proc_sys
            || qualify_optional_sys_masks(root, &self.sys.file, sys.id, &self.mounts)?
                != self.optional_sys
            || mask_stamp(root, &self.mounts, "/dev/pts", true, true)? != self.pts
            || check_devices(root, &self.dev.file, &self.mounts, Protocol::V2)?.as_ref()
                != Some(&self.ptmx)
        {
            return Err(Fault::Mounts);
        }
        // The retained API roles themselves must still match after all
        // of those actual metadata observations.
        self.proc.current(root, proc_row, "proc", native::PROC)?;
        self.sys.current(root, sys, "sysfs", native::SYSFS)?;
        self.dev.current(root, dev, "tmpfs", native::TMPFS)?;
        Ok(())
    }
}

/// Return authenticated held guard binary O_PATH/regular route and actual
/// cgroup2 root for subsequent exact executable and resource validation.
pub struct Qualified {
    pub guard_mount: u64,
    pub cgroup: File,
    pub root_mount: u64,
    mount_epoch: String,
    installed: [InstalledDirectory; 3],
    os_release: Option<OsRelease>,
    v2_masks: Option<V2Masks>,
}
impl Qualified {
    pub fn current(&self, root: &File, proc: &Proc, phase: &Cell<Stage>) -> Result<()> {
        phase.set(Stage::FinalMountEpoch);
        if proc.mountinfo()? != self.mount_epoch {
            return Err(Fault::Mounts);
        }
        for (directory, stage) in self.installed.iter().zip([
            Stage::FinalCodeMetadata,
            Stage::FinalStateMetadata,
            Stage::FinalConfigMetadata,
        ]) {
            phase.set(stage);
            directory.current(root)?;
        }
        if let Some(stage) = &self.os_release {
            phase.set(Stage::FinalOsRelease);
            stage.current(root)?;
        }
        if let Some(v2) = &self.v2_masks {
            phase.set(Stage::FinalV2Masks);
            v2.current(root, proc)?;
        }
        phase.set(Stage::FinalMountEpoch);
        if proc.mountinfo()? != self.mount_epoch {
            return Err(Fault::Mounts);
        }
        Ok(())
    }
}

pub fn qualify(root: &File, proc: &Proc, args: &Args, stage: &Cell<Stage>) -> Result<Qualified> {
    stage.set(Stage::MountTopology);
    stage.set(Stage::MountinfoRead);
    let observed = proc.mountinfo()?;
    let mounts = parse(&observed, stage)?;
    // Root is the same held native mount from the exact signed object
    // revision. This is not whole-tree verification; the manager owns that.
    stage.set(Stage::MountCode);
    let code = row(&mounts, "/")?;
    let (code_file, code_stamp) = actual(root, code)?;
    native::persistent_data(&code_file)?;
    directory(code_stamp, 0, 0, 0o555)?;
    flags(code, true, true, true, false)?;
    if code.noexec
        || !code
            .root
            .ends_with(&format!("/objects/{}/root", args.bundle))
    {
        return Err(Fault::Mounts);
    }
    let mut protected_ids = vec![code.id];
    let mut protected_inodes = vec![(code_stamp.dev, code_stamp.inode)];
    stage.set(Stage::MountState);
    let state = row(&mounts, crate::args::STATE)?;
    let (state_file, state_stamp) = actual(root, state)?;
    native::persistent_data(&state_file)?;
    directory(state_stamp, args.uid, args.gid, 0o700)?;
    flags(state, false, true, true, false)?;
    if !state.root.ends_with(&format!("/data/{}", args.token)) {
        return Err(Fault::Mounts);
    }
    no_descendants(&mounts, crate::args::STATE)?;
    protected_ids.push(state.id);
    protected_inodes.push((state_stamp.dev, state_stamp.inode));

    stage.set(Stage::MountConfig);
    let config = row(&mounts, crate::args::CONFIG)?;
    let (config_file, config_stamp) = actual(root, config)?;
    native::persistent_data(&config_file)?;
    directory(config_stamp, 0, args.gid, 0o750)?;
    flags(config, true, true, true, false)?;
    if !config.root.ends_with(&format!("/config/{}", args.token)) {
        return Err(Fault::Mounts);
    }
    no_descendants(&mounts, crate::args::CONFIG)?;
    protected_ids.push(config.id);
    protected_inodes.push((config_stamp.dev, config_stamp.inode));
    stage.set(Stage::MountCodeMetadata);
    let code_directory = InstalledDirectory::new(root, "/", code_file, code_stamp, true, true)?;
    stage.set(Stage::MountStateMetadata);
    let state_directory = InstalledDirectory::new(
        root,
        crate::args::STATE,
        state_file,
        state_stamp,
        false,
        false,
    )?;
    stage.set(Stage::MountConfigMetadata);
    let config_directory = InstalledDirectory::new(
        root,
        crate::args::CONFIG,
        config_file,
        config_stamp,
        true,
        false,
    )?;
    let installed = [code_directory, state_directory, config_directory];

    stage.set(Stage::MountGuard);
    let guard = row(&mounts, crate::args::GUARD_PATH)?;
    let (guard_file, guard_stamp) = actual(root, guard)?;
    native::native_data(&guard_file)?;
    if !guard_stamp.regular()
        || guard_stamp.uid != 0
        || guard_stamp.gid != 0
        || !matches!(guard_stamp.perm(), 0o555 | 0o755)
        || guard_stamp.links != 1
        || guard_stamp.len > crate::args::MAX_GUARD_BYTES
        || guard_stamp.len < 64
        || !guard.root.ends_with("/bundle-service-guard")
        || guard.noexec
    {
        return Err(Fault::Mounts);
    }
    flags(guard, true, false, false, false)?;
    no_descendants(&mounts, crate::args::GUARD_PATH)?;
    protected_ids.push(guard.id);
    protected_inodes.push((guard_stamp.dev, guard_stamp.inode));
    stage.set(Stage::MountDistinct);
    protected_ids.sort_unstable();
    protected_ids.dedup();
    protected_inodes.sort_unstable();
    protected_inodes.dedup();
    if protected_ids.len() != 4 || protected_inodes.len() != 4 {
        return Err(Fault::Mounts);
    }

    stage.set(Stage::MountProc);
    let proc_row = row(&mounts, "/proc")?;
    let (proc_file, proc_stamp) = actual(root, proc_row)?;
    require_kind(&proc_file, proc_row, "proc", native::PROC)?;
    if proc_row.id != proc.mount
        || proc_row.root != "/"
        || !proc_row.nodev
        || !proc_row.nosuid
        || !proc_row.noexec
        || !proc_row.hidepid_invisible
    {
        return Err(Fault::Mounts);
    }
    stage.set(Stage::MountSys);
    let sys = row(&mounts, "/sys")?;
    let (sys_file, sys_stamp) = actual(root, sys)?;
    require_kind(&sys_file, sys, "sysfs", native::SYSFS)?;
    flags(sys, true, true, true, true)?;
    if sys.root != "/" {
        return Err(Fault::Mounts);
    }
    stage.set(Stage::MountCgroup);
    let cgroup = row(&mounts, "/sys/fs/cgroup")?;
    let (cgroup_file, _) = actual(root, cgroup)?;
    require_kind(&cgroup_file, cgroup, "cgroup2", native::CGROUP2)?;
    flags(cgroup, true, true, true, true)?;
    if cgroup.root != "/" {
        return Err(Fault::Cgroup);
    }
    no_descendants(&mounts, "/sys/fs/cgroup")?;
    let v2_sys = match args.protocol {
        Protocol::V1 => {
            row(&mounts, "/proc/sys")?;
            None
        }
        Protocol::V2 => {
            stage.set(Stage::MountRequiredMasks);
            let proc_sys = mask_stamp(root, &mounts, "/proc/sys", true, true)?;
            stage.set(Stage::MountApiInventory);
            let optional_sys = qualify_optional_sys_masks(root, &sys_file, sys.id, &mounts)?;
            Some((proc_sys, optional_sys))
        }
    };

    stage.set(Stage::MountRun);
    let run = row(&mounts, "/run")?;
    let (run_file, run_stamp) = actual(root, run)?;
    require_kind(&run_file, run, "tmpfs", native::TMPFS)?;
    directory(run_stamp, 0, 0, 0o755)?;
    if run.root != "/" || !run.nodev || !run.nosuid {
        return Err(Fault::Mounts);
    }

    stage.set(Stage::MountTmp);
    let tmp = row(&mounts, "/tmp")?;
    let vartmp = row(&mounts, "/var/tmp")?;
    // v257 PrivateTmp=disconnected binds two distinct directory roots
    // from one fresh tmpfs; their device IDs intentionally match.
    if tmp.dev != vartmp.dev
        || tmp.id == vartmp.id
        || tmp.root != "/tmp"
        || vartmp.root != "/var-tmp"
    {
        return Err(Fault::Mounts);
    }
    for m in [tmp, vartmp] {
        let (file, s) = actual(root, m)?;
        require_kind(&file, m, "tmpfs", native::TMPFS)?;
        directory(s, 0, 0, 0o1777)?;
        flags(m, false, true, true, false)?;
        no_descendants(&mounts, &m.path)?;
    }
    stage.set(Stage::MountDev);
    let dev = row(&mounts, "/dev")?;
    let (dev_file, dev_stamp) = actual(root, dev)?;
    require_kind(&dev_file, dev, "tmpfs", native::TMPFS)?;
    directory(dev_stamp, 0, 0, 0o755)?;
    flags(dev, true, false, true, true)?;
    if dev.nodev || dev.root != "/" {
        return Err(Fault::Mounts);
    }

    stage.set(Stage::MountRequiredMasks);
    let mut v2_pts = None;
    for required in ["/home", "/root", "/dev/shm", "/dev/pts"] {
        if args.protocol == Protocol::V2 && required == "/dev/pts" {
            v2_pts = Some(mask_stamp(root, &mounts, required, true, true)?);
        } else {
            mask(root, &mounts, required, true)?;
        }
    }
    // Reject every mountpoint outside the actual v257 fixed unit's
    // narrow set. Optional documented API mounts must prove their exact
    // local kernel type and RO flags, not arbitrary native binds.
    let mut os_release = None;
    for m in mounts.values() {
        stage.set(Stage::MountApiInventory);
        match m.path.as_str() {
            "/"
            | "/var/lib/bundle-state"
            | "/etc/bundle-config"
            | "/run/bundle-service-guard"
            | "/proc"
            | "/sys"
            | "/sys/fs/cgroup"
            | "/run"
            | "/tmp"
            | "/var/tmp"
            | "/dev" => {}
            // These exact v2-only masks were qualified above. Never
            // add an arbitrary inherited kernel API mount to the allowlist.
            "/proc/sys" if args.protocol == Protocol::V2 => {}
            path if args.protocol == Protocol::V2 && v2_optional_sys_mask(path) => {}
            "/dev/ptmx" if args.protocol == Protocol::V2 => {
                stage.set(Stage::MountRequiredMasks);
                masked_ptmx(root, &mounts)?;
            }
            "/run/systemd/incoming" => {
                stage.set(Stage::MountIncoming);
                let (file, s) = actual(root, m)?;
                require_kind(&file, m, "tmpfs", native::TMPFS)?;
                directory(s, 0, 0, 0o600)?;
                flags(m, true, true, true, false)?;
                if !m.root.ends_with(&format!("/propagate/{}", args.unit())) {
                    return Err(Fault::Mounts);
                }
                no_descendants(&mounts, &m.path)?;
            }
            "/run/host/.os-release-stage" => {
                stage.set(Stage::MountOsRelease);
                let (file, s) = actual(root, m)?;
                require_kind(&file, m, "tmpfs", native::TMPFS)?;
                if !s.dir()
                    || s.uid != 0
                    || s.gid != 0
                    || s.perm() & 0o7022 != 0
                    || !m.root.ends_with("/propagate/.os-release-stage")
                {
                    return Err(Fault::Mounts);
                }
                flags(m, true, true, true, false)?;
                no_descendants(&mounts, &m.path)?;
                os_release = Some(OsRelease::new(root, file, s)?);
            }
            "/sys/fs/bpf" | "/sys/kernel/debug" | "/sys/kernel/tracing" | "/sys/fs/selinux" => {
                let (file, s) = actual(root, m)?;
                let (fs, kind) = match m.path.as_str() {
                    "/sys/fs/bpf" => ("bpf", 0xcafe4a11),
                    "/sys/kernel/debug" => ("debugfs", 0x64626720),
                    "/sys/kernel/tracing" => ("tracefs", 0x74726163),
                    _ => ("selinuxfs", 0xf97cff8c),
                };
                require_kind(&file, m, fs, kind)?;
                if !s.dir() || s.uid != 0 || s.gid != 0 || s.perm() & 0o022 != 0 {
                    return Err(Fault::Mounts);
                }
                flags(m, true, true, true, true)?;
                no_descendants(&mounts, &m.path)?;
            }
            path if PROC_RO.contains(&path) => {
                let (file, _) = actual(root, m)?;
                require_kind(&file, m, "proc", native::PROC)?;
                flags(m, true, true, true, true)?;
                if m.root != path.strip_prefix("/proc").ok_or(Fault::Mounts)? {
                    return Err(Fault::Mounts);
                }
                no_descendants(&mounts, path)?;
            }
            path if MASKS.contains(&path) => {
                mask(
                    root,
                    &mounts,
                    path,
                    matches!(
                        path,
                        "/home"
                            | "/root"
                            | "/run/user"
                            | "/usr/lib/modules"
                            | "/dev/shm"
                            | "/dev/pts"
                            | "/dev/mqueue"
                            | "/dev/hugepages"
                    ),
                )?;
            }
            _ => return Err(Fault::Mounts),
        }
    }
    stage.set(Stage::MountIncoming);
    row(&mounts, "/run/systemd/incoming")?;
    stage.set(Stage::MountRunContents);
    check_run(&run_file, &mounts)?;
    stage.set(Stage::MountDeviceContents);
    let v2_ptmx = check_devices(root, &dev_file, &mounts, args.protocol)?;
    // Detect a changed mount epoch while acquiring these actual witnesses.
    stage.set(Stage::MountEpoch);
    if proc.mountinfo()? != observed {
        return Err(Fault::Mounts);
    }
    let guard_mount = guard.id;
    let root_mount = code.id;
    let v2_masks = match (args.protocol, v2_sys, v2_pts, v2_ptmx) {
        (Protocol::V1, None, None, None) => None,
        (Protocol::V2, Some((proc_sys, optional_sys)), Some(pts), Some(ptmx)) => Some(V2Masks {
            mounts,
            proc: ApiPin {
                file: proc_file,
                stamp: proc_stamp,
            },
            sys: ApiPin {
                file: sys_file,
                stamp: sys_stamp,
            },
            dev: ApiPin {
                file: dev_file,
                stamp: dev_stamp,
            },
            proc_sys,
            optional_sys,
            pts,
            ptmx,
        }),
        _ => return Err(Fault::Mounts),
    };
    Ok(Qualified {
        guard_mount,
        cgroup: cgroup_file,
        root_mount,
        mount_epoch: observed,
        installed,
        os_release,
        v2_masks,
    })
}

fn exact_symlink(parent: &File, name: &std::ffi::CStr, target: &[u8], mount: u64) -> Result<()> {
    exact_symlink_stamp(parent, name, target, mount, false).map(|_| ())
}
fn exact_symlink_stamp(
    parent: &File,
    name: &std::ffi::CStr,
    target: &[u8],
    mount: u64,
    exact_stamp: bool,
) -> Result<native::Stamp> {
    let pinned = native::pin(parent, name)?;
    let s = native::Stamp::fd(&pinned)?;
    if s.kind() != libc::S_IFLNK
        || s.uid != 0
        || s.mount != mount
        || native::readlink(parent.as_raw_fd(), name)? != target
        || !s.authority(native::Stamp::at(parent, name)?)
    {
        return Err(Fault::Mounts);
    }
    if exact_stamp && (native::Stamp::at(parent, name)? != s || native::Stamp::fd(&pinned)? != s) {
        return Err(Fault::Mounts);
    }
    Ok(s)
}
fn names_text(file: &File, limit: usize) -> Result<Vec<String>> {
    native::directory_names(file, limit)?
        .into_iter()
        .map(|name| String::from_utf8(name).map_err(|_| Fault::Mounts))
        .collect()
}
fn check_run(run: &File, mounts: &Mounts) -> Result<()> {
    let run_id = native::Stamp::fd(run)?.mount;
    let names = names_text(run, 8)?;
    if names.iter().any(|n| {
        !matches!(
            n.as_str(),
            "bundle-service-guard" | "systemd" | "host" | "user"
        )
    }) || !names.iter().any(|n| n == "bundle-service-guard")
        || !names.iter().any(|n| n == "systemd")
    {
        return Err(Fault::Mounts);
    }
    if names.iter().any(|n| n == "user") != mounts.contains_key("/run/user") {
        return Err(Fault::Mounts);
    }
    let systemd = native::dir(run, c"systemd")?;
    let s = native::Stamp::fd(&systemd)?;
    if s.mount != run_id
        || s.uid != 0
        || s.gid != 0
        || s.perm() & 0o022 != 0
        || names_text(&systemd, 2)? != ["incoming"]
    {
        return Err(Fault::Mounts);
    }
    if names.iter().any(|n| n == "host") {
        let host = native::dir(run, c"host")?;
        let s = native::Stamp::fd(&host)?;
        if s.mount != run_id || s.uid != 0 || s.gid != 0 || s.perm() & 0o022 != 0 {
            return Err(Fault::Mounts);
        }
        let entries = names_text(&host, 3)?;
        if entries
            .iter()
            .any(|n| !matches!(n.as_str(), "os-release" | ".os-release-stage"))
            || !entries.iter().any(|n| n == "os-release")
        {
            return Err(Fault::Mounts);
        }
        exact_symlink(
            &host,
            c"os-release",
            b".os-release-stage/os-release",
            run_id,
        )?;
        if entries.iter().any(|n| n == ".os-release-stage")
            && !mounts.contains_key("/run/host/.os-release-stage")
        {
            let dir = native::dir(&host, c".os-release-stage")?;
            let d = native::Stamp::fd(&dir)?;
            if d.mount != run_id
                || d.uid != 0
                || d.gid != 0
                || d.perm() & 0o022 != 0
                || !names_text(&dir, 1)?.is_empty()
            {
                return Err(Fault::Mounts);
            }
        }
    } else if mounts.contains_key("/run/host/.os-release-stage") {
        return Err(Fault::Mounts);
    }
    Ok(())
}

fn check_devices(
    root: &File,
    dev: &File,
    mounts: &Mounts,
    protocol: Protocol,
) -> Result<Option<PtmxProof>> {
    let mount = native::Stamp::fd(dev)?.mount;
    let allowed = [
        "null",
        "zero",
        "full",
        "random",
        "urandom",
        "tty",
        "ptmx",
        "char",
        "fd",
        "stdin",
        "stdout",
        "stderr",
        "core",
        "shm",
        "pts",
        "mqueue",
        "hugepages",
        "kmsg",
    ];
    let names = names_text(dev, allowed.len())?;
    if names.iter().any(|n| !allowed.contains(&n.as_str())) {
        return Err(Fault::Mounts);
    }
    let devices = [
        ("null", 1, 3),
        ("zero", 1, 5),
        ("full", 1, 7),
        ("random", 1, 8),
        ("urandom", 1, 9),
        ("tty", 5, 0),
    ];
    let index = native::dir(dev, c"char")?;
    let index_stamp = native::Stamp::fd(&index)?;
    if index_stamp.mount != mount
        || index_stamp.uid != 0
        || index_stamp.gid != 0
        || index_stamp.perm() & 0o022 != 0
    {
        return Err(Fault::Mounts);
    }
    let mut expected_index = Vec::new();
    for (name, major, minor) in devices {
        let leaf = CString::new(name).map_err(|_| Fault::Mounts)?;
        // O_PATH only: never open special device data.
        let file = native::pin(dev, &leaf)?;
        let s = native::Stamp::fd(&file)?;
        if s.kind() != libc::S_IFCHR
            || s.mount != mount
            || s.uid != 0
            || s.rdev != (major, minor)
            || s.links != 1
            || s.perm() & !0o666 != 0
            || s.perm() & 0o600 != 0o600
        {
            return Err(Fault::Mounts);
        }
        let indexed = format!("{major}:{minor}");
        let index_name = CString::new(indexed.as_str()).map_err(|_| Fault::Mounts)?;
        exact_symlink(&index, &index_name, format!("../{name}").as_bytes(), mount)?;
        expected_index.push(indexed);
    }
    let ptmx_masked = protocol == Protocol::V2 && mounts.contains_key("/dev/ptmx");
    let mut proof = None;
    if ptmx_masked {
        let mask = masked_ptmx(root, mounts)?;
        let index_link = exact_symlink_stamp(&index, c"5:2", b"../ptmx", mount, true)?;
        expected_index.push("5:2".to_owned());
        proof = Some(PtmxProof::Masked {
            mask,
            index: index_stamp,
            index_link,
        });
    }
    expected_index.sort();
    if names_text(&index, expected_index.len())? != expected_index {
        return Err(Fault::Mounts);
    }
    // No real ptmx character node or mounted devpts is admitted. v1 and
    // the v2 symlink lane require the exact link into already masked pts.
    // The v2 character lane has the exact inaccessible mask plus index.
    if !ptmx_masked {
        let link = exact_symlink_stamp(dev, c"ptmx", b"pts/ptmx", mount, protocol == Protocol::V2)?;
        if protocol == Protocol::V2 {
            proof = Some(PtmxProof::Symlink {
                link,
                index: index_stamp,
            });
        }
    }
    for (name, target) in [
        (c"fd", "/proc/self/fd"),
        (c"stdin", "/proc/self/fd/0"),
        (c"stdout", "/proc/self/fd/1"),
        (c"stderr", "/proc/self/fd/2"),
    ] {
        exact_symlink(dev, name, target.as_bytes(), mount)?;
    }
    if names.iter().any(|n| n == "core") {
        exact_symlink(dev, c"core", b"/proc/kcore", mount)?;
        mask(root, mounts, "/proc/kcore", false)?;
    }
    for name in ["shm", "pts", "mqueue", "hugepages", "kmsg"] {
        let path = format!("/dev/{name}");
        let present = names.iter().any(|n| n == name);
        if present != mounts.contains_key(&path) {
            return Err(Fault::Mounts);
        }
        if matches!(name, "shm" | "pts") && !present {
            return Err(Fault::Mounts);
        }
    }
    if protocol == Protocol::V2
        && (native::Stamp::fd(&index)? != index_stamp
            || native::Stamp::at(dev, c"char")? != index_stamp)
    {
        return Err(Fault::Mounts);
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v2_ptmx_metadata_never_admits_a_real_or_aliased_device() {
        assert!(ptmx_mask_metadata(libc::S_IFCHR, (0, 0), 1));
        for (kind, rdev, links) in [
            (libc::S_IFCHR, (5, 2), 1),
            (libc::S_IFCHR, (0, 0), 2),
            (libc::S_IFCHR, (0, 0), 0),
            (libc::S_IFREG, (0, 0), 1),
            (libc::S_IFDIR, (0, 0), 1),
            (libc::S_IFLNK, (0, 0), 1),
        ] {
            assert!(!ptmx_mask_metadata(kind, rdev, links));
        }
    }

    #[test]
    fn v2_optional_sys_mask_paths_are_fixed_and_not_prefix_based() {
        let exact = [
            "/sys/kernel/security",
            "/sys/fs/pstore",
            "/sys/fs/fuse/connections",
            "/sys/kernel/config",
        ];
        assert_eq!(V2_OPTIONAL_SYS_MASKS.len(), exact.len());
        for ((path, parts), expected) in V2_OPTIONAL_SYS_MASKS.iter().zip(exact) {
            assert_eq!(*path, expected);
            let reconstructed = format!(
                "/sys/{}",
                parts
                    .iter()
                    .map(|p| p.to_str().unwrap())
                    .collect::<Vec<_>>()
                    .join("/")
            );
            assert_eq!(reconstructed, expected);
            assert!(v2_optional_sys_mask(expected));
            assert!(!v2_optional_sys_mask(&format!("{expected}/child")));
        }
        for unknown in [
            "/sys/kernel",
            "/sys/fs/fuse",
            "/sys/firmware/efi/efivars",
            "/proc/sys",
        ] {
            assert!(!v2_optional_sys_mask(unknown));
        }
    }

    #[test]
    fn detailed_mount_parser_stages_do_not_accept_hidden_or_unknown_rows() {
        let root = "30 1 8:1 /objects/d/root / ro,nosuid,nodev - ext4 /dev/a rw\n";
        let run = "31 30 0:20 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n";
        let valid = format!("{root}{run}");
        let stage = Cell::new(Stage::MountTopology);
        for (raw, expected) in [
            (String::new(), Stage::MountinfoBounds),
            (valid.trim_end().to_owned(), Stage::MountinfoBounds),
            (valid.replace(" - ext4", " ext4"), Stage::MountRowGrammar),
            (valid.replace("30 1 8:1", "0 1 8:1"), Stage::MountNumeric),
            (
                valid.replace("/objects/d/root", "/objects/../root"),
                Stage::MountRootPath,
            ),
            (
                valid.replace("/ /run", "/ /run/../x"),
                Stage::MountTargetPath,
            ),
            (
                valid.replace("rw,nosuid,nodev", "ro,rw,nosuid,nodev"),
                Stage::MountOptions,
            ),
            (
                valid.replace("rw,nosuid,nodev -", "rw,nosuid,nodev shared:4 -"),
                Stage::MountPropagation,
            ),
            (valid.replace("31 30", "30 30"), Stage::MountDuplicateId),
            (valid.replace("/ /run", "/ /"), Stage::MountDuplicatePath),
            (run.into(), Stage::MountRootMissing),
            (valid.replace("30 1", "30 31"), Stage::MountRootParent),
            (valid.replace("31 30", "31 1"), Stage::MountParentMismatch),
            (
                format!(
                    "{root}40 30 0:21 / /proc rw - proc proc rw\n41 40 0:22 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw\n42 40 0:21 /sys /proc/sys ro - proc proc rw\n43 42 0:22 / /proc/sys/fs/binfmt_misc ro - binfmt_misc binfmt_misc rw\n"
                ),
                Stage::MountDuplicatePath,
            ),
        ] {
            assert!(parse(&raw, &stage).is_err());
            assert_eq!(stage.get(), expected);
        }
        let mut many = root.to_owned();
        for id in 100..=228 {
            many.push_str(&format!(
                "{id} 30 0:20 / /x{id} rw,nosuid,nodev - tmpfs tmpfs rw\n"
            ));
        }
        assert!(parse(&many, &stage).is_err());
        assert_eq!(stage.get(), Stage::MountRowCount);
        assert_eq!(parse(&valid, &stage).unwrap().len(), 2);
    }

    #[test]
    fn mount_parser_rejects_aliases_duplicates_and_propagation() {
        let valid = "30 1 8:1 /objects/d/root / ro,nosuid,nodev - ext4 /dev/a rw\n31 30 0:20 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n";
        let stage = Cell::new(Stage::MountTopology);
        assert_eq!(parse(valid, &stage).unwrap().len(), 2);
        for invalid in [
            valid.replace("31 30", "31 1"),
            valid.replace("/ /run", "/ /"),
            valid.replace("31 30", "30 30"),
            valid.replace("rw,nosuid,nodev -", "rw,nosuid,nodev shared:4 -"),
            valid.replace("rw,nosuid,nodev -", "rw,nosuid,nodev idmapped -"),
            valid.replace("30 1", "30 31"),
            valid.replace("/ /run", "/ /run/../root"),
            valid.replace("ro,nosuid,nodev", "ro,rw,nosuid,nodev"),
            valid.replace("/ /run", "/ /run\\011bad"),
        ] {
            assert!(parse(&invalid, &stage).is_err(), "{invalid}");
        }
    }
}

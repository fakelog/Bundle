//! Fail-closed qualification of the fixed systemd v257 RootDirectory unit
//! mount topology. Known API masks and standard runtime metadata only; no
//! arbitrary external bind or mount beneath signed code/state/config.
use crate::{Args, Fault, Result, native, procfs::Proc};
use std::{collections::BTreeMap, ffi::CString, fs::File, os::fd::AsRawFd};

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

fn parse(text: &str) -> Result<Mounts> {
    let mut mounts = Mounts::new();
    let mut ids = std::collections::BTreeSet::new();
    if text.is_empty() || text.len() > 512 * 1024 || !text.ends_with('\n') {
        return Err(Fault::Mounts);
    }
    for line in text.lines() {
        if mounts.len() >= 128 {
            return Err(Fault::Mounts);
        }
        let (left, right) = line.split_once(" - ").ok_or(Fault::Mounts)?;
        let fields: Vec<_> = left.split_ascii_whitespace().collect();
        let after: Vec<_> = right.split_ascii_whitespace().collect();
        if fields.len() < 6 || after.len() != 3 {
            return Err(Fault::Mounts);
        }
        let id = positive(fields[0])?;
        let parent = positive(fields[1])?;
        let (a, b) = fields[2].split_once(':').ok_or(Fault::Mounts)?;
        let dev = (
            u32::try_from(crate::args::number(a).map_err(|_| Fault::Mounts)?)
                .map_err(|_| Fault::Mounts)?,
            u32::try_from(crate::args::number(b).map_err(|_| Fault::Mounts)?)
                .map_err(|_| Fault::Mounts)?,
        );
        let root = decode_path(fields[3])?;
        let path = decode_path(fields[4])?;
        let opts: Vec<_> = fields[5].split(',').collect();
        if opts.contains(&"ro") == opts.contains(&"rw") || opts.iter().any(|x| x.is_empty()) {
            return Err(Fault::Mounts);
        }
        // The qualified private unit cannot propagate mounts outward.
        // Slave propagation from host manager is allowed, including the
        // exact known /run/systemd/incoming standard v257 path.
        if fields[6..]
            .iter()
            .any(|f| f.starts_with("shared:") || *f == "idmapped" || f.starts_with("idmapped:"))
        {
            return Err(Fault::Mounts);
        }
        if !ids.insert(id) || mounts.contains_key(&path) {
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
    let root = mounts.get("/").ok_or(Fault::Mounts)?;
    if root.id != root.parent && ids.contains(&root.parent) {
        return Err(Fault::Mounts);
    }
    // Every visible nonroot mount must attach to its closest visible
    // ancestor mount. Hidden/overmounted aliases or duplicate IDs fail.
    for row in mounts.values().filter(|m| m.path != "/") {
        let ancestor = mounts
            .values()
            .filter(|m| below(&m.path, &row.path))
            .max_by_key(|m| m.path.len())
            .ok_or(Fault::Mounts)?;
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
    no_descendants(mounts, path)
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

/// Return authenticated held guard binary O_PATH/regular route and actual
/// cgroup2 root for subsequent exact executable and resource validation.
pub struct Qualified {
    pub guard_mount: u64,
    pub cgroup: File,
    pub root_mount: u64,
    mount_epoch: String,
    installed: [InstalledDirectory; 3],
    os_release: Option<OsRelease>,
}
impl Qualified {
    pub fn current(&self, root: &File, proc: &Proc) -> Result<()> {
        if proc.mountinfo()? != self.mount_epoch {
            return Err(Fault::Mounts);
        }
        for directory in &self.installed {
            directory.current(root)?;
        }
        if let Some(stage) = &self.os_release {
            stage.current(root)?;
        }
        if proc.mountinfo()? != self.mount_epoch {
            return Err(Fault::Mounts);
        }
        Ok(())
    }
}

pub fn qualify(root: &File, proc: &Proc, args: &Args) -> Result<Qualified> {
    let observed = proc.mountinfo()?;
    let mounts = parse(&observed)?;
    // Root is the same held native mount from the exact signed object
    // revision. This is not whole-tree verification; the manager owns that.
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
    let installed = [
        InstalledDirectory::new(root, "/", code_file, code_stamp, true, true)?,
        InstalledDirectory::new(
            root,
            crate::args::STATE,
            state_file,
            state_stamp,
            false,
            false,
        )?,
        InstalledDirectory::new(
            root,
            crate::args::CONFIG,
            config_file,
            config_stamp,
            true,
            false,
        )?,
    ];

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
    protected_ids.sort_unstable();
    protected_ids.dedup();
    protected_inodes.sort_unstable();
    protected_inodes.dedup();
    if protected_ids.len() != 4 || protected_inodes.len() != 4 {
        return Err(Fault::Mounts);
    }

    let proc_row = row(&mounts, "/proc")?;
    let (proc_file, _) = actual(root, proc_row)?;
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
    let sys = row(&mounts, "/sys")?;
    let (sys_file, _) = actual(root, sys)?;
    require_kind(&sys_file, sys, "sysfs", native::SYSFS)?;
    flags(sys, true, true, true, true)?;
    if sys.root != "/" {
        return Err(Fault::Mounts);
    }
    let cgroup = row(&mounts, "/sys/fs/cgroup")?;
    let (cgroup_file, _) = actual(root, cgroup)?;
    require_kind(&cgroup_file, cgroup, "cgroup2", native::CGROUP2)?;
    flags(cgroup, true, true, true, true)?;
    if cgroup.root != "/" {
        return Err(Fault::Cgroup);
    }
    no_descendants(&mounts, "/sys/fs/cgroup")?;
    row(&mounts, "/proc/sys")?;

    let run = row(&mounts, "/run")?;
    let (run_file, run_stamp) = actual(root, run)?;
    require_kind(&run_file, run, "tmpfs", native::TMPFS)?;
    directory(run_stamp, 0, 0, 0o755)?;
    if run.root != "/" || !run.nodev || !run.nosuid {
        return Err(Fault::Mounts);
    }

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
    let dev = row(&mounts, "/dev")?;
    let (dev_file, dev_stamp) = actual(root, dev)?;
    require_kind(&dev_file, dev, "tmpfs", native::TMPFS)?;
    directory(dev_stamp, 0, 0, 0o755)?;
    flags(dev, true, false, true, true)?;
    if dev.nodev || dev.root != "/" {
        return Err(Fault::Mounts);
    }

    for required in ["/home", "/root", "/dev/shm", "/dev/pts"] {
        mask(root, &mounts, required, true)?;
    }
    // Reject every mountpoint outside the actual v257 fixed unit's
    // narrow set. Optional documented API mounts must prove their exact
    // local kernel type and RO flags, not arbitrary native binds.
    let mut os_release = None;
    for m in mounts.values() {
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
            "/run/systemd/incoming" => {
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
    row(&mounts, "/run/systemd/incoming")?;
    check_run(&run_file, &mounts)?;
    check_devices(root, &dev_file, &mounts)?;
    // Detect a changed mount epoch while acquiring these actual witnesses.
    if proc.mountinfo()? != observed {
        return Err(Fault::Mounts);
    }
    Ok(Qualified {
        guard_mount: guard.id,
        cgroup: cgroup_file,
        root_mount: code.id,
        mount_epoch: observed,
        installed,
        os_release,
    })
}

fn exact_symlink(parent: &File, name: &std::ffi::CStr, target: &[u8], mount: u64) -> Result<()> {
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
    Ok(())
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

fn check_devices(root: &File, dev: &File, mounts: &Mounts) -> Result<()> {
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
    let s = native::Stamp::fd(&index)?;
    if s.mount != mount || s.uid != 0 || s.gid != 0 || s.perm() & 0o022 != 0 {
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
    expected_index.sort();
    if names_text(&index, expected_index.len())? != expected_index {
        return Err(Fault::Mounts);
    }
    // Initially headless: a real ptmx char node or mounted devpts would
    // enable PTYs. The standard symlink into the verified masked pts is
    // harmless; do not follow it to open any device.
    for (name, target) in [
        (c"ptmx", "pts/ptmx"),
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mount_parser_rejects_aliases_duplicates_and_propagation() {
        let valid = "30 1 8:1 /objects/d/root / ro,nosuid,nodev - ext4 /dev/a rw\n31 30 0:20 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n";
        assert_eq!(parse(valid).unwrap().len(), 2);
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
            assert!(parse(&invalid).is_err(), "{invalid}");
        }
    }
}

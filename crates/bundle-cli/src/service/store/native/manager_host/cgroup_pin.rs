//! Passive C3 own-cgroup quiescence proof. Use the actual original Admin,
//! genuine proc/PID1/root/namespace pins and one full cgroup2 mount, not a
//! path reported by systemd alone. No unrelated hierarchy scan, PID signal,
//! cgroup write, subtree creation or claim about later manager activity.
#![allow(dead_code)]
mod lifecycle;
use super::super::{
    Admin, CHANGED, Identity, Stamp, fs_magic, held_mount_flags, name, native, openat2,
};
use super::{MagicPin, Namespace, Namespaces, ProcPin, Process, pidfd_open, read_bounded};
use crate::service::store::{Witness, policy::valid_sha};
use bundle_core::Result;
pub(in crate::service::store) use lifecycle::{
    ActualResources, LiveCgroup, QuiescentCgroup, StoppedCgroup,
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const DOMAIN: &[u8] = b"Bundle.ServiceCgroupQuiescence.v1\0";
const UNAVAILABLE: &str = "actual full host cgroup2 service quiescence unavailable";
const POPULATED: &str = "service cgroup is populated; definition operation blocked";
const SYSFS: u32 = 0x6265_6572;
const CGROUP2: u32 = 0x6367_7270;
const MOUNTINFO_MAX: usize = 1024 * 1024;
const MOUNT_ROWS_MAX: usize = 8192;
const EVENTS_MAX: usize = 4096;
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MountRow {
    id: u64,
    parent: u64,
    dev: (u32, u32),
}
fn number<T: std::str::FromStr>(s: &str) -> Result<T> {
    if s.is_empty()
        || s.len() > 20
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UNAVAILABLE.into());
    }
    s.parse().map_err(|_| UNAVAILABLE.into())
}
/// Extract ONLY the exact selected mount row from bounded actual proc
/// mountinfo. Never frame or disclose the unrelated mount topology. A
/// cgroup namespace-relative remap, subtree bind, duplicate/stacked row or
/// malformed selected row is not a full cgroup2 root proof.
fn mount_row(bytes: &[u8]) -> Result<MountRow> {
    if bytes.is_empty() || bytes.len() > MOUNTINFO_MAX || !bytes.ends_with(b"\n") {
        return Err(UNAVAILABLE.into());
    }
    let mut found = None;
    // Linux mountinfo escapes whitespace in paths but unrelated path bytes
    // need not be UTF-8. Keep whole-view byte/line/count limits while only
    // parsing the selected exact ASCII row. No unrelated path enters H.
    let terminated = bytes.strip_suffix(b"\n").ok_or(UNAVAILABLE)?;
    for (index, raw) in terminated.split(|b| *b == b'\n').enumerate() {
        if index >= MOUNT_ROWS_MAX || raw.len() > 16384 || raw.is_empty() {
            return Err(UNAVAILABLE.into());
        }
        let target = raw
            .split(|b| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty())
            .nth(4);
        if target != Some(CGROUP_MOUNT.as_bytes()) {
            continue;
        }
        if found.is_some() || raw.iter().any(|b| !b.is_ascii_graphic() && *b != b' ') {
            return Err(UNAVAILABLE.into());
        }
        let line = std::str::from_utf8(raw).map_err(|_| UNAVAILABLE)?;
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 || fields.len() > 256 {
            return Err(UNAVAILABLE.into());
        }
        let separ = fields.iter().position(|f| *f == "-").ok_or(UNAVAILABLE)?;
        if separ < 6
            || fields.len() != separ + 4
            || fields[separ + 1] != "cgroup2"
            || fields[3] != "/"
        {
            return Err(UNAVAILABLE.into());
        }
        let (major, minor) = fields[2].split_once(':').ok_or(UNAVAILABLE)?;
        let row = MountRow {
            id: number(fields[0])?,
            parent: number(fields[1])?,
            dev: (number(major)?, number(minor)?),
        };
        if row.id == 0 || row.parent == 0 || row.id == row.parent {
            return Err(UNAVAILABLE.into());
        }
        found = Some(row);
    }
    found.ok_or_else(|| UNAVAILABLE.into())
}
fn matches_mount(row: MountRow, sys: Identity, cgroup: Identity) -> bool {
    row.id == cgroup.mount
        && row.parent == sys.mount
        && row.dev == cgroup.dev
        && sys.mount != cgroup.mount
        && sys.kind == libc::S_IFDIR
        && cgroup.kind == libc::S_IFDIR
        // Native Linux x86_64 kernfs allocates the physical root first.
        // A namespace-relative mountinfo '/' alone can be a remapped
        // delegated subtree; it must not qualify as the full hierarchy.
        && cgroup.ino == 1
}
fn id(h: &mut Witness, i: Identity) {
    h.u64(i.mount);
    h.u64(u64::from(i.dev.0));
    h.u64(u64::from(i.dev.1));
    h.u64(i.ino);
    h.u64(u64::from(i.kind));
}

/// Original Admin, same actual PID1 and both actual namespaces; all
/// magic links are authenticated by the existing manager host primitives.
/// Manager transport separately proves this PID1 owns the connected bus
/// manager name; this pin cannot substitute for that observation.
struct Host {
    root: Stamp,
    own: Namespaces,
    own_cgroup: Namespace,
    pid1: Process,
    pid1_root: MagicPin,
    pid1_cgroup: Namespace,
    own_mountinfo: ProcPin,
    pid1_mountinfo: ProcPin,
    pid1_cgroup_path: ProcPin,
}
fn reread_proc(pin: &ProcPin, parent: &File, leaf: &CStr, max: usize) -> Result<Vec<u8>> {
    pin.current(parent, leaf)?;
    let mut file = &pin.file;
    file.seek(SeekFrom::Start(0))?;
    let bytes = read_bounded(&pin.file, max)?;
    pin.current(parent, leaf)?;
    Ok(bytes)
}
fn manager_cgroup_scope(bytes: &[u8]) -> Result<()> {
    // systemd v257 derives manager cgroup_root from its actual own cgroup
    // path and strips /init.scope. A nonempty prefix would route the unit
    // elsewhere even on a full cgroup2 mount; never infer the root scope.
    if bytes != b"0::/init.scope\n" {
        return Err(UNAVAILABLE.into());
    }
    Ok(())
}
impl Host {
    fn capture(admin: &Admin) -> Result<Self> {
        admin.check()?;
        admin.fd_headroom(48)?;
        let root = Stamp::fd(admin.root_anchor()?)?.dir(0, Some(0), None, None)?;
        if root.id != admin.root_id {
            return Err(CHANGED.into());
        }
        let own = Namespaces::capture(&admin.process, admin.proc_id.mount, true)?;
        let pid1 = Process::capture(admin, 1, 0, 0, pidfd_open(1)?, true)?;
        pid1.namespaces.same_as(&own, true)?;
        let own_cgroup = Namespace::capture(
            &own.dir.file,
            c"cgroup",
            admin.proc_id.mount,
            libc::CLONE_NEWCGROUP,
        )?;
        let pid1_cgroup = Namespace::capture(
            &pid1.namespaces.dir.file,
            c"cgroup",
            admin.proc_id.mount,
            libc::CLONE_NEWCGROUP,
        )?;
        let pid1_root = MagicPin::capture(
            &pid1.proc.file,
            c"root",
            admin.proc_id.mount,
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        let own_mountinfo = ProcPin::open(
            &admin.process,
            c"mountinfo",
            admin.proc_id.mount,
            libc::O_RDONLY | libc::O_NONBLOCK,
            libc::S_IFREG,
        )?;
        let pid1_mountinfo = ProcPin::open(
            &pid1.proc.file,
            c"mountinfo",
            admin.proc_id.mount,
            libc::O_RDONLY | libc::O_NONBLOCK,
            libc::S_IFREG,
        )?;
        let pid1_cgroup_path = ProcPin::open(
            &pid1.proc.file,
            c"cgroup",
            admin.proc_id.mount,
            libc::O_RDONLY | libc::O_NONBLOCK,
            libc::S_IFREG,
        )?;
        let host = Self {
            root,
            own,
            own_cgroup,
            pid1,
            pid1_root,
            pid1_cgroup,
            own_mountinfo,
            pid1_mountinfo,
            pid1_cgroup_path,
        };
        host.anchors(admin)?;
        Ok(host)
    }
    fn anchors(&self, admin: &Admin) -> Result<()> {
        admin.check()?;
        if admin.root_id != self.root.id
            || !self.root.dir_authority(Stamp::fd(admin.root_anchor()?)?)
        {
            return Err(CHANGED.into());
        }
        self.own.current(&admin.process)?;
        self.pid1.current(admin)?;
        self.pid1.namespaces.same_as(&self.own, true)?;
        self.own_cgroup.current(&self.own.dir.file)?;
        self.pid1_cgroup.current(&self.pid1.namespaces.dir.file)?;
        if self.own_cgroup.magic.target_id != self.pid1_cgroup.magic.target_id {
            return Err(UNAVAILABLE.into());
        }
        self.pid1_root.current(&self.pid1.proc.file, c"root")?;
        native(&self.pid1_root.target)?;
        if self.pid1_root.target_id != self.root.id {
            return Err(UNAVAILABLE.into());
        }
        manager_cgroup_scope(&reread_proc(
            &self.pid1_cgroup_path,
            &self.pid1.proc.file,
            c"cgroup",
            256,
        )?)?;
        // Same actual retained PID1 before/after its own cgroup reading.
        self.pid1.current(admin)?;
        admin.check()
    }
    fn current(&self, admin: &Admin) -> Result<MountRow> {
        self.anchors(admin)?;
        let own = mount_row(&reread_proc(
            &self.own_mountinfo,
            &admin.process,
            c"mountinfo",
            MOUNTINFO_MAX,
        )?)?;
        let pid1 = mount_row(&reread_proc(
            &self.pid1_mountinfo,
            &self.pid1.proc.file,
            c"mountinfo",
            MOUNTINFO_MAX,
        )?)?;
        if own != pid1 {
            return Err(CHANGED.into());
        }
        self.anchors(admin)?;
        // A second same original proc view sample closes a transient mount
        // change between the two actual namespace observations.
        if mount_row(&reread_proc(
            &self.own_mountinfo,
            &admin.process,
            c"mountinfo",
            MOUNTINFO_MAX,
        )?)? != own
        {
            return Err(CHANGED.into());
        }
        self.anchors(admin)?;
        Ok(own)
    }
    fn witness(&self, h: &mut Witness) {
        h.dir(self.root);
        // Proc PID directory inode is retained for in-session custody but
        // may be reclaimed across independent plan/apply. Frame only the
        // stable literal role, actual root and namespaces; the composite
        // ManagerEpoch already binds boot and PID1 process identity.
        h.field(b"actual-pid1-initial-cgroup-scope");
        h.u64(1);
        h.field(b"0::/init.scope\n");
        id(h, self.pid1_root.target_id);
        id(h, self.own.pid.magic.target_id);
        id(h, self.own.user.magic.target_id);
        id(
            h,
            self.own
                .mount
                .as_ref()
                .expect("captured mount namespace")
                .magic
                .target_id,
        );
        id(h, self.own_cgroup.magic.target_id);
    }
}

/// Actual kernel sysfs/cgroup2 directory, never generic local filesystem
/// authority. No followed symlink/magiclink or foreign nested mount.
struct Dir {
    file: File,
    stamp: Stamp,
    leaf: CString,
    fs: u32,
    same_mount: bool,
}
impl Dir {
    fn open(parent: &File, leaf: &str, fs: u32, same_mount: bool) -> Result<Self> {
        let leaf = name(leaf)?;
        let file = openat2(
            parent,
            &leaf,
            libc::O_PATH | libc::O_DIRECTORY,
            0,
            same_mount,
        )?;
        let stamp = Stamp::fd(&file)?.dir(
            0,
            Some(0),
            None,
            same_mount.then_some(Stamp::fd(parent)?.id.mount),
        )?;
        let dir = Self {
            file,
            stamp,
            leaf,
            fs,
            same_mount,
        };
        dir.current(parent)?;
        Ok(dir)
    }
    fn current(&self, parent: &File) -> Result<()> {
        let current = Stamp::fd(&self.file)?.dir(
            0,
            Some(0),
            None,
            self.same_mount.then_some(Stamp::fd(parent)?.id.mount),
        )?;
        if fs_magic(&self.file)? as u32 != self.fs || !self.stamp.dir_authority(current) {
            return Err(CHANGED.into());
        }
        self.stamp.check_dir_named(parent, &self.leaf, &self.file)
    }
    fn witness(&self, h: &mut Witness) {
        h.field(self.leaf.as_bytes());
        h.dir(self.stamp);
        h.u64(u64::from(self.fs));
    }
}

/// Kernel cgroup.events gives recursive occupancy; no enumeration of tasks,
/// unrelated cgroups, or child hierarchy is needed. Only this recognized
/// exact bounded kernel pseudo-file is read, always from the original FD.
fn populated_zero(bytes: &[u8]) -> Result<()> {
    population_matches(bytes, false)
}
fn population_matches(bytes: &[u8], occupied: bool) -> Result<()> {
    if bytes.is_empty() || bytes.len() > EVENTS_MAX || !bytes.ends_with(b"\n") {
        return Err(UNAVAILABLE.into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UNAVAILABLE)?;
    let mut populated = false;
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let k = fields.next().ok_or(UNAVAILABLE)?;
        let v = fields.next().ok_or(UNAVAILABLE)?;
        if fields.next().is_some()
            || k.len() > 64
            || k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || seen.len() >= 32
            || !seen.insert(k)
        {
            return Err(UNAVAILABLE.into());
        }
        let value: u64 = number(v)?;
        if k == "populated" {
            if value == 1 && !occupied {
                return Err(POPULATED.into());
            }
            if value != u64::from(occupied) {
                return Err(UNAVAILABLE.into());
            }
            populated = true;
        } else if k == "frozen" && value != 0 {
            return Err(UNAVAILABLE.into());
        }
        // Other bounded numerical event counters are not part of the
        // occupancy authority/H. They may evolve independently.
    }
    if !populated || (occupied && !seen.contains("frozen")) {
        return Err(UNAVAILABLE.into());
    }
    Ok(())
}
struct Events {
    file: File,
    stamp: Stamp,
}
impl Events {
    fn qualify(stamp: Stamp, parent: &File) -> Result<()> {
        stamp.regular(
            0,
            Some(0),
            None,
            Stamp::fd(parent)?.id.mount,
            EVENTS_MAX as u64,
        )?;
        Ok(())
    }
    fn open(parent: &File) -> Result<Self> {
        Self::open_population(parent, false)
    }
    fn open_population(parent: &File, occupied: bool) -> Result<Self> {
        let observed = Stamp::at(parent, c"cgroup.events")?.ok_or(UNAVAILABLE)?;
        Self::qualify(observed, parent)?;
        // The actual selected kernel regular file is classified before the
        // data-open, and the original named+held stamp immediately compared.
        let file = openat2(
            parent,
            c"cgroup.events",
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
            true,
        )?;
        observed.check_named(parent, c"cgroup.events", &file)?;
        let event = Self {
            file,
            stamp: observed,
        };
        event.current_population(parent, occupied)?;
        Ok(event)
    }
    fn zero(&self, parent: &File) -> Result<()> {
        self.current_population(parent, false)
    }
    fn current_population(&self, parent: &File, occupied: bool) -> Result<()> {
        let before = Stamp::fd(&self.file)?;
        Self::qualify(before, parent)?;
        if fs_magic(&self.file)? as u32 != CGROUP2
            || before.id != self.stamp.id
            || before.mode != self.stamp.mode
            || before.uid != self.stamp.uid
            || before.gid != self.stamp.gid
        {
            return Err(CHANGED.into());
        }
        before.check_named(parent, c"cgroup.events", &self.file)?;
        let mut file = &self.file;
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.take(EVENTS_MAX as u64 + 1).read_to_end(&mut bytes)?;
        population_matches(&bytes, occupied)?;
        before.check_named(parent, c"cgroup.events", &self.file)
    }
    fn witness(&self, h: &mut Witness) {
        h.field(b"recursive-populated-zero");
        h.dir(self.stamp);
    }
}
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
enum Slot {
    Absent,
    Present { dir: Dir, events: Events },
}
impl Slot {
    fn capture(slice: &File, unit: &str) -> Result<Self> {
        let leaf = name(unit)?;
        if Stamp::at(slice, &leaf)?.is_none() {
            native_absent(slice, &leaf)?;
            return Ok(Self::Absent);
        }
        let dir = Dir::open(slice, unit, CGROUP2, true)?;
        let events = Events::open(&dir.file)?;
        let slot = Self::Present { dir, events };
        slot.current(slice, &leaf)?;
        Ok(slot)
    }
    fn current(&self, slice: &File, leaf: &CStr) -> Result<()> {
        match self {
            Self::Absent => native_absent(slice, leaf),
            Self::Present { dir, events } => {
                if dir.leaf.as_c_str() != leaf {
                    return Err(CHANGED.into());
                }
                dir.current(slice)?;
                events.zero(&dir.file)?;
                dir.current(slice)
            }
        }
    }
    fn witness(&self, h: &mut Witness) {
        match self {
            Self::Absent => h.field(b"own-cgroup-absent"),
            Self::Present { dir, events } => {
                h.field(b"own-cgroup-present");
                dir.witness(h);
                events.witness(h);
            }
        }
    }
}
fn native_absent(parent: &File, leaf: &CStr) -> Result<()> {
    if Stamp::at(parent, leaf)?.is_some() {
        return Err(CHANGED.into());
    }
    Ok(())
}

/// The one original actual host cgroup2 route and fixed own unit leaf.
/// Both initial definition and later lifecycle observations borrow this
/// same native parent proof. There is no target override or cgroup write.
pub(in crate::service::store) struct LifecycleCgroupRoot<'a> {
    admin: &'a Admin,
    host: Host,
    sys: Dir,
    fs: Dir,
    cgroup: Dir,
    mount: MountRow,
    mount_flags: u64,
    slice: Dir,
    unit: CString,
}
impl<'a> LifecycleCgroupRoot<'a> {
    pub(in crate::service::store) fn capture(admin: &'a Admin, token: &str) -> Result<Self> {
        if !valid_sha(token) {
            return Err(UNAVAILABLE.into());
        }
        let unit = name(&format!("bundle-service-{token}.service"))?;
        let host = Host::capture(admin)?;
        let mount = host.current(admin)?;
        let sys = Dir::open(admin.root_anchor()?, "sys", SYSFS, false)?;
        let fs = Dir::open(&sys.file, "fs", SYSFS, true)?;
        let cgroup = Dir::open(&fs.file, "cgroup", CGROUP2, false)?;
        if !matches_mount(mount, fs.stamp.id, cgroup.stamp.id) {
            return Err(UNAVAILABLE.into());
        }
        let mount_flags = held_mount_flags(&cgroup.file)? as u64;
        // Qualified host system.slice must already be an actual protected
        // directory. Do not infer absence from a missing/wrong ancestor.
        let slice = Dir::open(&cgroup.file, "system.slice", CGROUP2, true)?;
        Ok(Self {
            admin,
            host,
            sys,
            fs,
            cgroup,
            mount,
            mount_flags,
            slice,
            unit,
        })
    }
    fn routes(&self, admin: &Admin) -> Result<()> {
        if !std::ptr::eq(self.admin, admin) || self.host.current(admin)? != self.mount {
            return Err(CHANGED.into());
        }
        self.sys.current(admin.root_anchor()?)?;
        self.fs.current(&self.sys.file)?;
        self.cgroup.current(&self.fs.file)?;
        if !matches_mount(self.mount, self.fs.stamp.id, self.cgroup.stamp.id)
            || held_mount_flags(&self.cgroup.file)? as u64 != self.mount_flags
        {
            return Err(CHANGED.into());
        }
        self.slice.current(&self.cgroup.file)
    }
    fn witness(&self, h: &mut Witness) {
        // Frozen C3 witness prefix, exact same field order and values.
        self.host.witness(h);
        self.sys.witness(h);
        self.fs.witness(h);
        self.cgroup.witness(h);
        h.field(CGROUP_MOUNT.as_bytes());
        h.field(b"/");
        h.u64(self.mount.id);
        h.u64(self.mount.parent);
        h.u64(u64::from(self.mount.dev.0));
        h.u64(u64::from(self.mount.dev.1));
        h.u64(self.mount_flags);
        self.slice.witness(h);
        h.field(self.unit.as_bytes());
    }
}

/// Retained original root/system.slice/own-cgroup proof. Strict first
/// service-definition contract: the same absent target or same actual
/// empty cgroup persists through publication, RefUnit and final checks.
/// A removed kernfs object's nlink is NOT proof of absence; always inspect
/// the original protected parent's exact named leaf. No start/stop proof.
pub(in crate::service::store) struct CgroupPin<'a> {
    path: LifecycleCgroupRoot<'a>,
    slot: Slot,
    authority_sha256: [u8; 32],
}
impl<'a> CgroupPin<'a> {
    pub(in crate::service::store) fn capture(admin: &'a Admin, token: &str) -> Result<Self> {
        let path = LifecycleCgroupRoot::capture(admin, token)?;
        let slot = Slot::capture(&path.slice.file, path.unit.to_str()?)?;
        let mut pin = Self {
            path,
            slot,
            authority_sha256: [0; 32],
        };
        pin.authority_sha256 = pin.witness();
        pin.current(admin)?;
        Ok(pin)
    }
    pub(in crate::service::store) fn current(&self, admin: &Admin) -> Result<()> {
        self.path.routes(admin)?;
        self.slot.current(&self.path.slice.file, &self.path.unit)?;
        self.slot.current(&self.path.slice.file, &self.path.unit)?;
        self.path.routes(admin)?;
        if self.witness() != self.authority_sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(in crate::service::store) fn authority_sha256(&self) -> &[u8; 32] {
        &self.authority_sha256
    }
    fn witness(&self) -> [u8; 32] {
        let mut h = Witness::with_domain(DOMAIN);
        self.path.witness(&mut h);
        self.slot.witness(&mut h);
        h.finish_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD: &str = "32 25 0:20 / /sys rw,nosuid,nodev,noexec - sysfs sysfs rw\n36 32 0:32 / /sys/fs/cgroup rw,nosuid,nodev,noexec shared:4 - cgroup2 cgroup rw,nsdelegate\n";
    #[test]
    fn only_exact_full_selected_cgroup_mount() {
        let row = mount_row(GOOD.as_bytes()).unwrap();
        assert_eq!(
            row,
            MountRow {
                id: 36,
                parent: 32,
                dev: (0, 32)
            }
        );
        // Unrelated mount row changes are not the selected authority.
        assert_eq!(
            mount_row(GOOD.replace("0:20", "0:99").as_bytes()).unwrap(),
            row
        );
        let mut unrelated = GOOD.as_bytes().to_vec();
        unrelated.extend_from_slice(b"40 32 8:1 / /unrelated-\xff rw - ext4 /dev/other rw\n");
        assert_eq!(mount_row(&unrelated).unwrap(), row);
        let mut bad_selected = GOOD.as_bytes().to_vec();
        let selected_source = GOOD.find("- cgroup2 cgroup").unwrap() + "- cgroup2 ".len();
        bad_selected[selected_source] = 0xff;
        assert!(mount_row(&bad_selected).is_err());
        for invalid in [
            GOOD.replace("- cgroup2 cgroup rw,nsdelegate", "- cgroup2"),
            GOOD.replace("/ /sys/fs/cgroup", "/system.slice /sys/fs/cgroup"),
            GOOD.replace("cgroup2 cgroup", "cgroup cgroup"),
            GOOD.replace("/sys/fs/cgroup rw", "/sys/fs/other rw"),
            GOOD.replace("36 32 0:32", "036 32 0:32"),
            GOOD.replace("36 32 0:32", "36 36 0:32"),
            GOOD.replace("0:32", "0:garbage"),
            format!("{GOOD}36 32 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"),
            GOOD.trim_end().to_owned(),
        ] {
            assert!(mount_row(invalid.as_bytes()).is_err(), "{invalid}");
        }
        assert!(mount_row(&vec![b' '; MOUNTINFO_MAX + 1]).is_err());
    }
    fn directory(mount: u64, device: (u32, u32), ino: u64) -> Identity {
        Identity {
            mount,
            dev: device,
            ino,
            kind: libc::S_IFDIR,
        }
    }
    #[test]
    fn selected_mount_must_equal_actual_mount_device_and_parent() {
        let row = mount_row(GOOD.as_bytes()).unwrap();
        let sys = directory(32, (0, 20), 22);
        let cgroup = directory(36, (0, 32), 1);
        assert!(matches_mount(row, sys, cgroup));
        assert!(!matches_mount(row, sys, directory(37, (0, 32), 1)));
        assert!(!matches_mount(row, sys, directory(36, (0, 33), 1)));
        assert!(!matches_mount(row, sys, directory(36, (0, 32), 42)));
        assert!(!matches_mount(row, directory(31, (0, 20), 22), cgroup));
        assert!(!matches_mount(
            row,
            sys,
            Identity {
                kind: libc::S_IFREG,
                ..cgroup
            }
        ));
    }
    #[test]
    fn root_manager_cgroup_scope_exact_not_prefixed_or_remapped() {
        assert!(manager_cgroup_scope(b"0::/init.scope\n").is_ok());
        for bad in [
            b"0::/prefix/init.scope\n" as &[u8],
            b"0::/\n",
            b"0::/init.scope",
            b"0::/init.scope\n0::/other\n",
            b"1:name=systemd:/init.scope\n",
            b"0::/init.scope/\n",
        ] {
            assert!(manager_cgroup_scope(bad).is_err());
        }
    }
    #[test]
    fn recursive_events_require_explicit_unique_zero_and_no_frozen_cgroup() {
        assert!(populated_zero(b"populated 0\nfrozen 0\n").is_ok());
        assert!(populated_zero(b"populated 0\n").is_ok());
        // Valid bounded independent numeric counters are not H facts.
        assert!(populated_zero(b"populated 0\nfrozen 0\nfuture_counter 6\n").is_ok());
        for invalid in [
            b"populated 1\nfrozen 0\n" as &[u8],
            b"populated 0\nfrozen 1\n",
            b"populated 0\npopulated 0\n",
            b"frozen 0\n",
            b"populated 2\n",
            b"populated 00\n",
            b"populated 0",
            b"populated 0 extra\n",
            b"populated 0\nfrozen 0\nfrozen 0\n",
            b"populated 0\ninvalid-key 0\n",
        ] {
            assert!(populated_zero(invalid).is_err(), "{:?}", invalid);
        }
        assert!(populated_zero(&vec![b'x'; EVENTS_MAX + 1]).is_err());
    }
}

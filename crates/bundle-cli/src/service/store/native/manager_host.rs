//! Actual host system-manager endpoint proof, not a store or operation grant.
//! Reuse the same native Admin/root/proc/path primitives as service install.
//! Only the fixed root-controlled AF_UNIX socket is eligible. The connected
//! peer may be the root socket activator or the dedicated bus daemon; neither
//! is itself authority for systemd. PID1 is separately held and qualified.
mod cgroup_pin;
#[allow(dead_code)]
mod lifecycle_process;
use super::super::{
    Administrator, Witness,
    account::{Account, MAX_ACCOUNT_FILE, local_accounts},
};
use super::{
    Admin, CHANGED, Identity, Route, Stamp, credentials, fs_magic, held_regular, name, native,
    no_acl, openat_follow, openat2, pin, proc_kind, read_exact_bytes,
};
use bundle_core::Result;
#[allow(unused_imports)]
pub(in crate::service::store) use cgroup_pin::{
    ActualResources, CgroupPin, LifecycleCgroupRoot, LiveCgroup, QuiescentCgroup, StoppedCgroup,
};
#[allow(unused_imports)]
pub(in crate::service) use lifecycle_process::ServiceMainPin;
#[allow(unused_imports)]
pub(in crate::service::store) use lifecycle_process::{ExecutableObservation, PayloadPin};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Read,
    mem::{MaybeUninit, size_of},
    net::Shutdown,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
    sync::Arc,
};

const UNSAFE: &str = "service system manager host proof unavailable";
const PROC_LIMIT: usize = 64 * 1024;
// Linux x86-64 UAPI asm-generic/socket.h, available since Linux 6.5.
// Require the actual connected peer pidfd; never replace it with a numeric
// pidfd_open(SO_PEERCRED.pid) that can race PID reuse.
const SO_PEERPIDFD: libc::c_int = 77;

fn fail<T>() -> Result<T> {
    Err(UNSAFE.into())
}

fn main_credentials() -> Result<()> {
    credentials()?;
    // The numeric /proc/self leader is the same caller whose socket will
    // connect. Do not silently accept a separate thread's PID/namespace.
    if unsafe { libc::syscall(libc::SYS_gettid) } != i64::from(unsafe { libc::getpid() }) {
        return fail();
    }
    Ok(())
}

fn read_bounded(file: &File, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit + 1)?)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return fail();
    }
    Ok(bytes)
}

/// One genuine procfs leaf or directory in the retained proc mount.
struct ProcPin {
    file: File,
    id: Identity,
}
impl ProcPin {
    fn open(parent: &File, leaf: &CStr, mount: u64, flags: i32, kind: u32) -> Result<Self> {
        let file = openat2(parent, leaf, flags, 0, true)?;
        let id = proc_kind(&file, Some(mount), kind)?.id;
        let p = Self { file, id };
        p.current(parent, leaf)?;
        Ok(p)
    }
    fn current(&self, parent: &File, leaf: &CStr) -> Result<()> {
        if proc_kind(&self.file, Some(self.id.mount), self.id.kind)?.id != self.id
            || Stamp::at(parent, leaf)?.is_none_or(|s| s.id != self.id)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn read(&self, parent: &File, leaf: &CStr, limit: usize) -> Result<Vec<u8>> {
        self.current(parent, leaf)?;
        let bytes = read_bounded(&self.file, limit)?;
        self.current(parent, leaf)?;
        Ok(bytes)
    }
}
fn proc_bytes(parent: &File, leaf: &CStr, mount: u64, limit: usize) -> Result<Vec<u8>> {
    ProcPin::open(
        parent,
        leaf,
        mount,
        libc::O_RDONLY | libc::O_NONBLOCK,
        libc::S_IFREG,
    )?
    .read(parent, leaf, limit)
}

// The boot ID is kernel text on the same genuine retained procfs. Do not
// read an environment value, ordinary /etc file, or an alternate namespace.
fn parse_boot_id(bytes: &[u8]) -> Result<[u8; 16]> {
    if bytes.len() != 37 || bytes[36] != b'\n' {
        return fail();
    }
    let mut raw = [0u8; 16];
    let mut nibble = 0usize;
    for (i, &b) in bytes[..36].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return fail();
            }
            continue;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => return fail(),
        };
        raw[nibble / 2] |= v << if nibble.is_multiple_of(2) { 4 } else { 0 };
        nibble += 1;
    }
    if nibble != 32 || raw == [0; 16] {
        return fail();
    }
    Ok(raw)
}
fn boot_sha256(raw: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Bundle.ServiceBootEpoch.v1\0");
    h.update(16u64.to_be_bytes());
    h.update(raw);
    h.finalize().into()
}
struct BootProof {
    sys: ProcPin,
    kernel: ProcPin,
    random: ProcPin,
    leaf: ProcPin,
    raw: [u8; 16],
}
impl BootProof {
    fn capture(admin: &Admin) -> Result<Self> {
        let mount = admin.proc_id.mount;
        let dir = |parent: &File, leaf: &CStr| {
            ProcPin::open(
                parent,
                leaf,
                mount,
                libc::O_PATH | libc::O_DIRECTORY,
                libc::S_IFDIR,
            )
        };
        let sys = dir(&admin.proc, c"sys")?;
        let kernel = dir(&sys.file, c"kernel")?;
        let random = dir(&kernel.file, c"random")?;
        let leaf = ProcPin::open(&random.file, c"boot_id", mount, libc::O_PATH, libc::S_IFREG)?;
        let raw = Self::read(&random.file, &leaf, mount)?;
        let proof = Self {
            sys,
            kernel,
            random,
            leaf,
            raw,
        };
        proof.current(admin)?;
        Ok(proof)
    }
    fn read(parent: &File, leaf: &ProcPin, mount: u64) -> Result<[u8; 16]> {
        leaf.current(parent, c"boot_id")?;
        let file = ProcPin::open(
            parent,
            c"boot_id",
            mount,
            libc::O_RDONLY | libc::O_NONBLOCK,
            libc::S_IFREG,
        )?;
        if file.id != leaf.id {
            return fail();
        }
        let raw = parse_boot_id(&file.read(parent, c"boot_id", 64)?)?;
        leaf.current(parent, c"boot_id")?;
        Ok(raw)
    }
    fn route_current(&self, admin: &Admin) -> Result<()> {
        self.sys.current(&admin.proc, c"sys")?;
        self.kernel.current(&self.sys.file, c"kernel")?;
        self.random.current(&self.kernel.file, c"random")?;
        self.leaf.current(&self.random.file, c"boot_id")
    }
    fn current(&self, admin: &Admin) -> Result<()> {
        self.route_current(admin)?;
        if Self::read(&self.random.file, &self.leaf, admin.proc_id.mount)? != self.raw {
            return Err(CHANGED.into());
        }
        self.route_current(admin)
    }
}

// Exact selected facts only. A procfs field missing, duplicated, malformed,
// in another PID namespace, or truncated is not a partial positive proof.
fn field<'a>(text: &'a str, key: &str) -> Result<&'a str> {
    let mut hits = text.lines().filter_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k == key).then_some(v.trim())
    });
    let first = hits.next().ok_or(UNSAFE)?;
    if hits.next().is_some() {
        return fail();
    }
    Ok(first)
}
fn decimal(value: &str) -> Result<u32> {
    if value.is_empty()
        || value.len() > 10
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return fail();
    }
    Ok(value.parse()?)
}
fn exact_numbers<const N: usize>(value: &str, expected: [u32; N]) -> Result<()> {
    let mut values = value.split_ascii_whitespace();
    for wanted in expected {
        if decimal(values.next().ok_or(UNSAFE)?)? != wanted {
            return fail();
        }
    }
    if values.next().is_some() {
        return fail();
    }
    Ok(())
}
fn status_matches(bytes: &[u8], pid: u32, uid: u32, gid: u32, systemd: bool) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    for key in ["Pid", "Tgid", "NSpid", "NStgid"] {
        exact_numbers(field(text, key)?, [pid])?;
    }
    exact_numbers(field(text, "Uid")?, [uid; 4])?;
    exact_numbers(field(text, "Gid")?, [gid; 4])?;
    if uid != 0 {
        let groups = field(text, "Groups")?;
        if !groups.is_empty() {
            exact_numbers(groups, [gid])?;
        }
    }
    if systemd && field(text, "Name")? != "systemd" {
        return fail();
    }
    Ok(())
}
fn identity_maps(process: &File, mount: u64) -> Result<()> {
    for leaf in [c"uid_map", c"gid_map"] {
        let bytes = proc_bytes(process, leaf, mount, 256)?;
        exact_numbers(std::str::from_utf8(&bytes)?, [0, 0, u32::MAX])?;
    }
    Ok(())
}
fn process_status(
    process: &File,
    mount: u64,
    pid: u32,
    uid: u32,
    gid: u32,
    systemd: bool,
) -> Result<()> {
    let status = proc_bytes(process, c"status", mount, PROC_LIMIT)?;
    status_matches(&status, pid, uid, gid, systemd)?;
    identity_maps(process, mount)?;
    if systemd && proc_bytes(process, c"comm", mount, 64)? != b"systemd\n" {
        return fail();
    }
    Ok(())
}

// The comm in /proc/PID/stat may contain spaces, parentheses, even
// non-UTF8 bytes. Parse from the final closing delimiter, then the exact
// field ordinal; never split the entire record at its first spaces.
fn stat_start_time(bytes: &[u8], pid: u32) -> Result<u64> {
    let prefix = format!("{pid} (");
    if !bytes.starts_with(prefix.as_bytes()) || !bytes.ends_with(b"\n") {
        return fail();
    }
    let close = bytes.windows(2).rposition(|w| w == b") ").ok_or(UNSAFE)?;
    if close < prefix.len() {
        return fail();
    }
    let tail = std::str::from_utf8(&bytes[close + 2..])?;
    let mut fields = tail.split_ascii_whitespace();
    let state = fields.next().ok_or(UNSAFE)?;
    if state.len() != 1 || !state.as_bytes()[0].is_ascii_alphabetic() {
        return fail();
    }
    // State is field 3. Fields 4 through 21 precede starttime (field 22).
    for _ in 4..=21 {
        let number = fields.next().ok_or(UNSAFE)?;
        let digits = number.strip_prefix('-').unwrap_or(number);
        if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return fail();
        }
    }
    let start = fields.next().ok_or(UNSAFE)?;
    if start.is_empty()
        || start.len() > 20
        || (start.len() > 1 && start.starts_with('0'))
        || !start.bytes().all(|b| b.is_ascii_digit())
        || fields.next().is_none()
    {
        return fail();
    }
    // A genuine very-early process (including PID1) may legitimately
    // have a zero tick starttime after kernel clock-tick conversion.
    // This remains a measured fact alongside boot id and held PIDFD,
    // not a sentinel or a substitute for actual process identity.
    Ok(start.parse::<u64>()?)
}
fn process_start_time(process: &File, mount: u64, pid: u32) -> Result<u64> {
    stat_start_time(&proc_bytes(process, c"stat", mount, 4096)?, pid)
}

fn pidfd_open(pid: u32) -> Result<File> {
    // For PID1 only. SO_PEERPIDFD (below) is mandatory for the peer.
    if pid != 1 {
        return fail();
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return fail();
    }
    // SAFETY: the syscall successfully returned a newly owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}
fn fdinfo_matches(bytes: &[u8], pid: u32) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    exact_numbers(field(text, "Pid")?, [pid])?;
    exact_numbers(field(text, "NSpid")?, [pid])
}
fn poll_live(pidfd: &File) -> Result<()> {
    let flags = unsafe { libc::fcntl(pidfd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return fail();
    }
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // A dead/exited/reaped/error PIDFD never gives a positive observation.
    if unsafe { libc::poll(&mut poll, 1, 0) } != 0 || poll.revents != 0 {
        return fail();
    }
    Ok(())
}
fn pidfd_live(admin: &Admin, pidfd: &File, pid: u32) -> Result<()> {
    poll_live(pidfd)?;
    let info = ProcPin::open(
        &admin.process,
        c"fdinfo",
        admin.proc_id.mount,
        libc::O_PATH | libc::O_DIRECTORY,
        libc::S_IFDIR,
    )?;
    let leaf = name(&pidfd.as_raw_fd().to_string())?;
    let bytes = proc_bytes(&info.file, &leaf, admin.proc_id.mount, 4096)?;
    info.current(&admin.process, c"fdinfo")?;
    fdinfo_matches(&bytes, pid)?;
    poll_live(pidfd)
}

/// A pinned actual procfs magic link. Follow only this exact classified
/// kernel link and compare its live target to the retained target descriptor.
struct MagicPin {
    link: ProcPin,
    target: File,
    target_id: Identity,
}
impl MagicPin {
    fn capture(parent: &File, leaf: &CStr, mount: u64, flags: i32) -> Result<Self> {
        let link = ProcPin::open(parent, leaf, mount, libc::O_PATH, libc::S_IFLNK)?;
        let target = openat_follow(parent, leaf, flags)?;
        let target_id = Stamp::fd(&target)?.id;
        let p = Self {
            link,
            target,
            target_id,
        };
        p.current(parent, leaf)?;
        Ok(p)
    }
    fn current(&self, parent: &File, leaf: &CStr) -> Result<()> {
        self.link.current(parent, leaf)?;
        if Stamp::fd(&self.target)?.id != self.target_id
            || Stamp::read_at(parent.as_raw_fd(), leaf, 0)?.id != self.target_id
        {
            return Err(CHANGED.into());
        }
        self.link.current(parent, leaf)
    }
}

struct Namespace {
    leaf: &'static CStr,
    namespace_type: libc::c_int,
    magic: MagicPin,
}
impl Namespace {
    fn capture(
        ns: &File,
        leaf: &'static CStr,
        mount: u64,
        namespace_type: libc::c_int,
    ) -> Result<Self> {
        let magic = MagicPin::capture(ns, leaf, mount, libc::O_RDONLY)?;
        let n = Self {
            leaf,
            namespace_type,
            magic,
        };
        n.current(ns)?;
        Ok(n)
    }
    fn current(&self, ns: &File) -> Result<()> {
        self.magic.current(ns, self.leaf)?;
        if fs_magic(&self.magic.target)? != libc::NSFS_MAGIC as libc::c_long
            || self.magic.target_id.kind != libc::S_IFREG
            || unsafe { libc::ioctl(self.magic.target.as_raw_fd(), libc::NS_GET_NSTYPE) }
                != self.namespace_type
        {
            return fail();
        }
        Ok(())
    }
}
struct Namespaces {
    dir: ProcPin,
    pid: Namespace,
    user: Namespace,
    mount: Option<Namespace>,
}
impl Namespaces {
    fn capture(process: &File, mount: u64, with_mount: bool) -> Result<Self> {
        let dir = ProcPin::open(
            process,
            c"ns",
            mount,
            libc::O_PATH | libc::O_DIRECTORY,
            libc::S_IFDIR,
        )?;
        let pid = Namespace::capture(&dir.file, c"pid", mount, libc::CLONE_NEWPID)?;
        let user = Namespace::capture(&dir.file, c"user", mount, libc::CLONE_NEWUSER)?;
        let mount = if with_mount {
            Some(Namespace::capture(
                &dir.file,
                c"mnt",
                mount,
                libc::CLONE_NEWNS,
            )?)
        } else {
            None
        };
        let n = Self {
            dir,
            pid,
            user,
            mount,
        };
        n.current(process)?;
        Ok(n)
    }
    fn current(&self, process: &File) -> Result<()> {
        self.dir.current(process, c"ns")?;
        self.pid.current(&self.dir.file)?;
        self.user.current(&self.dir.file)?;
        if let Some(m) = &self.mount {
            m.current(&self.dir.file)?;
        }
        self.dir.current(process, c"ns")
    }
    fn same_as(&self, admin: &Self, require_mount: bool) -> Result<()> {
        if self.pid.magic.target_id != admin.pid.magic.target_id
            || self.user.magic.target_id != admin.user.magic.target_id
            || (require_mount
                && match (&self.mount, &admin.mount) {
                    (Some(a), Some(b)) => a.magic.target_id != b.magic.target_id,
                    _ => true,
                })
        {
            return fail();
        }
        Ok(())
    }
}

struct Process {
    pid: u32,
    uid: u32,
    gid: u32,
    leaf: CString,
    pidfd: File,
    proc: ProcPin,
    namespaces: Namespaces,
    start_time: u64,
    systemd: bool,
}
impl Process {
    fn capture(
        admin: &Admin,
        pid: u32,
        uid: u32,
        gid: u32,
        pidfd: File,
        systemd: bool,
    ) -> Result<Self> {
        if pid == 0 || pid > libc::pid_t::MAX as u32 || (systemd && (pid, uid, gid) != (1, 0, 0)) {
            return fail();
        }
        pidfd_live(admin, &pidfd, pid)?;
        let leaf = name(&pid.to_string())?;
        let proc = ProcPin::open(
            &admin.proc,
            &leaf,
            admin.proc_id.mount,
            libc::O_PATH | libc::O_DIRECTORY,
            libc::S_IFDIR,
        )?;
        process_status(&proc.file, admin.proc_id.mount, pid, uid, gid, systemd)?;
        let start_time = process_start_time(&proc.file, admin.proc_id.mount, pid)?;
        let namespaces = Namespaces::capture(&proc.file, admin.proc_id.mount, systemd)?;
        let p = Self {
            pid,
            uid,
            gid,
            leaf,
            pidfd,
            proc,
            namespaces,
            start_time,
            systemd,
        };
        p.current(admin)?;
        Ok(p)
    }
    fn current(&self, admin: &Admin) -> Result<()> {
        pidfd_live(admin, &self.pidfd, self.pid)?;
        self.proc.current(&admin.proc, &self.leaf)?;
        process_status(
            &self.proc.file,
            admin.proc_id.mount,
            self.pid,
            self.uid,
            self.gid,
            self.systemd,
        )?;
        if process_start_time(&self.proc.file, admin.proc_id.mount, self.pid)? != self.start_time {
            return Err(CHANGED.into());
        }
        self.namespaces.current(&self.proc.file)?;
        self.proc.current(&admin.proc, &self.leaf)?;
        pidfd_live(admin, &self.pidfd, self.pid)
    }
}

fn magic_link_bytes(pin: &File) -> Result<Vec<u8>> {
    let mut buf = [0u8; 4096];
    let n = unsafe {
        libc::readlinkat(
            pin.as_raw_fd(),
            c"".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n <= 0 || n as usize == buf.len() {
        return fail();
    }
    Ok(buf[..n as usize].to_vec())
}
#[derive(Clone, Copy)]
enum ExecutableKind {
    Systemd,
    BusDaemon,
}
fn executable_parts(path: &[u8], kind: ExecutableKind) -> Result<Vec<&str>> {
    if matches!(kind, ExecutableKind::BusDaemon)
        && !matches!(
            path,
            b"/usr/bin/dbus-daemon" | b"/usr/bin/dbus-broker" | b"/usr/bin/dbus-broker-launch"
        )
    {
        return fail();
    }
    let path = std::str::from_utf8(path)?.strip_prefix('/').ok_or(UNSAFE)?;
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() < 2
        || parts.len() > 32
        || (matches!(kind, ExecutableKind::Systemd) && parts.last() != Some(&"systemd"))
        || parts.iter().any(|p| {
            p.is_empty()
                || p.len() > 255
                || matches!(*p, "." | "..")
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        return fail();
    }
    Ok(parts)
}
fn executable_stamp(stamp: Stamp) -> Result<()> {
    if stamp.id.kind != libc::S_IFREG
        || stamp.uid != 0
        || stamp.gid != 0
        || stamp.mode & 0o7022 != 0
        || stamp.mode & 0o111 == 0
        || stamp.links == 0
        || stamp.bytes == 0
    {
        return fail();
    }
    Ok(())
}
struct ProtectedExecutable {
    magic: MagicPin,
    path: Vec<u8>,
    route: Route,
    leaf: CString,
    target: File,
    stamp: Stamp,
    // Nonroot bus daemon additionally needs absence of ACL and file caps,
    // queried on the actual classified native file, not a pathname.
    data: Option<File>,
}
impl ProtectedExecutable {
    fn capture(admin: &Admin, process: &Process, kind: ExecutableKind) -> Result<Self> {
        let magic = MagicPin::capture(
            &process.proc.file,
            c"exe",
            admin.proc_id.mount,
            libc::O_PATH,
        )?;
        native(&magic.target)?;
        let stamp = Stamp::fd(&magic.target)?;
        executable_stamp(stamp)?;
        let path = magic_link_bytes(&magic.link.file)?;
        let parts = executable_parts(&path, kind)?;
        let (last, dirs) = parts.split_last().ok_or(UNSAFE)?;
        let route = Route::open(dirs, false, false)?;
        if route.dirs[0].1.id != admin.root_id {
            return fail();
        }
        let leaf = name(last)?;
        let (target, named) = pin(route.end(), &leaf, false)?;
        if stamp != named {
            return fail();
        }
        let data = if matches!(kind, ExecutableKind::BusDaemon) {
            let data = admin.reopen_regular(&magic.target, stamp)?;
            no_acl(&data, false)?;
            if Stamp::fd(&data)? != stamp {
                return fail();
            }
            Some(data)
        } else {
            None
        };
        let e = Self {
            magic,
            path,
            route,
            leaf,
            target,
            stamp,
            data,
        };
        e.current(admin, process)?;
        Ok(e)
    }
    fn current(&self, admin: &Admin, process: &Process) -> Result<()> {
        self.magic.current(&process.proc.file, c"exe")?;
        native(&self.magic.target)?;
        native(&self.target)?;
        self.route.current()?;
        if self.route.dirs[0].1.id != admin.root_id
            || magic_link_bytes(&self.magic.link.file)? != self.path
            || Stamp::fd(&self.magic.target)? != self.stamp
        {
            return Err(CHANGED.into());
        }
        executable_stamp(self.stamp)?;
        if let Some(data) = &self.data {
            native(data)?;
            if Stamp::fd(data)? != self.stamp {
                return fail();
            }
            no_acl(data, false)?;
            if Stamp::fd(data)? != self.stamp {
                return fail();
            }
        }
        self.stamp
            .check_named(self.route.end(), &self.leaf, &self.target)
    }
}
struct ManagerPid1 {
    process: Process,
    root: MagicPin,
    executable: ProtectedExecutable,
}
impl ManagerPid1 {
    fn capture(admin: &Admin, own: &Namespaces) -> Result<Self> {
        let process = Process::capture(admin, 1, 0, 0, pidfd_open(1)?, true)?;
        process.namespaces.same_as(own, true)?;
        let root = MagicPin::capture(
            &process.proc.file,
            c"root",
            admin.proc_id.mount,
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        if root.target_id != admin.root_id {
            return fail();
        }
        native(&root.target)?;
        let executable = ProtectedExecutable::capture(admin, &process, ExecutableKind::Systemd)?;
        let p = Self {
            process,
            root,
            executable,
        };
        p.current(admin, own)?;
        Ok(p)
    }
    fn current(&self, admin: &Admin, own: &Namespaces) -> Result<()> {
        self.process.current(admin)?;
        self.process.namespaces.same_as(own, true)?;
        self.root.current(&self.process.proc.file, c"root")?;
        native(&self.root.target)?;
        if self.root.target_id != admin.root_id {
            return fail();
        }
        self.executable.current(admin, &self.process)?;
        self.process.current(admin)
    }
}

/// Root/local endpoint path proof. The only connect path it can supply is
/// the exact retained socket inode through the proven self procfd route.
struct SocketProof {
    admin: Admin,
    caller_pid: u32,
    root_stamp: Stamp,
    boot: BootProof,
    own: Namespaces,
    manager: ManagerPid1,
    route: Route,
    socket: File,
    stamp: Stamp,
    fd_leaf: CString,
    fd_link: ProcPin,
}
impl SocketProof {
    fn capture() -> Result<Self> {
        let admin = Admin::current_root()?;
        admin.fd_headroom(64)?;
        let caller_pid = u32::try_from(unsafe { libc::getpid() })?;
        // The manager's numeric PIDs must mean the same thing here.
        if caller_pid == 0 || admin.pid.as_bytes() != caller_pid.to_string().as_bytes() {
            return fail();
        }
        let root_stamp = Stamp::fd(&admin.root)?.dir(0, None, None, None)?;
        let boot = BootProof::capture(&admin)?;
        process_status(&admin.process, admin.proc_id.mount, caller_pid, 0, 0, false)?;
        let own = Namespaces::capture(&admin.process, admin.proc_id.mount, true)?;
        let manager = ManagerPid1::capture(&admin, &own)?;
        let route = Route::open(&["run", "dbus"], false, false)?;
        if route.dirs[0].1.id != admin.root_id {
            return fail();
        }
        let (socket, stamp) = pin(route.end(), c"system_bus_socket", false)?;
        // A system bus commonly uses mode 0666; its root-protected parent,
        // not connect permission, prevents replacement. Its owner is
        // compared with the actual connected peer after connecting.
        if stamp.id.kind != libc::S_IFSOCK || stamp.mode & 0o7000 != 0 || stamp.links != 1 {
            return fail();
        }
        let fd_leaf = name(&socket.as_raw_fd().to_string())?;
        let fd_link = ProcPin::open(
            &admin.fds,
            &fd_leaf,
            admin.proc_id.mount,
            libc::O_PATH,
            libc::S_IFLNK,
        )?;
        let p = Self {
            admin,
            caller_pid,
            root_stamp,
            boot,
            own,
            manager,
            route,
            socket,
            stamp,
            fd_leaf,
            fd_link,
        };
        p.current()?;
        Ok(p)
    }
    fn current(&self) -> Result<()> {
        self.admin.check()?;
        native(&self.admin.root)?;
        if !self.root_stamp.dir_authority(Stamp::fd(&self.admin.root)?)
            || !self.root_stamp.dir_authority(Stamp::read_at(
                libc::AT_FDCWD,
                c"/",
                libc::AT_SYMLINK_NOFOLLOW,
            )?)
            || unsafe { libc::getpid() } != self.caller_pid as libc::pid_t
            || self.admin.pid.as_bytes() != self.caller_pid.to_string().as_bytes()
        {
            return Err(CHANGED.into());
        }
        process_status(
            &self.admin.process,
            self.admin.proc_id.mount,
            self.caller_pid,
            0,
            0,
            false,
        )?;
        self.boot.current(&self.admin)?;
        self.own.current(&self.admin.process)?;
        self.manager.current(&self.admin, &self.own)?;
        self.route.current()?;
        if self.route.dirs[0].1.id != self.admin.root_id {
            return fail();
        }
        native(&self.socket)?;
        self.stamp
            .check_named(self.route.end(), c"system_bus_socket", &self.socket)?;
        self.fd_link.current(&self.admin.fds, &self.fd_leaf)?;
        if Stamp::read_at(self.admin.fds.as_raw_fd(), &self.fd_leaf, 0)? != self.stamp {
            return Err(CHANGED.into());
        }
        self.admin.check()
    }
    fn connect_path(&self) -> Result<PathBuf> {
        self.current()?;
        Ok(PathBuf::from(format!(
            "/proc/self/fd/{}",
            self.socket.as_raw_fd()
        )))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerCred {
    pid: u32,
    uid: u32,
    gid: u32,
}
fn peer_cred(stream: &UnixStream) -> Result<PeerCred> {
    let mut value = MaybeUninit::<libc::ucred>::zeroed();
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: connected Unix socket and initialized output size.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    } != 0
        || len as usize != size_of::<libc::ucred>()
    {
        return fail();
    }
    let value = unsafe { value.assume_init() };
    if value.pid <= 0 || value.uid == u32::MAX || value.gid == u32::MAX {
        return fail();
    }
    Ok(PeerCred {
        pid: value.pid as u32,
        uid: value.uid,
        gid: value.gid,
    })
}
fn peer_pidfd(stream: &UnixStream) -> Result<File> {
    let mut fd = -1i32;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: connected Unix socket and valid output pointer, no payload
    // send/receive. A successful SO_PEERPIDFD returns an owned pidfd.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&mut fd as *mut i32).cast(),
            &mut len,
        )
    } != 0
        || fd < 0
    {
        return Err("service manager requires connected SO_PEERPIDFD (Linux 6.5 or newer)".into());
    }
    let fd = unsafe { File::from_raw_fd(fd) };
    if len as usize != size_of::<libc::c_int>() {
        return fail();
    }
    poll_live(&fd)?;
    Ok(fd)
}

// This is a supported *local* stock daemon account class, not an NSS
// resolver or assertion about global directory-service uniqueness. Numeric
// kernel credentials already identify the process. Do not contact external
// NSS providers before authenticating the system bus.
fn bus_account(passwd: &[u8], group: &[u8], uid: u32, gid: u32) -> Result<Account> {
    if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
        return fail();
    }
    let mut found = None;
    for account_name in ["dbus", "messagebus"] {
        let account = Account {
            name: account_name.to_owned(),
            uid,
            gid,
        };
        if local_accounts(passwd, group, &account).is_ok() {
            if found.is_some() {
                return fail();
            }
            found = Some(account);
        }
    }
    found.ok_or_else(|| UNSAFE.into())
}
struct BusAccountPin {
    route: Route,
    passwd: File,
    group: File,
    passwd_stamp: Stamp,
    group_stamp: Stamp,
    passwd_bytes: Vec<u8>,
    group_bytes: Vec<u8>,
    account: Account,
}
impl BusAccountPin {
    fn capture(admin: &Admin, cred: PeerCred) -> Result<Self> {
        let route = Route::account_etc()?;
        if route.dirs[0].1.id != admin.root_id {
            return fail();
        }
        let (passwd, passwd_stamp) = held_regular(
            admin,
            route.end(),
            c"passwd",
            0,
            Some(0),
            None,
            MAX_ACCOUNT_FILE,
        )?;
        let (group, group_stamp) = held_regular(
            admin,
            route.end(),
            c"group",
            0,
            Some(0),
            None,
            MAX_ACCOUNT_FILE,
        )?;
        let passwd_bytes = read_exact_bytes(&passwd, passwd_stamp)?;
        let group_bytes = read_exact_bytes(&group, group_stamp)?;
        let account = bus_account(&passwd_bytes, &group_bytes, cred.uid, cred.gid)?;
        let pin = Self {
            route,
            passwd,
            group,
            passwd_stamp,
            group_stamp,
            passwd_bytes,
            group_bytes,
            account,
        };
        pin.current(admin, cred)?;
        Ok(pin)
    }
    fn current(&self, admin: &Admin, cred: PeerCred) -> Result<()> {
        self.route.current()?;
        if self.route.dirs[0].1.id != admin.root_id {
            return fail();
        }
        native(&self.passwd)?;
        native(&self.group)?;
        self.passwd_stamp
            .check_named(self.route.end(), c"passwd", &self.passwd)?;
        self.group_stamp
            .check_named(self.route.end(), c"group", &self.group)?;
        no_acl(&self.passwd, false)?;
        no_acl(&self.group, false)?;
        let passwd = read_exact_bytes(&self.passwd, self.passwd_stamp)?;
        let group = read_exact_bytes(&self.group, self.group_stamp)?;
        if passwd != self.passwd_bytes
            || group != self.group_bytes
            || bus_account(&passwd, &group, cred.uid, cred.gid)? != self.account
        {
            return Err(CHANGED.into());
        }
        self.passwd_stamp
            .check_named(self.route.end(), c"passwd", &self.passwd)?;
        self.group_stamp
            .check_named(self.route.end(), c"group", &self.group)?;
        self.route.current()
    }
}
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
enum PeerClass {
    Root,
    Dedicated {
        account: BusAccountPin,
        executable: ProtectedExecutable,
    },
}
impl PeerClass {
    fn capture(admin: &Admin, peer: &Process, cred: PeerCred) -> Result<Self> {
        let class = if (cred.uid, cred.gid) == (0, 0) {
            Self::Root
        } else if cred.uid != 0 && cred.gid != 0 {
            Self::Dedicated {
                account: BusAccountPin::capture(admin, cred)?,
                executable: ProtectedExecutable::capture(admin, peer, ExecutableKind::BusDaemon)?,
            }
        } else {
            return fail();
        };
        class.current(admin, peer, cred)?;
        Ok(class)
    }
    fn current(&self, admin: &Admin, peer: &Process, cred: PeerCred) -> Result<()> {
        match self {
            Self::Root if (cred.uid, cred.gid) == (0, 0) => Ok(()),
            Self::Dedicated {
                account,
                executable,
            } if cred.uid != 0 && cred.gid != 0 => {
                account.current(admin, cred)?;
                executable.current(admin, peer)
            }
            _ => fail(),
        }
    }
}

fn shutdown_connected(stream: &UnixStream) {
    // Same actual connection, immediate best effort only; never signal the
    // peer, wait for a stalled worker, or reconnect.
    let _ = stream.shutdown(Shutdown::Both);
}
struct PendingStream(Option<UnixStream>);
impl Drop for PendingStream {
    fn drop(&mut self) {
        if let Some(stream) = &self.0 {
            shutdown_connected(stream);
        }
    }
}

// Stable cross-process facts only. Dynamic proc dentries and caller
// self/fd identifiers stay mandatory in-session checks, but are not a
// stable review hash: VFS may reclaim a proc dentry between plan/apply.
fn witness_identity(h: &mut Witness, id: Identity) {
    h.u64(id.mount);
    h.u64(u64::from(id.dev.0));
    h.u64(u64::from(id.dev.1));
    h.u64(id.ino);
    h.u64(u64::from(id.kind));
}
fn witness_route(h: &mut Witness, route: &Route) {
    h.u64(route.dirs.len() as u64);
    for (_, stamp) in &route.dirs {
        h.dir(*stamp);
    }
}
fn witness_process(h: &mut Witness, process: &Process) {
    h.u64(u64::from(process.pid));
    h.u64(u64::from(process.uid));
    h.u64(u64::from(process.gid));
    h.u64(process.start_time);
    witness_identity(h, process.namespaces.pid.magic.target_id);
    witness_identity(h, process.namespaces.user.magic.target_id);
    match &process.namespaces.mount {
        Some(mount) => {
            h.u64(1);
            witness_identity(h, mount.magic.target_id);
        }
        None => h.u64(0),
    }
}
fn witness_executable(h: &mut Witness, executable: &ProtectedExecutable) {
    h.field(&executable.path);
    witness_route(h, &executable.route);
    h.file(executable.stamp);
}

// No caller identity enters the stable epoch; these same original held
// descriptors are compared only within one transaction.
fn same_admin_identity(a: &Admin, b: &Admin) -> bool {
    a.root_id == b.root_id
        && a.proc_id == b.proc_id
        && a.self_id == b.self_id
        && a.process_id == b.process_id
        && a.fds_id == b.fds_id
        && a.pid == b.pid
}
pub(in crate::service) struct AdministratorAnchor(Admin);

/// Retained connected endpoint proof: an extra fd for the same stream only
/// for repeated kernel peer credentials, not a second connection or any
/// reader. The authenticated manager's unique owner must still be checked
/// through D-Bus against the independently held PID1 proof.
pub(in crate::service) struct HostProof {
    path: Arc<SocketProof>,
    stream: UnixStream,
    cred: PeerCred,
    peer: Process,
    class: PeerClass,
}
impl HostProof {
    /// Only this function can create the connected witness: it connects to
    /// the original held socket through the verified procfd, not an arbitrary
    /// stream supplied by a caller. The enclosing transaction must impose its
    /// single absolute deadline on this future.
    pub(in crate::service) async fn connect() -> Result<(Arc<Self>, UnixStream)> {
        main_credentials()?;
        let (path, target) = tokio::task::spawn_blocking(|| {
            let path = Arc::new(SocketProof::capture().map_err(|_| UNSAFE)?);
            let target = path.connect_path().map_err(|_| UNSAFE)?;
            Ok::<_, &'static str>((path, target))
        })
        .await
        .map_err(|_| UNSAFE)??;
        main_credentials()?;
        let stream = tokio::net::UnixStream::connect(target)
            .await
            .map_err(|_| UNSAFE)?;
        let mut pending = PendingStream(Some(stream.into_std().map_err(|_| UNSAFE)?));
        let peer_stream = pending.0.as_ref().ok_or(UNSAFE)?.try_clone()?;
        let proof = tokio::task::spawn_blocking(move || {
            let proof = Self::from_connected(path, peer_stream)
                .map_err(|_| "service manager connected peer proof failed; requires Linux >=6.5 SO_PEERPIDFD and a supported root or dedicated local bus daemon")?;
            Ok::<_, &'static str>(Arc::new(proof))
        }).await.map_err(|_| UNSAFE)??;
        main_credentials()?;
        proof.caller_current()?;
        let stream = pending.0.take().ok_or(UNSAFE)?;
        Ok((proof, stream))
    }
    fn from_connected(path: Arc<SocketProof>, stream: UnixStream) -> Result<Self> {
        path.current()?;
        let cred = peer_cred(&stream)?;
        let pidfd = peer_pidfd(&stream)?;
        if peer_cred(&stream)? != cred || (path.stamp.uid != 0 && path.stamp.uid != cred.uid) {
            return fail();
        }
        let peer = Process::capture(&path.admin, cred.pid, cred.uid, cred.gid, pidfd, false)?;
        // A normal bus daemon can be in a distinct mount namespace. It
        // must share the actual PID and user namespaces. PID1 separately
        // shares mount namespace and root with the administrator.
        peer.namespaces.same_as(&path.own, false)?;
        let class = PeerClass::capture(&path.admin, &peer, cred)?;
        let proof = Self {
            path,
            stream,
            cred,
            peer,
            class,
        };
        proof.current()?;
        Ok(proof)
    }
    pub(in crate::service) fn shutdown(&self) {
        shutdown_connected(&self.stream);
    }
    pub(in crate::service) fn caller_pid(&self) -> u32 {
        self.path.caller_pid
    }
    /// Exact already-held genuine PID1 descriptor. The service manager
    /// may use it only for the start capability probe after current
    /// endpoint/administrator checks; no numeric process reopen.
    pub(in crate::service) fn manager_pidfd(&self) -> BorrowedFd<'_> {
        self.path.manager.process.pidfd.as_fd()
    }
    pub(in crate::service) fn caller_current(&self) -> Result<()> {
        main_credentials()?;
        if unsafe { libc::getpid() } != self.path.caller_pid as libc::pid_t {
            return fail();
        }
        Ok(())
    }
    /// Retain only exact duplicates of the original administrator's
    /// already held root/proc/self/process/fds files, never a new path
    /// walk, store lock, or service profile descriptor. This allows the
    /// unchanged full native check to run off-thread under the manager's
    /// fixed deadline while the caller still holds its original Admin.
    pub(in crate::service) fn administrator_anchor(
        &self,
        admin: &Administrator,
    ) -> Result<Arc<AdministratorAnchor>> {
        self.caller_current()?;
        let original = &admin.0;
        if !same_admin_identity(original, &self.path.admin) {
            return fail();
        }
        let pinned = Admin {
            root: original.root.try_clone()?,
            root_id: original.root_id,
            proc: original.proc.try_clone()?,
            proc_id: original.proc_id,
            self_link: original.self_link.try_clone()?,
            self_id: original.self_id,
            pid: original.pid.clone(),
            process: original.process.try_clone()?,
            process_id: original.process_id,
            fds: original.fds.try_clone()?,
            fds_id: original.fds_id,
        };
        self.caller_current()?;
        Ok(Arc::new(AdministratorAnchor(pinned)))
    }
    pub(in crate::service) fn check_administrator(
        &self,
        original: &AdministratorAnchor,
    ) -> Result<()> {
        let original = &original.0;
        let captured = &self.path.admin;
        original.check()?;
        captured.check()?;
        if !same_admin_identity(original, captured) {
            return Err(CHANGED.into());
        }
        original.check()
    }
    /// Only the retained checked HostProof can supply these stable facts;
    /// the caller must have just revalidated the actual live endpoint.
    /// No per-client connection inode/name, PIDFD number, or self proc
    /// dentry enters this hash.
    pub(in crate::service) fn stable_epoch_parts(&self) -> ([u8; 32], [u8; 32]) {
        let mut h = Witness::with_domain(b"Bundle.ServiceManagerHostEpoch.v1\0");
        h.field(&self.path.boot.raw);
        h.dir(self.path.root_stamp);
        witness_identity(&mut h, self.path.admin.proc_id);
        h.field(b"pid1");
        witness_process(&mut h, &self.path.manager.process);
        witness_identity(&mut h, self.path.manager.root.target_id);
        witness_executable(&mut h, &self.path.manager.executable);
        h.field(b"/run/dbus/system_bus_socket");
        witness_route(&mut h, &self.path.route);
        h.file(self.path.stamp);
        h.field(b"peer");
        witness_process(&mut h, &self.peer);
        match &self.class {
            PeerClass::Root => h.field(b"root"),
            PeerClass::Dedicated {
                account,
                executable,
            } => {
                h.field(b"dedicated-local");
                h.field(account.account.name.as_bytes());
                h.u64(u64::from(account.account.uid));
                h.u64(u64::from(account.account.gid));
                witness_route(&mut h, &account.route);
                h.file(account.passwd_stamp);
                h.field(&Sha256::digest(&account.passwd_bytes));
                h.file(account.group_stamp);
                h.field(&Sha256::digest(&account.group_bytes));
                witness_executable(&mut h, executable);
            }
        }
        (h.finish_bytes(), boot_sha256(&self.path.boot.raw))
    }
    pub(in crate::service) fn current(&self) -> Result<()> {
        credentials()?;
        self.path.current()?;
        if peer_cred(&self.stream)? != self.cred
            || (self.path.stamp.uid != 0 && self.path.stamp.uid != self.cred.uid)
        {
            return fail();
        }
        self.peer.current(&self.path.admin)?;
        self.peer.namespaces.same_as(&self.path.own, false)?;
        self.class
            .current(&self.path.admin, &self.peer, self.cred)?;
        self.peer.current(&self.path.admin)?;
        if peer_cred(&self.stream)? != self.cred {
            return fail();
        }
        self.path.current()?;
        credentials()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_and_fdinfo_need_exact_native_ids() {
        let ok = b"Name:\tbus\nPid:\t17\nTgid:\t17\nNSpid:\t17\nNStgid:\t17\nUid:\t123\t123\t123\t123\nGid:\t124\t124\t124\t124\nGroups:\t124\n";
        assert!(status_matches(ok, 17, 123, 124, false).is_ok());
        assert!(status_matches(ok, 17, 0, 0, false).is_err());
        assert!(status_matches(ok, 17, 123, 124, true).is_err());
        assert!(
            status_matches(
                &[ok.as_slice(), b"Uid:\t0 0 0 0\n"].concat(),
                17,
                123,
                124,
                false
            )
            .is_err()
        );
        let nested = std::str::from_utf8(ok)
            .unwrap()
            .replace("NSpid:\t17", "NSpid:\t17\t1");
        assert!(status_matches(nested.as_bytes(), 17, 123, 124, false).is_err());
        assert!(fdinfo_matches(b"pos:\t0\nPid:\t17\nNSpid:\t17\n", 17).is_ok());
        for bytes in [
            b"Pid:\t-1\nNSpid:\t-1\n".as_slice(),
            b"Pid:\t17\nNSpid:\t17\t1\n",
            b"Pid:\t17\nPid:\t17\nNSpid:\t17\n",
            b"Pid:\t017\nNSpid:\t17\n",
        ] {
            assert!(fdinfo_matches(bytes, 17).is_err());
        }
    }
    #[test]
    fn executable_magic_path_cannot_be_deleted_or_redirected() {
        assert_eq!(
            executable_parts(b"/usr/lib/systemd/systemd", ExecutableKind::Systemd).unwrap(),
            ["usr", "lib", "systemd", "systemd"]
        );
        for bad in [
            b"/usr/lib/systemd/systemd (deleted)".as_slice(),
            b"/usr/../bin/systemd",
            b"/usr//lib/systemd",
            b"relative/systemd",
            b"/bin/other",
            b"/usr/lib/systemd\0",
        ] {
            assert!(executable_parts(bad, ExecutableKind::Systemd).is_err());
        }
    }

    #[test]
    fn supported_nonroot_bus_account_is_unique_local_and_nonlogin() {
        let passwd = b"root:x:0:0:root:/root:/bin/bash\nmessagebus:x:105:106::/nonexistent:/usr/sbin/nologin\n";
        let group = b"root:x:0:\nmessagebus:x:106:\n";
        let account = bus_account(passwd, group, 105, 106).unwrap();
        assert_eq!(
            (account.name.as_str(), account.uid, account.gid),
            ("messagebus", 105, 106)
        );
        let arch_passwd =
            b"root:x:0:0:root:/root:/bin/bash\ndbus:x:81:81::/nonexistent:/usr/bin/nologin\n";
        let arch_group = b"root:x:0:\ndbus:x:81:\n";
        assert_eq!(
            bus_account(arch_passwd, arch_group, 81, 81).unwrap().name,
            "dbus"
        );
        assert!(bus_account(passwd, group, 0, 0).is_err());
        assert!(bus_account(passwd, group, 105, 107).is_err());
        let bad = std::str::from_utf8(passwd)
            .unwrap()
            .replace("messagebus", "other");
        assert!(bus_account(bad.as_bytes(), group, 105, 106).is_err());
        let bad = std::str::from_utf8(passwd)
            .unwrap()
            .replace("/usr/sbin/nologin", "/bin/bash");
        assert!(bus_account(bad.as_bytes(), group, 105, 106).is_err());
        let shared = [
            passwd.as_slice(),
            b"other:x:105:106::/home/other:/bin/bash\n",
        ]
        .concat();
        assert!(bus_account(&shared, group, 105, 106).is_err());
        assert!(bus_account(passwd, b"root:x:0:\nmessagebus:x:106:other\n", 105, 106).is_err());
        assert!(
            bus_account(
                passwd,
                b"root:x:0:\nmessagebus:x:106:\nother:x:107:messagebus\n",
                105,
                106
            )
            .is_err()
        );
    }

    #[test]
    fn supported_nonroot_daemon_paths_and_supplementary_groups_are_strict() {
        for valid in [
            b"/usr/bin/dbus-daemon".as_slice(),
            b"/usr/bin/dbus-broker",
            b"/usr/bin/dbus-broker-launch",
        ] {
            assert!(executable_parts(valid, ExecutableKind::BusDaemon).is_ok());
        }
        for invalid in [
            b"/usr/local/bin/dbus-daemon".as_slice(),
            b"/bin/dbus-daemon",
            b"/usr/bin/other",
            b"/usr/bin/dbus-daemon (deleted)",
            b"/usr/bin/../bin/dbus-daemon",
        ] {
            assert!(executable_parts(invalid, ExecutableKind::BusDaemon).is_err());
        }
        let base = b"Name:\tbus\nPid:\t17\nTgid:\t17\nNSpid:\t17\nNStgid:\t17\nUid:\t123 123 123 123\nGid:\t124 124 124 124\n";
        assert!(
            status_matches(
                &[base.as_slice(), b"Groups:\n"].concat(),
                17,
                123,
                124,
                false
            )
            .is_ok()
        );
        assert!(
            status_matches(
                &[base.as_slice(), b"Groups:\t124\n"].concat(),
                17,
                123,
                124,
                false
            )
            .is_ok()
        );
        assert!(
            status_matches(
                &[base.as_slice(), b"Groups:\t124 125\n"].concat(),
                17,
                123,
                124,
                false
            )
            .is_err()
        );
        assert!(status_matches(base, 17, 123, 124, false).is_err());
    }

    #[test]
    fn canceled_connected_socket_is_shutdown_even_while_duplicate_is_held() {
        let (original, mut remote) = UnixStream::pair().unwrap();
        let duplicate = original.try_clone().unwrap();
        let pending = PendingStream(Some(original));
        drop(pending);
        remote
            .set_read_timeout(Some(std::time::Duration::from_millis(250)))
            .unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(remote.read(&mut byte).unwrap(), 0);
        // The duplicate still exists, so EOF proves shutdown rather than
        // just closing the original descriptor. No system bus involved.
        drop(duplicate);
    }

    #[test]
    fn boot_id_exact_canonical_uuid_and_fixed_frame() {
        let raw = parse_boot_id(b"01234567-89ab-cdef-0123-456789abcdef\n").unwrap();
        assert_eq!(
            raw,
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ]
        );
        let digest = boot_sha256(&raw);
        let mut exact = b"Bundle.ServiceBootEpoch.v1\0".to_vec();
        exact.extend_from_slice(&16u64.to_be_bytes());
        exact.extend_from_slice(&raw);
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(exact)));
        for bad in [
            b"01234567-89ab-cdef-0123-456789abcdef".as_slice(),
            b"01234567-89AB-cdef-0123-456789abcdef\n",
            b"00000000-0000-0000-0000-000000000000\n",
            b"0123456789ab-cdef-0123-456789abcdef\n",
            b"01234567-89ab-cdef-0123-456789abcdeg\n",
        ] {
            assert!(parse_boot_id(bad).is_err());
        }
        let mut changed = raw;
        changed[15] ^= 1;
        assert_ne!(boot_sha256(&changed), digest);
    }

    #[test]
    fn process_starttime_uses_last_comm_delimiter_and_exact_field22() {
        let stat = |pid: u32, comm: &[u8], start: &str| {
            let mut bytes = format!("{pid} (").into_bytes();
            bytes.extend_from_slice(comm);
            bytes.extend_from_slice(b") S");
            // Exact fields 4 through 21; comm includes spaces and ')'.
            for n in 4..=21 {
                bytes.extend_from_slice(format!(" {n}").as_bytes());
            }
            bytes.extend_from_slice(format!(" {start} 23 24\n").as_bytes());
            bytes
        };
        assert_eq!(
            stat_start_time(&stat(17, b"odd ) comm (\xff", "4567"), 17).unwrap(),
            4567
        );
        assert!(stat_start_time(&stat(18, b"daemon", "4567"), 17).is_err());
        assert_eq!(stat_start_time(&stat(1, b"systemd", "0"), 1).unwrap(), 0);
        for start in ["00", "04567", "-1", "abc", "18446744073709551616"] {
            assert!(stat_start_time(&stat(17, b"daemon", start), 17).is_err());
        }
        assert!(stat_start_time(b"17 (daemon) S 1 2 3\n", 17).is_err());
        assert!(stat_start_time(b"17 daemon S 1 2 3\n", 17).is_err());
    }
}

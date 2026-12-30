//! Read-only native identity of one actual manager-reported main process.
//! Never use a numeric PID as a process capability. No signals, process
//! enumeration, PID reuse fallback, current NSS/account resolution, or
//! assumption that a Type=exec guard is already the signed payload.
mod payload_mounts;
use super::super::{GuardPin, Identity, Stamp, digest_file, native, no_acl};
use super::cgroup_pin::LiveCgroup;
use super::{
    Admin, CHANGED, MagicPin, Namespace, Namespaces, PROC_LIMIT, ProcPin, UNSAFE, decimal,
    exact_numbers, fail, identity_maps, name, pidfd_live, proc_bytes, process_start_time,
};
use crate::service::{
    activation_plan::ManagerExpectation,
    manager::{FileState, Freezer, Job, LoadedObservation, UnitKey, UnitPhase},
    store::{
        Witness, installed::PayloadStoragePin, materialize::MaterializedEntryPin,
        owned_definition::OwnedDefinition, policy::hex,
    },
};
use bundle_core::Result;
use payload_mounts::PayloadMounts;
use std::{
    ffi::CString,
    fs::File,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd},
};

const DOMAIN: &[u8] = b"Bundle.ServiceMainProcess.v1\0";
const PROC_CGROUP_MAX: usize = 1024;

fn service_pidfd(pid: u32) -> Result<File> {
    // Unlike the manager PID1 helper, this is only a private selected
    // service main process acquisition. Its caller checks the exact
    // authenticated typed manager observation and actual own cgroup.
    if pid <= 1 || pid > libc::pid_t::MAX as u32 {
        return fail();
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return fail();
    }
    // SAFETY: successful kernel call returned a newly owned PIDFD.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

fn exact_running(
    observed: &LoadedObservation,
    expectation: &ManagerExpectation<'_>,
    live: &LiveCgroup<'_>,
    expected_file_state: FileState,
) -> Result<()> {
    let key = UnitKey::from_id(expectation.id())?;
    let unit = observed.unit();
    if unit.key() != &key
        || key.name() != live.unit_name()?
        || unit.phase() != UnitPhase::Running
        || unit.file_state() != expected_file_state
        || unit.job() != Job::Idle
        || unit.freezer() != Freezer::Running
        || unit.invocation_id() == &[0; 16]
        || observed.main_pid() <= 1
        || observed.control_pid() != 0
        || expectation.uid() == 0
        || expectation.gid() == 0
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn membership_exact(bytes: &[u8], expected: &str) -> Result<()> {
    // Full host cgroup2 membership, no nested/unrelated hierarchy and no
    // pathname interpretation. The only expected spelling is generated
    // by the same held actual native cgroup root.
    if bytes != expected.as_bytes() {
        return Err(CHANGED.into());
    }
    Ok(())
}

/// Actual coherent credentials are an observed process fact, not current
/// policy/NSS approval. Reduction can stop an exactly owned process even
/// if its credentials drift from the historical dedicated account.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Credentials {
    uids: [u32; 4],
    gids: [u32; 4],
    groups: Vec<u32>,
}
impl Credentials {
    fn historical(&self, uid: u32, gid: u32) -> bool {
        uid != 0
            && gid != 0
            && self.uids == [uid; 4]
            && self.gids == [gid; 4]
            && (self.groups.is_empty() || self.groups.as_slice() == [gid])
    }
    fn witness(&self, h: &mut Witness) {
        for value in self.uids.into_iter().chain(self.gids) {
            h.u64(u64::from(value));
        }
        h.u64(self.groups.len() as u64);
        for gid in &self.groups {
            h.u64(u64::from(*gid));
        }
    }
}
// A service can set arbitrary comm/Name bytes. A genuine procfs record
// need not be UTF-8 as a whole: parse only the exact selected kernel rows
// as bounded ASCII values and ignore unrelated raw bytes. A missing,
// duplicated or malformed selected row still fails closed.
fn selected_status<'a>(bytes: &'a [u8], key: &str) -> Result<&'a str> {
    if bytes.is_empty() || bytes.len() > PROC_LIMIT || !bytes.ends_with(b"\n") {
        return Err(CHANGED.into());
    }
    let mut found = None;
    for line in bytes.split(|b| *b == b'\n') {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        if &line[..colon] != key.as_bytes() {
            continue;
        }
        let value = &line[colon + 1..];
        if found.is_some()
            || !value
                .iter()
                .all(|b| b.is_ascii_graphic() || *b == b' ' || *b == b'\t')
        {
            return Err(CHANGED.into());
        }
        let value = std::str::from_utf8(value).map_err(|_| CHANGED)?;
        found = Some(value.trim_matches([' ', '\t']));
    }
    found.ok_or_else(|| CHANGED.into())
}
fn credentials_from_status(bytes: &[u8], pid: u32) -> Result<Credentials> {
    for key in ["Pid", "Tgid", "NSpid", "NStgid"] {
        exact_numbers(selected_status(bytes, key)?, [pid])?;
    }
    fn values(bytes: &[u8], key: &str, bound: usize) -> Result<Vec<u32>> {
        let mut output = Vec::new();
        for item in selected_status(bytes, key)?.split_ascii_whitespace() {
            let parsed = decimal(item)?;
            if parsed == u32::MAX || output.len() >= bound {
                return Err(CHANGED.into());
            }
            output.push(parsed);
        }
        Ok(output)
    }
    let uids = values(bytes, "Uid", 4)?.try_into().map_err(|_| CHANGED)?;
    let gids = values(bytes, "Gid", 4)?.try_into().map_err(|_| CHANGED)?;
    let groups = values(bytes, "Groups", 256)?;
    Ok(Credentials { uids, gids, groups })
}

struct ServiceProcess {
    pid: u32,
    leaf: CString,
    pidfd: File,
    proc: ProcPin,
    namespaces: Namespaces,
    start_time: u64,
    credentials: Credentials,
}
impl ServiceProcess {
    fn capture(admin: &Admin, pid: u32) -> Result<Self> {
        let pidfd = service_pidfd(pid)?;
        pidfd_live(admin, &pidfd, pid)?;
        let leaf = name(&pid.to_string())?;
        let proc = ProcPin::open(
            &admin.proc,
            &leaf,
            admin.proc_id.mount,
            libc::O_PATH | libc::O_DIRECTORY,
            libc::S_IFDIR,
        )?;
        let credentials = credentials_from_status(
            &proc_bytes(&proc.file, c"status", admin.proc_id.mount, PROC_LIMIT)?,
            pid,
        )?;
        identity_maps(&proc.file, admin.proc_id.mount)?;
        let start_time = process_start_time(&proc.file, admin.proc_id.mount, pid)?;
        let namespaces = Namespaces::capture(&proc.file, admin.proc_id.mount, false)?;
        let p = Self {
            pid,
            leaf,
            pidfd,
            proc,
            namespaces,
            start_time,
            credentials,
        };
        p.current(admin)?;
        Ok(p)
    }
    fn current(&self, admin: &Admin) -> Result<()> {
        pidfd_live(admin, &self.pidfd, self.pid)?;
        self.proc.current(&admin.proc, &self.leaf)?;
        if credentials_from_status(
            &proc_bytes(&self.proc.file, c"status", admin.proc_id.mount, PROC_LIMIT)?,
            self.pid,
        )? != self.credentials
            || process_start_time(&self.proc.file, admin.proc_id.mount, self.pid)?
                != self.start_time
        {
            return Err(CHANGED.into());
        }
        identity_maps(&self.proc.file, admin.proc_id.mount)?;
        self.namespaces.current(&self.proc.file)?;
        self.proc.current(&admin.proc, &self.leaf)?;
        pidfd_live(admin, &self.pidfd, self.pid)
    }
}

/// The original genuine main PIDFD, process directory and stable start
/// ticks, joined to exact current actual cgroup membership and historical
/// numeric account. This permits read-only correlation; the concrete
/// manager lane must additionally bind this FD to the actual unit and
/// invocation via GetUnitByPIDFD. Reduction never needs the current
/// publisher, current NSS, code, executable identity or guard file.
pub(in crate::service) struct ServiceMainPin<'a> {
    live: &'a LiveCgroup<'a>,
    process: ServiceProcess,
    historical_uid: u32,
    historical_gid: u32,
    cgroup_ns: Namespace,
    key: UnitKey,
    invocation: [u8; 16],
    sha256: [u8; 32],
}
impl<'a> ServiceMainPin<'a> {
    pub(in crate::service::store) fn capture(
        live: &'a LiveCgroup<'a>,
        observed: &LoadedObservation,
        expectation: &ManagerExpectation<'_>,
    ) -> Result<Self> {
        Self::capture_exact(live, observed, expectation, FileState::Disabled)
    }

    /// Historical status and Stop use the exact actual owned record's
    /// configured state, not an arbitrary state selected by a caller.
    /// The native main-process proof is otherwise the same; positive
    /// capture above remains strictly disabled-only.
    pub(in crate::service::store) fn capture_historical(
        live: &'a LiveCgroup<'a>,
        observed: &LoadedObservation,
        owned: &OwnedDefinition<'_>,
    ) -> Result<Self> {
        if observed.unit().key() != owned.key() {
            return Err(CHANGED.into());
        }
        Self::capture_exact(
            live,
            observed,
            &owned.record().manager_expectation(),
            FileState::historical(owned.record()),
        )
    }

    fn capture_exact(
        live: &'a LiveCgroup<'a>,
        observed: &LoadedObservation,
        expectation: &ManagerExpectation<'_>,
        expected_file_state: FileState,
    ) -> Result<Self> {
        exact_running(observed, expectation, live, expected_file_state)?;
        live.current()?;
        let admin = live.admin();
        admin.fd_headroom(24)?;
        let process = ServiceProcess::capture(admin, observed.main_pid())?;
        let cgroup_ns = Namespace::capture(
            &process.namespaces.dir.file,
            c"cgroup",
            admin.proc_id.mount,
            libc::CLONE_NEWCGROUP,
        )?;
        let mut pin = Self {
            live,
            process,
            historical_uid: expectation.uid(),
            historical_gid: expectation.gid(),
            cgroup_ns,
            key: observed.unit().key().clone(),
            invocation: *observed.unit().invocation_id(),
            sha256: [0; 32],
        };
        pin.sha256 = pin.witness();
        pin.current()?;
        Ok(pin)
    }

    pub(in crate::service) fn current(&self) -> Result<()> {
        let admin = self.live.admin();
        self.live.current()?;
        self.process.current(admin)?;
        let (own, own_cgroup) = self.live.host_namespaces();
        // The service has a separate mount/network/IPC sandbox; require
        // same host PID+user and cgroup namespaces, not a shared mount ns.
        self.process.namespaces.same_as(own, false)?;
        self.cgroup_ns.current(&self.process.namespaces.dir.file)?;
        if self.cgroup_ns.magic.target_id != own_cgroup.magic.target_id
            || self.live.unit_name()? != self.key.name()
        {
            return Err(CHANGED.into());
        }
        membership_exact(
            &proc_bytes(
                &self.process.proc.file,
                c"cgroup",
                admin.proc_id.mount,
                PROC_CGROUP_MAX,
            )?,
            &self.live.membership()?,
        )?;
        self.process.current(admin)?;
        self.live.current()?;
        membership_exact(
            &proc_bytes(
                &self.process.proc.file,
                c"cgroup",
                admin.proc_id.mount,
                PROC_CGROUP_MAX,
            )?,
            &self.live.membership()?,
        )?;
        self.process.current(admin)?;
        if self.witness() != self.sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    pub(in crate::service) fn pid(&self) -> u32 {
        self.process.pid
    }
    /// Borrow only the actual retained PIDFD; no clone or numeric reopen.
    /// The transport must check current() around its single typed call.
    pub(in crate::service) fn pidfd(&self) -> BorrowedFd<'_> {
        self.process.pidfd.as_fd()
    }
    pub(in crate::service) fn key(&self) -> &UnitKey {
        &self.key
    }
    pub(in crate::service) fn invocation_id(&self) -> &[u8; 16] {
        &self.invocation
    }
    pub(in crate::service) fn credential_drift(&self) -> bool {
        !self
            .process
            .credentials
            .historical(self.historical_uid, self.historical_gid)
    }
    fn historical_credentials(&self, expectation: &ManagerExpectation<'_>) -> bool {
        self.historical_uid == expectation.uid()
            && self.historical_gid == expectation.gid()
            && !self.credential_drift()
    }
    pub(in crate::service::store) fn same_cgroup_root(&self, other: &Self) -> bool {
        self.live.same_root(other.live)
    }

    pub(in crate::service) fn authority_sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Observe exit of the *original* previously authenticated process.
    /// No proc path or numeric PID lookup after exit, no wait/reap or
    /// signal. A readable original kernel PIDFD is definitive old-process
    /// exit; malformed poll/error remains unknown.
    pub(in crate::service) fn exited(&self) -> Result<bool> {
        let fd = self.process.pidfd.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
            return fail();
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        exit_poll(ready, pfd.revents)
    }

    fn witness(&self) -> [u8; 32] {
        let mut h = Witness::with_domain(DOMAIN);
        h.field(self.live.authority_sha256());
        h.field(self.key.token().as_bytes());
        h.field(&self.invocation);
        h.u64(u64::from(self.process.pid));
        h.u64(self.process.start_time);
        h.u64(u64::from(self.historical_uid));
        h.u64(u64::from(self.historical_gid));
        self.process.credentials.witness(&mut h);
        // Stable process facts, not ephemeral proc dentry/FD identity.
        // Actual retained names, namespaces and original FD are-current
        // checked separately on every use.
        h.finish_bytes()
    }
}
fn exit_poll(ready: libc::c_int, events: libc::c_short) -> Result<bool> {
    match (ready, events) {
        (0, 0) => Ok(false),
        (1, e) if e & libc::POLLIN != 0 && e & !(libc::POLLIN | libc::POLLHUP) == 0 => Ok(true),
        _ => Err(UNSAFE.into()),
    }
}

/// Compare the same actual native backing inode across the manager host
/// and service mount namespace. A private bind mount can have a different
/// statx mount ID; *only* that field may differ. Device/inode, type,
/// ownership, mode, links, bytes and both file timestamps remain exact.
fn same_backing_file(actual: Stamp, entry: Stamp) -> bool {
    (Stamp {
        id: Identity {
            mount: entry.id.mount,
            ..actual.id
        },
        ..actual
    }) == entry
}

#[derive(Clone, Copy)]
struct ExpectedLimits {
    cpu: u32,
    memory: u64,
    tasks: u32,
    nofile: u32,
}
impl From<&ManagerExpectation<'_>> for ExpectedLimits {
    fn from(e: &ManagerExpectation<'_>) -> Self {
        Self {
            cpu: e.cpu_quota_percent(),
            memory: e.memory_max_bytes(),
            tasks: e.tasks_max(),
            nofile: e.limit_nofile(),
        }
    }
}

/// Only the exact approved still-running guard may justify a bounded
/// read-only observation wait. The actual signed entry produces a
/// PayloadPin. Any other executable/identity/exit is unknown; no new PID
/// may replace the original main pin and no manager action is retried.
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing owned evidence or record inline"
)]
pub(in crate::service::store) enum ExecutableObservation<'a> {
    Guard,
    Payload(PayloadPin<'a>),
}

/// Actual original MainPID owns the exact signed materialized entry as
/// its live /proc/PID/exe, not merely the Type=exec guard. This separately
/// retains actual physical root/state/config mounts and distinct sandbox
/// namespaces, current resources and process restrictions. Reduction
/// never requires this positive evidence.
pub(in crate::service::store) struct PayloadPin<'a> {
    main: &'a ServiceMainPin<'a>,
    entry: &'a MaterializedEntryPin<'a>,
    executable: MagicPin,
    data: File,
    stamp: Stamp,
    mounts: PayloadMounts<'a>,
    limits: ExpectedLimits,
}
impl<'a> PayloadPin<'a> {
    pub(in crate::service::store) fn observe(
        main: &'a ServiceMainPin<'a>,
        entry: &'a MaterializedEntryPin<'a>,
        storage: &'a PayloadStoragePin<'a>,
        guard: &GuardPin,
        expectation: &ManagerExpectation<'_>,
    ) -> Result<ExecutableObservation<'a>> {
        let key = UnitKey::from_id(expectation.id())?;
        let admin = main.live.admin();
        if &key != main.key()
            || !main.historical_credentials(expectation)
            || !std::ptr::eq(admin, entry.admin())
            || !std::ptr::eq(admin, storage.admin())
            || expectation.entrypoint() != entry.entrypoint()
            || expectation.entry_len() != entry.stamp().bytes
            || expectation.entry_sha256() != hex(entry.sha256())
            || expectation.guard_sha256() != hex(guard.sha256())
        {
            return Err(CHANGED.into());
        }
        main.current()?;
        entry.current_custody()?;
        storage.matches_entry(entry, expectation)?;
        guard.current(admin)?;
        let executable = MagicPin::capture(
            &main.process.proc.file,
            c"exe",
            admin.proc_id.mount,
            libc::O_PATH,
        )?;
        let stamp = Stamp::fd(&executable.target)?;
        native(&executable.target)?;
        let is_guard = same_backing_file(stamp, guard.stamp());
        let is_entry = same_backing_file(stamp, entry.stamp());
        if is_guard == is_entry {
            return Err(CHANGED.into());
        }
        let (expected, sha) = if is_guard {
            (guard.stamp(), guard.sha256())
        } else {
            (entry.stamp(), entry.sha256())
        };
        stamp.regular(
            0,
            Some(0),
            Some(expected.mode),
            stamp.id.mount,
            expected.bytes,
        )?;
        // Classified actual proc magic-link target, never an arbitrary
        // textual pathname or a second numeric PID. Reopen only the SAME
        // original held actual executable descriptor.
        let data = admin.reopen_regular(&executable.target, stamp)?;
        no_acl(&data, false)?;
        if Stamp::fd(&data)? != stamp || digest_file(&data, stamp.bytes)? != *sha {
            return Err(CHANGED.into());
        }
        executable.current(&main.process.proc.file, c"exe")?;
        main.current()?;
        if is_guard {
            // Guard identity only. The manager's current invocation must
            // still match the SAME main pin; this yields no ready/started
            // proof and no permission to wait for an unknown executable.
            guard.current(admin)?;
            executable.current(&main.process.proc.file, c"exe")?;
            main.current()?;
            return Ok(ExecutableObservation::Guard);
        }
        let mounts = PayloadMounts::capture(main, storage)?;
        let pin = Self {
            main,
            entry,
            executable,
            data,
            stamp,
            mounts,
            limits: expectation.into(),
        };
        pin.current()?;
        Ok(ExecutableObservation::Payload(pin))
    }

    pub(in crate::service::store) fn main(&self) -> &ServiceMainPin<'_> {
        self.main
    }

    pub(in crate::service::store) fn current(&self) -> Result<()> {
        self.main.current()?;
        self.entry.current()?;
        self.executable
            .current(&self.main.process.proc.file, c"exe")?;
        if digest_file(&self.data, self.stamp.bytes)? != *self.entry.sha256() {
            return Err(CHANGED.into());
        }
        self.current_custody()
    }

    /// Short same original post-payload custody after a complete actual
    /// post proof and a fresh same-manager observation. Does NOT replace
    /// current() at the full positive reconciliation boundary.
    pub(in crate::service::store) fn current_custody(&self) -> Result<()> {
        let admin = self.main.live.admin();
        self.main.current()?;
        if self.main.credential_drift() {
            return Err(CHANGED.into());
        }
        self.entry.current_custody()?;
        self.executable
            .current(&self.main.process.proc.file, c"exe")?;
        native(&self.executable.target)?;
        native(&self.data)?;
        if Stamp::fd(&self.executable.target)? != self.stamp
            || Stamp::fd(&self.data)? != self.stamp
            || !same_backing_file(self.stamp, self.entry.stamp())
        {
            return Err(CHANGED.into());
        }
        no_acl(&self.data, false)?;
        self.mounts.current()?;
        // The guard checks these restrictions before exec. Observe the
        // actual current main process too; seccomp mode/count alone does
        // not establish the precise filter or application-level health.
        positive_status(&proc_bytes(
            &self.main.process.proc.file,
            c"status",
            admin.proc_id.mount,
            super::PROC_LIMIT,
        )?)?;
        nofile_within(
            &proc_bytes(
                &self.main.process.proc.file,
                c"limits",
                admin.proc_id.mount,
                16 * 1024,
            )?,
            self.limits.nofile,
        )?;
        if unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096
            || !self.main.live.resources()?.within_limits(
                self.limits.cpu,
                self.limits.memory,
                self.limits.tasks,
            )
        {
            return Err(CHANGED.into());
        }
        self.executable
            .current(&self.main.process.proc.file, c"exe")?;
        if Stamp::fd(&self.data)? != self.stamp {
            return Err(CHANGED.into());
        }
        self.entry.current_custody()?;
        self.main.current()
    }
}

fn positive_status(bytes: &[u8]) -> Result<()> {
    for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        if selected_status(bytes, key)? != "0000000000000000" {
            return Err(CHANGED.into());
        }
    }
    if selected_status(bytes, "NoNewPrivs")? != "1"
        || selected_status(bytes, "Seccomp")? != "2"
        || super::decimal(selected_status(bytes, "Seccomp_filters")?)? < 2
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn finite(value: &str) -> Result<u64> {
    if value.is_empty()
        || value.len() > 20
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CHANGED.into());
    }
    Ok(value.parse()?)
}
fn nofile_within(bytes: &[u8], ceiling: u32) -> Result<()> {
    if !bytes.ends_with(b"\n") {
        return Err(CHANGED.into());
    }
    let text = std::str::from_utf8(bytes)?;
    let mut rows = text.lines().filter_map(|line| {
        let value = line.strip_prefix("Max open files")?;
        value
            .as_bytes()
            .first()
            .filter(|c| c.is_ascii_whitespace())?;
        Some(value)
    });
    let value = rows.next().ok_or(CHANGED)?;
    if rows.next().is_some() {
        return Err(CHANGED.into());
    }
    let fields: Vec<_> = value.split_ascii_whitespace().collect();
    let [soft, hard, "files"] = fields.as_slice() else {
        return Err(CHANGED.into());
    };
    let (soft, hard) = (finite(soft)?, finite(hard)?);
    if soft < 3 || hard < soft || hard > u64::from(ceiling) {
        return Err(CHANGED.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_host_own_cgroup_membership() {
        let path = "0::/system.slice/bundle-service-owned.service\n";
        assert!(membership_exact(path.as_bytes(), path).is_ok());
        for bad in [
            "0::/system.slice/bundle-service-owned.service/child\n",
            "0::/system.slice/foreign.service\n",
            "0::/system.slice/bundle-service-owned.service",
            "0::/system.slice/bundle-service-owned.service\n1:name=systemd:/\n",
            "0::/\n",
        ] {
            assert!(membership_exact(bad.as_bytes(), path).is_err());
        }
    }
    #[test]
    fn actual_entry_mount_id_may_differ_but_no_other_stamp_fact() {
        let expected = Stamp {
            id: Identity {
                mount: 11,
                dev: (8, 2),
                ino: 99,
                kind: libc::S_IFREG,
            },
            mode: 0o555,
            uid: 0,
            gid: 0,
            links: 1,
            bytes: 128,
            modified: (1, 2),
            changed: (3, 4),
        };
        let actual = Stamp {
            id: Identity {
                mount: 55,
                ..expected.id
            },
            ..expected
        };
        assert!(same_backing_file(actual, expected));
        assert!(!same_backing_file(
            Stamp {
                id: Identity {
                    ino: 100,
                    ..actual.id
                },
                ..actual
            },
            expected
        ));
        assert!(!same_backing_file(
            Stamp {
                id: Identity {
                    dev: (8, 3),
                    ..actual.id
                },
                ..actual
            },
            expected
        ));
        assert!(!same_backing_file(
            Stamp {
                bytes: 129,
                ..actual
            },
            expected
        ));
        assert!(!same_backing_file(
            Stamp {
                mode: 0o755,
                ..actual
            },
            expected
        ));
        assert!(!same_backing_file(
            Stamp {
                changed: (9, 8),
                ..actual
            },
            expected
        ));
    }
    #[test]
    fn positive_actual_restrictions_and_nofile_are_bounded() {
        let good = b"CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
Seccomp_filters:	2
";
        assert!(positive_status(good).is_ok());
        let one_filter = std::str::from_utf8(good)
            .unwrap()
            .replace("Seccomp_filters:\t2", "Seccomp_filters:\t1");
        assert!(positive_status(one_filter.as_bytes()).is_err());
        assert!(positive_status(&good[..good.len() - 20]).is_err());
        let mut bad = good.to_vec();
        bad.extend_from_slice(
            b"Seccomp:	0
",
        );
        assert!(positive_status(&bad).is_err());
        assert!(
            nofile_within(
                b"Limit Soft Limit Hard Limit Units
Max open files 32 64 files
",
                128
            )
            .is_ok()
        );
        for bad in [
            b"Max open files 32 unlimited files
" as &[u8],
            b"Max open files 32 129 files
",
            b"Max open files 64 32 files
",
            b"Max open files 2 32 files
",
            b"Max open files 032 64 files
",
            b"Max open files 32 64 files
Max open files 32 64 files
",
            b"Max open filesX 32 64 files
",
        ] {
            assert!(nofile_within(bad, 128).is_err());
        }
    }
    #[test]
    fn coherent_actual_credentials_allow_reduction_drift_not_positive_start() {
        let base = "Pid:\t42\nTgid:\t42\nNSpid:\t42\nNStgid:\t42\n";
        let exact = format!("{base}Uid:\t995 995 995 995\nGid:\t996 996 996 996\nGroups:\t996\n");
        assert!(
            credentials_from_status(exact.as_bytes(), 42)
                .unwrap()
                .historical(995, 996)
        );
        let drift = format!("{base}Uid:\t0 995 0 996\nGid:\t0 996 0 997\nGroups:\t3 996\n");
        assert!(
            !credentials_from_status(drift.as_bytes(), 42)
                .unwrap()
                .historical(995, 996)
        );
        assert!(credentials_from_status(drift.as_bytes(), 43).is_err());
        let malformed = format!("{base}Uid:\t995 995 995\nGid:\t996 996 996 996\nGroups:\t996\n");
        assert!(credentials_from_status(malformed.as_bytes(), 42).is_err());
    }
    #[test]
    fn untrusted_non_utf8_name_does_not_block_selected_native_evidence() {
        let mut status = b"Name:\tworker-\xff\nPid:\t42\nTgid:\t42\nNSpid:\t42\nNStgid:\t42\nUid:\t995 995 995 995\nGid:\t996 996 996 996\nGroups:\t996\n".to_vec();
        assert!(
            credentials_from_status(&status, 42)
                .unwrap()
                .historical(995, 996)
        );
        status.extend_from_slice(b"Uid:\t995 995 995 995\n");
        assert!(credentials_from_status(&status, 42).is_err());
        let positive = b"Name:\tworker-\xfe\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t2\n";
        assert!(positive_status(positive).is_ok());
        assert!(positive_status(&positive[..positive.len() - 1]).is_err());
        assert!(selected_status(b"Name:\tbad-\xff\nUid:\t995 995 995 \xff\n", "Uid").is_err());
        assert!(selected_status(b"Name:\tbad-\xff\nUid:\t995\nUid:\t995\n", "Uid").is_err());
    }
    #[test]
    fn only_original_pidfd_readable_is_exit_not_numeric_absence() {
        assert!(!exit_poll(0, 0).unwrap());
        assert!(exit_poll(1, libc::POLLIN).unwrap());
        assert!(exit_poll(1, libc::POLLIN | libc::POLLHUP).unwrap());
        for (ready, events) in [
            (-1, 0),
            (1, libc::POLLNVAL),
            (1, libc::POLLERR),
            (1, libc::POLLHUP),
            (1, libc::POLLIN | libc::POLLERR),
            (0, libc::POLLIN),
            (2, libc::POLLIN),
        ] {
            assert!(exit_poll(ready, events).is_err());
        }
    }
}

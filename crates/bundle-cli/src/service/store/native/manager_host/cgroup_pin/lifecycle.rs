//! Passive actual own service cgroup observations. These are evidence only,
//! not authority to send a lifecycle job. Reuse the original qualified
//! cgroup2 parent even across an expected start or stop transition.
use super::*;
use crate::service::activation_plan::ManagerExpectation;

const DOMAIN: &[u8] = b"Bundle.ServiceCgroupLifecycle.v1\0";
const RESOURCE_MAX: u64 = 128;

/// A current actual absent or recursively empty fixed own cgroup. The
/// original parent and leaf state must still match; no absence inference
/// from a missing or removed kernfs descriptor.
pub(in crate::service::store) struct QuiescentCgroup<'a> {
    path: &'a LifecycleCgroupRoot<'a>,
    slot: Slot,
    sha256: [u8; 32],
}
impl LifecycleCgroupRoot<'_> {
    pub(in crate::service::store) fn quiescent(&self) -> Result<QuiescentCgroup<'_>> {
        self.routes(self.admin)?;
        let slot = Slot::capture(&self.slice.file, self.unit.to_str()?)?;
        let mut proof = QuiescentCgroup {
            path: self,
            slot,
            sha256: [0; 32],
        };
        proof.sha256 = proof.witness();
        proof.current()?;
        Ok(proof)
    }

    /// A genuinely occupied target at the same original retained parent.
    /// Intended for actual running observation or the correlated start
    /// successor; this passive method by itself proves no manager outcome.
    pub(in crate::service::store) fn running(&self) -> Result<LiveCgroup<'_>> {
        self.routes(self.admin)?;
        let dir = Dir::open(&self.slice.file, self.unit.to_str()?, CGROUP2, true)?;
        let events = Events::open_population(&dir.file, true)?;
        let mut proof = LiveCgroup {
            path: self,
            dir,
            events,
            sha256: [0; 32],
        };
        proof.sha256 = proof.witness();
        proof.current()?;
        Ok(proof)
    }
}

impl QuiescentCgroup<'_> {
    pub(in crate::service::store) fn current(&self) -> Result<()> {
        let path = self.path;
        path.routes(path.admin)?;
        self.slot.current(&path.slice.file, &path.unit)?;
        self.slot.current(&path.slice.file, &path.unit)?;
        path.routes(path.admin)?;
        if self.witness() != self.sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    pub(in crate::service::store) fn authority_sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub(in crate::service::store) fn absent(&self) -> bool {
        matches!(self.slot, Slot::Absent)
    }
    fn witness(&self) -> [u8; 32] {
        let mut h = Witness::with_domain(DOMAIN);
        self.path.witness(&mut h);
        self.slot.witness(&mut h);
        h.finish_bytes()
    }
}

/// Same actual occupied native cgroup, not a numeric PID, systemd path
/// string, or authority to run/stop anything. The original parent and own
/// directory/events descriptors remain held through reconciliation.
pub(in crate::service::store) struct LiveCgroup<'a> {
    path: &'a LifecycleCgroupRoot<'a>,
    dir: Dir,
    events: Events,
    sha256: [u8; 32],
}
impl LiveCgroup<'_> {
    pub(in crate::service::store) fn current(&self) -> Result<()> {
        let path = self.path;
        path.routes(path.admin)?;
        self.occupied()?;
        self.occupied()?;
        path.routes(path.admin)?;
        if self.witness() != self.sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn occupied(&self) -> Result<()> {
        if self.dir.leaf != self.path.unit {
            return Err(CHANGED.into());
        }
        self.dir.current(&self.path.slice.file)?;
        self.events.current_population(&self.dir.file, true)?;
        self.dir.current(&self.path.slice.file)
    }
    pub(in crate::service::store) fn authority_sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    /// Restart may replace the own leaf, but not the original retained
    /// actual cgroup root/slice authority from which it was observed.
    pub(in crate::service::store::native::manager_host) fn same_root(&self, other: &Self) -> bool {
        std::ptr::eq(self.path, other.path)
    }
    pub(in crate::service::store) fn unit_name(&self) -> Result<&str> {
        Ok(self.path.unit.to_str()?)
    }
    pub(in crate::service::store) fn admin(&self) -> &Admin {
        self.path.admin
    }
    pub(in crate::service::store) fn membership(&self) -> Result<String> {
        Ok(format!("0::/system.slice/{}\n", self.unit_name()?))
    }
    pub(in crate::service::store::native::manager_host) fn host_namespaces(
        &self,
    ) -> (&Namespaces, &Namespace) {
        (&self.path.host.own, &self.path.host.own_cgroup)
    }
    pub(in crate::service::store::native::manager_host) fn host_pid1(&self) -> &super::Process {
        &self.path.host.pid1
    }
    fn witness(&self) -> [u8; 32] {
        let mut h = Witness::with_domain(DOMAIN);
        self.path.witness(&mut h);
        h.field(b"own-cgroup-populated");
        self.dir.witness(&mut h);
        h.field(b"recursive-populated-one");
        h.dir(self.events.stamp);
        h.finish_bytes()
    }

    /// After an independently correlated stop and actual original MainPID
    /// exit, only genuine named absence or the SAME original now-empty
    /// leaf qualifies. A replacement empty cgroup is not a stop successor.
    pub(in crate::service::store) fn quiescent_after(&self) -> Result<StoppedCgroup<'_>> {
        let path = self.path;
        path.routes(path.admin)?;
        let slot = if Stamp::at(&path.slice.file, &path.unit)?.is_none() {
            StoppedSlot::Absent
        } else {
            self.dir.current(&path.slice.file)?;
            self.events.zero(&self.dir.file)?;
            self.dir.current(&path.slice.file)?;
            StoppedSlot::OriginalEmpty
        };
        let result = StoppedCgroup {
            original: self,
            slot,
        };
        result.current()?;
        Ok(result)
    }

    /// Passive finite/unlimited values for the exact original occupied
    /// directory. Reduction may report drift or inability to read these
    /// without requiring positive ceiling authorization.
    pub(in crate::service::store) fn resources(&self) -> Result<ActualResources> {
        self.current()?;
        let cpu = resource_value(&self.dir.file, c"cpu.max")?;
        let memory = resource_value(&self.dir.file, c"memory.max")?;
        let tasks = resource_value(&self.dir.file, c"pids.max")?;
        let value = parse_resources(&cpu, &memory, &tasks)?;
        self.current()?;
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoppedSlot {
    Absent,
    OriginalEmpty,
}
pub(in crate::service::store) struct StoppedCgroup<'a> {
    original: &'a LiveCgroup<'a>,
    slot: StoppedSlot,
}
impl StoppedCgroup<'_> {
    pub(in crate::service::store) fn current(&self) -> Result<()> {
        let live = self.original;
        let path = live.path;
        path.routes(path.admin)?;
        let check = || -> Result<()> {
            match self.slot {
                StoppedSlot::Absent => native_absent(&path.slice.file, &path.unit),
                StoppedSlot::OriginalEmpty => {
                    live.dir.current(&path.slice.file)?;
                    live.events.zero(&live.dir.file)?;
                    live.dir.current(&path.slice.file)
                }
            }
        };
        check()?;
        check()?;
        path.routes(path.admin)
    }
    pub(in crate::service::store) fn absent(&self) -> bool {
        self.slot == StoppedSlot::Absent
    }
}

/// Bounded direct control-file readings, not manager-reported effective
/// values. None denotes literal kernel "max"; a positive proof rejects it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service::store) struct ActualResources {
    pub cpu_quota_us: Option<u64>,
    pub cpu_period_us: u64,
    pub memory_max_bytes: Option<u64>,
    pub tasks_max: Option<u64>,
}
impl ActualResources {
    pub(in crate::service::store) fn within(&self, expectation: &ManagerExpectation<'_>) -> bool {
        self.within_limits(
            expectation.cpu_quota_percent(),
            expectation.memory_max_bytes(),
            expectation.tasks_max(),
        )
    }
    pub(in crate::service::store::native::manager_host) fn within_limits(
        &self,
        cpu: u32,
        memory: u64,
        tasks_max: u32,
    ) -> bool {
        self.cpu_quota_us.is_some_and(|quota| {
            quota != 0
                && u128::from(quota) * 100 <= u128::from(cpu) * u128::from(self.cpu_period_us)
        }) && self
            .memory_max_bytes
            .is_some_and(|bytes| bytes != 0 && bytes <= memory)
            && self
                .tasks_max
                .is_some_and(|tasks| tasks != 0 && tasks <= u64::from(tasks_max))
    }
}

fn resource_value(parent: &File, leaf: &CStr) -> Result<String> {
    // Only fixed recognized kernel control files, never a caller path.
    if leaf != c"cpu.max" && leaf != c"memory.max" && leaf != c"pids.max" {
        return Err(UNAVAILABLE.into());
    }
    let before = Stamp::at(parent, leaf)?.ok_or(UNAVAILABLE)?;
    before.regular(0, Some(0), None, Stamp::fd(parent)?.id.mount, RESOURCE_MAX)?;
    let file = openat2(parent, leaf, libc::O_RDONLY | libc::O_NONBLOCK, 0, true)?;
    if fs_magic(&file)? as u32 != CGROUP2 {
        return Err(UNAVAILABLE.into());
    }
    before.check_named(parent, leaf, &file)?;
    let raw = read_bounded(&file, RESOURCE_MAX as usize)?;
    before.check_named(parent, leaf, &file)?;
    let text = std::str::from_utf8(&raw).map_err(|_| UNAVAILABLE)?;
    let body = text.strip_suffix('\n').ok_or(UNAVAILABLE)?;
    if body.is_empty() || body.contains('\n') || body.contains('\r') {
        return Err(UNAVAILABLE.into());
    }
    Ok(body.to_owned())
}
fn max_number(value: &str) -> Result<Option<u64>> {
    if value == "max" {
        Ok(None)
    } else {
        Ok(Some(number(value)?))
    }
}
fn parse_resources(cpu: &str, memory: &str, tasks: &str) -> Result<ActualResources> {
    let (quota, period) = cpu.split_once(' ').ok_or(UNAVAILABLE)?;
    let period: u64 = number(period)?;
    if period == 0 {
        return Err(UNAVAILABLE.into());
    }
    Ok(ActualResources {
        cpu_quota_us: max_number(quota)?,
        cpu_period_us: period,
        memory_max_bytes: max_number(memory)?,
        tasks_max: max_number(tasks)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn populated_requires_exact_recursive_one_and_thawed() {
        assert!(population_matches(b"populated 1\nfrozen 0\n", true).is_ok());
        for bad in [
            b"populated 0\nfrozen 0\n" as &[u8],
            b"populated 1\nfrozen 1\n",
            b"populated 1\npopulated 1\n",
            b"populated 01\n",
            b"populated 2\n",
            b"frozen 0\n",
            b"populated 1",
            b"populated 1\n",
        ] {
            assert!(population_matches(bad, true).is_err());
        }
    }
    #[test]
    fn exact_resource_values_and_unlimited_observation() {
        assert_eq!(
            parse_resources("50000 100000", "16777216", "32").unwrap(),
            ActualResources {
                cpu_quota_us: Some(50000),
                cpu_period_us: 100000,
                memory_max_bytes: Some(16777216),
                tasks_max: Some(32),
            }
        );
        assert_eq!(
            parse_resources("max 100000", "max", "max")
                .unwrap()
                .cpu_quota_us,
            None
        );
        for bad in [
            "50  100",
            "50 0",
            "50 100 extra",
            "050 100",
            "50 0100",
            "max max",
            "50\t100",
        ] {
            assert!(parse_resources(bad, "1024", "2").is_err());
        }
        for bad in ["01", "-1", "max ", "1 2", "18446744073709551616"] {
            assert!(parse_resources("50 100", bad, "2").is_err());
        }
    }
}

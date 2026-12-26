//! Trusted, one-shot service admission guard for the fixed systemd unit.
//! Not a daemon, a package hook, a CLI run command, or a whole-tree
//! verification substitute. No launch integration is supplied here.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("bundle-service-guard requires Linux x86-64");

mod args;
mod entry;
mod filter;
mod mounts;
mod native;
mod procfs;
mod resources;

use args::Args;
use std::{
    cell::Cell,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Arguments,
    Descriptors,
    Identity,
    Proc,
    Native,
    Mounts,
    Cgroup,
    Network,
    Filter,
    Artifact,
    Timeout,
    Exec,
}
type Result<T> = std::result::Result<T, Fault>;
impl Fault {
    fn label(self) -> &'static str {
        match self {
            Self::Arguments => "invalid manager arguments",
            Self::Descriptors => "unexpected inherited descriptors",
            Self::Identity => "unqualified service identity or prefilter",
            Self::Proc => "unverified procfs authority",
            Self::Native => "unverified native descriptor",
            Self::Mounts => "unqualified mount topology",
            Self::Cgroup => "unqualified resource limits",
            Self::Network => "inherited isolation probe refused",
            Self::Filter => "guard isolation filter failed",
            Self::Artifact => "verified executable identity changed or invalid",
            Self::Timeout => "guard deadline expired",
            Self::Exec => "exact payload execution failed",
        }
    }
}

// Fixed, nonzero diagnostic hints from the failing admission phase. The
// payload can use the same exit statuses after exec, so neither these codes
// nor the optional static stderr line authenticate an executable or readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Stage {
    DeadlineArm = 64,
    Arguments = 65,
    InitialDescriptors = 66,
    Root = 67,
    Proc = 68,
    InitialCredentials = 69,
    InitialDeadline = 70,
    MountTopology = 71,
    MountCode = 72,
    MountState = 73,
    MountConfig = 74,
    MountCodeMetadata = 75,
    MountStateMetadata = 76,
    MountConfigMetadata = 77,
    MountGuard = 78,
    MountDistinct = 79,
    MountProc = 80,
    MountSys = 81,
    MountCgroup = 82,
    MountRun = 83,
    MountTmp = 84,
    MountDev = 85,
    MountRequiredMasks = 86,
    MountApiInventory = 87,
    MountIncoming = 88,
    MountOsRelease = 89,
    MountRunContents = 90,
    MountDeviceContents = 91,
    MountEpoch = 92,
    InitialResources = 93,
    InheritedNetwork = 94,
    GuardArtifact = 95,
    EntryArtifact = 96,
    PreFilterDeadline = 97,
    FilterInstall = 98,
    FilterProbe = 99,
    FinalCredentials = 100,
    FinalResources = 101,
    FinalMountEpoch = 102,
    FinalCodeMetadata = 103,
    FinalStateMetadata = 104,
    FinalConfigMetadata = 105,
    FinalOsRelease = 106,
    FinalDescriptors = 107,
    FinalDeadline = 108,
    Exec = 109,
    MountinfoRead = 110,
    MountinfoBounds = 111,
    MountRowCount = 112,
    MountRowGrammar = 113,
    MountNumeric = 114,
    MountRootPath = 115,
    MountTargetPath = 116,
    MountOptions = 117,
    MountPropagation = 118,
    MountDuplicateId = 119,
    MountDuplicatePath = 120,
    MountRootMissing = 121,
    MountRootParent = 122,
    MountAncestor = 123,
    MountParentMismatch = 124,
    FinalV2Masks = 125,
}
impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::DeadlineArm => "deadline_arm",
            Self::Arguments => "arguments",
            Self::InitialDescriptors => "initial_descriptors",
            Self::Root => "root",
            Self::Proc => "proc",
            Self::InitialCredentials => "initial_credentials",
            Self::InitialDeadline => "initial_deadline",
            Self::MountTopology => "mount_topology",
            Self::MountCode => "mount_code",
            Self::MountState => "mount_state",
            Self::MountConfig => "mount_config",
            Self::MountCodeMetadata => "mount_code_metadata",
            Self::MountStateMetadata => "mount_state_metadata",
            Self::MountConfigMetadata => "mount_config_metadata",
            Self::MountGuard => "mount_guard",
            Self::MountDistinct => "mount_distinct",
            Self::MountProc => "mount_proc",
            Self::MountSys => "mount_sys",
            Self::MountCgroup => "mount_cgroup",
            Self::MountRun => "mount_run",
            Self::MountTmp => "mount_tmp",
            Self::MountDev => "mount_dev",
            Self::MountRequiredMasks => "mount_required_masks",
            Self::MountApiInventory => "mount_api_inventory",
            Self::MountIncoming => "mount_incoming",
            Self::MountOsRelease => "mount_os_release",
            Self::MountRunContents => "mount_run_contents",
            Self::MountDeviceContents => "mount_device_contents",
            Self::MountEpoch => "mount_epoch",
            Self::InitialResources => "initial_resources",
            Self::InheritedNetwork => "inherited_network",
            Self::GuardArtifact => "guard_artifact",
            Self::EntryArtifact => "entry_artifact",
            Self::PreFilterDeadline => "pre_filter_deadline",
            Self::FilterInstall => "filter_install",
            Self::FilterProbe => "filter_probe",
            Self::FinalCredentials => "final_credentials",
            Self::FinalResources => "final_resources",
            Self::FinalMountEpoch => "final_mount_epoch",
            Self::FinalCodeMetadata => "final_code_metadata",
            Self::FinalStateMetadata => "final_state_metadata",
            Self::FinalConfigMetadata => "final_config_metadata",
            Self::FinalOsRelease => "final_os_release",
            Self::FinalDescriptors => "final_descriptors",
            Self::FinalDeadline => "final_deadline",
            Self::Exec => "exec",
            Self::MountinfoRead => "mountinfo_read",
            Self::MountinfoBounds => "mountinfo_bounds",
            Self::MountRowCount => "mount_row_count",
            Self::MountRowGrammar => "mount_row_grammar",
            Self::MountNumeric => "mount_numeric",
            Self::MountRootPath => "mount_root_path",
            Self::MountTargetPath => "mount_target_path",
            Self::MountOptions => "mount_options",
            Self::MountPropagation => "mount_propagation",
            Self::MountDuplicateId => "mount_duplicate_id",
            Self::MountDuplicatePath => "mount_duplicate_path",
            Self::MountRootMissing => "mount_root_missing",
            Self::MountRootParent => "mount_root_parent",
            Self::MountAncestor => "mount_ancestor",
            Self::MountParentMismatch => "mount_parent_mismatch",
            Self::FinalV2Masks => "final_v2_masks",
        }
    }
    fn code(self) -> i32 {
        self as i32
    }
}

// Use a fixed stack buffer and one write to the existing stderr descriptor.
// Do not open or reconnect any descriptor or include arbitrary values.
fn diagnostic_line(stage: Stage, error: Fault) -> ([u8; 128], usize) {
    let mut line = [0; 128];
    let mut used = 0;
    for part in [
        "bundle-service-guard: ",
        stage.label(),
        ": ",
        error.label(),
        "\n",
    ] {
        let end = used + part.len();
        line[used..end].copy_from_slice(part.as_bytes());
        used = end;
    }
    (line, used)
}

// Unit start timeout is 30 s. A guard-only terminating alarm prevents a
// stuck ordinary interruptible operation; monotonic checks bind the whole
// validation. This cannot override a kernel uninterruptible I/O stall.
struct Deadline {
    start: Instant,
}
impl Deadline {
    fn arm() -> Result<Self> {
        let mut set = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: local writable signal mask; SIGALRM is guard-only and
        // default termination is fail-closed. No handler or child process.
        if unsafe { libc::sigemptyset(set.as_mut_ptr()) } != 0 {
            return Err(Fault::Timeout);
        }
        let mut set = unsafe { set.assume_init() };
        if unsafe { libc::sigaddset(&mut set, libc::SIGALRM) } != 0
            || unsafe { libc::signal(libc::SIGALRM, libc::SIG_DFL) } == libc::SIG_ERR
            || unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) } != 0
        {
            return Err(Fault::Timeout);
        }
        unsafe { libc::alarm(25) };
        Ok(Self {
            start: Instant::now(),
        })
    }
    fn check(&self) -> Result<()> {
        if self.start.elapsed() >= Duration::from_secs(25) {
            Err(Fault::Timeout)
        } else {
            Ok(())
        }
    }
}

fn admit(stage: &Cell<Stage>) -> Result<()> {
    stage.set(Stage::DeadlineArm);
    let deadline = Deadline::arm()?;
    stage.set(Stage::Arguments);
    let args = Args::parse(std::env::args_os())?;
    stage.set(Stage::InitialDescriptors);
    procfs::initial_descriptors()?;
    stage.set(Stage::Root);
    let root = native::root()?;
    stage.set(Stage::Proc);
    let proc = procfs::Proc::open(&root)?;
    stage.set(Stage::InitialCredentials);
    proc.credentials(&args)?;
    stage.set(Stage::InitialDeadline);
    deadline.check()?;
    let qualified = mounts::qualify(&root, &proc, &args, stage)?;
    stage.set(Stage::InitialResources);
    resources::prove(&proc, &qualified.cgroup, &args)?;
    // Verify the already present systemd filter rather than allowing our
    // additional narrower BPF layer to hide an unqualified inherited setup.
    stage.set(Stage::InheritedNetwork);
    filter::probe()?;
    stage.set(Stage::GuardArtifact);
    entry::self_guard(&root, &proc, &args, qualified.guard_mount, &deadline)?;
    stage.set(Stage::EntryArtifact);
    let entry = entry::Entry::open(&root, &args, qualified.root_mount, &deadline)?;
    stage.set(Stage::PreFilterDeadline);
    deadline.check()?;
    stage.set(Stage::FilterInstall);
    filter::install()?;
    stage.set(Stage::FilterProbe);
    filter::probe()?;
    stage.set(Stage::FinalCredentials);
    proc.credentials(&args)?;
    stage.set(Stage::FinalResources);
    resources::prove(&proc, &qualified.cgroup, &args)?;
    qualified.current(&root, &proc, stage)?;
    stage.set(Stage::FinalDescriptors);
    proc.final_descriptors()?;
    stage.set(Stage::FinalDeadline);
    deadline.check()?;
    // Every owned auxiliary descriptor is CLOEXEC. The final entry is
    // the exact originally verified RO descriptor, not a reopened path.
    stage.set(Stage::Exec);
    entry.exec(&args, &deadline)
}

fn main() {
    let stage = Cell::new(Stage::DeadlineArm);
    if let Err(error) = admit(&stage) {
        let stage = stage.get();
        let (line, len) = diagnostic_line(stage, error);
        // SAFETY: bounded local initialized buffer, existing stderr only.
        // Even when stderr cannot accept the diagnostic, the phase exit
        // code remains observable by the parent. Never retry this write.
        unsafe { libc::write(libc::STDERR_FILENO, line.as_ptr().cast(), len) };
        std::process::exit(stage.code());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_stage_codes_are_nonzero_unique_and_stable() {
        let stages = [
            (Stage::DeadlineArm, 64, "deadline_arm"),
            (Stage::Arguments, 65, "arguments"),
            (Stage::InitialDescriptors, 66, "initial_descriptors"),
            (Stage::Root, 67, "root"),
            (Stage::Proc, 68, "proc"),
            (Stage::InitialCredentials, 69, "initial_credentials"),
            (Stage::InitialDeadline, 70, "initial_deadline"),
            (Stage::MountTopology, 71, "mount_topology"),
            (Stage::MountCode, 72, "mount_code"),
            (Stage::MountState, 73, "mount_state"),
            (Stage::MountConfig, 74, "mount_config"),
            (Stage::MountCodeMetadata, 75, "mount_code_metadata"),
            (Stage::MountStateMetadata, 76, "mount_state_metadata"),
            (Stage::MountConfigMetadata, 77, "mount_config_metadata"),
            (Stage::MountGuard, 78, "mount_guard"),
            (Stage::MountDistinct, 79, "mount_distinct"),
            (Stage::MountProc, 80, "mount_proc"),
            (Stage::MountSys, 81, "mount_sys"),
            (Stage::MountCgroup, 82, "mount_cgroup"),
            (Stage::MountRun, 83, "mount_run"),
            (Stage::MountTmp, 84, "mount_tmp"),
            (Stage::MountDev, 85, "mount_dev"),
            (Stage::MountRequiredMasks, 86, "mount_required_masks"),
            (Stage::MountApiInventory, 87, "mount_api_inventory"),
            (Stage::MountIncoming, 88, "mount_incoming"),
            (Stage::MountOsRelease, 89, "mount_os_release"),
            (Stage::MountRunContents, 90, "mount_run_contents"),
            (Stage::MountDeviceContents, 91, "mount_device_contents"),
            (Stage::MountEpoch, 92, "mount_epoch"),
            (Stage::InitialResources, 93, "initial_resources"),
            (Stage::InheritedNetwork, 94, "inherited_network"),
            (Stage::GuardArtifact, 95, "guard_artifact"),
            (Stage::EntryArtifact, 96, "entry_artifact"),
            (Stage::PreFilterDeadline, 97, "pre_filter_deadline"),
            (Stage::FilterInstall, 98, "filter_install"),
            (Stage::FilterProbe, 99, "filter_probe"),
            (Stage::FinalCredentials, 100, "final_credentials"),
            (Stage::FinalResources, 101, "final_resources"),
            (Stage::FinalMountEpoch, 102, "final_mount_epoch"),
            (Stage::FinalCodeMetadata, 103, "final_code_metadata"),
            (Stage::FinalStateMetadata, 104, "final_state_metadata"),
            (Stage::FinalConfigMetadata, 105, "final_config_metadata"),
            (Stage::FinalOsRelease, 106, "final_os_release"),
            (Stage::FinalDescriptors, 107, "final_descriptors"),
            (Stage::FinalDeadline, 108, "final_deadline"),
            (Stage::Exec, 109, "exec"),
            (Stage::MountinfoRead, 110, "mountinfo_read"),
            (Stage::MountinfoBounds, 111, "mountinfo_bounds"),
            (Stage::MountRowCount, 112, "mount_row_count"),
            (Stage::MountRowGrammar, 113, "mount_row_grammar"),
            (Stage::MountNumeric, 114, "mount_numeric"),
            (Stage::MountRootPath, 115, "mount_root_path"),
            (Stage::MountTargetPath, 116, "mount_target_path"),
            (Stage::MountOptions, 117, "mount_options"),
            (Stage::MountPropagation, 118, "mount_propagation"),
            (Stage::MountDuplicateId, 119, "mount_duplicate_id"),
            (Stage::MountDuplicatePath, 120, "mount_duplicate_path"),
            (Stage::MountRootMissing, 121, "mount_root_missing"),
            (Stage::MountRootParent, 122, "mount_root_parent"),
            (Stage::MountAncestor, 123, "mount_ancestor"),
            (Stage::MountParentMismatch, 124, "mount_parent_mismatch"),
            (Stage::FinalV2Masks, 125, "final_v2_masks"),
        ];
        let mut codes = std::collections::BTreeSet::new();
        for (stage, code, label) in stages {
            assert!((64..=125).contains(&code));
            assert!(codes.insert(code));
            assert_eq!(stage.code(), code);
            assert_eq!(stage.label(), label);
            for error in [
                Fault::Arguments,
                Fault::Descriptors,
                Fault::Identity,
                Fault::Proc,
                Fault::Native,
                Fault::Mounts,
                Fault::Cgroup,
                Fault::Network,
                Fault::Filter,
                Fault::Artifact,
                Fault::Timeout,
                Fault::Exec,
            ] {
                let (line, len) = diagnostic_line(stage, error);
                assert_eq!(
                    &line[..len],
                    format!("bundle-service-guard: {}: {}\n", label, error.label()).as_bytes()
                );
            }
        }
        assert_eq!(codes.len(), 62);
    }
}

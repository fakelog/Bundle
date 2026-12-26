//! Pure typed systemd v257 manager reply checks for the fixed service template.
//! This module does not connect to a bus, authenticate a sender, authorize a
//! manager operation, load a unit, or establish actual payload execution.
//! The future transport must authenticate and retain one manager epoch before
//! supplying replies, validate Unit identity before querying Service, and
//! recheck both views and local activation authority around each operation.
use super::activation_plan::{ManagerExpectation, identity_token};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use std::{collections::HashMap, fmt};
use zbus::{Message, OwnedObjectPath, OwnedVariant, Signature, Type as VariantType, message::Type};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_PROPERTIES: usize = 512;
const MAX_PROPERTY_NAME: usize = 255;
const MAX_DEPENDENCIES: usize = 64;
const MAX_SYSCALLS: usize = 1024;
const MANAGER_MAJOR_MIN: u32 = 257;
const GUARD_PATH: &str = "/run/bundle-service-guard";
const JOB_PREFIX: &str = "/org/freedesktop/systemd1/job/";

/// These diagnostics contain only fixed property names. Do not report a raw
/// reply, raw property value, or conversion error (GetAll may contain secrets).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CheckError {
    InvalidIdentity,
    InvalidReply,
    Missing(&'static str),
    WrongType(&'static str),
    Mismatch(&'static str),
}
impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentity => f.write_str("invalid service manager identity"),
            Self::InvalidReply => f.write_str("invalid service manager property reply"),
            Self::Missing(name) => write!(f, "missing service manager property {name}"),
            Self::WrongType(name) => write!(f, "wrong service manager property type {name}"),
            Self::Mismatch(name) => write!(f, "unexpected service manager property {name}"),
        }
    }
}
impl std::error::Error for CheckError {}
type Checked<T> = Result<T, CheckError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct UnitKey {
    token: String,
    name: String,
    object_path: String,
}
impl UnitKey {
    pub(super) fn from_id(id: &str) -> Checked<Self> {
        let token = identity_token(id).map_err(|_| CheckError::InvalidIdentity)?;
        Ok(Self {
            name: format!("bundle-service-{token}.service"),
            object_path: format!(
                "/org/freedesktop/systemd1/unit/bundle_2dservice_2d{token}_2eservice"
            ),
            token,
        })
    }

    fn match_expectation(&self, expectation: &ManagerExpectation<'_>) -> Checked<()> {
        if *self != Self::from_id(expectation.id())?
            || self.token != expectation.token()
            || self.name != expectation.unit_name()
        {
            return Err(CheckError::InvalidIdentity);
        }
        Ok(())
    }

    pub(super) fn token(&self) -> &str {
        &self.token
    }
    pub(super) fn name(&self) -> &str {
        &self.name
    }
    pub(super) fn object_path(&self) -> &str {
        &self.object_path
    }

    fn fragment_path(&self) -> String {
        format!("/etc/systemd/system/{}", self.name)
    }
    fn cgroup_path(&self) -> String {
        format!("/system.slice/{}", self.name)
    }
}

// D-Bus dictionaries can repeat keys; plain HashMap deserialization would
// silently discard contradictory values. Bound the wire body before parsing
// any property, including unknown version extensions; never accept FDs here.
type PropertyMap = HashMap<String, OwnedVariant>;
struct Properties(PropertyMap);
impl VariantType for Properties {
    const SIGNATURE: &'static Signature = <PropertyMap as VariantType>::SIGNATURE;
}
impl<'de> Deserialize<'de> for Properties {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Properties;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded exact systemd properties")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = HashMap::new();
                while let Some(key) = map.next_key::<&str>()? {
                    if key.is_empty()
                        || key.len() > MAX_PROPERTY_NAME
                        || !key.as_bytes()[0].is_ascii_alphabetic()
                        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        || values.len() >= MAX_PROPERTIES
                        || values.contains_key(key)
                    {
                        return Err(A::Error::custom("invalid systemd property dictionary"));
                    }
                    values.insert(key.to_owned(), map.next_value::<OwnedVariant>()?);
                }
                Ok(Properties(values))
            }
        }
        de.deserialize_map(V)
    }
}
impl Properties {
    fn decode(reply: &Message) -> Checked<Self> {
        if reply.message_type() != Type::MethodReturn
            || reply.header().unix_fds().unwrap_or(0) != 0
            || !reply.data().fds().is_empty()
        {
            return Err(CheckError::InvalidReply);
        }
        let body = reply.body();
        if body.signature() != Self::SIGNATURE
            || body.len() > MAX_BODY_BYTES
            || body.validate().is_err()
        {
            return Err(CheckError::InvalidReply);
        }
        body.deserialize().map_err(|_| CheckError::InvalidReply)
    }

    fn take<T>(&mut self, name: &'static str) -> Checked<T>
    where
        T: VariantType + TryFrom<OwnedVariant>,
    {
        let v = self.0.remove(name).ok_or(CheckError::Missing(name))?;
        // Do not rely on a conversion which may accept a variant wrapper or
        // a wrongly typed empty array/structure.
        if v.value_signature() != T::SIGNATURE {
            return Err(CheckError::WrongType(name));
        }
        T::try_from(v).map_err(|_| CheckError::WrongType(name))
    }

    fn equal<T>(&mut self, name: &'static str, expected: T) -> Checked<()>
    where
        T: VariantType + TryFrom<OwnedVariant> + PartialEq,
    {
        if self.take::<T>(name)? != expected {
            return Err(CheckError::Mismatch(name));
        }
        Ok(())
    }

    fn strings(&mut self, expected: &[(&'static str, &str)]) -> Checked<()> {
        for &(name, value) in expected {
            self.equal(name, value.to_owned())?;
        }
        Ok(())
    }
    fn bools(&mut self, names: &[&'static str], value: bool) -> Checked<()> {
        for &name in names {
            self.equal(name, value)?;
        }
        Ok(())
    }
    fn empty<T>(&mut self, names: &[&'static str]) -> Checked<()>
    where
        Vec<T>: VariantType + TryFrom<OwnedVariant> + PartialEq,
    {
        for &name in names {
            self.equal::<Vec<T>>(name, Vec::new())?;
        }
        Ok(())
    }
}

pub(super) fn check_manager_reply(reply: &Message) -> Checked<u32> {
    let mut p = Properties::decode(reply)?;
    let version: String = p.take("Version")?;
    let features: String = p.take("Features")?;
    check_manager_values(&version, &features)
}

// The connected adapter reads only these two exact manager properties, not
// the whole manager property dictionary (which may contain environment).
pub(super) fn check_manager_values(version: &str, features: &str) -> Checked<u32> {
    let major_len = version.bytes().take_while(u8::is_ascii_digit).count();
    if version.len() > 255
        || !version.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        || version
            .as_bytes()
            .get(major_len)
            .is_some_and(|b| !matches!(b, b'.' | b'-' | b' '))
    {
        return Err(CheckError::Mismatch("Version"));
    }
    let major = version[..major_len]
        .parse::<u32>()
        .map_err(|_| CheckError::Mismatch("Version"))?;
    if major < MANAGER_MAJOR_MIN {
        return Err(CheckError::Mismatch("Version"));
    }
    if features.len() > 4096
        || !features.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        || !features.split_ascii_whitespace().any(|s| s == "+SECCOMP")
        || features.split_ascii_whitespace().any(|s| s == "-SECCOMP")
    {
        return Err(CheckError::Mismatch("Features"));
    }
    Ok(major)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FileState {
    Disabled,
    Enabled,
}
impl FileState {
    fn name(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum UnitPhase {
    Inactive,
    Running,
    Failed,
    Transitional,
}

fn phase(active: &str, sub: &str) -> Checked<UnitPhase> {
    match (active, sub) {
        ("inactive", "dead") => Ok(UnitPhase::Inactive),
        ("active", "running") => Ok(UnitPhase::Running),
        ("failed", "failed") => Ok(UnitPhase::Failed),
        ("inactive", "dead-before-auto-restart" | "dead-resources-pinned")
        | ("failed", "failed-before-auto-restart")
        | ("active", "exited")
        | (
            "activating",
            "condition"
            | "start-pre"
            | "start"
            | "start-post"
            | "auto-restart"
            | "auto-restart-queued",
        )
        | (
            "deactivating",
            "stop" | "stop-watchdog" | "stop-sigterm" | "stop-sigkill" | "stop-post"
            | "final-watchdog" | "final-sigterm" | "final-sigkill",
        )
        | ("reloading", "reload" | "reload-signal" | "reload-notify")
        | ("maintenance", "cleaning") => Ok(UnitPhase::Transitional),
        _ => Err(CheckError::Mismatch("ActiveState/SubState")),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Freezer {
    Running,
    Frozen,
    Transition,
}
fn freezer(name: String) -> Checked<Freezer> {
    match name.as_str() {
        "running" => Ok(Freezer::Running),
        "frozen" => Ok(Freezer::Frozen),
        "freezing" | "thawing" => Ok(Freezer::Transition),
        _ => Err(CheckError::Mismatch("FreezerState")),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Job {
    Idle,
    Pending(u32),
}
fn job(id: u32, path: &str) -> Checked<Job> {
    match id {
        0 if path == "/" => Ok(Job::Idle),
        1..=u32::MAX if path == format!("{JOB_PREFIX}{id}") => Ok(Job::Pending(id)),
        _ => Err(CheckError::Mismatch("Job")),
    }
}

const UNIT_STRINGS: &[(&str, &str)] = &[
    ("Following", ""),
    ("SourcePath", ""),
    ("LoadState", "loaded"),
    ("FailureAction", "none"),
    ("SuccessAction", "none"),
    ("StartLimitAction", "none"),
    ("JobTimeoutAction", "none"),
    ("RebootArgument", ""),
    ("JobTimeoutRebootArgument", ""),
];
const UNIT_TRUE: &[&str] = &["DefaultDependencies"];
const UNIT_FALSE: &[&str] = &[
    "Transient",
    "NeedDaemonReload",
    "AllowIsolate",
    "RefuseManualStart",
    "RefuseManualStop",
    "StopWhenUnneeded",
    "Perpetual",
    "SurviveFinalKillSignal",
];
const UNIT_EMPTY_ARRAYS: &[&str] = &[
    "DropInPaths",
    "Triggers",
    "TriggeredBy",
    "JoinsNamespaceOf",
    "OnFailure",
    "OnSuccess",
    "PartOf",
    "ConsistsOf",
    "PropagatesStopTo",
    "StopPropagatedFrom",
    "BindsTo",
    "BoundBy",
    "Upholds",
    "UpheldBy",
    "Requisite",
    "RequisiteOf",
    "OnSuccessOf",
    "OnFailureOf",
    "PropagatesReloadTo",
    "ReloadPropagatedFrom",
    "RequiredBy",
    "ConflictedBy",
];
type Condition = (String, bool, bool, String, i32);

// v257 unit.c adds WorkingDirectory=/ to RequiresMountsFor and the
// fixed RootDirectory to WantsMountsFor. The generated service cannot
// choose arbitrary foreign dependencies. Retain candidates for the
// later exact native mount boundary proof; lexical candidates alone
// do not establish that these paths are actual mounts.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ForwardDependencies {
    requires: Vec<String>,
    wants: Vec<String>,
}
impl ForwardDependencies {
    pub(super) fn requires(&self) -> &[String] {
        &self.requires
    }
    pub(super) fn wants(&self) -> &[String] {
        &self.wants
    }
}
fn mount_prefix_units(root: &str) -> Checked<Vec<String>> {
    let digest = root
        .strip_prefix("/var/lib/bundle-services/objects/")
        .and_then(|tail| tail.strip_suffix("/root"))
        .ok_or(CheckError::Mismatch("WantsMountsFor"))?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CheckError::Mismatch("WantsMountsFor"));
    }
    // The validated fixed root path contains only known ASCII components
    // and a lowercase hex digest. systemd path-unit escaping maps slash to
    // '-' and escapes a literal '-' as '\x2d' in the unit name.
    let mut names = vec!["-.mount".to_owned()];
    let mut prefix = String::new();
    for component in root[1..].split('/') {
        if !prefix.is_empty() {
            prefix.push('-');
        }
        for b in component.bytes() {
            if b == b'-' {
                prefix.push_str("\\x2d");
            } else {
                prefix.push(char::from(b));
            }
        }
        names.push(format!("{prefix}.mount"));
    }
    Ok(names)
}
fn dependency_candidates(
    p: &mut Properties,
    name: &'static str,
    allowed: &[String],
) -> Checked<Vec<String>> {
    let mut units: Vec<String> = p.take(name)?;
    if units.len() > MAX_DEPENDENCIES || units.iter().any(|unit| !allowed.contains(unit)) {
        return Err(CheckError::Mismatch(name));
    }
    units.sort_unstable();
    if units.windows(2).any(|w| w[0] == w[1]) {
        return Err(CheckError::Mismatch(name));
    }
    Ok(units)
}

/// A typed local observation of the Unit reply, not a proof that a loaded
/// config can be operated on. The Service reply and actual retained authority
/// remain mandatory; forward mount dependencies are unresolved here.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct UnitObservation {
    key: UnitKey,
    file_state: FileState,
    phase: UnitPhase,
    freezer: Freezer,
    job: Job,
    invocation_id: [u8; 16],
    requires_mounts_for: Vec<String>,
    wants_mounts_for: Vec<String>,
    dependencies: ForwardDependencies,
}
impl UnitObservation {
    pub(super) fn key(&self) -> &UnitKey {
        &self.key
    }
    pub(super) fn file_state(&self) -> FileState {
        self.file_state
    }
    pub(super) fn phase(&self) -> UnitPhase {
        self.phase
    }
    pub(super) fn freezer(&self) -> Freezer {
        self.freezer
    }
    pub(super) fn job(&self) -> Job {
        self.job
    }
    pub(super) fn invocation_id(&self) -> &[u8; 16] {
        &self.invocation_id
    }
    pub(super) fn dependencies(&self) -> &ForwardDependencies {
        &self.dependencies
    }
    pub(super) fn requires_mounts_for(&self) -> &[String] {
        &self.requires_mounts_for
    }
    pub(super) fn wants_mounts_for(&self) -> &[String] {
        &self.wants_mounts_for
    }
    pub(super) fn match_expectation(&self, expectation: &ManagerExpectation<'_>) -> Checked<()> {
        self.key.match_expectation(expectation)?;
        if self.wants_mounts_for != [expectation.root_directory()] {
            return Err(CheckError::Mismatch("WantsMountsFor"));
        }
        Ok(())
    }
    /// The caller must supply the independently captured actual native
    /// mount-boundary set from the held installed authority, not these
    /// reported names. This only compares the two exact typed inventories;
    /// it does not prove active mounts or authorize a manager operation.
    pub(super) fn check_actual_mount_dependencies(&self, actual: &[String]) -> Checked<()> {
        let possible = mount_prefix_units(&self.wants_mounts_for[0])?;
        if actual.len() > possible.len()
            || !actual.iter().any(|name| name == "-.mount")
            || actual.iter().any(|name| !possible.contains(name))
            || self
                .dependencies
                .wants
                .iter()
                .any(|name| !actual.contains(name))
        {
            return Err(CheckError::Mismatch("Wants/native mount boundaries"));
        }
        let mut distinct = actual.to_vec();
        distinct.sort_unstable();
        if distinct.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CheckError::Mismatch("Wants/native mount boundaries"));
        }
        Ok(())
    }
}

pub(super) fn check_unit_reply(
    key: &UnitKey,
    file_state: FileState,
    reply: &Message,
) -> Checked<UnitObservation> {
    let mut p = Properties::decode(reply)?;
    // First establish identity/alias/provenance before the future transport
    // is permitted to ask this object for Service properties.
    p.equal("Id", key.name.clone())?;
    p.equal("Names", vec![key.name.clone()])?;
    p.equal("FragmentPath", key.fragment_path())?;
    p.equal("UnitFileState", file_state.name().to_owned())?;
    p.strings(UNIT_STRINGS)?;
    p.bools(UNIT_TRUE, true)?;
    p.bools(UNIT_FALSE, false)?;
    p.empty::<String>(UNIT_EMPTY_ARRAYS)?;
    p.empty::<Condition>(&["Conditions", "Asserts"])?;
    p.equal("LoadError", (String::new(), String::new()))?;
    match file_state {
        FileState::Disabled => p.empty::<String>(&["WantedBy"])?,
        FileState::Enabled => p.equal("WantedBy", vec!["multi-user.target".to_owned()])?,
    }
    p.equal("Conflicts", vec!["shutdown.target".to_owned()])?;
    let requires_mounts_for: Vec<String> = p.take("RequiresMountsFor")?;
    if requires_mounts_for != ["/"] {
        return Err(CheckError::Mismatch("RequiresMountsFor"));
    }
    let wants_mounts_for: Vec<String> = p.take("WantsMountsFor")?;
    let [wanted_root] = wants_mounts_for.as_slice() else {
        return Err(CheckError::Mismatch("WantsMountsFor"));
    };
    let wanted_candidates = mount_prefix_units(wanted_root)?;
    let required_candidates = vec![
        "sysinit.target".to_owned(),
        "system.slice".to_owned(),
        "-.mount".to_owned(),
    ];
    let requires = dependency_candidates(&mut p, "Requires", &required_candidates)?;
    if !requires.iter().any(|unit| unit == "sysinit.target")
        || !requires.iter().any(|unit| unit == "system.slice")
    {
        return Err(CheckError::Mismatch("Requires"));
    }
    let dependencies = ForwardDependencies {
        requires,
        wants: dependency_candidates(&mut p, "Wants", &wanted_candidates)?,
    };

    let active: String = p.take("ActiveState")?;
    let sub: String = p.take("SubState")?;
    let phase = phase(&active, &sub)?;
    let freezer = freezer(p.take("FreezerState")?)?;
    let (job_id, job_path): (u32, OwnedObjectPath) = p.take("Job")?;
    let job = job(job_id, job_path.as_str())?;
    // systemd's Unit.InvocationID getter represents a null ID128 by
    // an empty ay, not by sixteen zero bytes (v257 bus_property_get_id128).
    // Keep this property decoder distinct from GetUnitByPIDFD's raw ID128.
    let invocation: Vec<u8> = p.take("InvocationID")?;
    let invocation_id: [u8; 16] = if invocation.is_empty() {
        [0; 16]
    } else {
        let id: [u8; 16] = invocation
            .try_into()
            .map_err(|_| CheckError::Mismatch("InvocationID"))?;
        if id == [0; 16] {
            return Err(CheckError::Mismatch("InvocationID"));
        }
        id
    };
    if phase == UnitPhase::Running && invocation_id == [0; 16] {
        return Err(CheckError::Mismatch("InvocationID"));
    }
    Ok(UnitObservation {
        key: key.clone(),
        file_state,
        phase,
        freezer,
        job,
        invocation_id,
        requires_mounts_for,
        wants_mounts_for,
        dependencies,
    })
}

type ExecCommand = (
    String,
    Vec<String>,
    Vec<String>,
    u64,
    u64,
    u64,
    u64,
    u32,
    i32,
    i32,
);
type BindPath = (String, String, bool, u64);
type Pair = (String, String);
type PathFlags = (String, String, u64);
type ExtensionImage = (String, bool, Vec<Pair>);
type MountImage = (String, String, bool, Vec<Pair>);
const SERVICE_STRINGS: &[(&str, &str)] = &[
    ("Type", "exec"),
    ("ExitType", "main"),
    ("Restart", "no"),
    ("RootImage", ""),
    ("WorkingDirectory", "/"),
    ("PAMName", ""),
    ("StandardInput", "null"),
    ("StandardOutput", "journal"),
    ("StandardError", "journal"),
    ("NotifyAccess", "none"),
    ("PIDFile", ""),
    ("BusName", ""),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("ProtectProc", "invisible"),
    ("ProtectControlGroupsEx", "yes"),
    ("PrivateTmpEx", "disconnected"),
    ("MemoryPressureWatch", "skip"),
    ("DevicePolicy", "closed"),
    ("Slice", "system.slice"),
    ("KillMode", "control-group"),
    ("PrivateUsersEx", "no"),
    ("PrivatePIDs", "no"),
    ("KeyringMode", "private"),
    ("LogNamespace", ""),
    ("DelegateSubgroup", ""),
    ("NetworkNamespacePath", ""),
    ("IPCNamespacePath", ""),
    ("TTYPath", ""),
    ("UtmpIdentifier", ""),
    ("USBFunctionDescriptors", ""),
    ("USBFunctionStrings", ""),
    ("TimeoutStartFailureMode", "terminate"),
    ("TimeoutStopFailureMode", "terminate"),
    ("ProcSubset", "all"),
];
const SERVICE_TRUE: &[&str] = &[
    "MountAPIVFS",
    "PrivateDevices",
    "PrivateMounts",
    "PrivateNetwork",
    "PrivateIPC",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "NoNewPrivileges",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "LockPersonality",
    "CPUAccounting",
    "MemoryAccounting",
    "TasksAccounting",
    "SendSIGKILL",
];
const SERVICE_FALSE: &[&str] = &[
    "RemainAfterExit",
    "RootEphemeral",
    "RootDirectoryStartOnly",
    "DynamicUser",
    "SetLoginEnvironment",
    "BindLogSockets",
    "ProtectClock",
    "PrivateUsers",
    "Delegate",
    "RemoveIPC",
    "TTYReset",
    "TTYVHangup",
    "TTYVTDisallocate",
];
const EMPTY_STR_ARRAYS: &[&str] = &[
    "SupplementaryGroups",
    "PassEnvironment",
    "UnsetEnvironment",
    "ExtraFileDescriptorNames",
    "RuntimeDirectory",
    "StateDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "ExtensionDirectories",
    "ReadOnlyPaths",
    "ExecPaths",
    "NoExecPaths",
    "ExecSearchPath",
    "DelegateControllers",
];
const EMPTY_EXEC: &[&str] = &[
    "ExecConditionEx",
    "ExecStartPreEx",
    "ExecStartPostEx",
    "ExecReloadEx",
    "ExecStopEx",
    "ExecStopPostEx",
];
const EMPTY_PAIRS: &[&str] = &[
    "LoadCredential",
    "LoadCredentialEncrypted",
    "ImportCredentialEx",
    "TemporaryFileSystem",
    "DeviceAllow",
];
const EMPTY_PATH_FLAGS: &[&str] = &[
    "OpenFile",
    "RuntimeDirectorySymlink",
    "StateDirectorySymlink",
    "CacheDirectorySymlink",
    "LogsDirectorySymlink",
];
const MASKED_PATHS: &[&str] = &[
    "+/dev/shm",
    "+/dev/pts",
    "-+/dev/mqueue",
    "-+/dev/hugepages",
];

// The manager returns resolved syscall names, not the text of @groups.
// Check explicit minimum guard requirements and the forbidden classes in
// the template. This is not a substitute for exact fragment contents and
// the guard proving/installing kernel enforcement at actual launch.
const REQUIRED_SYSCALLS: &[&str] = &[
    "seccomp",
    "execveat",
    "openat",
    "statx",
    "read",
    "write",
    "close",
    "fstat",
    "getresuid",
    "getresgid",
    "getgroups",
    "prctl",
    "clock_gettime",
];
const FORBIDDEN_SYSCALLS: &[&str] = &[
    // @mount
    "chroot",
    "fsconfig",
    "fsmount",
    "fsopen",
    "fspick",
    "mount",
    "mount_setattr",
    "move_mount",
    "open_tree",
    "pivot_root",
    "umount",
    "umount2",
    // @clock
    "adjtimex",
    "clock_adjtime",
    "clock_adjtime64",
    "clock_settime",
    "clock_settime64",
    "settimeofday",
    // @network-io and explicit io_uring
    "accept",
    "accept4",
    "bind",
    "connect",
    "getpeername",
    "getsockname",
    "getsockopt",
    "listen",
    "recv",
    "recvfrom",
    "recvmmsg",
    "recvmmsg_time64",
    "recvmsg",
    "send",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "setsockopt",
    "shutdown",
    "socket",
    "socketcall",
    "socketpair",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    // Named SysV/POSIX queues and IPC.
    "shmget",
    "shmat",
    "shmdt",
    "shmctl",
    "semget",
    "semop",
    "semtimedop",
    "semctl",
    "msgget",
    "msgsnd",
    "msgrcv",
    "msgctl",
    "mq_open",
    "mq_unlink",
    "mq_timedsend",
    "mq_timedreceive",
    "mq_notify",
    "mq_getsetattr",
    "ptrace",
    "pidfd_getfd",
];
fn syscall_filter(p: &mut Properties) -> Checked<()> {
    let (allowlist, calls): (bool, Vec<String>) = p.take("SystemCallFilter")?;
    if !allowlist
        || calls.is_empty()
        || calls.len() > MAX_SYSCALLS
        || calls.iter().any(|call| {
            call.is_empty()
                || call.len() > 64
                || !call
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        || calls.windows(2).any(|w| w[0] >= w[1])
        || REQUIRED_SYSCALLS.iter().any(|required| {
            calls
                .binary_search_by(|s| s.as_str().cmp(required))
                .is_err()
        })
        || FORBIDDEN_SYSCALLS.iter().any(|forbidden| {
            calls
                .binary_search_by(|s| s.as_str().cmp(forbidden))
                .is_ok()
        })
    {
        return Err(CheckError::Mismatch("SystemCallFilter"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ServiceOutcome {
    Success,
    KnownFailure,
}
fn service_outcome(value: String) -> Checked<ServiceOutcome> {
    match value.as_str() {
        "success" => Ok(ServiceOutcome::Success),
        "resources" | "protocol" | "timeout" | "exit-code" | "signal" | "core-dump"
        | "watchdog" | "start-limit-hit" | "oom-kill" | "exec-condition" | "skipped" => {
            Ok(ServiceOutcome::KnownFailure)
        }
        _ => Err(CheckError::Mismatch("Result")),
    }
}

/// Loaded config + manager-reported process fields. A running main PID
/// could still be the launch guard; this does not prove payload identity,
/// readiness, observed cgroup controls, or successful activation.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct LoadedObservation {
    unit: UnitObservation,
    main_pid: u32,
    control_pid: u32,
    outcome: ServiceOutcome,
}
impl LoadedObservation {
    pub(super) fn unit(&self) -> &UnitObservation {
        &self.unit
    }
    pub(super) fn main_pid(&self) -> u32 {
        self.main_pid
    }
    pub(super) fn control_pid(&self) -> u32 {
        self.control_pid
    }
    pub(super) fn outcome(&self) -> ServiceOutcome {
        self.outcome
    }
}

pub(super) fn check_service_reply(
    expectation: &ManagerExpectation<'_>,
    unit: UnitObservation,
    reply: &Message,
) -> Checked<LoadedObservation> {
    unit.match_expectation(expectation)?;
    let mut p = Properties::decode(reply)?;
    p.strings(SERVICE_STRINGS)?;
    p.bools(SERVICE_TRUE, true)?;
    p.bools(SERVICE_FALSE, false)?;
    p.empty::<String>(EMPTY_STR_ARRAYS)?;
    p.empty::<ExecCommand>(EMPTY_EXEC)?;
    p.empty::<Pair>(EMPTY_PAIRS)?;
    p.empty::<PathFlags>(EMPTY_PATH_FLAGS)?;
    p.empty::<ExtensionImage>(&["ExtensionImages"])?;
    p.empty::<MountImage>(&["MountImages"])?;
    p.empty::<(String, Vec<u8>)>(&["SetCredential", "SetCredentialEncrypted"])?;
    p.empty::<(String, bool)>(&["EnvironmentFiles"])?;
    p.empty::<u8>(&["StandardInputData"])?;
    for name in ["SELinuxContext", "AppArmorProfile", "SmackProcessLabel"] {
        p.equal(name, (false, String::new()))?;
    }

    p.equal("RootDirectory", expectation.root_directory())?;
    p.equal("User", expectation.uid().to_string())?;
    p.equal("Group", expectation.gid().to_string())?;
    let start: Vec<ExecCommand> = p.take("ExecStartEx")?;
    if !matches!(start.as_slice(), [(path, argv, flags, ..)] if path == GUARD_PATH && *argv == expectation.argv() && flags.is_empty())
    {
        return Err(CheckError::Mismatch("ExecStartEx"));
    }
    p.equal(
        "Environment",
        vec![
            "BUNDLE_STATE=/var/lib/bundle-state".to_owned(),
            "BUNDLE_CONFIG=/etc/bundle-config".to_owned(),
        ],
    )?;
    p.equal::<Vec<BindPath>>(
        "BindPaths",
        vec![(
            expectation.state_source(),
            "/var/lib/bundle-state".into(),
            false,
            0,
        )],
    )?;
    p.equal::<Vec<BindPath>>(
        "BindReadOnlyPaths",
        vec![
            (
                expectation.config_source(),
                "/etc/bundle-config".into(),
                false,
                0,
            ),
            (
                "/usr/lib/bundle/bundle-service-guard".into(),
                GUARD_PATH.into(),
                false,
                0,
            ),
        ],
    )?;
    p.equal("ReadWritePaths", vec!["+/var/lib/bundle-state".to_owned()])?;
    p.equal(
        "InaccessiblePaths",
        MASKED_PATHS
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    )?;
    p.equal("FileDescriptorStoreMax", 0u32)?;
    p.equal("NFileDescriptorStore", 0u32)?;
    p.equal("CapabilityBoundingSet", 0u64)?;
    p.equal("AmbientCapabilities", 0u64)?;
    p.equal("RestrictNamespaces", 0u64)?;
    p.equal("MountFlags", libc::MS_SLAVE as u64)?;
    p.equal("RestrictAddressFamilies", (true, Vec::<String>::new()))?;
    p.equal("SystemCallArchitectures", vec!["native".to_owned()])?;
    syscall_filter(&mut p)?;
    p.equal("SystemCallErrorNumber", libc::EPERM)?;
    p.equal("UMask", 0o077u32)?;
    p.equal(
        "CPUQuotaPerSecUSec",
        u64::from(expectation.cpu_quota_percent()) * 10_000,
    )?;
    p.equal("CPUQuotaPeriodUSec", 100_000u64)?;
    p.equal("MemoryMax", expectation.memory_max_bytes())?;
    p.equal("TasksMax", u64::from(expectation.tasks_max()))?;
    p.equal("LimitNOFILE", u64::from(expectation.limit_nofile()))?;
    p.equal("LimitNOFILESoft", u64::from(expectation.limit_nofile()))?;
    p.equal("LimitCORE", 0u64)?;
    p.equal("LimitCORESoft", 0u64)?;
    p.equal("TimeoutStartUSec", 30_000_000u64)?;
    p.equal("TimeoutStopUSec", 20_000_000u64)?;
    p.equal("KillSignal", libc::SIGTERM)?;
    p.equal("FinalKillSignal", libc::SIGKILL)?;
    // v257 initializes the effective watchdog duration to USEC_INFINITY
    // until a service actually starts. Both zero and UINT64_MAX disable
    // the timer (timestamp_is_set); every finite positive duration fails.
    let watchdog: u64 = p.take("WatchdogUSec")?;
    if !matches!(watchdog, 0 | u64::MAX) {
        return Err(CheckError::Mismatch("WatchdogUSec"));
    }
    // A force-status restart overrides Restart=no in systemd; all three
    // exit-status sets must be the default empty pair.
    for name in [
        "RestartForceExitStatus",
        "RestartPreventExitStatus",
        "SuccessExitStatus",
    ] {
        p.equal(name, (Vec::<i32>::new(), Vec::<i32>::new()))?;
    }

    let effective_memory: u64 = p.take("EffectiveMemoryMax")?;
    let effective_tasks: u64 = p.take("EffectiveTasksMax")?;
    let main_pid: u32 = p.take("MainPID")?;
    let control_pid: u32 = p.take("ControlPID")?;
    let uid: u32 = p.take("UID")?;
    let gid: u32 = p.take("GID")?;
    let cgroup: String = p.take("ControlGroup")?;
    let outcome = service_outcome(p.take("Result")?)?;
    if unit.phase == UnitPhase::Running {
        if main_pid == 0 || control_pid != 0 {
            return Err(CheckError::Mismatch("MainPID/ControlPID"));
        }
        if uid != expectation.uid() || gid != expectation.gid() {
            return Err(CheckError::Mismatch("UID/GID"));
        }
        if cgroup != unit.key.cgroup_path() {
            return Err(CheckError::Mismatch("ControlGroup"));
        }
        if effective_memory == 0 || effective_memory > expectation.memory_max_bytes() {
            return Err(CheckError::Mismatch("EffectiveMemoryMax"));
        }
        if effective_tasks == 0 || effective_tasks > u64::from(expectation.tasks_max()) {
            return Err(CheckError::Mismatch("EffectiveTasksMax"));
        }
    }
    if matches!(unit.phase, UnitPhase::Inactive | UnitPhase::Failed)
        && unit.job == Job::Idle
        && (main_pid != 0 || control_pid != 0)
    {
        return Err(CheckError::Mismatch("MainPID/ControlPID"));
    }
    Ok(LoadedObservation {
        unit,
        main_pid,
        control_pid,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::activation_plan::test_activation_plan;
    use serde::{Serialize, Serializer, ser::SerializeMap};
    use zbus::Variant;

    fn put<T: Into<Variant<'static>>>(map: &mut PropertyMap, name: &str, value: T) {
        map.insert(
            name.to_owned(),
            OwnedVariant::try_from(value.into()).unwrap(),
        );
    }
    fn text(map: &mut PropertyMap, name: &str, value: &str) {
        put(map, name, value.to_owned());
    }
    fn texts(map: &mut PropertyMap, name: &str, values: &[&str]) {
        put(
            map,
            name,
            values.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        );
    }
    fn reply<T: Serialize + VariantType>(body: &T) -> Message {
        // Local message serialization only. Neither a connection nor a
        // systemd manager exists in these fixtures.
        let request = Message::method_call("/org/freedesktop/systemd1", "GetAll")
            .build(&("org.freedesktop.systemd1.Unit",))
            .unwrap();
        Message::method_return(&request.header())
            .build(body)
            .unwrap()
    }

    fn unit_map(key: &UnitKey, file_state: FileState) -> PropertyMap {
        let mut p = PropertyMap::new();
        text(&mut p, "Id", key.name());
        texts(&mut p, "Names", &[key.name()]);
        text(&mut p, "FragmentPath", &key.fragment_path());
        text(&mut p, "UnitFileState", file_state.name());
        for &(name, value) in UNIT_STRINGS {
            text(&mut p, name, value);
        }
        for &name in UNIT_TRUE {
            put(&mut p, name, true);
        }
        for &name in UNIT_FALSE {
            put(&mut p, name, false);
        }
        for &name in UNIT_EMPTY_ARRAYS {
            texts(&mut p, name, &[]);
        }
        put(&mut p, "Conditions", Vec::<Condition>::new());
        put(&mut p, "Asserts", Vec::<Condition>::new());
        put(&mut p, "LoadError", (String::new(), String::new()));
        texts(
            &mut p,
            "WantedBy",
            if file_state == FileState::Enabled {
                &["multi-user.target"]
            } else {
                &[]
            },
        );
        texts(&mut p, "Conflicts", &["shutdown.target"]);
        texts(
            &mut p,
            "Requires",
            &["system.slice", "sysinit.target", "-.mount"],
        );
        texts(&mut p, "Wants", &["var.mount"]);
        texts(&mut p, "RequiresMountsFor", &["/"]);
        let plan = test_activation_plan();
        let root = plan.manager_expectation().root_directory();
        texts(&mut p, "WantsMountsFor", &[&root]);
        text(&mut p, "ActiveState", "inactive");
        text(&mut p, "SubState", "dead");
        text(&mut p, "FreezerState", "running");
        put(
            &mut p,
            "Job",
            (0u32, OwnedObjectPath::try_from("/").unwrap()),
        );
        put(&mut p, "InvocationID", Vec::<u8>::new());
        p
    }
    fn syscall_list() -> Vec<String> {
        let mut calls: Vec<String> = REQUIRED_SYSCALLS.iter().map(|s| s.to_string()).collect();
        calls.sort_unstable();
        calls
    }
    fn service_map(expectation: &ManagerExpectation<'_>) -> PropertyMap {
        let mut p = PropertyMap::new();
        for &(name, value) in SERVICE_STRINGS {
            text(&mut p, name, value);
        }
        for &name in SERVICE_TRUE {
            put(&mut p, name, true);
        }
        for &name in SERVICE_FALSE {
            put(&mut p, name, false);
        }
        for &name in EMPTY_STR_ARRAYS {
            texts(&mut p, name, &[]);
        }
        for &name in EMPTY_EXEC {
            put(&mut p, name, Vec::<ExecCommand>::new());
        }
        for &name in EMPTY_PAIRS {
            put(&mut p, name, Vec::<Pair>::new());
        }
        for &name in EMPTY_PATH_FLAGS {
            put(&mut p, name, Vec::<PathFlags>::new());
        }
        put(&mut p, "ExtensionImages", Vec::<ExtensionImage>::new());
        put(&mut p, "MountImages", Vec::<MountImage>::new());
        put(&mut p, "SetCredential", Vec::<(String, Vec<u8>)>::new());
        put(
            &mut p,
            "SetCredentialEncrypted",
            Vec::<(String, Vec<u8>)>::new(),
        );
        put(&mut p, "EnvironmentFiles", Vec::<(String, bool)>::new());
        put(&mut p, "StandardInputData", Vec::<u8>::new());
        for name in ["SELinuxContext", "AppArmorProfile", "SmackProcessLabel"] {
            put(&mut p, name, (false, String::new()));
        }
        text(&mut p, "RootDirectory", &expectation.root_directory());
        text(&mut p, "User", &expectation.uid().to_string());
        text(&mut p, "Group", &expectation.gid().to_string());
        let command: ExecCommand = (
            GUARD_PATH.to_owned(),
            expectation.argv(),
            Vec::new(),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        put(&mut p, "ExecStartEx", vec![command]);
        texts(
            &mut p,
            "Environment",
            &[
                "BUNDLE_STATE=/var/lib/bundle-state",
                "BUNDLE_CONFIG=/etc/bundle-config",
            ],
        );
        let data: Vec<BindPath> = vec![(
            expectation.state_source(),
            "/var/lib/bundle-state".into(),
            false,
            0,
        )];
        put(&mut p, "BindPaths", data);
        let readonly: Vec<BindPath> = vec![
            (
                expectation.config_source(),
                "/etc/bundle-config".into(),
                false,
                0,
            ),
            (
                "/usr/lib/bundle/bundle-service-guard".into(),
                GUARD_PATH.into(),
                false,
                0,
            ),
        ];
        put(&mut p, "BindReadOnlyPaths", readonly);
        texts(&mut p, "ReadWritePaths", &["+/var/lib/bundle-state"]);
        texts(&mut p, "InaccessiblePaths", MASKED_PATHS);
        for name in ["FileDescriptorStoreMax", "NFileDescriptorStore"] {
            put(&mut p, name, 0u32);
        }
        for name in [
            "CapabilityBoundingSet",
            "AmbientCapabilities",
            "RestrictNamespaces",
        ] {
            put(&mut p, name, 0u64);
        }
        put(&mut p, "MountFlags", libc::MS_SLAVE as u64);
        put(
            &mut p,
            "RestrictAddressFamilies",
            (true, Vec::<String>::new()),
        );
        texts(&mut p, "SystemCallArchitectures", &["native"]);
        put(&mut p, "SystemCallFilter", (true, syscall_list()));
        put(&mut p, "SystemCallErrorNumber", libc::EPERM);
        put(&mut p, "UMask", 0o077u32);
        put(
            &mut p,
            "CPUQuotaPerSecUSec",
            u64::from(expectation.cpu_quota_percent()) * 10_000,
        );
        put(&mut p, "CPUQuotaPeriodUSec", 100_000u64);
        put(&mut p, "MemoryMax", expectation.memory_max_bytes());
        put(&mut p, "TasksMax", u64::from(expectation.tasks_max()));
        for name in ["LimitNOFILE", "LimitNOFILESoft"] {
            put(&mut p, name, u64::from(expectation.limit_nofile()));
        }
        for name in ["LimitCORE", "LimitCORESoft"] {
            put(&mut p, name, 0u64);
        }
        put(&mut p, "TimeoutStartUSec", 30_000_000u64);
        put(&mut p, "TimeoutStopUSec", 20_000_000u64);
        put(&mut p, "KillSignal", libc::SIGTERM);
        put(&mut p, "FinalKillSignal", libc::SIGKILL);
        // Fresh, never-started v257 Service.WatchdogUSec is infinity.
        put(&mut p, "WatchdogUSec", u64::MAX);
        for name in [
            "RestartForceExitStatus",
            "RestartPreventExitStatus",
            "SuccessExitStatus",
        ] {
            put(&mut p, name, (Vec::<i32>::new(), Vec::<i32>::new()));
        }
        for name in ["EffectiveMemoryMax", "EffectiveTasksMax"] {
            put(&mut p, name, u64::MAX);
        }
        for name in ["MainPID", "ControlPID"] {
            put(&mut p, name, 0u32);
        }
        for name in ["UID", "GID"] {
            put(&mut p, name, u32::MAX);
        }
        text(&mut p, "ControlGroup", "");
        text(&mut p, "Result", "success");
        p
    }
    fn observation(key: &UnitKey) -> UnitObservation {
        check_unit_reply(
            key,
            FileState::Disabled,
            &reply(&unit_map(key, FileState::Disabled)),
        )
        .unwrap()
    }

    #[test]
    fn exact_typed_identity_and_configuration_not_payload_readiness() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        assert_eq!(key.token(), expectation.token());
        assert_eq!(key.name(), plan.unit_name());
        assert_eq!(
            key.object_path(),
            format!(
                "/org/freedesktop/systemd1/unit/bundle_2dservice_2d{}_2eservice",
                expectation.token()
            )
        );
        assert!(UnitKey::from_id("../../escape").is_err());
        assert!(UnitKey::from_id("org.Example.Worker").is_err());
        let got = check_service_reply(
            &expectation,
            observation(&key),
            &reply(&service_map(&expectation)),
        )
        .unwrap();
        assert_eq!(got.unit().key(), &key);
        assert_eq!(got.unit().file_state(), FileState::Disabled);
        assert_eq!(got.unit().phase(), UnitPhase::Inactive);
        assert_eq!(got.unit().job(), Job::Idle);
        assert_eq!(got.unit().freezer(), Freezer::Running);
        assert_eq!(got.unit().invocation_id(), &[0; 16]);
        assert_eq!(
            got.unit().dependencies().requires(),
            &["-.mount", "sysinit.target", "system.slice"]
        );
        assert_eq!(got.unit().dependencies().wants(), &["var.mount"]);
        assert_eq!(got.unit().requires_mounts_for(), &["/"]);
        assert_eq!(
            got.unit().wants_mounts_for(),
            &[expectation.root_directory()]
        );
        assert!(
            got.unit()
                .check_actual_mount_dependencies(&["-.mount".into(), "var.mount".into()])
                .is_ok()
        );
        assert_eq!(got.main_pid(), 0);
        assert_eq!(got.control_pid(), 0);
        assert_eq!(got.outcome(), ServiceOutcome::Success);

        let other = UnitKey::from_id("org.example.other").unwrap();
        assert_eq!(
            check_service_reply(
                &expectation,
                observation(&other),
                &reply(&service_map(&expectation))
            )
            .unwrap_err(),
            CheckError::InvalidIdentity
        );
    }

    #[test]
    fn manager_version_and_seccomp_feature_are_strictly_typed() {
        let mut m = PropertyMap::new();
        text(&mut m, "Version", "257.5 (257.5-1)");
        text(&mut m, "Features", "+PAM +SECCOMP -SELINUX");
        assert_eq!(check_manager_reply(&reply(&m)), Ok(257));
        text(&mut m, "Version", "256");
        assert_eq!(
            check_manager_reply(&reply(&m)),
            Err(CheckError::Mismatch("Version"))
        );
        text(&mut m, "Version", "257garbage");
        assert_eq!(
            check_manager_reply(&reply(&m)),
            Err(CheckError::Mismatch("Version"))
        );
        text(&mut m, "Version", "257");
        text(&mut m, "Features", "+NOSECCOMP");
        assert_eq!(
            check_manager_reply(&reply(&m)),
            Err(CheckError::Mismatch("Features"))
        );
        text(&mut m, "Features", "+SECCOMP -SECCOMP");
        assert_eq!(
            check_manager_reply(&reply(&m)),
            Err(CheckError::Mismatch("Features"))
        );
        put(&mut m, "Version", 257u32);
        assert_eq!(
            check_manager_reply(&reply(&m)),
            Err(CheckError::WrongType("Version"))
        );
    }

    #[test]
    fn foreign_unit_alias_overrides_reverse_and_forward_dependencies_reject() {
        let key = UnitKey::from_id("org.example.worker").unwrap();
        for (name, value) in [
            ("Id", "foreign.service"),
            ("FragmentPath", "/run/systemd/system/foreign.service"),
            ("LoadState", "masked"),
            ("Following", "other.service"),
            ("FailureAction", "poweroff-force"),
            ("UnitFileState", "enabled-runtime"),
        ] {
            let mut m = unit_map(&key, FileState::Disabled);
            text(&mut m, name, value);
            assert_eq!(
                check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap_err(),
                CheckError::Mismatch(name)
            );
        }
        for name in [
            "Names",
            "DropInPaths",
            "OnFailure",
            "Conflicts",
            "ConflictedBy",
            "PartOf",
            "RequiredBy",
            "Requires",
            "Wants",
        ] {
            let mut m = unit_map(&key, FileState::Disabled);
            texts(&mut m, name, &["foreign.service"]);
            assert_eq!(
                check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap_err(),
                CheckError::Mismatch(name)
            );
        }
        let mut m = unit_map(&key, FileState::Enabled);
        assert!(check_unit_reply(&key, FileState::Enabled, &reply(&m)).is_ok());
        texts(&mut m, "WantedBy", &["other.target"]);
        assert_eq!(
            check_unit_reply(&key, FileState::Enabled, &reply(&m)).unwrap_err(),
            CheckError::Mismatch("WantedBy")
        );
        let mut m = unit_map(&key, FileState::Disabled);
        m.remove("Id");
        assert_eq!(
            check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap_err(),
            CheckError::Missing("Id")
        );
    }

    #[test]
    fn job_and_freezer_transitions_are_not_absence_or_readiness() {
        let key = UnitKey::from_id("org.example.worker").unwrap();
        let mut m = unit_map(&key, FileState::Disabled);
        put(
            &mut m,
            "Job",
            (
                47u32,
                OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/47").unwrap(),
            ),
        );
        text(&mut m, "ActiveState", "activating");
        text(&mut m, "SubState", "start");
        text(&mut m, "FreezerState", "freezing");
        let got = check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap();
        assert_eq!(got.job(), Job::Pending(47));
        assert_eq!(got.phase(), UnitPhase::Transitional);
        assert_eq!(got.freezer(), Freezer::Transition);
        put(
            &mut m,
            "Job",
            (
                47u32,
                OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/047").unwrap(),
            ),
        );
        assert_eq!(
            check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap_err(),
            CheckError::Mismatch("Job")
        );
    }

    #[test]
    fn loaded_configuration_rejects_credential_hook_mount_and_filter_deviations() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let check = |m: &PropertyMap| {
            check_service_reply(&expectation, observation(&key), &reply(m)).unwrap_err()
        };
        for (name, value) in [
            ("User", "root"),
            ("WorkingDirectory", "/host"),
            ("PrivateTmpEx", "no"),
            ("ProtectControlGroupsEx", "no"),
        ] {
            let mut m = service_map(&expectation);
            text(&mut m, name, value);
            assert_eq!(check(&m), CheckError::Mismatch(name));
        }
        for name in SERVICE_TRUE {
            let mut m = service_map(&expectation);
            put(&mut m, name, false);
            assert_eq!(check(&m), CheckError::Mismatch(name));
        }
        let mut m = service_map(&expectation);
        let mut argv = expectation.argv();
        argv.push("extra".to_owned());
        let start: ExecCommand = (GUARD_PATH.to_owned(), argv, vec![], 0, 0, 0, 0, 0, 0, 0);
        put(&mut m, "ExecStartEx", vec![start]);
        assert_eq!(check(&m), CheckError::Mismatch("ExecStartEx"));
        let mut m = service_map(&expectation);
        let hook: ExecCommand = (
            "/other".into(),
            vec!["/other".into()],
            vec![],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        put(&mut m, "ExecStopEx", vec![hook]);
        assert_eq!(check(&m), CheckError::Mismatch("ExecStopEx"));
        let mut m = service_map(&expectation);
        put(
            &mut m,
            "SetCredential",
            vec![("secret".to_owned(), vec![1u8, 2, 3])],
        );
        assert_eq!(check(&m), CheckError::Mismatch("SetCredential"));
        let mut m = service_map(&expectation);
        let paths: Vec<BindPath> = vec![(
            expectation.state_source(),
            "/var/lib/bundle-state".into(),
            false,
            16384,
        )];
        put(&mut m, "BindPaths", paths);
        assert_eq!(check(&m), CheckError::Mismatch("BindPaths"));
        for forbidden in FORBIDDEN_SYSCALLS {
            let mut m = service_map(&expectation);
            let mut calls = syscall_list();
            calls.push(forbidden.to_string());
            calls.sort_unstable();
            put(&mut m, "SystemCallFilter", (true, calls));
            assert_eq!(check(&m), CheckError::Mismatch("SystemCallFilter"));
        }
        let mut m = service_map(&expectation);
        let mut calls = syscall_list();
        calls.retain(|s| s != "seccomp");
        put(&mut m, "SystemCallFilter", (true, calls));
        assert_eq!(check(&m), CheckError::Mismatch("SystemCallFilter"));
    }

    #[test]
    fn external_namespaces_device_pre_hooks_and_forced_restart_are_rejected() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let check = |m: &PropertyMap| {
            check_service_reply(&expectation, observation(&key), &reply(m)).unwrap_err()
        };
        for (name, value) in [
            ("NetworkNamespacePath", "/run/foreign-netns"),
            ("IPCNamespacePath", "/run/foreign-ipcns"),
            ("TTYPath", "/dev/tty1"),
            ("UtmpIdentifier", "foreign"),
            ("USBFunctionDescriptors", "/host/descriptor"),
            ("USBFunctionStrings", "/host/strings"),
            ("TimeoutStartFailureMode", "abort"),
            ("TimeoutStopFailureMode", "kill"),
            ("ProcSubset", "pid"),
        ] {
            let mut m = service_map(&expectation);
            text(&mut m, name, value);
            assert_eq!(check(&m), CheckError::Mismatch(name));
        }
        for name in ["TTYReset", "TTYVHangup", "TTYVTDisallocate"] {
            let mut m = service_map(&expectation);
            put(&mut m, name, true);
            assert_eq!(check(&m), CheckError::Mismatch(name));
        }
        for name in [
            "RestartForceExitStatus",
            "RestartPreventExitStatus",
            "SuccessExitStatus",
        ] {
            let mut m = service_map(&expectation);
            put(&mut m, name, (vec![42i32], Vec::<i32>::new()));
            assert_eq!(check(&m), CheckError::Mismatch(name));
            let mut m = service_map(&expectation);
            put(&mut m, name, (Vec::<i32>::new(), vec![15i32]));
            assert_eq!(check(&m), CheckError::Mismatch(name));
        }
        let mut m = service_map(&expectation);
        put(&mut m, "WatchdogUSec", 1_000_000u64);
        assert_eq!(check(&m), CheckError::Mismatch("WatchdogUSec"));
    }

    #[test]
    fn watchdog_effective_duration_accepts_only_disabled_sentinels() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let check =
            |m: &PropertyMap| check_service_reply(&expectation, observation(&key), &reply(m));
        let mut m = service_map(&expectation);
        assert!(check(&m).is_ok()); // Fresh infinity.
        put(&mut m, "WatchdogUSec", 0u64);
        assert!(check(&m).is_ok()); // Disabled after a start.
        for finite in [1u64, 1_000_000, u64::MAX - 1] {
            put(&mut m, "WatchdogUSec", finite);
            assert_eq!(check(&m).unwrap_err(), CheckError::Mismatch("WatchdogUSec"));
        }
        put(&mut m, "WatchdogUSec", 0u32);
        assert_eq!(
            check(&m).unwrap_err(),
            CheckError::WrongType("WatchdogUSec")
        );
    }

    #[test]
    fn unit_invocation_id_uses_canonical_nullable_id128_wire() {
        let plan = test_activation_plan();
        let key = UnitKey::from_id(plan.manager_expectation().id()).unwrap();
        let mut u = unit_map(&key, FileState::Disabled);
        let check = |map: &PropertyMap| check_unit_reply(&key, FileState::Disabled, &reply(map));
        assert_eq!(*check(&u).unwrap().invocation_id(), [0; 16]);
        for invalid in [vec![0x55u8; 1], vec![0x55; 15], vec![0; 16], vec![0x55; 17]] {
            put(&mut u, "InvocationID", invalid);
            assert_eq!(check(&u).unwrap_err(), CheckError::Mismatch("InvocationID"));
        }
        text(&mut u, "InvocationID", "");
        assert_eq!(
            check(&u).unwrap_err(),
            CheckError::WrongType("InvocationID")
        );
        put(&mut u, "InvocationID", vec![0x55u8; 16]);
        assert_eq!(*check(&u).unwrap().invocation_id(), [0x55; 16]);
    }

    #[test]
    fn actual_running_fields_are_not_guard_or_payload_identity() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let mut u = unit_map(&key, FileState::Disabled);
        text(&mut u, "ActiveState", "active");
        text(&mut u, "SubState", "running");
        assert_eq!(
            check_unit_reply(&key, FileState::Disabled, &reply(&u)).unwrap_err(),
            CheckError::Mismatch("InvocationID")
        );
        put(&mut u, "InvocationID", vec![0x55u8; 16]);
        let get_unit = || check_unit_reply(&key, FileState::Disabled, &reply(&u)).unwrap();
        let mut s = service_map(&expectation);
        put(&mut s, "WatchdogUSec", 0u64); // Disabled configured duration after startup.
        put(&mut s, "MainPID", 555u32);
        put(&mut s, "UID", expectation.uid());
        put(&mut s, "GID", expectation.gid());
        text(&mut s, "ControlGroup", &key.cgroup_path());
        put(&mut s, "EffectiveMemoryMax", expectation.memory_max_bytes());
        put(
            &mut s,
            "EffectiveTasksMax",
            u64::from(expectation.tasks_max()),
        );
        let got = check_service_reply(&expectation, get_unit(), &reply(&s)).unwrap();
        assert_eq!(got.unit().phase(), UnitPhase::Running);
        assert_eq!(got.main_pid(), 555);
        put(
            &mut s,
            "EffectiveMemoryMax",
            expectation.memory_max_bytes() + 1,
        );
        assert_eq!(
            check_service_reply(&expectation, get_unit(), &reply(&s)).unwrap_err(),
            CheckError::Mismatch("EffectiveMemoryMax")
        );
        put(&mut s, "UID", 0u32);
        assert_eq!(
            check_service_reply(&expectation, get_unit(), &reply(&s)).unwrap_err(),
            CheckError::Mismatch("UID/GID")
        );
    }

    struct Duplicate;
    impl VariantType for Duplicate {
        const SIGNATURE: &'static Signature = Properties::SIGNATURE;
    }
    impl Serialize for Duplicate {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(Some(2))?;
            map.serialize_entry("Id", &Variant::from("first"))?;
            map.serialize_entry("Id", &Variant::from("second"))?;
            map.end()
        }
    }

    #[test]
    fn bounded_wire_dictionary_rejects_duplicate_wrong_type_and_oversize() {
        assert!(matches!(
            Properties::decode(&reply(&Duplicate)),
            Err(CheckError::InvalidReply)
        ));
        assert!(matches!(
            Properties::decode(&reply(&"wrong signature")),
            Err(CheckError::InvalidReply)
        ));
        let key = UnitKey::from_id("org.example.worker").unwrap();
        let mut m = unit_map(&key, FileState::Disabled);
        // Empty arrays are not interchangeable.
        put(&mut m, "Conditions", Vec::<String>::new());
        assert_eq!(
            check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap_err(),
            CheckError::WrongType("Conditions")
        );
        let mut m = unit_map(&key, FileState::Disabled);
        put(&mut m, "UnknownExtension", true);
        assert!(check_unit_reply(&key, FileState::Disabled, &reply(&m)).is_ok());
        put(&mut m, "LargeUnknown", vec![0u8; MAX_BODY_BYTES + 1]);
        assert!(matches!(
            Properties::decode(&reply(&m)),
            Err(CheckError::InvalidReply)
        ));
        let mut m = PropertyMap::new();
        for i in 0..=MAX_PROPERTIES {
            put(&mut m, &format!("Property{i}"), true);
        }
        assert!(matches!(
            Properties::decode(&reply(&m)),
            Err(CheckError::InvalidReply)
        ));
        let mut m = PropertyMap::new();
        put(&mut m, &"X".repeat(MAX_PROPERTY_NAME + 1), true);
        assert!(matches!(
            Properties::decode(&reply(&m)),
            Err(CheckError::InvalidReply)
        ));
    }

    #[test]
    fn mount_requirements_and_dependencies_are_exact_candidates_not_authority() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let root = expectation.root_directory();
        let lexical = mount_prefix_units(&root).unwrap();
        assert_eq!(lexical[0], "-.mount");
        assert!(lexical.contains(&"var-lib-bundle\\x2dservices.mount".to_owned()));
        assert!(!lexical.contains(&"var-lib-bundle-services.mount".to_owned()));
        let got = observation(&key);
        assert!(got.match_expectation(&expectation).is_ok());
        assert!(
            got.check_actual_mount_dependencies(&["-.mount".into(), "var.mount".into()])
                .is_ok()
        );
        for actual in [
            vec!["-.mount".into()],
            vec!["var.mount".into()],
            vec!["-.mount".into(), "var.mount".into(), "foreign.mount".into()],
            vec!["-.mount".into(), "var.mount".into(), "var.mount".into()],
        ] {
            assert!(got.check_actual_mount_dependencies(&actual).is_err());
        }
        for (name, values) in [
            ("RequiresMountsFor", vec!["/var"]),
            ("WantsMountsFor", vec!["/host/root"]),
            ("Requires", vec!["sysinit.target"]),
            (
                "Requires",
                vec!["sysinit.target", "system.slice", "var.mount"],
            ),
            ("Wants", vec!["sysinit.target"]),
            ("Wants", vec!["foreign.mount"]),
            ("Wants", vec!["var-lib-bundle-services.mount"]),
        ] {
            let mut m = unit_map(&key, FileState::Disabled);
            texts(&mut m, name, &values);
            assert_eq!(
                check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap_err(),
                CheckError::Mismatch(name)
            );
        }
        let mut m = unit_map(&key, FileState::Disabled);
        let other_root = format!("/var/lib/bundle-services/objects/{}/root", "aa".repeat(32));
        texts(&mut m, "WantsMountsFor", &[&other_root]);
        let other_unit = check_unit_reply(&key, FileState::Disabled, &reply(&m)).unwrap();
        assert_eq!(
            other_unit.match_expectation(&expectation),
            Err(CheckError::Mismatch("WantsMountsFor"))
        );
        assert_eq!(
            check_service_reply(&expectation, other_unit, &reply(&service_map(&expectation)))
                .unwrap_err(),
            CheckError::Mismatch("WantsMountsFor")
        );
    }
}

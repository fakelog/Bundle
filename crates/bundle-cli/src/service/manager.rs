//! Pure typed systemd v257 manager reply checks for the fixed service template.
//! This module does not connect to a bus, authenticate a sender, authorize a
//! manager operation, load a unit, or establish actual payload execution.
//! The future transport must authenticate and retain one manager epoch before
//! supplying replies, validate Unit identity before querying Service, and
//! recheck both views and local activation authority around each operation.
use super::activation_plan::{ActivationRecord, ManagerExpectation, identity_token};
use serde::{
    Deserialize, Deserializer, Serialize,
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

#[cfg(test)]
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
    /// Expected configured state of an exact validated historical record.
    /// The caller must still prove the original native record/unit/boot
    /// link and independently recheck the authenticated manager.
    pub(super) fn historical(record: &ActivationRecord) -> Self {
        if record.boot_grant().is_some() {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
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
// Same bounded mount-prefix validation for the loaded actual Unit and
// a genuinely not-loaded historical Start preflight. The names are only
// candidates; actual native custody comes from the sealed caller.
fn check_native_mount_candidates(root: &str, actual: &[String]) -> Checked<()> {
    let possible = mount_prefix_units(root)?;
    if actual.len() > possible.len()
        || !actual.iter().any(|name| name == "-.mount")
        || actual.iter().any(|name| !possible.contains(name))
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
    #[cfg(test)]
    pub(super) fn requires_mounts_for(&self) -> &[String] {
        &self.requires_mounts_for
    }
    #[cfg(test)]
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
        check_native_mount_candidates(&self.wants_mounts_for[0], actual)?;
        if self
            .dependencies
            .wants
            .iter()
            .any(|name| !actual.contains(name))
        {
            return Err(CheckError::Mismatch("Wants/native mount boundaries"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DependencyPhase {
    ActiveTargetOrSlice,
    ActiveMount,
    InactiveShutdown,
}
/// Only exact fixed direct native mount boundary names and the generated
/// unit's system.slice/sysinit/shutdown target dependencies can appear.
/// No arbitrary author/user-provided dependency query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DependencyKey {
    name: String,
    object_path: String,
    phase: DependencyPhase,
}
impl DependencyKey {
    fn new(name: String, phase: DependencyPhase) -> Self {
        let mut path = String::from("/org/freedesktop/systemd1/unit/");
        // systemd bus_label_escape uses lowercase hex for every
        // non-alphanumeric byte, including '.' and '-'.
        for byte in name.bytes() {
            if byte.is_ascii_alphanumeric() {
                path.push(char::from(byte));
            } else {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                path.push('_');
                path.push(char::from(HEX[usize::from(byte >> 4)]));
                path.push(char::from(HEX[usize::from(byte & 15)]));
            }
        }
        Self {
            name,
            object_path: path,
            phase,
        }
    }
    pub(super) fn name(&self) -> &str {
        &self.name
    }
    pub(super) fn object_path(&self) -> &str {
        &self.object_path
    }
    pub(super) fn is_shutdown(&self) -> bool {
        self.phase == DependencyPhase::InactiveShutdown
    }
}
pub(super) fn start_dependency_keys(
    unit: &UnitObservation,
    actual_mounts: &[String],
) -> Checked<Vec<DependencyKey>> {
    // This first validates the bounded exact native mount-prefix set,
    // and every reported Wants mount must match an actual boundary.
    unit.check_actual_mount_dependencies(actual_mounts)?;
    Ok(validated_direct_start_keys(actual_mounts))
}
/// The passive/fresh pre-fence lane may genuinely observe NotLoaded.
/// Derive exactly the same direct fixed keys from the historical root
/// and independently held actual native mount boundaries. If loaded,
/// also validate that typed Unit's exact expected root and Wants set.
pub(super) fn start_plan_dependency_keys(
    expectation: &ManagerExpectation<'_>,
    unit: Option<&UnitObservation>,
    actual_mounts: &[String],
) -> Checked<Vec<DependencyKey>> {
    check_native_mount_candidates(&expectation.root_directory(), actual_mounts)?;
    if let Some(unit) = unit {
        unit.match_expectation(expectation)?;
        unit.check_actual_mount_dependencies(actual_mounts)?;
    }
    Ok(validated_direct_start_keys(actual_mounts))
}
fn validated_direct_start_keys(actual_mounts: &[String]) -> Vec<DependencyKey> {
    let mut keys = vec![
        DependencyKey::new("system.slice".into(), DependencyPhase::ActiveTargetOrSlice),
        DependencyKey::new(
            "sysinit.target".into(),
            DependencyPhase::ActiveTargetOrSlice,
        ),
    ];
    let mut mounts = actual_mounts.to_vec();
    mounts.sort_unstable();
    keys.extend(
        mounts
            .into_iter()
            .map(|name| DependencyKey::new(name, DependencyPhase::ActiveMount)),
    );
    keys.push(DependencyKey::new(
        "shutdown.target".into(),
        DependencyPhase::InactiveShutdown,
    ));
    keys
}
pub(super) fn check_start_dependency_reply(key: &DependencyKey, reply: &Message) -> Checked<()> {
    let mut p = Properties::decode(reply)?;
    p.equal("Id", key.name.clone())?;
    p.equal("Names", vec![key.name.clone()])?;
    check_dependency_state(key, &mut p)
}

/// The boot lane only queries these fixed two targets. No caller-selected
/// target or change to the ordinary Start dependency set/name rule.
#[allow(dead_code)] // Dormant passive boot observer, no enable route.
pub(super) fn boot_target_keys() -> [DependencyKey; 2] {
    [
        DependencyKey::new(
            "multi-user.target".into(),
            DependencyPhase::ActiveTargetOrSlice,
        ),
        DependencyKey::new("shutdown.target".into(), DependencyPhase::InactiveShutdown),
    ]
}

/// `multi-user.target` may have these fixed conventional systemd aliases
/// on the qualified v257 manager. The returned sorted actual aliases
/// exclude the required canonical name, but never permit duplicate,
/// missing, empty or unknown names. All other dependency validation is
/// unchanged; in particular Start still requires singleton Names.
#[allow(dead_code)]
pub(super) fn check_boot_target_reply(
    key: &DependencyKey,
    reply: &Message,
) -> Checked<Vec<String>> {
    let [multi_user, _] = boot_target_keys();
    if key != &multi_user {
        return Err(CheckError::InvalidIdentity);
    }
    let mut p = Properties::decode(reply)?;
    p.equal("Id", key.name.clone())?;
    let mut names: Vec<String> = p.take("Names")?;
    const ALIASES: &[&str] = &[
        "default.target",
        "runlevel2.target",
        "runlevel3.target",
        "runlevel4.target",
    ];
    if names.is_empty() || names.len() > ALIASES.len() + 1 {
        return Err(CheckError::Mismatch("Names"));
    }
    names.sort_unstable();
    if names.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(CheckError::Mismatch("Names"));
    }
    let canonical = names
        .binary_search(&key.name)
        .map_err(|_| CheckError::Mismatch("Names"))?;
    names.remove(canonical);
    if names.iter().any(|alias| !ALIASES.contains(&alias.as_str())) {
        return Err(CheckError::Mismatch("Names"));
    }
    check_dependency_state(key, &mut p)?;
    Ok(names)
}

fn check_dependency_state(key: &DependencyKey, p: &mut Properties) -> Checked<()> {
    p.equal("Following", String::new())?;
    p.equal("LoadState", "loaded".to_owned())?;
    p.equal("FreezerState", "running".to_owned())?;
    p.equal("LoadError", (String::new(), String::new()))?;
    let (id, path): (u32, OwnedObjectPath) = p.take("Job")?;
    if job(id, path.as_str())? != Job::Idle {
        return Err(CheckError::Mismatch("Job"));
    }
    let (active, sub) = match key.phase {
        DependencyPhase::ActiveTargetOrSlice => ("active", "active"),
        DependencyPhase::ActiveMount => ("active", "mounted"),
        DependencyPhase::InactiveShutdown => ("inactive", "dead"),
    };
    p.equal("ActiveState", active.to_owned())?;
    p.equal("SubState", sub.to_owned())?;
    Ok(())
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

/// Fixed diagnostic-only observation of the already authenticated owned
/// post-job Service/Unit replies. Never part of LoadedObservation equality,
/// authorization, actual executable identity or fence-clear proof.
#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct PostJobDiagnostic {
    schema: u8,
    unit_phase: &'static str,
    result: Option<&'static str>,
    main_pid_present: Option<bool>,
    control_pid_present: Option<bool>,
    invocation_present: Option<bool>,
    job_idle: Option<bool>,
    exec_main_kind: Option<&'static str>,
    exec_main_code: Option<i32>,
    exec_main_status: Option<i32>,
    // A payload can deliberately use the same exit status; never infer
    // actual guard execution or failure identity from this hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    guard_stage_hint: Option<&'static str>,
}
impl PostJobDiagnostic {
    pub(super) fn not_loaded() -> Self {
        Self {
            schema: 1,
            unit_phase: "not_loaded",
            result: None,
            main_pid_present: None,
            control_pid_present: None,
            invocation_present: None,
            job_idle: None,
            exec_main_kind: None,
            exec_main_code: None,
            exec_main_status: None,
            guard_stage_hint: None,
        }
    }
    // Missing, wrongly typed or invalid optional diagnostic status fields
    // do not become an additional predicate for the existing checker.
    // The caller already checked this exact bounded message and Unit.
    pub(super) fn from_verified_reply(observed: &LoadedObservation, reply: &Message) -> Self {
        let mut diagnostic = Self {
            schema: 1,
            unit_phase: match observed.unit().phase() {
                UnitPhase::Inactive => "inactive",
                UnitPhase::Running => "running",
                UnitPhase::Failed => "failed",
                UnitPhase::Transitional => "transitional",
            },
            result: None,
            main_pid_present: Some(observed.main_pid() != 0),
            control_pid_present: Some(observed.control_pid() != 0),
            invocation_present: Some(*observed.unit().invocation_id() != [0; 16]),
            job_idle: Some(observed.unit().job() == Job::Idle),
            exec_main_kind: None,
            exec_main_code: None,
            exec_main_status: None,
            guard_stage_hint: None,
        };
        if let Ok(mut p) = Properties::decode(reply) {
            diagnostic.result = p
                .take::<String>("Result")
                .ok()
                .and_then(|raw| post_job_result(&raw));
            if let (Ok(code), Ok(status)) = (
                p.take::<i32>("ExecMainCode"),
                p.take::<i32>("ExecMainStatus"),
            ) && let Some(kind) = post_job_exec_kind(code, status)
            {
                diagnostic.exec_main_kind = Some(kind);
                diagnostic.exec_main_code = Some(code);
                diagnostic.exec_main_status = Some(status);
                if code == libc::CLD_EXITED {
                    diagnostic.guard_stage_hint = post_job_guard_stage_hint(status);
                }
            }
        }
        diagnostic
    }
}
// Return only fixed known labels, never the actual arbitrary reply text.
fn post_job_result(value: &str) -> Option<&'static str> {
    Some(match value {
        "success" => "success",
        "resources" => "resources",
        "protocol" => "protocol",
        "timeout" => "timeout",
        "exit-code" => "exit-code",
        "signal" => "signal",
        "core-dump" => "core-dump",
        "watchdog" => "watchdog",
        "start-limit-hit" => "start-limit-hit",
        "oom-kill" => "oom-kill",
        "exec-condition" => "exec-condition",
        "skipped" => "skipped",
        _ => return None,
    })
}
fn post_job_exec_kind(code: i32, status: i32) -> Option<&'static str> {
    // v257 BUS_EXEC_STATUS_VTABLE returns the actual int32 siginfo code
    // and status. An unset ExecStatus is zero-initialized; a death is
    // CLD_EXITED/KILLED/DUMPED. Do not report arbitrary integers.
    match (code, status) {
        (0, 0) => Some("not_reported"),
        (libc::CLD_EXITED, 0..=255) => Some("exited"),
        (libc::CLD_KILLED, 1..=64) => Some("killed"),
        (libc::CLD_DUMPED, 1..=64) => Some("dumped"),
        _ => None,
    }
}

// Stable diagnostic label map from the guard Stage v1 fixed exit codes.
// An executed package can return precisely the same code; only a native
// observed executable pin identifies the guard or payload.
fn post_job_guard_stage_hint(status: i32) -> Option<&'static str> {
    Some(match status {
        64 => "deadline_arm",
        65 => "arguments",
        66 => "initial_descriptors",
        67 => "root",
        68 => "proc",
        69 => "initial_credentials",
        70 => "initial_deadline",
        71 => "mount_topology",
        72 => "mount_code",
        73 => "mount_state",
        74 => "mount_config",
        75 => "mount_code_metadata",
        76 => "mount_state_metadata",
        77 => "mount_config_metadata",
        78 => "mount_guard",
        79 => "mount_distinct",
        80 => "mount_proc",
        81 => "mount_sys",
        82 => "mount_cgroup",
        83 => "mount_run",
        84 => "mount_tmp",
        85 => "mount_dev",
        86 => "mount_required_masks",
        87 => "mount_api_inventory",
        88 => "mount_incoming",
        89 => "mount_os_release",
        90 => "mount_run_contents",
        91 => "mount_device_contents",
        92 => "mount_epoch",
        93 => "initial_resources",
        94 => "inherited_network",
        95 => "guard_artifact",
        96 => "entry_artifact",
        97 => "pre_filter_deadline",
        98 => "filter_install",
        99 => "filter_probe",
        100 => "final_credentials",
        101 => "final_resources",
        102 => "final_mount_epoch",
        103 => "final_code_metadata",
        104 => "final_state_metadata",
        105 => "final_config_metadata",
        106 => "final_os_release",
        107 => "final_descriptors",
        108 => "final_deadline",
        109 => "exec",
        110 => "mountinfo_read",
        111 => "mountinfo_bounds",
        112 => "mount_row_count",
        113 => "mount_row_grammar",
        114 => "mount_numeric",
        115 => "mount_root_path",
        116 => "mount_target_path",
        117 => "mount_options",
        118 => "mount_propagation",
        119 => "mount_duplicate_id",
        120 => "mount_duplicate_path",
        121 => "mount_root_missing",
        122 => "mount_root_parent",
        123 => "mount_ancestor",
        124 => "mount_parent_mismatch",
        125 => "final_v2_masks",
        _ => return None,
    })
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
    // Exact already-validated guard invocation. All variable directives
    // in this fixed template derive from these tokens; the other manager
    // properties were checked separately. No local or payload authority.
    configuration_argv: Vec<String>,
    // Retain dynamic manager reports in the historical observation lane.
    // C3/positive observations preserve their original equality semantics
    // and independently validate the positive resource ceiling.
    historical_effective: Option<HistoricalEffective>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HistoricalEffective {
    pub(super) memory_max_bytes: u64,
    pub(super) tasks_max: u64,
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
    pub(super) fn configuration_argv(&self) -> &[String] {
        &self.configuration_argv
    }
    #[cfg(test)]
    pub(super) fn historical_effective(&self) -> Option<HistoricalEffective> {
        self.historical_effective
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ServiceObservation {
    Positive,
    HistoricalReduction,
}
pub(super) fn check_service_reply(
    expectation: &ManagerExpectation<'_>,
    unit: UnitObservation,
    reply: &Message,
) -> Checked<LoadedObservation> {
    check_service_reply_inner(expectation, unit, reply, ServiceObservation::Positive)
}
/// Passive historical observation/reduction only. A live effective parent
/// cgroup limit may drift, but must not become a prerequisite to stop the
/// exact owned invocation. All static template and process identity checks
/// are identical; actual native ownership/PIDFD/cgroup proof is separate.
pub(super) fn check_historical_service_reply(
    expectation: &ManagerExpectation<'_>,
    unit: UnitObservation,
    reply: &Message,
) -> Checked<LoadedObservation> {
    check_service_reply_inner(
        expectation,
        unit,
        reply,
        ServiceObservation::HistoricalReduction,
    )
}
fn check_service_reply_inner(
    expectation: &ManagerExpectation<'_>,
    unit: UnitObservation,
    reply: &Message,
    lane: ServiceObservation,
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
    let [(path, argv, flags, ..)] = start.as_slice() else {
        return Err(CheckError::Mismatch("ExecStartEx"));
    };
    if path != GUARD_PATH || *argv != expectation.argv() || !flags.is_empty() {
        return Err(CheckError::Mismatch("ExecStartEx"));
    }
    let configuration_argv = argv.clone();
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
        expectation
            .template()
            .masked_paths()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    )?;
    p.equal("FileDescriptorStoreMax", 0u32)?;
    p.equal("NFileDescriptorStore", 0u32)?;
    p.equal("CapabilityBoundingSet", 0u64)?;
    p.equal("AmbientCapabilities", 0u64)?;
    p.equal("RestrictNamespaces", 0u64)?;
    p.equal("MountFlags", libc::MS_SLAVE)?;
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
        if lane == ServiceObservation::Positive {
            if effective_memory == 0 || effective_memory > expectation.memory_max_bytes() {
                return Err(CheckError::Mismatch("EffectiveMemoryMax"));
            }
            if effective_tasks == 0 || effective_tasks > u64::from(expectation.tasks_max()) {
                return Err(CheckError::Mismatch("EffectiveTasksMax"));
            }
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
        configuration_argv,
        historical_effective: (lane == ServiceObservation::HistoricalReduction).then_some(
            HistoricalEffective {
                memory_max_bytes: effective_memory,
                tasks_max: effective_tasks,
            },
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::activation_plan::{test_activation_plan, test_activation_plan_v2};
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
        texts(
            &mut p,
            "InaccessiblePaths",
            expectation.template().masked_paths(),
        );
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
        put(&mut p, "MountFlags", libc::MS_SLAVE);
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
        assert_eq!(got.configuration_argv(), expectation.argv());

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
    fn historical_v1_and_v2_manager_expectations_never_mix_masks_or_protocol() {
        let old = test_activation_plan();
        let new = test_activation_plan_v2();
        let v1 = old.manager_expectation();
        let v2 = new.manager_expectation();
        let key = UnitKey::from_id(v1.id()).unwrap();
        for (expected, foreign) in [(&v1, &v2), (&v2, &v1)] {
            let mut m = service_map(expected);
            let check =
                |m: &PropertyMap| check_service_reply(expected, observation(&key), &reply(m));
            assert!(check(&m).is_ok());
            texts(
                &mut m,
                "InaccessiblePaths",
                foreign.template().masked_paths(),
            );
            assert_eq!(
                check(&m).unwrap_err(),
                CheckError::Mismatch("InaccessiblePaths")
            );
            let mut m = service_map(expected);
            let command: ExecCommand = (
                GUARD_PATH.to_owned(),
                foreign.argv(),
                Vec::new(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            );
            put(&mut m, "ExecStartEx", vec![command]);
            assert_eq!(check(&m).unwrap_err(), CheckError::Mismatch("ExecStartEx"));
        }
    }

    #[test]
    fn reference_baseline_normalizes_only_fresh_exact_owned_start() {
        use super::super::{
            activation_plan::ActivationRecord,
            manager_jobs::Operation,
            manager_transport::{ReferenceBaseline, reference_baseline},
        };
        let plan = test_activation_plan();
        let record = ActivationRecord::from_generated(&plan).unwrap();
        let expectation = record.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let fresh = check_service_reply(
            &expectation,
            observation(&key),
            &reply(&service_map(&expectation)),
        )
        .unwrap();
        assert_eq!(
            reference_baseline(&record, Operation::Start, None).unwrap(),
            ReferenceBaseline::FreshStart
        );
        assert_eq!(
            reference_baseline(&record, Operation::Start, Some(&fresh)).unwrap(),
            ReferenceBaseline::FreshStart
        );
        assert!(reference_baseline(&record, Operation::Stop, None).is_err());
        assert!(reference_baseline(&record, Operation::Stop, Some(&fresh)).is_err());
        assert!(reference_baseline(&record, Operation::TryRestart, None).is_err());
        assert!(reference_baseline(&record, Operation::TryRestart, Some(&fresh)).is_err());
        let mut running_unit = unit_map(&key, FileState::Disabled);
        text(&mut running_unit, "ActiveState", "active");
        text(&mut running_unit, "SubState", "running");
        put(&mut running_unit, "InvocationID", vec![0x44u8; 16]);
        let running_unit_reply = reply(&running_unit);
        let running_unit =
            check_unit_reply(&key, FileState::Disabled, &running_unit_reply).unwrap();
        let mut running_service = service_map(&expectation);
        put(&mut running_service, "MainPID", 1234u32);
        put(&mut running_service, "UID", expectation.uid());
        put(&mut running_service, "GID", expectation.gid());
        text(&mut running_service, "ControlGroup", &key.cgroup_path());
        put(
            &mut running_service,
            "EffectiveMemoryMax",
            expectation.memory_max_bytes(),
        );
        put(
            &mut running_service,
            "EffectiveTasksMax",
            u64::from(expectation.tasks_max()),
        );
        let running =
            check_service_reply(&expectation, running_unit, &reply(&running_service)).unwrap();
        assert!(matches!(
            reference_baseline(&record, Operation::TryRestart, Some(&running)).unwrap(),
            ReferenceBaseline::Exact(_)
        ));
        super::super::manager_transport::check_restart_reservation_fixture(&record, &running);
        // A known failed Result cannot be positive restart authority even
        // when the rest of the typed manager process shape is running.
        text(&mut running_service, "Result", "exit-code");
        let failed_running = check_service_reply(
            &expectation,
            check_unit_reply(&key, FileState::Disabled, &running_unit_reply).unwrap(),
            &reply(&running_service),
        )
        .unwrap();
        assert!(reference_baseline(&record, Operation::TryRestart, Some(&failed_running)).is_err());
        assert!(reference_baseline(&record, Operation::Stop, Some(&failed_running)).is_ok());
        let mut failed_unit = unit_map(&key, FileState::Disabled);
        text(&mut failed_unit, "ActiveState", "failed");
        text(&mut failed_unit, "SubState", "failed");
        put(&mut failed_unit, "InvocationID", vec![0x33u8; 16]);
        let failed_unit =
            check_unit_reply(&key, FileState::Disabled, &reply(&failed_unit)).unwrap();
        let mut failed_service = service_map(&expectation);
        text(&mut failed_service, "Result", "exit-code");
        let failed =
            check_service_reply(&expectation, failed_unit, &reply(&failed_service)).unwrap();
        assert!(matches!(
            reference_baseline(&record, Operation::Start, Some(&failed)).unwrap(),
            ReferenceBaseline::Exact(_)
        ));
        assert!(reference_baseline(&record, Operation::TryRestart, Some(&failed)).is_err());
        let enabled = check_unit_reply(
            &key,
            FileState::Enabled,
            &reply(&unit_map(&key, FileState::Enabled)),
        )
        .unwrap();
        let enabled =
            check_service_reply(&expectation, enabled, &reply(&service_map(&expectation))).unwrap();
        assert!(reference_baseline(&record, Operation::Start, Some(&enabled)).is_err());
        let mut wrong = check_service_reply(
            &expectation,
            observation(&key),
            &reply(&service_map(&expectation)),
        )
        .unwrap();
        wrong.configuration_argv[1] = "foreign".to_owned();
        assert!(reference_baseline(&record, Operation::Start, Some(&wrong)).is_err());
    }

    #[test]
    fn historical_boot_baseline_is_exact_and_never_positive_enabled() {
        use super::super::{
            activation_plan::test_boot_aware_record,
            manager_jobs::Operation,
            manager_transport::{ReferenceBaseline, reference_baseline},
        };

        let enabled = test_boot_aware_record(true);
        let disabled = test_boot_aware_record(false);
        let key = UnitKey::from_id(enabled.id()).unwrap();
        assert_eq!(FileState::historical(&enabled), FileState::Enabled);
        assert_eq!(FileState::historical(&disabled), FileState::Disabled);
        // A genuine NotLoaded observation cannot bypass the explicit
        // current positive lane's disabled-only requirement.
        assert!(reference_baseline(&enabled, Operation::Start, None).is_err());
        assert!(reference_baseline(&enabled, Operation::TryRestart, None).is_err());
        assert_eq!(
            reference_baseline(&disabled, Operation::Start, None).unwrap(),
            ReferenceBaseline::FreshStart
        );

        let expected = enabled.manager_expectation();
        let running = |state: FileState| {
            let mut unit = unit_map(&key, state);
            text(&mut unit, "ActiveState", "active");
            text(&mut unit, "SubState", "running");
            put(&mut unit, "InvocationID", vec![0x44u8; 16]);
            let unit = check_unit_reply(&key, state, &reply(&unit)).unwrap();
            let mut service = service_map(&expected);
            put(&mut service, "MainPID", 1234u32);
            put(&mut service, "UID", expected.uid());
            put(&mut service, "GID", expected.gid());
            text(&mut service, "ControlGroup", &key.cgroup_path());
            put(
                &mut service,
                "EffectiveMemoryMax",
                expected.memory_max_bytes(),
            );
            put(
                &mut service,
                "EffectiveTasksMax",
                u64::from(expected.tasks_max()),
            );
            check_historical_service_reply(&expected, unit, &reply(&service)).unwrap()
        };
        let active_enabled = running(FileState::Enabled);
        let active_disabled = running(FileState::Disabled);

        // The same immutable activation plan/unit can have distinct
        // validated standing boot configuration. Historic Stop alone
        // may use the exactly matching enabled actual manager view.
        assert!(matches!(
            reference_baseline(&enabled, Operation::Stop, Some(&active_enabled)).unwrap(),
            ReferenceBaseline::Exact(_)
        ));
        assert!(reference_baseline(&enabled, Operation::Start, Some(&active_enabled)).is_err());
        assert!(
            reference_baseline(&enabled, Operation::TryRestart, Some(&active_enabled)).is_err()
        );
        assert!(reference_baseline(&enabled, Operation::Stop, Some(&active_disabled)).is_err());
        assert!(reference_baseline(&disabled, Operation::Stop, Some(&active_enabled)).is_err());
        assert!(matches!(
            reference_baseline(&disabled, Operation::Stop, Some(&active_disabled)).unwrap(),
            ReferenceBaseline::Exact(_)
        ));
        assert!(matches!(
            reference_baseline(&disabled, Operation::TryRestart, Some(&active_disabled)).unwrap(),
            ReferenceBaseline::Exact(_)
        ));
        let fresh_enabled = check_historical_service_reply(
            &expected,
            check_unit_reply(
                &key,
                FileState::Enabled,
                &reply(&unit_map(&key, FileState::Enabled)),
            )
            .unwrap(),
            &reply(&service_map(&expected)),
        )
        .unwrap();
        assert!(reference_baseline(&enabled, Operation::Start, Some(&fresh_enabled)).is_err());
        assert!(matches!(
            super::super::manager_jobs::before(Operation::Stop, &fresh_enabled),
            super::super::manager_jobs::Preflight::NotRunningNeedsEmptyCgroup(_)
        ));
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
    fn start_dependency_keys_are_native_bound_and_exact_active_idle() {
        let plan = test_activation_plan();
        let key = UnitKey::from_id(plan.manager_expectation().id()).unwrap();
        let unit = observation(&key);
        let actual = ["-.mount".to_owned(), "var.mount".to_owned()];
        let keys = start_dependency_keys(&unit, &actual).unwrap();
        assert_eq!(
            start_plan_dependency_keys(&plan.manager_expectation(), None, &actual).unwrap(),
            keys
        );
        assert_eq!(
            start_plan_dependency_keys(&plan.manager_expectation(), Some(&unit), &actual).unwrap(),
            keys
        );
        assert!(
            start_plan_dependency_keys(
                &plan.manager_expectation(),
                None,
                &["-.mount".into(), "foreign.mount".into()]
            )
            .is_err()
        );
        assert!(
            start_plan_dependency_keys(
                &plan.manager_expectation(),
                Some(&unit),
                &["-.mount".into()]
            )
            .is_err()
        );
        assert!(keys.last().unwrap().is_shutdown());
        assert!(keys[..keys.len() - 1].iter().all(|k| !k.is_shutdown()));
        assert_eq!(
            keys.iter().map(DependencyKey::name).collect::<Vec<_>>(),
            [
                "system.slice",
                "sysinit.target",
                "-.mount",
                "var.mount",
                "shutdown.target"
            ]
        );
        assert_eq!(
            keys[2].object_path(),
            "/org/freedesktop/systemd1/unit/_2d_2emount"
        );
        assert!(start_dependency_keys(&unit, &["-.mount".into(), "foreign.mount".into()]).is_err());
        assert!(start_dependency_keys(&unit, &["-.mount".into()]).is_err());
        for key in &keys {
            let mut map = PropertyMap::new();
            text(&mut map, "Id", key.name());
            texts(&mut map, "Names", &[key.name()]);
            text(&mut map, "Following", "");
            text(&mut map, "LoadState", "loaded");
            text(&mut map, "FreezerState", "running");
            put(&mut map, "LoadError", (String::new(), String::new()));
            put(
                &mut map,
                "Job",
                (0u32, OwnedObjectPath::try_from("/").unwrap()),
            );
            let (active, sub) = match key.phase {
                DependencyPhase::ActiveTargetOrSlice => ("active", "active"),
                DependencyPhase::ActiveMount => ("active", "mounted"),
                DependencyPhase::InactiveShutdown => ("inactive", "dead"),
            };
            text(&mut map, "ActiveState", active);
            text(&mut map, "SubState", sub);
            assert!(check_start_dependency_reply(key, &reply(&map)).is_ok());
            text(&mut map, "ActiveState", "activating");
            assert_eq!(
                check_start_dependency_reply(key, &reply(&map)),
                Err(CheckError::Mismatch("ActiveState"))
            );
            text(&mut map, "ActiveState", active);
            put(
                &mut map,
                "Job",
                (
                    8u32,
                    OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/8").unwrap(),
                ),
            );
            assert_eq!(
                check_start_dependency_reply(key, &reply(&map)),
                Err(CheckError::Mismatch("Job"))
            );
            put(
                &mut map,
                "Job",
                (0u32, OwnedObjectPath::try_from("/").unwrap()),
            );
            texts(&mut map, "Names", &[key.name(), "foreign.target"]);
            assert_eq!(
                check_start_dependency_reply(key, &reply(&map)),
                Err(CheckError::Mismatch("Names"))
            );
        }
    }

    #[test]
    fn fixed_boot_target_accepts_only_actual_canonical_known_aliases() {
        let [multi, shutdown] = boot_target_keys();
        assert_eq!(multi.name(), "multi-user.target");
        assert_eq!(
            multi.object_path(),
            "/org/freedesktop/systemd1/unit/multi_2duser_2etarget"
        );
        assert_eq!(shutdown.name(), "shutdown.target");
        assert_eq!(
            shutdown.object_path(),
            "/org/freedesktop/systemd1/unit/shutdown_2etarget"
        );
        let target = |key: &DependencyKey, names: &[&str]| {
            let mut map = PropertyMap::new();
            text(&mut map, "Id", key.name());
            texts(&mut map, "Names", names);
            text(&mut map, "Following", "");
            text(&mut map, "LoadState", "loaded");
            text(&mut map, "FreezerState", "running");
            put(&mut map, "LoadError", (String::new(), String::new()));
            put(
                &mut map,
                "Job",
                (0u32, OwnedObjectPath::try_from("/").unwrap()),
            );
            let (active, sub) = if key.is_shutdown() {
                ("inactive", "dead")
            } else {
                ("active", "active")
            };
            text(&mut map, "ActiveState", active);
            text(&mut map, "SubState", sub);
            map
        };
        let mut map = target(
            &multi,
            &[
                "runlevel4.target",
                "multi-user.target",
                "default.target",
                "runlevel2.target",
                "runlevel3.target",
            ],
        );
        assert_eq!(
            check_boot_target_reply(&multi, &reply(&map)).unwrap(),
            [
                "default.target",
                "runlevel2.target",
                "runlevel3.target",
                "runlevel4.target"
            ]
        );
        // The regular Start dependency checker is still strict singleton.
        assert_eq!(
            check_start_dependency_reply(&multi, &reply(&map)),
            Err(CheckError::Mismatch("Names"))
        );
        texts(&mut map, "Names", &["multi-user.target"]);
        assert!(
            check_boot_target_reply(&multi, &reply(&map))
                .unwrap()
                .is_empty()
        );
        assert!(check_start_dependency_reply(&multi, &reply(&map)).is_ok());
        for bad in [
            vec![],
            vec!["default.target"],
            vec!["multi-user.target", "multi-user.target"],
            vec!["multi-user.target", "runlevel3.target", "runlevel3.target"],
            vec!["multi-user.target", "graphical.target"],
            vec!["multi-user.target", "runlevel5.target"],
            vec!["multi-user.target", "DEFAULT.target"],
            vec!["multi-user.target", ""],
            vec![
                "multi-user.target",
                "default.target",
                "runlevel2.target",
                "runlevel3.target",
                "runlevel4.target",
                "foreign.target",
            ],
        ] {
            assert_eq!(
                check_boot_target_reply(&multi, &reply(&target(&multi, &bad))),
                Err(CheckError::Mismatch("Names"))
            );
        }
        for (property, value) in [
            ("Id", "default.target"),
            ("Following", "other.target"),
            ("LoadState", "masked"),
            ("FreezerState", "frozen"),
            ("ActiveState", "inactive"),
            ("SubState", "dead"),
        ] {
            let mut map = target(&multi, &["multi-user.target", "default.target"]);
            text(&mut map, property, value);
            assert!(check_boot_target_reply(&multi, &reply(&map)).is_err());
        }
        let mut map = target(&multi, &["multi-user.target"]);
        put(
            &mut map,
            "Job",
            (
                1u32,
                OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").unwrap(),
            ),
        );
        assert_eq!(
            check_boot_target_reply(&multi, &reply(&map)),
            Err(CheckError::Mismatch("Job"))
        );
        let mut map = target(&multi, &["multi-user.target"]);
        put(
            &mut map,
            "LoadError",
            (
                "org.freedesktop.systemd1.Error".to_owned(),
                "test".to_owned(),
            ),
        );
        assert_eq!(
            check_boot_target_reply(&multi, &reply(&map)),
            Err(CheckError::Mismatch("LoadError"))
        );
        let mut map = target(&multi, &["multi-user.target"]);
        text(&mut map, "Names", "multi-user.target");
        assert_eq!(
            check_boot_target_reply(&multi, &reply(&map)),
            Err(CheckError::WrongType("Names"))
        );
        let mut map = target(&shutdown, &["shutdown.target"]);
        assert!(check_start_dependency_reply(&shutdown, &reply(&map)).is_ok());
        assert_eq!(
            check_boot_target_reply(&shutdown, &reply(&map)),
            Err(CheckError::InvalidIdentity)
        );
        text(&mut map, "ActiveState", "active");
        assert!(check_start_dependency_reply(&shutdown, &reply(&map)).is_err());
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
    fn post_job_diagnostic_is_bounded_and_does_not_change_loaded_acceptance() {
        let plan = test_activation_plan();
        let expectation = plan.manager_expectation();
        let key = UnitKey::from_id(expectation.id()).unwrap();
        let mut u = unit_map(&key, FileState::Disabled);
        text(&mut u, "ActiveState", "failed");
        text(&mut u, "SubState", "failed");
        put(&mut u, "InvocationID", vec![0x55u8; 16]);
        let observe = |m: &PropertyMap| {
            let unit = check_unit_reply(&key, FileState::Disabled, &reply(&u)).unwrap();
            let message = reply(m);
            let loaded = check_service_reply(&expectation, unit, &message).unwrap();
            PostJobDiagnostic::from_verified_reply(&loaded, &message)
        };
        let mut m = service_map(&expectation);
        text(&mut m, "Result", "exit-code");
        put(&mut m, "ExecMainCode", libc::CLD_EXITED);
        put(&mut m, "ExecMainStatus", 126i32);
        let failure = observe(&m);
        assert_eq!(failure.unit_phase, "failed");
        assert_eq!(failure.result, Some("exit-code"));
        assert_eq!(failure.main_pid_present, Some(false));
        assert_eq!(failure.control_pid_present, Some(false));
        assert_eq!(failure.invocation_present, Some(true));
        assert_eq!(failure.job_idle, Some(true));
        assert_eq!(failure.exec_main_kind, Some("exited"));
        assert_eq!(failure.exec_main_code, Some(libc::CLD_EXITED));
        assert_eq!(failure.exec_main_status, Some(126));
        assert!(failure.guard_stage_hint.is_none()); // Historical guard or arbitrary payload.
        for (status, expected) in [
            (64, Some("deadline_arm")),
            (83, Some("mount_run")),
            (109, Some("exec")),
            (63, None),
            (110, Some("mountinfo_read")),
            (120, Some("mount_duplicate_path")),
            (124, Some("mount_parent_mismatch")),
            (125, Some("final_v2_masks")),
            (126, None),
        ] {
            put(&mut m, "ExecMainStatus", status);
            assert_eq!(observe(&m).guard_stage_hint, expected);
        }
        put(&mut m, "ExecMainCode", libc::CLD_KILLED);
        put(&mut m, "ExecMainStatus", 64i32);
        assert!(observe(&m).guard_stage_hint.is_none());
        for (code, status, expected) in [
            (0, 0, Some("not_reported")),
            (libc::CLD_EXITED, 255, Some("exited")),
            (libc::CLD_KILLED, 9, Some("killed")),
            (libc::CLD_DUMPED, 11, Some("dumped")),
            (0, 1, None),
            (libc::CLD_EXITED, -1, None),
            (libc::CLD_EXITED, 256, None),
            (libc::CLD_KILLED, 0, None),
            (libc::CLD_DUMPED, 65, None),
            (libc::CLD_STOPPED, 19, None),
        ] {
            put(&mut m, "ExecMainCode", code);
            put(&mut m, "ExecMainStatus", status);
            let got = observe(&m);
            assert_eq!(got.exec_main_kind, expected);
            assert_eq!(got.exec_main_code, expected.map(|_| code));
            assert_eq!(got.exec_main_status, expected.map(|_| status));
        }
        // Invalid or missing optional diagnostic fields remain unknown;
        // the same ordinary owned static checker still accepts the reply.
        put(&mut m, "ExecMainStatus", 0u32);
        assert!(observe(&m).exec_main_status.is_none());
        m.remove("ExecMainCode");
        assert!(observe(&m).exec_main_code.is_none());
        assert_eq!(post_job_result("raw value must not escape"), None);
        assert_eq!(PostJobDiagnostic::not_loaded().unit_phase, "not_loaded");
        assert!(PostJobDiagnostic::not_loaded().result.is_none());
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
        assert_eq!(got.historical_effective(), None);
        put(
            &mut s,
            "EffectiveMemoryMax",
            expectation.memory_max_bytes() + 1,
        );
        assert_eq!(
            check_service_reply(&expectation, get_unit(), &reply(&s)).unwrap_err(),
            CheckError::Mismatch("EffectiveMemoryMax")
        );
        // Historical exact ownership can still be reduced despite
        // dynamic effective resource drift. Report it, don't suppress it.
        put(&mut s, "EffectiveTasksMax", u64::MAX);
        let historical =
            check_historical_service_reply(&expectation, get_unit(), &reply(&s)).unwrap();
        assert_eq!(
            historical.historical_effective(),
            Some(HistoricalEffective {
                memory_max_bytes: expectation.memory_max_bytes() + 1,
                tasks_max: u64::MAX,
            })
        );
        assert_eq!(historical.main_pid(), 555);
        put(&mut s, "MemoryMax", u64::MAX);
        assert_eq!(
            check_historical_service_reply(&expectation, get_unit(), &reply(&s)).unwrap_err(),
            CheckError::Mismatch("MemoryMax")
        );
        put(&mut s, "MemoryMax", expectation.memory_max_bytes());
        put(&mut s, "UID", 0u32);
        for check in [check_service_reply, check_historical_service_reply] {
            assert_eq!(
                check(&expectation, get_unit(), &reply(&s)).unwrap_err(),
                CheckError::Mismatch("UID/GID")
            );
        }
        put(&mut s, "UID", expectation.uid());
        text(&mut s, "ControlGroup", "/foreign");
        assert_eq!(
            check_historical_service_reply(&expectation, get_unit(), &reply(&s)).unwrap_err(),
            CheckError::Mismatch("ControlGroup")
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

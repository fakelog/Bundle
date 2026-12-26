//! Pure service-v1 activation proposal. The caller must first authenticate
//! the exact installed record, policy, dedicated account, guard binary and
//! immutable artifact. Rendering performs no I/O and confers no authority
//! to install a unit, reload systemd, start, or enable a service.
use bundle_core::{
    Result,
    service::{self, Manifest, Network, Resources},
};
use bundle_format::service::VerifiedServiceSnapshot;
use bundle_fs::tree;
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use sha2::{Digest, Sha256};

// Strict historical codec: no persisted positive activation authority.
mod record;
#[allow(unused_imports)]
pub(super) use record::{
    ActivationRecord, BootGrant, MAX_ACTIVATION_RECORD_BYTES, MAX_DEFINITION_UNIT_BYTES,
};

#[cfg(test)]
#[allow(unused_imports)]
pub(super) use record::test_boot_aware_record;

const IDENTITY_DOMAIN: &[u8] = b"Bundle.ServiceIdentity.v1\0";
const PLAN_DOMAIN: &[u8] = b"Bundle.ServiceActivationPlan.v1\0";
// The wire names, frozen renderer and exact manager expectation are
// historical evidence. Never infer a template from a guard hash or argv.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(in crate::service) enum Template {
    #[serde(rename = "root-directory-offline-v1")]
    OfflineV1,
    #[serde(rename = "root-directory-offline-v2")]
    OfflineV2,
}
impl<'de> Deserialize<'de> for Template {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(de)?;
        match value.as_str() {
            "root-directory-offline-v1" => Ok(Self::OfflineV1),
            "root-directory-offline-v2" => Ok(Self::OfflineV2),
            _ => Err(D::Error::custom("unsupported service activation template")),
        }
    }
}
impl Template {
    fn guard_protocol(self) -> &'static str {
        match self {
            Self::OfflineV1 => "v1",
            Self::OfflineV2 => "v2",
        }
    }
    // The exact literal order is shared by the renderer and the typed
    // systemd getter comparison; no author-selected paths or fallback.
    pub(super) fn masked_paths(self) -> &'static [&'static str] {
        match self {
            Self::OfflineV1 => &[
                "+/dev/shm",
                "+/dev/pts",
                "-+/dev/mqueue",
                "-+/dev/hugepages",
            ],
            Self::OfflineV2 => &[
                "+/dev/shm",
                "+/dev/pts",
                "-+/dev/mqueue",
                "-+/dev/hugepages",
                "+/proc/sys",
                "-+/sys/kernel/security",
                "-+/sys/fs/pstore",
                "-+/sys/fs/fuse/connections",
                "-+/sys/kernel/config",
                "-+/dev/ptmx",
            ],
        }
    }
}
const MEMORY_PAGE_BYTES: u64 = 4096;
// Frozen v1 historical entry contract: minimum guard/ELF header size and
// exact S1 empty mount placeholders and required real directories. Their
// explicit parents also cannot be regular file entries in a valid tree.
const MIN_ENTRY_BYTES: u64 = 64;
const V1_EMPTY_DIRECTORIES: &[&str] = &[
    "dev",
    "proc",
    "sys",
    "run",
    "tmp",
    "var/tmp",
    "var/lib/bundle-state",
    "etc/bundle-config",
    "home",
    "root",
];
const V1_REAL_DIRECTORIES: &[&str] = &[
    "usr", "bin", "lib", "sbin", "lib64", "var", "var/lib", "etc",
];
const MIN_NOFILE: u32 = 32;
const MAX_NOFILE: u32 = 4096;

/// Borrowed projection of an exact dedicated account. The activation
/// transaction must still prove local account/group custody and uniqueness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AccountEvidence<'a> {
    pub name: &'a str,
    pub uid: u32,
    pub gid: u32,
}

/// Selected fields from the authenticated, exact installed-record bytes.
/// No independent manifest or record serialization can replace record_sha256.
#[derive(Clone, Copy)]
pub(super) struct InstalledEvidence<'a> {
    pub id: &'a str,
    pub token: &'a str,
    pub sha256: &'a str,
    pub publisher: &'a str,
    pub manifest_sha256: &'a str,
    pub artifact_sha256: &'a str,
    pub record_sha256: &'a str,
    pub installed_policy_sha256: &'a str,
    pub account: AccountEvidence<'a>,
    pub resources: &'a Resources,
    pub limit_nofile: u32,
}

/// Projection from the current, independently authenticated policy bytes.
/// The adapter selects one exact approval, not a guessed signer or digest.
/// A changed policy is not an installed-code change: it must independently
/// approve this exact artifact and account before a new activation review.
#[derive(Clone, Copy)]
pub(super) struct CurrentPolicyEvidence<'a> {
    pub id: &'a str,
    pub policy_sha256: &'a str,
    pub account: AccountEvidence<'a>,
    pub approved_sha256: &'a str,
    pub approved_publisher: &'a str,
    pub cpu_quota_percent: u32,
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
    pub limit_nofile: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    name: String,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanBody {
    schema: u32,
    operation: String,
    template: Template,
    id: String,
    token: String,
    sha256: String,
    publisher: String,
    artifact_sha256: String,
    manifest_sha256: String,
    installed_record_sha256: String,
    installed_policy_sha256: String,
    current_policy_sha256: String,
    // Opaque versioned witness hash from the actual held native authority.
    // Equal file bytes alone cannot identify a replaced root or directory.
    authority_sha256: String,
    #[serde(deserialize_with = "record::object")]
    account: Account,
    // These are the signed requested resources, which must also equal the
    // installed record. The effective page-rounded ceiling is separate.
    resources: Resources,
    effective_memory_max_bytes: u64,
    memory_page_bytes: u64,
    installed_limit_nofile: u32,
    limit_nofile: u32,
    entrypoint: String,
    entry_sha256: String,
    entry_len: u64,
    guard_sha256: String,
    unit_name: String,
    unit_contents: String,
    unit_sha256: String,
    boot_authorized: bool,
}

#[derive(Serialize)]
pub(super) struct ActivationPlan {
    #[serde(flatten)]
    body: PlanBody,
    activation_plan_sha256: String,
}
impl ActivationPlan {
    pub fn sha256(&self) -> &str {
        &self.activation_plan_sha256
    }

    pub fn unit_name(&self) -> &str {
        &self.body.unit_name
    }

    pub fn unit_contents(&self) -> &str {
        &self.body.unit_contents
    }

    /// Read-only typed projection of the actual checked generator body.
    /// No public constructor or parsing of arbitrary unit text.
    pub(super) fn manager_expectation(&self) -> ManagerExpectation<'_> {
        ManagerExpectation(&self.body)
    }
}

/// The fixed expectation for a later manager observation. This does not
/// assert that the unit is installed or that the manager is authenticated.
pub(super) struct ManagerExpectation<'a>(&'a PlanBody);

impl ManagerExpectation<'_> {
    pub(super) fn template(&self) -> Template {
        self.0.template
    }
    pub(super) fn id(&self) -> &str {
        &self.0.id
    }
    pub(super) fn token(&self) -> &str {
        &self.0.token
    }
    pub(super) fn unit_name(&self) -> &str {
        &self.0.unit_name
    }
    pub(super) fn digest(&self) -> &str {
        &self.0.sha256
    }
    pub(super) fn publisher(&self) -> &str {
        &self.0.publisher
    }
    pub(super) fn installed_record_sha256(&self) -> &str {
        &self.0.installed_record_sha256
    }
    pub(super) fn artifact_sha256(&self) -> &str {
        &self.0.artifact_sha256
    }
    pub(super) fn manifest_sha256(&self) -> &str {
        &self.0.manifest_sha256
    }
    pub(super) fn signed_resources(&self) -> &Resources {
        &self.0.resources
    }
    pub(super) fn account_name(&self) -> &str {
        &self.0.account.name
    }
    pub(super) fn uid(&self) -> u32 {
        self.0.account.uid
    }
    pub(super) fn gid(&self) -> u32 {
        self.0.account.gid
    }
    pub(super) fn root_directory(&self) -> String {
        format!("/var/lib/bundle-services/objects/{}/root", self.0.sha256)
    }
    pub(super) fn state_source(&self) -> String {
        format!("/var/lib/bundle-services/data/{}", self.0.token)
    }
    pub(super) fn config_source(&self) -> String {
        format!("/etc/bundle-services/config/{}", self.0.token)
    }
    pub(super) fn cpu_quota_percent(&self) -> u32 {
        self.0.resources.cpu_quota_percent
    }
    pub(super) fn memory_max_bytes(&self) -> u64 {
        self.0.effective_memory_max_bytes
    }
    pub(super) fn tasks_max(&self) -> u32 {
        self.0.resources.tasks_max
    }
    pub(super) fn limit_nofile(&self) -> u32 {
        self.0.limit_nofile
    }

    pub(super) fn entrypoint(&self) -> &str {
        &self.0.entrypoint
    }
    pub(super) fn entry_sha256(&self) -> &str {
        &self.0.entry_sha256
    }
    pub(super) fn entry_len(&self) -> u64 {
        self.0.entry_len
    }
    pub(super) fn guard_sha256(&self) -> &str {
        &self.0.guard_sha256
    }

    pub(super) fn argv(&self) -> Vec<String> {
        guard_arguments(
            self.template(),
            &self.0.sha256,
            &self.0.token,
            self.0.account.uid,
            self.0.account.gid,
            &self.0.entrypoint,
            &self.0.entry_sha256,
            self.0.entry_len,
            &self.0.guard_sha256,
            self.cpu_quota_percent(),
            self.memory_max_bytes(),
            self.tasks_max(),
            self.limit_nofile(),
        )
        .into()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn valid_sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn identity_token(id: &str) -> Result<String> {
    service::validate_id(id)?;
    let mut h = Sha256::new();
    h.update(IDENTITY_DOMAIN);
    h.update(u32::try_from(id.len())?.to_be_bytes());
    h.update(id.as_bytes());
    Ok(hex(&h.finalize()))
}
fn valid_id_number(id: u32) -> bool {
    (1..=65533).contains(&id)
}

// The versioned frame is exact: ASCII domain plus NUL, then a u32 big-endian
// byte length and compact UTF-8 JSON of the fixed-order PlanBody struct.
// No maps, floating-point numbers, time, or self-referential hash are used.
// This v1 frame is frozen for historical ActivationRecord verification.
// The body includes the literal unit bytes (including final newline), the
// independent unit digest and boot_authorized=false.
fn plan_hash(body: &PlanBody) -> Result<String> {
    let bytes = serde_json::to_vec(body)?;
    let mut h = Sha256::new();
    h.update(PLAN_DOMAIN);
    h.update(u32::try_from(bytes.len())?.to_be_bytes());
    h.update(&bytes);
    Ok(hex(&h.finalize()))
}

/// Render only from the actual immutable signed service artifact. The
/// installed/current-policy evidence and exact whole-artifact hash are
/// supplied by the private management transaction, which must hash the
/// same retained sealed artifact. The required opaque authority hash comes
/// from the actual retained store/record/policy/account/data/config/guard
/// and unit-target evidence, not a path spelling or synthesized default.
/// This pure module is not that transaction.
pub(super) fn generate(
    snapshot: &VerifiedServiceSnapshot,
    verified_artifact_sha256: &[u8; 32],
    installed: InstalledEvidence<'_>,
    current: CurrentPolicyEvidence<'_>,
    guard_sha256: &str,
    authority_sha256: &[u8; 32],
) -> Result<ActivationPlan> {
    let signer = snapshot.require_signed()?;
    let package = snapshot.package();
    // New definitions are always the narrower offline-v2. The older
    // frozen template remains only for exact historical records.
    render(
        Template::OfflineV2,
        package.manifest(),
        package.manifest_bytes(),
        package.digest(),
        signer,
        verified_artifact_sha256,
        package.plan(),
        installed,
        current,
        guard_sha256,
        authority_sha256,
    )
}

#[allow(clippy::too_many_arguments)]
fn render(
    template: Template,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    digest: &[u8; 32],
    signer: &[u8; 32],
    verified_artifact_sha256: &[u8; 32],
    plan: &tree::Plan,
    installed: InstalledEvidence<'_>,
    current: CurrentPolicyEvidence<'_>,
    guard_sha256: &str,
    authority_sha256: &[u8; 32],
) -> Result<ActivationPlan> {
    manifest.validate()?;
    service::validate_id(&manifest.id)?;
    activation_entrypoint(&manifest.entrypoint)?;
    let token = identity_token(&manifest.id)?;
    let digest = hex(digest);
    let publisher = hex(signer);
    let artifact_sha256 = hex(verified_artifact_sha256);
    let expected_account = format!("bsvc-{}", &token[..24]);
    for value in [
        installed.sha256,
        installed.publisher,
        installed.manifest_sha256,
        installed.artifact_sha256,
        installed.record_sha256,
        installed.installed_policy_sha256,
        current.policy_sha256,
        current.approved_sha256,
        current.approved_publisher,
        guard_sha256,
    ] {
        if !valid_sha(value) {
            return Err("expected exact lowercase service SHA-256 or publisher key".into());
        }
    }
    if installed.id != manifest.id
        || installed.token != token
        || installed.sha256 != digest
        || installed.publisher != publisher
        || installed.manifest_sha256 != sha256(manifest_bytes)
        || installed.artifact_sha256 != artifact_sha256
        || installed.resources != &manifest.resources
    {
        return Err("installed service record does not match the verified artifact".into());
    }
    if installed.account.name != expected_account
        || !valid_id_number(installed.account.uid)
        || !valid_id_number(installed.account.gid)
        || current.account != installed.account
        || current.id != manifest.id
        || current.approved_sha256 != digest
        || current.approved_publisher != publisher
    {
        return Err("current service policy must approve this exact artifact and account".into());
    }
    // Mirror the currently supported S1 request/S2 policy bounds. Do not
    // silently convert a signed request into a larger or alternative grant.
    let limits = Resources {
        network: Network::None,
        cpu_quota_percent: current.cpu_quota_percent,
        memory_max_bytes: current.memory_max_bytes,
        tasks_max: current.tasks_max,
    };
    limits.validate()?;
    if !(MIN_NOFILE..=MAX_NOFILE).contains(&installed.limit_nofile)
        || !(MIN_NOFILE..=MAX_NOFILE).contains(&current.limit_nofile)
    {
        return Err("invalid service nofile limit".into());
    }
    let requested = &manifest.resources;
    if requested.network != Network::None
        || requested.cpu_quota_percent > limits.cpu_quota_percent
        || requested.memory_max_bytes > limits.memory_max_bytes
        || requested.tasks_max > limits.tasks_max
    {
        return Err("signed service resources exceed the current policy ceiling".into());
    }
    // The guard must prove a 4096-byte host page size and the actual
    // resulting memory.max (not a combined memory-and-swap limit). Round
    // down so alignment never widens the signed request or current
    // policy ceiling. Retain both values.
    let effective_memory_max_bytes =
        requested.memory_max_bytes - requested.memory_max_bytes % MEMORY_PAGE_BYTES;
    let entry = plan.require_entry(&manifest.entrypoint)?;
    let file = entry.file().ok_or("missing verified service entrypoint")?;
    if !file.executable() || !(MIN_ENTRY_BYTES..=tree::MAX_DATA_BYTES).contains(&file.len()) {
        return Err("invalid verified service entrypoint range".into());
    }
    let entry_sha256 = hex(file.digest());
    let unit_name = format!("bundle-service-{token}.service");
    let unit_contents = unit(
        template,
        &manifest.id,
        &digest,
        &token,
        installed.account,
        &manifest.entrypoint,
        &entry_sha256,
        file.len(),
        guard_sha256,
        requested.cpu_quota_percent,
        effective_memory_max_bytes,
        requested.tasks_max,
        current.limit_nofile,
    );
    let unit_sha256 = sha256(unit_contents.as_bytes());
    let body = PlanBody {
        schema: 1,
        operation: "service_activation_plan".to_owned(),
        template,
        id: manifest.id.clone(),
        token,
        sha256: digest,
        publisher,
        artifact_sha256,
        manifest_sha256: installed.manifest_sha256.to_owned(),
        installed_record_sha256: installed.record_sha256.to_owned(),
        installed_policy_sha256: installed.installed_policy_sha256.to_owned(),
        current_policy_sha256: current.policy_sha256.to_owned(),
        authority_sha256: hex(authority_sha256),
        account: Account {
            name: installed.account.name.to_owned(),
            uid: installed.account.uid,
            gid: installed.account.gid,
        },
        resources: requested.clone(),
        effective_memory_max_bytes,
        memory_page_bytes: MEMORY_PAGE_BYTES,
        installed_limit_nofile: installed.limit_nofile,
        limit_nofile: current.limit_nofile,
        entrypoint: manifest.entrypoint.clone(),
        entry_sha256,
        entry_len: file.len(),
        guard_sha256: guard_sha256.to_owned(),
        unit_name,
        unit_contents,
        unit_sha256,
        boot_authorized: false,
    };
    let activation_plan_sha256 = plan_hash(&body)?;
    Ok(ActivationPlan {
        body,
        activation_plan_sha256,
    })
}

// The signed package format is more general than this fixed activation
// template. Do not propose an executable below the kernel-module mask.
fn activation_entrypoint(entrypoint: &str) -> Result<()> {
    service::validate_entrypoint(entrypoint)?;
    let inside = |dir: &str| {
        entrypoint == dir
            || entrypoint
                .strip_prefix(dir)
                .is_some_and(|tail| tail.starts_with('/'))
    };
    if inside("usr/lib/modules")
        || V1_EMPTY_DIRECTORIES.iter().any(|dir| inside(dir))
        || V1_REAL_DIRECTORIES.contains(&entrypoint)
    {
        return Err("service entrypoint is inaccessible in the activation template".into());
    }
    Ok(())
}

// Frozen per-template unit renderer and argv. Historical ActivationRecord
// validation retains v1 bytes exactly; v2 tightens only the fixed API masks
// and guard protocol token.
// Only called after the exact ASCII identifiers, digests, entrypoint and
// numeric limits have been validated. Every interpolated field has one
// literal token spelling: no custom unit fragments, user arguments, quotes,
// escaping, specifiers, environment expansion, path overrides or hooks.
// The same guarded command is the only ExecStart, even for a trusted key.
// The headless template masks named shm, pts, mqueue and hugepage paths;
// v2 additionally masks the whole proc/sys tree, four fixed optional
// sysfs API leaves and ptmx; the guard must qualify actual masks/absence
// and the safe ptmx alternative, never just these configured names.
// Deny named SysV/POSIX queue operations explicitly, not all IPC: anonymous
// pipes, mmap and threads are still supported subject to the actual filter.
// This is a proposed offline template, not proof of a host information airgap.
#[allow(clippy::too_many_arguments)]
fn guard_arguments(
    template: Template,
    digest: &str,
    token: &str,
    uid: u32,
    gid: u32,
    entrypoint: &str,
    entry_sha256: &str,
    entry_len: u64,
    guard_sha256: &str,
    cpu: u32,
    memory: u64,
    tasks: u32,
    nofile: u32,
) -> [String; 14] {
    [
        "/run/bundle-service-guard".into(),
        template.guard_protocol().into(),
        digest.into(),
        token.into(),
        uid.to_string(),
        gid.to_string(),
        entrypoint.into(),
        entry_sha256.into(),
        entry_len.to_string(),
        guard_sha256.into(),
        cpu.to_string(),
        memory.to_string(),
        tasks.to_string(),
        nofile.to_string(),
    ]
}

#[allow(clippy::too_many_arguments)]
fn unit(
    template: Template,
    id: &str,
    digest: &str,
    token: &str,
    account: AccountEvidence<'_>,
    entrypoint: &str,
    entry_sha256: &str,
    entry_len: u64,
    guard_sha256: &str,
    cpu: u32,
    memory: u64,
    tasks: u32,
    nofile: u32,
) -> String {
    let uid = account.uid;
    let gid = account.gid;
    let argv = guard_arguments(
        template,
        digest,
        token,
        uid,
        gid,
        entrypoint,
        entry_sha256,
        entry_len,
        guard_sha256,
        cpu,
        memory,
        tasks,
        nofile,
    )
    .join(" ");
    let masks = template.masked_paths().join(" ");
    format!(
        "[Unit]\n\
Description=Bundle service {id}\n\
\n\
[Service]\n\
Type=exec\n\
ExitType=main\n\
RemainAfterExit=no\n\
RootDirectory=/var/lib/bundle-services/objects/{digest}/root\n\
WorkingDirectory=/\n\
User={uid}\n\
Group={gid}\n\
DynamicUser=no\n\
SupplementaryGroups=\n\
SetLoginEnvironment=no\n\
Environment=BUNDLE_STATE=/var/lib/bundle-state\n\
Environment=BUNDLE_CONFIG=/etc/bundle-config\n\
StandardInput=null\n\
StandardOutput=journal\n\
StandardError=journal\n\
NotifyAccess=none\n\
FileDescriptorStoreMax=0\n\
BindPaths=/var/lib/bundle-services/data/{token}:/var/lib/bundle-state:norbind\n\
BindReadOnlyPaths=/etc/bundle-services/config/{token}:/etc/bundle-config:norbind\n\
BindReadOnlyPaths=/usr/lib/bundle/bundle-service-guard:/run/bundle-service-guard:norbind\n\
ReadWritePaths=+/var/lib/bundle-state\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
MountAPIVFS=yes\n\
BindLogSockets=no\n\
PrivateDevices=yes\n\
InaccessiblePaths={masks}\n\
PrivateMounts=yes\n\
MountFlags=slave\n\
PrivateTmp=disconnected\n\
PrivateNetwork=yes\n\
PrivateIPC=yes\n\
ProtectProc=invisible\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
NoNewPrivileges=yes\n\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
RestrictSUIDSGID=yes\n\
RestrictNamespaces=yes\n\
RestrictRealtime=yes\n\
LockPersonality=yes\n\
RestrictAddressFamilies=none\n\
SystemCallArchitectures=native\n\
SystemCallFilter=@system-service seccomp\n\
SystemCallFilter=~@mount @clock @network-io socket socketpair connect bind listen accept accept4 sendto sendmsg recvfrom recvmsg sendmmsg recvmmsg io_uring_setup io_uring_enter io_uring_register shmget shmat shmdt shmctl semget semop semtimedop semctl msgget msgsnd msgrcv msgctl mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr\n\
SystemCallErrorNumber=EPERM\n\
UMask=0077\n\
DevicePolicy=closed\n\
Delegate=no\n\
Slice=system.slice\n\
CPUAccounting=yes\n\
MemoryAccounting=yes\n\
MemoryPressureWatch=skip\n\
TasksAccounting=yes\n\
CPUQuota={cpu}%\n\
CPUQuotaPeriodSec=100ms\n\
MemoryMax={memory}\n\
TasksMax={tasks}\n\
LimitNOFILE={nofile}\n\
LimitCORE=0\n\
Restart=no\n\
KillMode=control-group\n\
KillSignal=SIGTERM\n\
SendSIGKILL=yes\n\
FinalKillSignal=SIGKILL\n\
TimeoutStartSec=30s\n\
TimeoutStopSec=20s\n\
ExecStart={argv}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
pub(super) fn test_activation_plan() -> ActivationPlan {
    tests::sample_plan()
}
#[cfg(test)]
pub(super) fn test_activation_plan_v2() -> ActivationPlan {
    tests::sample_plan_v2()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bundle_core::service::Profile;
    use bundle_fs::tree::{RecordKind, RecordSpec, encode_index};

    const TOKEN: &str = "057cfde104898dfbec92ab63fa361a584286a3a92a7ba47f8e62f28aed4b1b3a";
    const GUARD: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const OLD_POLICY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NEW_POLICY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const AUTHORITY: [u8; 32] = [0x55; 32];
    const RECORD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    struct Fixture {
        manifest: Manifest,
        manifest_bytes: Vec<u8>,
        manifest_sha256: String,
        token: String,
        name: String,
        digest: [u8; 32],
        digest_string: String,
        signer: [u8; 32],
        publisher: String,
        artifact: [u8; 32],
        artifact_sha256: String,
        plan: tree::Plan,
    }
    impl Fixture {
        fn new() -> Self {
            // Structural, purely in-memory metadata fixture. Tests never
            // construct an authenticated installed record or execute code.
            let manifest = Manifest {
                version: 1,
                profile: Profile::Service,
                id: "org.example.worker".to_owned(),
                entrypoint: "bin/worker".to_owned(),
                resources: Resources {
                    network: Network::None,
                    cpu_quota_percent: 50,
                    memory_max_bytes: 16 * 1024 * 1024 + 123,
                    tasks_max: 16,
                },
            };
            let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
            let digest = [0x11; 32];
            let signer = [0x22; 32];
            let artifact = [0x33; 32];
            let (plan, _) = encode_index(&[
                RecordSpec {
                    path: "bin".to_owned(),
                    kind: RecordKind::Directory,
                },
                RecordSpec {
                    path: "bin/worker".to_owned(),
                    kind: RecordKind::File {
                        executable: true,
                        len: 128,
                        digest: [0x44; 32],
                    },
                },
            ])
            .unwrap();
            let token = identity_token(&manifest.id).unwrap();
            let name = format!("bsvc-{}", &token[..24]);
            Self {
                manifest,
                manifest_sha256: sha256(&manifest_bytes),
                manifest_bytes,
                token,
                name,
                digest,
                digest_string: hex(&digest),
                signer,
                publisher: hex(&signer),
                artifact,
                artifact_sha256: hex(&artifact),
                plan,
            }
        }
        fn account(&self) -> AccountEvidence<'_> {
            AccountEvidence {
                name: &self.name,
                uid: 12001,
                gid: 12002,
            }
        }
        fn installed(&self) -> InstalledEvidence<'_> {
            InstalledEvidence {
                id: &self.manifest.id,
                token: &self.token,
                sha256: &self.digest_string,
                publisher: &self.publisher,
                manifest_sha256: &self.manifest_sha256,
                artifact_sha256: &self.artifact_sha256,
                record_sha256: RECORD,
                installed_policy_sha256: OLD_POLICY,
                account: self.account(),
                resources: &self.manifest.resources,
                limit_nofile: 256,
            }
        }
        fn current(&self) -> CurrentPolicyEvidence<'_> {
            CurrentPolicyEvidence {
                id: &self.manifest.id,
                policy_sha256: NEW_POLICY,
                account: self.account(),
                approved_sha256: &self.digest_string,
                approved_publisher: &self.publisher,
                cpu_quota_percent: 100,
                memory_max_bytes: self.manifest.resources.memory_max_bytes,
                tasks_max: 32,
                limit_nofile: 128,
            }
        }
        fn render(
            &self,
            installed: InstalledEvidence<'_>,
            current: CurrentPolicyEvidence<'_>,
            guard: &str,
        ) -> Result<ActivationPlan> {
            self.render_template(Template::OfflineV1, installed, current, guard)
        }
        fn render_template(
            &self,
            template: Template,
            installed: InstalledEvidence<'_>,
            current: CurrentPolicyEvidence<'_>,
            guard: &str,
        ) -> Result<ActivationPlan> {
            render(
                template,
                &self.manifest,
                &self.manifest_bytes,
                &self.digest,
                &self.signer,
                &self.artifact,
                &self.plan,
                installed,
                current,
                guard,
                &AUTHORITY,
            )
        }
        fn plan(&self) -> ActivationPlan {
            self.render(self.installed(), self.current(), GUARD)
                .unwrap()
        }
    }

    pub(super) fn sample_plan() -> ActivationPlan {
        Fixture::new().plan()
    }
    pub(super) fn sample_plan_v2() -> ActivationPlan {
        let fixture = Fixture::new();
        fixture
            .render_template(
                Template::OfflineV2,
                fixture.installed(),
                fixture.current(),
                GUARD,
            )
            .unwrap()
    }

    #[test]
    fn one_exact_guarded_unit_and_canonical_review_hash() {
        let f = Fixture::new();
        assert_eq!(f.token, TOKEN);
        assert_eq!(f.name, "bsvc-057cfde104898dfbec92ab63");
        let a = f.plan();
        assert_eq!(a.unit_name(), format!("bundle-service-{TOKEN}.service"));
        assert_eq!(a.body.sha256, f.digest_string);
        assert_eq!(a.body.publisher, f.publisher);
        assert_eq!(a.body.artifact_sha256, f.artifact_sha256);
        assert_eq!(a.body.resources.memory_max_bytes, 16_777_339);
        assert_eq!(a.body.effective_memory_max_bytes, 16_777_216);
        assert_eq!(a.body.installed_limit_nofile, 256);
        assert_eq!(a.body.limit_nofile, 128);
        assert!(!a.body.boot_authorized);
        let exec = format!(
            "ExecStart=/run/bundle-service-guard v1 {} {TOKEN} 12001 12002 bin/worker {} 128 {GUARD} 50 16777216 16 128",
            f.digest_string,
            hex(&[0x44; 32])
        );
        let root = format!(
            "RootDirectory=/var/lib/bundle-services/objects/{}/root",
            f.digest_string
        );
        let lines: &[&str] = &[
            "[Unit]",
            "Description=Bundle service org.example.worker",
            "",
            "[Service]",
            "Type=exec",
            "ExitType=main",
            "RemainAfterExit=no",
            &root,
            "WorkingDirectory=/",
            "User=12001",
            "Group=12002",
            "DynamicUser=no",
            "SupplementaryGroups=",
            "SetLoginEnvironment=no",
            "Environment=BUNDLE_STATE=/var/lib/bundle-state",
            "Environment=BUNDLE_CONFIG=/etc/bundle-config",
            "StandardInput=null",
            "StandardOutput=journal",
            "StandardError=journal",
            "NotifyAccess=none",
            "FileDescriptorStoreMax=0",
            &format!(
                "BindPaths=/var/lib/bundle-services/data/{TOKEN}:/var/lib/bundle-state:norbind"
            ),
            &format!(
                "BindReadOnlyPaths=/etc/bundle-services/config/{TOKEN}:/etc/bundle-config:norbind"
            ),
            "BindReadOnlyPaths=/usr/lib/bundle/bundle-service-guard:/run/bundle-service-guard:norbind",
            "ReadWritePaths=+/var/lib/bundle-state",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "MountAPIVFS=yes",
            "BindLogSockets=no",
            "PrivateDevices=yes",
            "InaccessiblePaths=+/dev/shm +/dev/pts -+/dev/mqueue -+/dev/hugepages",
            "PrivateMounts=yes",
            "MountFlags=slave",
            "PrivateTmp=disconnected",
            "PrivateNetwork=yes",
            "PrivateIPC=yes",
            "ProtectProc=invisible",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "RestrictSUIDSGID=yes",
            "RestrictNamespaces=yes",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "RestrictAddressFamilies=none",
            "SystemCallArchitectures=native",
            "SystemCallFilter=@system-service seccomp",
            "SystemCallFilter=~@mount @clock @network-io socket socketpair connect bind listen accept accept4 sendto sendmsg recvfrom recvmsg sendmmsg recvmmsg io_uring_setup io_uring_enter io_uring_register shmget shmat shmdt shmctl semget semop semtimedop semctl msgget msgsnd msgrcv msgctl mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr",
            "SystemCallErrorNumber=EPERM",
            "UMask=0077",
            "DevicePolicy=closed",
            "Delegate=no",
            "Slice=system.slice",
            "CPUAccounting=yes",
            "MemoryAccounting=yes",
            "MemoryPressureWatch=skip",
            "TasksAccounting=yes",
            "CPUQuota=50%",
            "CPUQuotaPeriodSec=100ms",
            "MemoryMax=16777216",
            "TasksMax=16",
            "LimitNOFILE=128",
            "LimitCORE=0",
            "Restart=no",
            "KillMode=control-group",
            "KillSignal=SIGTERM",
            "SendSIGKILL=yes",
            "FinalKillSignal=SIGKILL",
            "TimeoutStartSec=30s",
            "TimeoutStopSec=20s",
            &exec,
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ];
        assert_eq!(a.unit_contents(), lines.join("\n") + "\n");
        let argv = exec.strip_prefix("ExecStart=").unwrap();
        assert_eq!(argv.split_ascii_whitespace().count(), 14);
        assert_eq!(a.manager_expectation().argv().join(" "), argv);
        assert!(argv.len() <= 1375);
        assert_eq!(a.body.unit_sha256, sha256(a.unit_contents().as_bytes()));
        let wire = serde_json::to_vec(&a).unwrap();
        assert_eq!(wire, serde_json::to_vec(&f.plan()).unwrap());
        let expected_body = serde_json::to_vec(&a.body).unwrap();
        let mut frame = b"Bundle.ServiceActivationPlan.v1\0".to_vec();
        frame.extend_from_slice(&(expected_body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&expected_body);
        assert_eq!(a.sha256(), sha256(&frame));
        let report: serde_json::Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(report["activation_plan_sha256"], a.sha256());
        assert_eq!(report["installed_policy_sha256"], OLD_POLICY);
        assert_eq!(report["current_policy_sha256"], NEW_POLICY);
        assert_eq!(report["authority_sha256"], hex(&AUTHORITY));
        assert_eq!(report["template"], "root-directory-offline-v1");
        // Independent frozen v1 structural fixture bytes, from the old
        // renderer/ordered JSON frame before introducing the typed enum.
        assert_eq!(a.unit_contents().len(), 2682);
        assert_eq!(
            a.body.unit_sha256,
            "fbaf4b76ef550711ae84974bd10e61be4927cc9052f02a3661369b80671cdecc"
        );
        assert_eq!(
            a.sha256(),
            "241bb1cb5936ee5910b58c47c278f2dc48244ead3bbf373899cbaadea50c1dc3"
        );
        assert_eq!(
            sha256(&wire),
            "5a9f1d7ee0ca77324867c3fed33081e5b8254f857d09a2d19abfaf1cc608f756"
        );
        assert!(!report["boot_authorized"].as_bool().unwrap());
    }

    #[test]
    fn offline_v2_exact_masks_protocol_and_distinct_canonical_hash() {
        let old = sample_plan();
        let new = sample_plan_v2();
        let exact_masks = "+/dev/shm +/dev/pts -+/dev/mqueue -+/dev/hugepages +/proc/sys -+/sys/kernel/security -+/sys/fs/pstore -+/sys/fs/fuse/connections -+/sys/kernel/config -+/dev/ptmx";
        let existing_masks = "+/dev/shm +/dev/pts -+/dev/mqueue -+/dev/hugepages";
        let expected = old
            .unit_contents()
            .replace(
                &format!("InaccessiblePaths={existing_masks}\n"),
                &format!("InaccessiblePaths={exact_masks}\n"),
            )
            .replace(
                "ExecStart=/run/bundle-service-guard v1 ",
                "ExecStart=/run/bundle-service-guard v2 ",
            );
        // Only the fixed masks and the protocol token change in the unit.
        assert_eq!(new.unit_contents(), expected);
        let old_expectation = old.manager_expectation();
        let new_expectation = new.manager_expectation();
        assert_eq!(old_expectation.template(), Template::OfflineV1);
        assert_eq!(new_expectation.template(), Template::OfflineV2);
        assert_eq!(
            new_expectation.template().masked_paths().join(" "),
            exact_masks
        );
        let mut argv = old_expectation.argv();
        assert_eq!(argv.len(), 14);
        assert_eq!(argv[1], "v1");
        argv[1] = "v2".into();
        assert_eq!(new_expectation.argv(), argv);
        assert_ne!(new.sha256(), old.sha256());
        assert_ne!(new.body.unit_sha256, old.body.unit_sha256);
        let wire = serde_json::to_vec(&new).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(report["schema"], 1);
        assert_eq!(report["template"], "root-directory-offline-v2");
        assert_eq!(new.sha256(), plan_hash(&new.body).unwrap());
        assert!(!new.body.boot_authorized);
    }

    #[test]
    fn a_new_current_policy_requires_a_new_review_not_a_reinstall() {
        let f = Fixture::new();
        let original = f.plan();
        let mut current = f.current();
        current.limit_nofile = 512;
        let changed = f.render(f.installed(), current, GUARD).unwrap();
        assert_ne!(changed.sha256(), original.sha256());
        assert_ne!(changed.body.unit_sha256, original.body.unit_sha256);
        assert_eq!(changed.body.installed_record_sha256, RECORD);
        assert_eq!(changed.body.installed_limit_nofile, 256);
        assert_eq!(changed.body.limit_nofile, 512);
        current = f.current();
        current.policy_sha256 = OLD_POLICY;
        let exact_unit_new_policy = f.render(f.installed(), current, GUARD).unwrap();
        assert_eq!(
            exact_unit_new_policy.body.unit_sha256,
            original.body.unit_sha256
        );
        assert_ne!(exact_unit_new_policy.sha256(), original.sha256());
        let replaced_authority = render(
            Template::OfflineV1,
            &f.manifest,
            &f.manifest_bytes,
            &f.digest,
            &f.signer,
            &f.artifact,
            &f.plan,
            f.installed(),
            f.current(),
            GUARD,
            &[0x56; 32],
        )
        .unwrap();
        assert_eq!(replaced_authority.unit_contents(), original.unit_contents());
        assert_ne!(replaced_authority.sha256(), original.sha256());
    }

    #[test]
    fn malformed_and_mismatched_evidence_fails_closed() {
        let f = Fixture::new();
        let mut installed = f.installed();
        let mut current = f.current();
        installed.token = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        installed = f.installed();
        installed.artifact_sha256 = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        installed = f.installed();
        installed.manifest_sha256 = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        installed = f.installed();
        installed.record_sha256 = "bad\nExecStart=/bin/false";
        assert!(f.render(installed, current, GUARD).is_err());
        installed = f.installed();
        installed.sha256 = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        installed = f.installed();
        installed.publisher = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        installed = f.installed();
        let mut wrong_resources = f.manifest.resources.clone();
        wrong_resources.tasks_max += 1;
        installed.resources = &wrong_resources;
        assert!(f.render(installed, current, GUARD).is_err());
        for n in [0, 65534, 65535, u32::MAX] {
            installed = f.installed();
            current = f.current();
            installed.account.uid = n;
            current.account.uid = n;
            assert!(f.render(installed, current, GUARD).is_err());
            installed = f.installed();
            current = f.current();
            installed.account.gid = n;
            current.account.gid = n;
            assert!(f.render(installed, current, GUARD).is_err());
        }
        installed = f.installed();
        current = f.current();
        installed.account.uid = 1;
        current.account.uid = 1;
        installed.account.gid = 65533;
        current.account.gid = 65533;
        assert!(f.render(installed, current, GUARD).is_ok());
        installed = f.installed();
        current = f.current();
        current.account.gid += 1;
        assert!(f.render(installed, current, GUARD).is_err());
        current = f.current();
        current.account.name = "bsvc-injected";
        assert!(f.render(installed, current, GUARD).is_err());
        current = f.current();
        current.approved_sha256 = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        current = f.current();
        current.approved_publisher = GUARD;
        assert!(f.render(installed, current, GUARD).is_err());
        current = f.current();
        current.memory_max_bytes -= 1;
        assert!(f.render(installed, current, GUARD).is_err());
        current = f.current();
        current.cpu_quota_percent = 49;
        assert!(f.render(installed, current, GUARD).is_err());
        current = f.current();
        current.tasks_max = 15;
        assert!(f.render(installed, current, GUARD).is_err());
        for bad in [0, 31, 4097, u32::MAX] {
            current = f.current();
            current.limit_nofile = bad;
            assert!(f.render(installed, current, GUARD).is_err());
        }
        assert!(
            f.render(f.installed(), f.current(), &GUARD.to_ascii_uppercase())
                .is_err()
        );
    }

    #[test]
    fn kernel_module_paths_cannot_become_activation_entrypoints() {
        for masked in [
            "usr/lib/modules",
            "usr/lib/modules/worker",
            "usr/lib/modules/a/b",
        ] {
            // These remain syntactically valid service artifact paths.
            service::validate_entrypoint(masked).unwrap();
            let err = activation_entrypoint(masked).unwrap_err();
            assert_eq!(
                err.to_string(),
                "service entrypoint is inaccessible in the activation template"
            );
        }
        activation_entrypoint("usr/lib/modules-tools/worker").unwrap();
        activation_entrypoint("usr/lib/modules2").unwrap();
        let f = Fixture::new();
        let mut manifest = f.manifest.clone();
        manifest.entrypoint = "usr/lib/modules/worker".to_owned();
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_hash = sha256(&bytes);
        let mut installed = f.installed();
        installed.manifest_sha256 = &manifest_hash;
        let err = render(
            Template::OfflineV1,
            &manifest,
            &bytes,
            &f.digest,
            &f.signer,
            &f.artifact,
            &f.plan,
            installed,
            f.current(),
            GUARD,
            &AUTHORITY,
        );
        let Err(err) = err else {
            panic!("masked service entrypoint accepted")
        };
        assert_eq!(
            err.to_string(),
            "service entrypoint is inaccessible in the activation template"
        );
    }

    #[test]
    fn frozen_v1_entrypoint_excludes_empty_and_real_directories_and_short_entry() {
        for dir in V1_EMPTY_DIRECTORIES {
            assert!(
                activation_entrypoint(dir).is_err(),
                "empty directory accepted: {dir}"
            );
            assert!(
                activation_entrypoint(&format!("{dir}/worker")).is_err(),
                "reserved descendant accepted: {dir}"
            );
        }
        for dir in V1_REAL_DIRECTORIES {
            assert!(
                activation_entrypoint(dir).is_err(),
                "required directory accepted: {dir}"
            );
        }
        for path in [
            "devtools/worker",
            "var/tmp-work/worker",
            "usr/bin/worker",
            "etc/tools/worker",
            "var/lib/worker",
        ] {
            activation_entrypoint(path).unwrap();
        }
        let mut f = Fixture::new();
        f.plan = encode_index(&[
            RecordSpec {
                path: "bin".to_owned(),
                kind: RecordKind::Directory,
            },
            RecordSpec {
                path: "bin/worker".to_owned(),
                kind: RecordKind::File {
                    executable: true,
                    len: MIN_ENTRY_BYTES - 1,
                    digest: [0x44; 32],
                },
            },
        ])
        .unwrap()
        .0;
        let err = f.render(f.installed(), f.current(), GUARD);
        let Err(err) = err else {
            panic!("short historical service entry accepted")
        };
        assert_eq!(err.to_string(), "invalid verified service entrypoint range");
    }

    #[test]
    fn entrypoint_validation_and_max_guard_argv() {
        let f = Fixture::new();
        for entry in [
            "bin/a b",
            "bin/a%f",
            "bin/a$",
            "bin/../x",
            "/bin/worker",
            "bin/a\n",
            "bin/a\"",
        ] {
            let mut bad = f.manifest.clone();
            bad.entrypoint = entry.to_owned();
            assert!(bad.validate().is_err());
            assert!(
                render(
                    Template::OfflineV1,
                    &bad,
                    &f.manifest_bytes,
                    &f.digest,
                    &f.signer,
                    &f.artifact,
                    &f.plan,
                    f.installed(),
                    f.current(),
                    GUARD,
                    &AUTHORITY,
                )
                .is_err()
            );
        }
        let mut not_in_plan = f.manifest.clone();
        not_in_plan.entrypoint = "bin/absent".to_owned();
        let other_bytes = serde_json::to_vec(&not_in_plan).unwrap();
        let other_hash = sha256(&other_bytes);
        let mut installed = f.installed();
        installed.manifest_sha256 = &other_hash;
        assert!(
            render(
                Template::OfflineV1,
                &not_in_plan,
                &other_bytes,
                &f.digest,
                &f.signer,
                &f.artifact,
                &f.plan,
                installed,
                f.current(),
                GUARD,
                &AUTHORITY,
            )
            .is_err()
        );
        let long = [
            "a".repeat(255),
            "b".repeat(255),
            "c".repeat(255),
            "d".repeat(254),
            "e".to_owned(),
        ]
        .join("/");
        assert_eq!(long.len(), 1024);
        service::validate_entrypoint(&long).unwrap();
        let max = unit(
            Template::OfflineV1,
            &f.manifest.id,
            &f.digest_string,
            TOKEN,
            AccountEvidence {
                name: &f.name,
                uid: 65533,
                gid: 65533,
            },
            &long,
            &hex(&[0x44; 32]),
            tree::MAX_DATA_BYTES,
            GUARD,
            1000,
            service::MAX_MEMORY_BYTES,
            1024,
            4096,
        );
        let argv = max
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart="))
            .unwrap();
        assert_eq!(argv.split_ascii_whitespace().count(), 14);
        assert!(argv.len() <= 1375);
    }
}

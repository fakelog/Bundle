# Service Bundle v1: artifact authoring, installation and explicit lifecycle

This is a separate **non-executable** artifact for foreground Linux
services. It is not a desktop application manifest, a portable executable,
a systemd unit supplied by a publisher, or permission to install or run.
The explicit root-only S2 installation materializes the verified files.
S3c separately defines a disabled systemd unit by explicit administrator
approval; it does not start the service or authorize boot execution.
S3d separately supports explicitly approved start and restart, historical
stop, and passive status. No new desktop permission, publisher trust, application
registry, MIME association, runtime installation, or runtime update is
introduced.

## Strict manifest

Use one JSON object. All fields and the exact nested resource object are
required; duplicate, unknown, null, positional-array, and unsupported fields
are rejected. For example:

```json
{
  "version": 1,
  "profile": "service",
  "id": "org.example.worker",
  "entrypoint": "bin/worker",
  "resources": {
    "network": "none",
    "cpu_quota_percent": 50,
    "memory_max_bytes": 67108864,
    "tasks_max": 16
  }
}
```

The service ID is a lower-case ASCII dot-separated identifier of at most
128 bytes (each component starts with a letter, ends with an alphanumeric,
and contains only lower-case letters, digits, or hyphens). The entrypoint
is a canonical relative ASCII pathname with up to 32 components; each
component is at most 255 bytes and contains only letters, digits, dot,
underscore, or hyphen. No leading slash, empty component, dot/dotdot
component, space, control character, dollar sign, or percent sign is
accepted. The service has no declared argv, environment, hooks, devices,
desktop integration, or interactive permissions.

For this version, the network field must be the literal string `"none"`.
CPU quota is an integer 1–1000 percent, memory is an integer byte count
16 MiB–1 TiB, and tasks is an integer 1–1024. These are **signed declarations**;
the artifact verifier only validates them. Enforcement of resources needs a
separate trusted service manager and is not implemented by this file-only
installation stage.

## Tree payload

The only image format is canonical uncompressed tree-v1 (filesystem ID 4).
The entry is a nonempty executable regular x86-64 ELF64 little-endian
ET_EXEC file with a bounded valid program-header table, no PT_INTERP or
PT_DYNAMIC, and a file-backed executable PT_LOAD entry address. Dynamic
executables and static PIE are not supported in this initial contract.
The verifier only inspects bytes; it never executes them or invokes ldd.

The tree must contain explicit empty directories `dev`, `proc`, `sys`,
`run`, `tmp`, `var/tmp`, `var/lib/bundle-state`, `etc/bundle-config`,
`home`, and `root`, along with their normal tree parents. No descendant
of any reserved directory is permitted. The signed tree must additionally
contain the actual base directories `usr`, `bin`, `lib`, `sbin`, and
`lib64` (which may contain application files). This prevents systemd's
RootDirectory base-filesystem preparation from creating missing directories
or convenience symlinks before its read-only remount. These requirements
reserve clean mount points and avoid modifying signed files in a future
trusted manager; Bundle installation itself does not mount anything. Tree-v1's
existing path, size, regular-file, digest and source-authoring restrictions
still apply. Do not add symlinks, special files, privileged bits, hard
links, file capabilities, or POSIX ACLs.

## Authoring and verification

Given the already prepared tree in ROOT:

```sh
bundle service pack ROOT --manifest manifest.json -o worker.unsigned.bundle
bundle service verify worker.unsigned.bundle
bundle service sign worker.unsigned.bundle --key signing-key.pem -o worker.bundle
bundle service verify worker.bundle --json
```

Pack and sign must run as an ordinary non-root user. Outputs are mode 0600
data files and are never published over an existing destination. Signing
uses an exclusively created private stage in a pinned protected native
destination directory, validates absence of capabilities/ACLs and the exact
held/named file, makes a single no-replace rename, and syncs that parent.
An ambiguous publication is not retried or cleaned up automatically.
Authoring requires a local filesystem that can establish absence of the
security metadata (some tmpfs mounts lack ACL support; select a supported
native location, including for a test TMPDIR). The unsigned artifact is for structure/checksum inspection and separate
signing only. The signed artifact is verified with the existing Ed25519
signature domain. Verification presents its fingerprint; it does not
enroll the key, establish OS administrator trust, install the artifact, or
start a process. Both root and non-root callers can verify a regular
native input. The CLI selects the explicit regular file with no symlink
or magic-link traversal, rejects non-local, userspace and pseudo filesystem
inputs on the actual O_PATH descriptors before any data reopen, and reopens
only its authenticated pinned FD.

## Wire format and verification contract

* Prefix: exactly 64 bytes, ASCII `BNDLSVC1` followed by 56 zero bytes.
  There is no embedded ELF loader. The ELF is inside the tree image.
* Image: exactly one complete validated tree-v1 stream at offset 64.
* Manifest: exact UTF-8 JSON bytes of the separate service schema, at most
  65536 bytes. Author JSON can vary in whitespace, field ordering and
  string escaping, but pack serializes the typed manifest canonically.
  The package verifier requires byte-for-byte equality with that canonical
  serialization, even when a noncanonical wire encoding has a valid
  recomputed outer checksum.
* Signature and footer: the existing BUNDLE01 unsigned/signed footer,
  exact section geometry, SHA-256 checksum, and Ed25519 signature/key
  domain and encoding. Signed and unsigned framing are otherwise
  unchanged; the non-ELF prefix and service manifest are signed bytes.
* The total service package is bounded by 64 + tree-v1 maximum image
  size + 65536 + 108 + 64 bytes. Native input identity, length, and exact
  framing are checked before copying. The bounded snapshot is an
  anonymous memfd sealed against writes, growth, shrinkage, and further
  seal changes. Verification checks the exact sealed contents, including
  the retained tree index, full file hashes and entrypoint, and always
  uses the existing memory-only Ed25519 verifier with no temporary-file
  fallback. The original input path is never reused after verification.

The ordinary desktop verifier requires an ELF prefix and parses only the
existing desktop manifest. It rejects service artifacts. Service
verification rejects ordinary desktop packages. Both types remain
independent; possession of accepted metadata does not confer execution
authority.


## Explicit administrator-controlled installation (S2)

Only for qualified Linux hosts and a dedicated administrative workflow. This
stage never creates users, mounts/remounts filesystems, generates or loads
units, starts/enables/restarts services, or grants desktop permissions. The
operator must provision the store and the account first. It requires the
trusted Bundle administrative binary, real/effective/saved root UID and GID in
a full UID/GID identity-mapped environment, genuine procfs, and the relevant
native Linux filesystem primitives. It is not a setuid tool or a daemon.

### Fixed store and account prerequisites

The administrator/distribution creates the following directories deliberately,
using `umask 077`, root:root ownership and mode 0700 on each listed directory.
Do not recursively change permissions, adopt unknown existing directories, or
use a writable/symlinked ancestor. Bundle itself has no path/environment
replacement, init, account-management or auto-recovery command.

```
/var/lib/bundle-services/
  objects/
  records/
  data/
/etc/bundle-services/
  config/
  policy/
```

Both actual fixed backing mounts must be **writable, local, persistent,
nodev,nosuid**. The `/var/lib/bundle-services` backing must allow execution;
the `/etc/bundle-services` backing may be noexec. These mount requirements
apply to the actual held mounts; the paths may be on different qualified
mounts, but no foreign nested mount inside either store is supported. A usual
root filesystem may not already have these flags. Configure dedicated backing
or an equivalent persistently configured mount as an explicit administrative
operation. Overlay, memory-only, network, FUSE and pseudo filesystems are not
supported as persistent store backing. The actual local native filesystem
must support exact inode/mount metadata checks, no-replace rename, file/directory
fsync, and positive `ENODATA` absence queries for forbidden ACLs and file
capabilities. An unsupported query is not proof of absence. Fixed ancestors
must also support the installation's durability barriers. There is no general
fallback that relaxes these prerequisites.

For each application ID the stable identity `T` is the lowercase SHA-256 of
`Bundle.ServiceIdentity.v1` followed by one NUL byte, the 4-byte big-endian ID
length and the exact ASCII ID bytes. The account name is `bsvc-` followed by
the first 24 hex characters of `T`. Independently provision this exact
local nonlogin account and group, with unique UID and GID in 1–65533, a
dedicated primary group and no supplementary groups, with no other account
using the group as its primary or supplementary group. Use an ordinary local
account/group database and local, consistent NSS configuration. Bundle checks
the actual protected local passwd/group files and forward/inverse NSS results;
non-local or conflicting identities are unsupported. NSS resolution itself is
host-configured and has no universal offline or latency guarantee. Bundle
will not create, modify, delete or recycle the account.

### Explicit admission policy

The administrator creates a root:root mode 0600 regular JSON file
`/etc/bundle-services/policy/T.json` for each exact ID. The file is bounded to
64 KiB and contains one strict object, for example (replace account, UID/GID,
digest and publisher with the actual approved values):

```json
{
  "version": 1,
  "id": "org.example.worker",
  "account": "bsvc-<first24hex-of-T>",
  "uid": 995,
  "gid": 995,
  "limits": {
    "memory_max_bytes": 268435456,
    "cpu_quota_percent": 100,
    "tasks_max": 32,
    "limit_nofile": 256
  },
  "approved": [
    {"sha256": "<64-lowercase-hex-digest>", "publisher": "<64-lowercase-hex-signer>"}
  ]
}
```

Only 1–32 distinct approved artifact digests with exact associated signer
identities are accepted. Use the digest and exact `publisher_sha256` identity
reported by `bundle service verify FILE --json`; do not hash that reported
identity again. Resource ceilings use the manifest bounds above. The actual
signed memory, CPU and task requests must be within these ceilings; they are
not silently enlarged or trimmed. `limit_nofile` is a separate administrator
value 32–4096. The signature alone is not approval; desktop signer trust is
not used. The policy cannot contain arbitrary units, host paths, environment,
capabilities, network or unknown fields. Duplicate/null/wrong-type fields and
positional-array objects are rejected.

### Review and materialize

```
bundle service plan worker.bundle --json
# Review the exact signed digest D, publisher P, paths, effective resource
# requests, current authority and plan_sha256 H. Approve only those bytes.
bundle service install worker.bundle --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm --json
```

The passive root-only plan creates no object, directory, lock file, account or
grant. It obtains a shared nonblocking lock on the actual pre-existing store
root. The report contains the exact typed signed manifest, its byte hash, the
whole stored artifact hash, exact raw policy hash, account, effective limits,
fixed backend/path identities, action and opaque authority fingerprint.
`plan_sha256` hashes the canonical report payload (without that field), using
`Bundle.ServiceInstallPlan.v1` + NUL, an eight-byte big-endian payload length
and the canonical JSON bytes. The JSON output includes the plan hash; the
pretty form without `--json` displays the same fields. This is an approval
for file installation only, with `activation: false`.

Install checks exact lowercase expected digest, signer and plan SHA-256, the
explicit confirmation, the same kind of sealed signed snapshot and fresh
policy/account/record authority under an exclusive nonblocking lock of the
actual store root. A changed plan requires new review. MVP host capacity is
128 installed records. The operation also checks the actual held procfs
file-descriptor inventory and `RLIMIT_NOFILE` for bounded inventory and tree
staging headroom before mutation; it does not raise process limits.

The immutable original signed artifact is copied opaquely from the sealed
snapshot to `objects/D/package.bundle` (root:root 0400). The exact verified
file tree is materialized in `objects/D/root` (root:root 0555 directories and
executable files, 0444 non-executable files), checked again and durably
published without replacement. No links, special files, privileged mode bits,
ACLs or file capabilities are introduced. Bundle then creates the strictly
absent data and config top leaves `data/T` (dedicated UID:GID 0700) and
`config/T` (root:dedicated GID 0750), syncs them and publishes the canonical
root:root 0600 `records/T.json` last. The private store/index parents stay
root:root 0700. No data/config contents are read, copied, recursively chowned
or changed. Unrelated existing service data is checked only for top-leaf
identity, mount, directory type and owner; its mutable content, mode and ACL
are not used as authority or as a global install-plan invalidator. Fixed
root-owned config leaves and the target data leaf remain strict.

An already installed exact matching artifact, code tree, record, state/config
ownership and account remains an explicit no-replace durability recheck when
the current policy still approves it. Changing only the current nofile ceiling
does not rewrite the historical installation record or restart a service. A
changed signed revision, missing/corrupt/mismatched materialization, conflicting
account/UID/GID, revoked approval or unknown/orphaned entry does not become an
implicit update or repair. No update, rollback, remove or unit-definition operation is part of this
S2 installation command. The separate S3c operation below defines only a
disabled unit; it does not execute it.

The canonical registration inventory recognizes bounded schema-2 revision
metadata, including previous/retired digests and removed registrations that
retain their digest and account reservations. These metadata claims do not
prove a historical object is present, materialized, trusted or executable.
This reader exposes no revision update, rollback or remove apply operation.
Existing positive operations (installation plans and installation, definition
and positive service/boot admission) still require an entirely schema-1
inventory. If any schema-2 registration is encountered, these operations
fail closed before per-service object/data/config leaf acquisition, including
when the selected service is still schema-1. Do not edit, convert or delete a
registration to bypass the gate. There is no automatic migration or adoption.
Existing historical reduction and status remain independent of current
registration/positive admission; a legacy schema-1 registration and its
approval framing are unchanged.

### Outcomes and interrupted operations

An install receipt reports `installed` or `already_installed` only after the
required checks/durability barriers succeed (exit 0). Before any publication
attempt it can be `blocked` (exit 1). An error after the first staging attempt
may report `partial` or `publication_unknown` (exit 2), including the phase and
observed durability flags. A false durability flag does **not** prove that the
corresponding name is absent. Output uses compact JSON with `--json`, otherwise
the same fields formatted for reading. Invalid syntax/approval arguments are
rejected immediately. A blocked receipt describes this invocation, not proof
that no previous installation exists.

There is no cross-filesystem atomic transaction. On interruption an inert
object stage or published object can remain without a record; incomplete
state/config leaves or a staged record may block further mutations globally.
The operator must stop and independently diagnose the exact fixed store and
review explicit manual recovery against the records, package, data/config and
policies. Bundle never automatically deletes an ambiguous object or leaf,
adopts an orphan, retries a publication, rolls back across the filesystems, or
changes any existing service data. No record is inferred from a directory or a
receipt boolean. This stage does not invoke systemd, so successful file
installation does not imply service startup or confinement validation.


## Explicit disabled service definition (S3c)

`service activate` is deliberately **definition-only**, separate from file
installation. The operator reviews the exact definition plan and confirms the
exact installed digest, signer identity and plan hash. It creates the exact
root-owned activation record and disabled systemd unit; it never requests a
process start, boot enablement, daemon reload, restart, or runtime updater.
A successful definition is not an assertion that a service process ran or
could run on a given system.

### Additional qualified-host prerequisites

The administrator/distribution must deliberately provision
`/var/lib/bundle-services/activations` root:root 0700 on the same qualified
persistent native mount as the S2 store. S2 installation/plan does not require
this directory. The trusted executable `/usr/lib/bundle/bundle-service-guard`
must be deployed by the distribution as an actual root:root 0755, ordinary
single-link native local file on an executable mount, with no POSIX ACL or
file capabilities. The guard is conventional static x86-64 Linux ET_EXEC
(no PT_INTERP/PT_DYNAMIC), 64 bytes–32 MiB, on a protected, nonsymlink literal
route; the definition plan pins its actual original FD, metadata and whole
SHA-256. See `crates/bundle-service-guard/README.md` and the independent
rootless staging Makefile. Bundle does not install or update the guard.

The actual fixed `/etc/systemd/system` route must be protected root:root native
local storage, without symlinked or unsafe writable ancestors or ACLs, on a
writable persistent native mount. It is independent of the S2 code/state
mount restrictions. The installed artifact, record, account, current policy
and data/config top-level metadata must still satisfy the S2 native proof;
current policy must independently approve the exact installed signed digest
and publisher, with current resource ceilings and nofile value. No data/config
contents are read, moved, or changed.

The actual system manager must qualify as a supported systemd v257-or-later
manager with the exact required properties/features over the fixed genuine
native system bus and authenticated actual PID1/owner. This path requires
Linux 6.5 or later for the actual connected peer pidfd (`SO_PEERPIDFD`), and
the same full root UID/GID map, genuine procfs, native namespace and root
identity as the administrator/Store proof. It never follows an environment
address, invokes systemctl, or reconnects upon an uncertain result. The
passive manager session is bounded at 45 seconds; apply uses a fixed
120-second definition-specific session, with individual manager calls
bounded at five seconds and a conservative remaining-budget check before
any fence stage or publication. The same original absolute deadline is
also checked immediately before each actual inert create, visible
no-replace rename, lock handoff, manager send and exact marker unlink,
after their native custody checks. A syscall already attempted still
completes its exact readback/durability checks; expiry blocks the next
mutation rather than abandoning a durability barrier. There is no
connection renewal or reconnection. Synchronous
native storage proof is not hard-preemptible and may block on slow or stalled
local I/O; these limits do not assert a hard end-to-end wall-clock bound.
Actual ordered `UnitPath` must match the supported v257 system default, including
control/transient/generator/attached paths and vendor directories, with only
a qualified conventional `/lib`→`/usr/lib` spelling alias. Missing optional
paths are proven against actual held protected ancestors; ambiguous, foreign,
unsupported or inaccessible lookup dependencies block the plan. The bounded
local metadata scan rejects a same-name unit across all actual lookup paths,
applicable exact/prefix/type-wide drop-ins and dependency directories, masks,
incoming aliases and literal reverse dependency links. It does not read
unrelated unit text or claim to prove every possible future root-admin action.
The host must provide a genuine full cgroup2 mount at `/sys/fs/cgroup`,
with the actual PID1 mount/cgroup namespace, physical cgroup2 root
inode 1, genuine held PID1 `/proc/1/cgroup` equal to `0::/init.scope` and
authenticated manager `ControlGroup` equal to the empty host root.
A native `system.slice` directory must already be present. Nested or
remapped manager cgroup roots are unsupported. For the fixed own unit only, the retained native proof requires
genuine absence or the same actual recursively empty cgroup
(`cgroup.events` `populated=0`), with no unrelated cgroup scan. That exact
own proof remains current before each publication, RefUnit, and final clear.
This cannot establish future service process confinement or health.

### Review and define

```
bundle service activate-plan org.example.worker --json
# Review exact installed sha256 D, publisher P, and activation_plan_sha256 H.
bundle service activate org.example.worker --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm --json
```

The plan is advisory, root-only and passive. It requires both exact local
record/unit/marker target absence and authenticated manager negative
observations (`GetUnit` NoSuchUnit, `GetUnitFileState` FileNotFound and
empty persistent/runtime `GetUnitFileLinks`), not
just a missing local filename or an unloaded unit. Fresh definitions use
the fixed `root-directory-offline-v2` template and its exact v2 guard
arguments. The same activation-record schema retains strict historical
`root-directory-offline-v1` bytes, arguments and hash verification;
old records and units are not automatically rewritten or adopted.
The versioned activation plan hash binds the exact template,
actual installed record/code/current-policy/account evidence,
actual guard and native path/lookup absence witnesses, actual stable manager
bus/PID1/boot epoch and ordered paths, genuine own cgroup2 absence/empty
witness, exact generated unit text and its hash.
V2 additionally masks the entire `/proc/sys` subtree, the fixed optional
sysfs leaves `/sys/kernel/security`, `/sys/fs/pstore`,
`/sys/fs/fuse/connections` and `/sys/kernel/config`, and the ptmx device.
The actual guard must prove those masks or the exact supported optional
absence, and the exact safe ptmx symlink into masked pts or inaccessible
character mask; unknown or hidden mounts are not accepted.
It does not include a caller's bus unique name, connection FD or process ID.
It is not a transferable or durable grant. Apply acquires a fresh exclusive
proof on the original held Store root, recomputes exact D/P/H and checks
current manager/native absence before any stage. New definition only: an
existing record/unit, foreign definition, incomplete prior attempt or pending
marker is not adopted or implicitly repaired.

The operation durably publishes the root-owned mode0600 per-service
`activations/T.pending` uncertainty fence **first**. It then stages and
publishes the canonical mode0600 historical `activations/T.json` record,
followed by exact root:root0644 `/etc/systemd/system/bundle-service-T.service`
without replacement. The canonical record contains the approved plan body,
its exact hash, historical and current policy/installed-record audit hashes,
exact generated unit text and hash, and explicit `boot:null`; it is not a
current approval. Each file uses an exclusively created inert hidden stage,
exact original held FD/bytes/metadata and no-replace rename with file/parent/
ancestor durability checks. The exact fence and record/unit successor pins,
not a regenerated absence plan, authorize each transition. A single
complete positive native/trust/manager lookup recheck per visible
publication verifies the actual tree, current policy and guard, with
final authenticated same-session observation and short original custody
immediately before each namespace attempt. Inert stages do not require
another duplicate content scan. No hook, arbitrary
unit text, author-supplied host path or foreign unit is accepted.

Only after the durable pair and complete current local proof does Bundle
release the **same original** exclusive Store lock FD. It performs exactly
one authenticated systemd `RefUnit` configuration reference on the same
retained manager connection, then verifies the exact actual unit configuration
and disabled, inactive, idle (no jobs or PIDs) observation in the same epoch.
It does not request LoadUnit, daemon-reload, UnrefUnit, StartUnit, EnableUnit,
or retry a failed/uncertain operation. The connection-bound reference is
released on connection close; systemd may garbage-collect an inactive loaded
unit. Bundle attempts one nonblocking reacquisition of the same original
Store lock and rechecks current positive authority, manager epoch, exact
original record/unit/fence and local lookup proof before clearing the exact
owned marker. The final observation is correlated to the same retained
client reference and the SHA-256 of the original canonical held pending
marker (including its nonce), not to the stable plan hash alone.
A final observed disabled/inactive configuration is only a
point-in-time **definition** result, not a running or ready payload. An
independent root administrator can change or start units outside Bundle.

### Definition receipts and uncertainty

`definition_ready` (exit 0) means the exact local pair was confirmed durable,
manager definition was observed disabled/inactive/idle and the original fence
was confirmed cleared. `blocked` (1) means no stage attempt by this invocation;
it says nothing about prior objects. `partial`, `publication_unknown`, and
`definition_written_manager_unverified` (2) distinguish an incomplete staging
or local publication, an ambiguous publication/durability or marker clear,
and a durable pair without a fully verified final manager definition/fence
completion. If the final local observation fails **after confirmed durable
marker clear**, `definition_clear_confirmed_local_unverified` (2) explicitly
reports confirmed clear but no complete current definition result; the original
pending marker is not presumed preserved. No automatic replay is attempted.
If the fixed remaining time budget is unavailable, the receipt uses
`definition_time_budget_unavailable` without changing its actual
phase and recorded durability. The receipt includes fixed phase/reason codes, separate
`pending_durability`, `pending_clear`, `record_durability`, `unit_durability`,
`manager_reference_attempted`, `manager_observation`, and false
`start_requested`, `enable_requested`, `reload_requested`, `boot_authorized`.
A `not_attempted` or `unknown` durability field never proves path absence.
A failed manager reference or final manager recheck may additionally report
`manager_reference_diagnostic` with fixed stage/error codes, a known property
name when applicable, and separate historical evidence of the wire attempt,
completed send and authenticated acknowledgement. Acknowledgement is not
configuration verification, fence clearance or permission to retry.

A pending marker blocks further cooperating lifecycle operations for that
exact service until explicit independent administrator diagnosis. An unknown
marker/publication, interrupted operation or ambiguous manager result is never
replayed, adopted, automatically unlinked or repaired. Other valid per-service
fences do not become authority for this service. The local pair and pending
stage may remain on partial/unknown results; the operation is not a
cross-filesystem atomic transaction. Even if a marker clear was attempted,
uncertain durability is reported as unknown, not success. No automatic
recovery, restart, enable, update, rollback or removal is introduced.
Lifecycle commands below are separate from definition, and reduction uses
its exact historical record and actual owned unit, not revived current
publisher or policy trust.

## Explicit start and restart, passive status and historical stop (S3d)

The disabled definition remains separate from any process action:

```sh
bundle service start-plan org.example.worker --json
bundle service start org.example.worker --expected-digest D --expected-publisher P --expected-plan-sha256 H --confirm --json
bundle service restart-plan org.example.worker --json
bundle service restart org.example.worker --expected-digest D --expected-publisher P --expected-plan-sha256 R --confirm --json
bundle service status org.example.worker --json
bundle service stop org.example.worker --expected-digest D --expected-publisher P --expected-activation-plan-sha256 A --confirm --json
```

Here **H** is the fresh start plan hash, **R** is the fresh restart
plan hash, and **A** is the original activation plan hash in the exact
owned activation record. They are not interchangeable.
Start re-admits the same installed signed artifact, historical installed
record, account, resources, exact materialized entry and trusted guard
under the current independently approved policy. A historical v1 unit
still requires its exact original guard digest and v1 proof; changing the
host guard never implicitly re-admits or rewrites that unit. The current nofile ceiling
must be at least the historical unit's effective value; the report exposes
the two separately as `current_limit_nofile_ceiling` and `limit_nofile`.
A raised ceiling does not rewrite the unit or widen its actual process limit.
A lower ceiling blocks start. The start plan binds the exact historical and
positive authority, current policy, actual native mount boundaries, quiescent own cgroup, current
manager epoch and typed baseline. A genuinely not-loaded unit and the exact
fresh disabled/inactive/idle zero-invocation baseline are equivalent only
with the actual same quiescent native proof. Other historical baselines are
distinct. Apply recomputes the plan under a fresh exclusive Store lock;
a different hash is not approval. No implicit start from a running unit.

Restart additionally requires the actual original stable, idle, thawed,
successful running invocation, its exact current signed payload (not the
launch guard), and its original verified MainPID PIDFD and live native
cgroup. The fresh restart plan binds that old invocation/process/cgroup,
exact current positive admission, owned definition and actual manager
epoch and native prerequisites. It cannot normalize a stopped, failed,
unloaded or transitional unit into a start. Apply requires the exact
fresh restart hash and retains the original old PIDFD through the one
correlated restart. No separate stop/start or ordinary RestartUnit fallback.

Status first observes the exact pending marker, without adopting it or
loading a unit. With a pending/unknown marker the result is unverified,
not absence or a safe opportunity to retry. Otherwise status uses the
protected historical record/unit and the actual authenticated manager,
independent of current publisher approval. A stopped observation also
requires genuine native absence or recursive emptiness of its own cgroup.
A running observation requires the genuine own MainPID PIDFD/cgroup and
exact unit/invocation mapping; it is not a current payload-signature or
readiness claim. Effective resource or credential drift may be reported.

Stop requires the exact historical D/P/A and independently rechecks the
actual owned definition. It does not require the current package, current
publisher/policy approval, guard, target account NSS, or current code root.
A genuine manager-quiescent unit with actual absent/recursively empty
cgroup can return `already_stopped` without a reference, job or marker.
Running reduction retains the actual original MainPID PIDFD and populated
own cgroup, verifies exact unit/invocation, and separately proves the old
PIDFD exited and the original own cgroup is absent or the same now-empty
leaf. No arbitrary numeric PID signaling or replacement cgroup adoption.

Historical status and Stop also understand the separately versioned
schema-2 activation record. It preserves the original activation plan
hash and exact generated unit; a checked odd boot generation contains a
canonical standing boot grant, and an even positive generation contains
an explicit null (disabled). Legacy schema-1 records remain unchanged.
An enabled record is not adopted from filesystem link presence: the
validated grant requires the exact original protected persistent
`/etc/systemd/system/multi-user.target.wants/bundle-service-T.service`
symlink to the original exact owned unit (with no additional alias,
runtime link or conflicting lookup). Both actual native custody and the
authenticated manager's exact configured state and link inventory must
agree, including the loaded unit's reverse dependency when loaded.
Ambiguous or stale observations fail closed. Manual positive Start and
Restart still require disabled configuration, including NotLoaded.
Historical Stop does not change the standing grant or boot link; a
verified schema-2 status or completed Stop includes optional
`configured_boot` with `generation`, `configured_on_disk`, and nullable
`boot_plan_sha256`. This is a configured-disk observation, not current
positive admission or an assertion of future startup. The existing
`boot_authorized:false` on lifecycle receipts means the operation itself
does not grant boot. Historical status and Stop do not write the standing boot configuration.

A process action requires the actual supported manager's held-PIDFD
`GetUnitByPIDFD` mapping (no numeric fallback) and qualified native full
cgroup2 hierarchy. Before Start or Restart the same live session also
verifies actual direct mount/system.slice/sysinit/shutdown prerequisites.
A new operation publishes one schema-2 pending marker before any manager
mutation, preserving the existing schema-1 definition marker format.
Restart has the exact marker operation `restart`. It then releases the
same original Store lock, uses one authenticated temporary `RefUnit` and
exactly one direct `StartUnit`, `TryRestartUnit` or `StopUnit` job in fail
mode, and retains that one connection/reference. PID1 still controls normal transitive dependency
processing from the root-controlled systemd configuration; one direct
Bundle job does not imply that PID1 never creates dependency jobs.
The authenticated matching reply and JobRemoved completion alone are not
proof of start/restart/stop. A positive successor must observe the exact
signed materialized payload as the newly captured actual MainPID; an exact known
still-running launch guard alone permits a bounded passive wait of at most
25 seconds, never a second start, new main-PID pin or unknown-executable
retry. The positive post-proof checks actual root/state/config mounts,
namespace isolation, process restrictions, cgroup limits and the original
PIDFD mapping. Restart separately proves original old PIDFD exit and a
distinct new invocation with its actual held new MainPID PIDFD and signed
payload, in the same retained native cgroup root/slice (the own leaf may
legitimately be recreated). Numeric PID reuse cannot substitute for
either actual proof. This does not assert old-descendant absence in a
populated restarted cgroup or rollback of service data. A stop verifies
original process exit and genuine actual cgroup emptiness.
The same original Store lock is reacquired nonblocking
once for final correlated manager/native reconciliation and exact marker
clearance, with a final queued-message check on the same authenticated
connection immediately before the unlink, without another D-Bus call.
No global reload, boot enablement, runtime updater or recovery
operation is requested. A root administrator can still independently
change or act on units outside this cooperating transaction.

Read-only sessions are bounded at 45 seconds; start/restart/stop use the original
non-renewable 180-second lifecycle session, with five-second individual
manager calls, a 40-second job wait, and 90-second pre-marker headroom.
Native synchronous I/O is not forcibly interrupted by these deadlines;
an exhausted budget prevents the next actual mutation. Already attempted
namespace writes complete their exact durability checks. An unknown,
partial, lost, failed, or unconfirmed action preserves its marker for
independent administrator diagnosis, never automatic retry or repair.

`started`, `restarted` or `stopped` (exit 0) means the exact job was correlated and
the final actual native/manager state and durable marker clear were
confirmed. `already_stopped` means no action was attempted and actual
quiescence was observed. Start and restart are point-in-time observations
of the signed running payload, **not** health, application readiness, or
boot authorization.
`blocked` (1) means no stage was attempted by this command. `partial`,
`publication_unknown`, `lifecycle_unverified` and
`clear_confirmed_local_unverified` (2) distinguish incomplete stage,
unknown publication/clear, unconfirmed operation and confirmed clear
followed by local drift. Separate pending durability/clear, manager
reference/job attempt and observed job completion fields and fixed error
diagnostics never imply an earlier marker was absent or safe to adopt.
A failed lifecycle receipt may include `last_verified_post_job_diagnostic`,
the last authenticated owned post-job manager observation as fixed
phase/result and bounded process exit diagnostics, even if a later
observation failed. On a failed Start or Restart after a correlated job, the separate
executable observation reports only the last actual native guard or
signed payload observation, or that no executable was observed. The guard's fixed nonzero phase exit codes (64–125)
are diagnostic hints only: a later payload can use the same codes, and
a reported code does not authenticate the guard or establish readiness.
Status exit 0 is a verified point-in-time running or stopped observation,
1 a blocked preflight, and 2 an unverified or pending observation. No status
output authorizes a process action.


## Read-only boot-enable proposal (B2)

```sh
bundle service enable-boot-plan org.example.worker --json
```

This root-only proposal performs no filesystem write, service load,
reference, start, job, enablement or manager reload. It is available only
for the exact qualified `root-directory-offline-v2` immutable activation
template with its original approved guard, current independently approved
signed artifact/account/resources and nofile ceiling. An older v1
activation retains its existing manual lifecycle; there is no automatic
migration or rewrite. The original exact shared Store lock protects the
current installed/activation record, actual original unit and policy
proofs throughout the proposal.

The actual manager must report the own unit genuinely NotLoaded,
disabled, and no persistent/runtime links, with an active idle canonical
`multi-user.target` and no active shutdown. The genuine own cgroup must
be absent or recursively empty. The fixed pre-existing protected writable
`/etc/systemd/system/multi-user.target.wants` directory must be qualified,
with the exact own boot-link leaf absent and no other UnitPath conflict.
No directory or link is created. The original native proofs and
authenticated manager observations are checked on the same retained
session, before and after the full actual native custody check.

The proposal identifies the exact activation A, raw predecessor record
SHA and boot generation, proposed next generation, current policy SHA
and ceiling, immutable unit/guard/effective resources, fixed persistent
boot target/link and composite actual authority. The exact
`boot_plan_sha256` B comes from the distinct versioned canonical
boot-grant approval body, not a hash of the entire JSON presentation.
The plan reports `configured_on_disk:false`, `start_requested:false`,
and `boot_authorized:false`. It confers no standing grant, and is not a
claim about a future boot or service readiness. The proposal itself is read-only; only the separate explicit commands below can write a standing grant/link.

A separately committed standing boot grant is distinct from one-time manual admission. Editing current policy alone
does not revoke an existing standing boot grant/link, and historical
Stop does not disable it. Explicit reduction of that grant is a separate
operation. A read-only proposal neither grants nor reduces it.

## Explicit standing boot configuration (B3)

```sh
bundle service enable-boot org.example.worker --expected-digest D --expected-publisher P --expected-boot-plan-sha256 B --confirm --json
bundle service disable-boot org.example.worker --expected-digest D --expected-publisher P --expected-activation-plan-sha256 A --expected-boot-plan-sha256 B --confirm --json
```

Enable requires the fresh exact B2 plan hash B recomputed under the
same original exclusive Store lock, with the actual exact currently
admitted v2 artifact/account/resources/guard and fixed quiet disabled
native/manager target proof. The persisted standing grant is separate
from the immutable original activation A. Disable requires the exact
historical D/P/A and standing grant B, the original exact enabled link,
unit and record, quiet actual own cgroup, and actual fixed manager target
quiescence. No current package, policy, guard, NSS or payload identity
is required for this historical reduction. Stop a running service
separately before disabling. There is no separate disable-plan.

The single durable per-token schema-3 pending marker binds the exact
original canonical record, exact derived successor, boot generations,
standing grant and actual operation/manager epoch/nonce. Legacy
schema-1/2 marker bytes remain unchanged. The same original exclusive
lock stays held; the existing protected activation/wants directories
must already exist. Enable publishes the exact derived grant record
through one same-parent exchange and retirement of the exact original
displaced inode before one no-replace persistent link create. Disable
removes only the exact original held link first, then exchanges and
retires the record to the exact null successor. Each actual cut uses a
separate single-use original same-session authenticated manager, actual
native slot, deadline and epoch recheck. Each attempted namespace write
completes its own readback/durability barrier; an expired deadline must
prevent the next mutation, not skip the barrier. No cleanup, rollback,
adoption, retry or automatic marker recovery occurs after uncertainty.

No manager load, reference, job, start, stop, reload, or enablement
method is requested by these boot configuration commands. The newly
configured native persistent link is for future boot processing by
PID1, not a claim of current or future payload readiness, health or
running state. The same exact old loaded quiet enabled cache can remain
after disable until manager state is refreshed independently; the
command independently verifies the fresh configured disk state, not
a rewritten cache. It does not reload systemd. A root administrator
can independently alter or act on units outside this cooperating
transaction. A current manual policy edit alone does not revoke a
standing committed boot grant; explicitly disable it. Historical Stop
does not disable or modify it.

A successful `boot_enabled` or `boot_disabled` (exit 0) means exact
record/link durability, old-record retirement, verified configured disk
observation and quiet own cgroup, and durable original pending-marker
clear. The optional `configured_boot` and `boot_authorized` are emitted
only for verified successful B3 completion, and `loaded_cache` reports
the actual observed unloaded or retained old enabled quiet cache view.
The failure statuses distinguish blocked (no attempt, exit 1),
partial, publication_unknown, boot_configuration_unverified, and
clear_confirmed_local_unverified (exit 2), with independent record,
retirement, link, pending durability and pending-clear observations.
A failure omits configured state rather than implying a possibly
durable grant/link was not created or removed. The generation and
successor fields in a failed receipt describe the proposed exact
successor, not a verified configured state. PID1 does not
consult Bundle's pending marker: a durable grant and link may permit
a later boot even if the command failed or an uncertain marker remains.
Do not retry or recover an uncertain marker automatically. Inspect the
exact durable configuration and resolve the uncertain operation by
independent administrator action before any later explicit disable/Stop.
These receipts never claim that
a future boot or actual payload launch has been verified.


## Explicit historical definition deactivation

```sh
bundle service deactivate-plan org.example.worker --json
bundle service deactivate org.example.worker --expected-digest D --expected-publisher P --expected-deactivation-plan-sha256 R --confirm --json
```

The proposal is root-only and read-only. It identifies the original exact
historical activation A, original canonical raw activation record (including
its boot generation), unit bytes, same physical owned record and unit plus
native UnitPath proof, actual recursively quiet or absent own cgroup,
and same authenticated manager epoch and ordered search paths. The distinct
framed deactivation plan hash R covers these actual facts; it is not a
hash of the entire report and confers no mutation authority. The explicit
apply recomputes R under the same original exclusive Store lock and checks
D/P/R/confirmation before any pending stage. No current package, policy,
guard, target-account NSS or code/state/config contents are required.

Only an exact historical activation with no standing boot grant (legacy or
schema2-disabled) is eligible. Its actual native unit route must be protected,
persistent and writable. The manager must report genuinely NotLoaded,
disabled, and empty persistent and runtime link inventories. The actual
own native cgroup must remain absent or recursively empty, and the complete
original UnitPath search must show no other alias, drop-in or reverse
dependency. A loaded inactive unit is not equivalent: stop it and wait
until the manager actually unloads it through its normal handling, or use
an independently planned reboot. Explicitly disable an existing standing
boot grant first. Deactivation never implicitly stops, disables, unloads,
loads, references, starts or reloads systemd.

Apply creates the exact original durable per-token marker first, then
unlinks only the original held root-owned generated unit, confirms exact
old retained inode/name absence and native parent/ancestor durability,
then separately unlinks the exact original activation record and confirms
its retained inode/name absence and parent/ancestor durability. Each
namespace cut has a fresh authenticated same retained-session observation
and one single-use latest phase check; the original deadline is not
renewed. After unit removal the manager must actually report NotLoaded and
FileNotFound with both link inventories still empty. Only the exact durable
unit/record removal, actual quiet cgroup, strict same original native
absence search/index and final manager observation can clear the original
marker. No automatic rollback, repair, retry, orphan adoption, or clear of
an old pending marker is attempted.

Exit 0 `deactivated` means the original unit and activation record were
durably removed, manager absence verified at the final cut, pending
marker durably cleared, and exact local absence/current quiet checked.
The installed artifact/registration/code, account, persistent state and
config are untouched; this is not logical removal of an installed
revision. Exit 1 `blocked` means no namespace attempt. Exit 2 distinguishes
partial/unknown removal, definition-removal unverified or confirmed clear
followed by local drift. Independent pending, unit-removal,
record-removal and clear durability fields describe only actual confirmed
barriers; do not infer that a failed command retained the unit or marker.
Inspect uncertain state rather than retrying. A new explicit activation
is a separate positive admission, never an automatic consequence of
deactivation.

The existing historical `status` command requires an owned definition
pair. After removal it may report `status_unverified` with the pending
marker absent, not a claim of a running or installed service. The exact
successful deactivation receipt supplies this operation's verified absence
observation. Registration-aware status is a separate future feature.


## Passive installed revision plans

```sh
bundle service update-plan org.example.worker /path/to/new.bundle --json
bundle service rollback-plan org.example.worker --json
bundle service remove-plan org.example.worker --json
```

These are **root-only, read-only proposals**, not apply commands. They share
one actual original shared Store lock and exact bounded canonical registration
inventory. Schema-1 registrations project as generation one without changing
their bytes; canonical schema-2 metadata supplies the actual current, previous
and retired rows and generation. Every registered digest is reserved globally
regardless of publisher or whether its historical object still exists; every
registered or removed service retains its account claim. The selected
registration must be installed and have an exact current row. All canonical
registration tokens must reconcile with the original data/config top leaves;
no missing or orphan leaf is adopted or provisioned, and no service data or
config contents are read.

Before proposing any revision transition, the selected service must have no
activation record, unit, boot link or pending marker. Any unresolved pending
or staging entry in the protected activation index blocks revision planning.
Other activation records must be protected native metadata with a corresponding
installed registration; their contents are not read. The original protected
native unit directory and complete actual ordered UnitPath search qualify
absence of the exact unit, aliases, drop-ins and reverse dependencies. One
authenticated passive systemd observation must establish genuine NotLoaded,
FileNotFound and empty persistent and runtime link inventories; the actual
own cgroup remains absent or recursively quiet. The final authenticated
manager observation uses the same original epoch and search paths; the
original Store/native/target custody and passive deadline are then checked
again. The observation is point-in-time, not a guarantee that PID1 stays
unchanged afterward. No load, reference, stop, start, reload or job is sent.
If needed, explicitly disable boot and stop, then deactivate an existing definition first; a
merely inactive but loaded unit is not eligible.

* `update-plan ID FILE` additionally requires the exact signed new artifact
  to match the supplied service ID and be globally unreserved, with a genuinely
  absent native object destination. The sealed source, publisher, artifact and
  manifest hashes, signed resources, fresh policy admission and exact dedicated
  account are reviewed. The outgoing current object's code need not be read.
* `rollback-plan ID` reviews only the exact registered previous revision,
  never an arbitrary retired digest. Its actual original stored signed package
  and complete materialized code tree must verify against the immutable
  historical row, with fresh current policy approval and the same account.
  The previous row's historical materialization policy/plan/limits are not
  rewritten to pretend they were the fresh admission. No outgoing code proof
  is needed.
* `remove-plan ID` proposes only a logical removed registration (tombstone),
  retaining all digest and account reservations and persistent state and
  config. It needs exact historical registration and protected top-leaf
  metadata, not current package, policy, guard, target-account NSS or a readable
  outgoing object. The service's mutable state-directory mode is not a
  removal prerequisite and its contents are not read; its native identity
  and owner/GID must remain correct. No object is deleted or physically pruned.

The report includes the exact predecessor raw record SHA-256, schema and
generation, current/previous/retired metadata, account, the actual target
identities and fresh approval (explicit nulls for remove), the next generation
and intended successor state. The distinct operation-domain `plan_sha256`
H is SHA-256 of the fixed domain and length-framed canonical plan body. It
binds the actual global canonical metadata/native and target/manager absence
proof, not a synthetic activation A or a caller-supplied digest alone. Only
**after** H is computed does the audited pure transition derive a canonical
proposed successor; `proposed_record_sha256` reports that exact proposal and
is excluded from H, because the successor itself contains H. Invalid reserved
digests, missing previous revisions, exhausted generation or retention
capacity cannot produce a proposal. Reports explicitly say `read_only: true`
and `installed_revision_changed: false`.

A successful proposal establishes no standing authorization, materialization,
revision change, removal, payload readiness or future launch. There is no
`update`, `rollback` or `remove` apply command in this slice. Existing positive
installation and activation/lifecycle admission still fail closed if any
schema-2 registration is present. A future separately qualified explicit
transaction must reacquire the original exclusive Store, repeat all actual
evidence and compare the exact reviewed H before mutation; no automatic
migration, orphan adoption, record edit, retry or release of reservations.

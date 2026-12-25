# Service Bundle v1: artifact authoring, verification and installation

This is a separate **non-executable** artifact for foreground Linux
services. It is not a desktop application manifest, a portable executable,
a systemd unit supplied by a publisher, or permission to install or run.
The explicit root-only S2 installation materializes the verified files;
service activation and execution are not implemented. No new desktop
permission, publisher trust, application registry, MIME association, runtime
installation, or runtime update is introduced.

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
implicit update or repair. No update, rollback, remove or activation command
exists in S2.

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

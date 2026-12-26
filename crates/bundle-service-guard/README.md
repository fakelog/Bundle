# One-shot Service Bundle guard (S3 candidate)

This is a trusted host binary intended for the fixed systemd service
RootDirectory unit. It is **not** a package-supplied hook, daemon, runtime
installer, public run command, or general-purpose sandbox. No unit generator,
host installation, packaging target, or service-manager operation is wired
by this crate. The actual v257 mount and seccomp topology still needs
qualification in a disposable VM before enabling service execution.

## Build

Produce a conventional **static x86-64 Linux ET_EXEC** (not static PIE):

```sh
RUSTFLAGS="-C relocation-model=static -C target-feature=+crt-static" \
  cargo build --offline --locked --release --target x86_64-unknown-linux-musl \
  -p bundle-service-guard
```

Optional rootless source/staging integration follows the existing
install-core convention, without a distro-specific packaging kit:

```sh
make -C packaging/bundle-service-guard build OFFLINE=1
# Choose an independently approved exact guard SHA-256 (for trusted source
# builds, pin the exact checkout/toolchain/build and its resulting digest).
mkdir -m 700 /absolute/new-private-stage
make -C packaging/bundle-service-guard install-core \
  DESTDIR=/absolute/new-private-stage EXPECTED_SHA256="$APPROVED_GUARD_SHA256"
# Or supply BINARY=/absolute/verified-guard from an independently approved release.
```

The target builds with separate exact static flags, checks the stronger
ELF gate without invocation, requires an existing empty canonical
owner-private 0700 staging root, verifies the expected input and staged
digest, and copies only `usr/lib/bundle/bundle-service-guard` mode 0755.
It refuses direct host installation or root execution. It neither changes
the existing CLI/Desktop release archives nor supplies a new release
descriptor, tag, distro package, unit, daemon, symlink or auto activation.

The OS administrator or trusted native package manager must independently
protect and atomically provision the verified artifact at
`/usr/lib/bundle/bundle-service-guard`: root-owned, native, ordinary
regular file one link, mode 0555/0755, no capability/ACL or setid bits,
with protected root-owned path ancestors and no symlinks. Staging alone
does not establish actual host ownership or publisher trust. The service
manager must independently verify that actual protected inode and bind
it read-only and nonrecursive as `/run/bundle-service-guard`. It must not
use a guard from the untrusted artifact. Replacing the guard requires a
new explicitly reviewed activation plan and guard digest. A previous
unit's embedded old expected guard SHA fails closed at a subsequent
start if the host guard changed; replacement neither auto-restarts nor
claims to migrate or stop an already-running payload. No host installation
occurs here.

## Fixed contract

The guard admits only the exact trusted manager-generated argv:

```text
/run/bundle-service-guard v2 D64 token64 uid gid entry-relative entrySHA64 entryLen guardSHA64 cpuQuotaPercent effectiveMemoryBytes tasksMax nofile
```

Fresh definitions use the exact v2 protocol; the exact v1 protocol
retains its historical proof. No other version or mixed template is
accepted. All digests/tokens are lowercase hexadecimal; numeric fields
have a canonical decimal spelling. It consumes no author-supplied arguments or
environment. The final payload gets one absolute entrypoint argument and
only `LANG=C.UTF-8`, `BUNDLE_STATE=/var/lib/bundle-state`,
`BUNDLE_CONFIG=/etc/bundle-config`. UID/GID must be dedicated nonzero
1..65533. The guard accepts neither root nor a root fallback.

The initial inherited descriptor inventory must be exactly null stdin
and journal-type socket stdout/stderr, no other inherited FD. Genuine
numeric procfs proofs include real/effective/saved/fs UID/GID, group
membership, every capability set including bounding/ambient, one thread,
no controlling TTY, NNP=1, already active seccomp mode 2,
ProtectProc=invisible, and the full host identity uid_map/gid_map
(`0 0 4294967295`). Equal numeric IDs in a remapped user namespace
are not accepted. Actual final open guard-owned descriptors are
close-on-exec.

Qualify the actual mountinfo epoch and held descriptors, not just the
unit text. The exact root, state, and config mounts must use the supported S2
persistent local filesystem class (not memory/overlay image backing),
the role-specific source suffixes, and enforce nodev/nosuid and required
RO/RW/owner/mode restrictions. Retain actual named/held identity and
readable directory descriptors to confirm exact ACL/capability absence at
admission and final cutover, without reading state/config contents.
The fixed trusted host native guard bind is read-only. All unexpected mounts, aliasing, or descendant
mounts under code/state/config fail closed. Genuine private /run tmpfs
permits only known systemd v257 standard incoming and optional host
OS-release metadata; no arbitrary host binds. The optional bound
os-release stage must contain solely the exact root-owned ordinary
0644 os-release file in its root-owned 0755 directory, verified on held
metadata without reading its contents. PrivateTmp=disconnected's
two child mounts must be distinct views of the same fresh tmpfs.
PrivateDevices must be the actual read-only tmpfs with only the known
minimal pseudo-character devices and exact symlinks. V1 requires the
standard `ptmx` symlink into masked `pts`; v2 also recognizes the exact
inaccessible character mask (root-owned mode 000, device 0:0) and its
fixed 5:2 index link, never the real ptmx device. Shm, pts, mqueue and
hugepages are masked or absent where optional: no named shared IPC or
PTY. V2 masks the entire `/proc/sys` subtree to avoid recursive-bind
duplicate kernel mounts. Its fixed additional sysfs masks are
`/sys/kernel/security`, `/sys/fs/pstore`,
`/sys/fs/fuse/connections` and `/sys/kernel/config`; a missing optional
target is accepted only after a genuine literal ENOENT proof on the
held qualified sysfs route. The original v2 proc/sys/dev pins,
mask/absence and device-index identities are rechecked again before exec.
No unknown or hidden mount is admitted.
Unsupported kernel/API mount variants fail closed rather than broadening
the allowlist.

Verify the actual cgroup2 mount is read-only, root `/`, with the genuine
self process path `0::/system.slice/bundle-service-<token>.service`.
Finite CPU quota/period, memory.max, pids.max and RLIMIT_NOFILE must not
exceed the manager's expected values. The memory limit is not a total
RAM-plus-swap guarantee. No cgroup namespace-root or delegated remap
fallback is accepted.

Before its own filter, the guard requires nonconnecting AF_UNIX, INET,
INET6, socketpair and io_uring denial probes on the inherited systemd
sandbox. Any unexpectedly returned descriptor is closed and admission
stops. It then stacks one **small native x86-64 classic BPF** filter
(TSYNC exactly zero): deny compat/x32, all direct network and message
syscalls, io_uring, named SysV/POSIX IPC, process-FD acquisition/ptrace/
process-vm, and namespace changes. clone3 returns ENOSYS to permit an
ordinary nonnamespace clone fallback. All other native calls retain the
already inherited systemd filtering. Re-probe after installation; this
overlay never replaces or conceals inherited checks.

The original held actual guard inode must match authenticated
`/proc/self/exe`, root ownership, protected mode, no capabilities/ACL,
and its exact expected SHA-256 and bounded static ELF. The payload entry
is resolved beneath the held native RO root through actual non-symlink
same-mount root-owned directories; the final exact regular root-owned
0555 file must have one link, the expected bounded length and SHA-256,
and the separate S1 static ELF contract. A final epoch/identity recheck
precedes **execveat(AT_EMPTY_PATH)** using that very held verified RO
descriptor. No shell, child, arbitrary executable, or pathname fallback.

A 25-second monotonic guard deadline plus a terminating alarm bounds
ordinary interruptible validation; it cannot guarantee a bound for
uninterruptible kernel I/O. Under a deliberately tiny effective CPU
quota (for example 1%), even a structurally valid large entry may exceed
this qualified start budget and be refused. Structural acceptance does
not promise startup within the guard's deadline. Returned admission
failures exit with a fixed nonzero phase code (64–125) and attempt one
bounded stderr line containing only the fixed phase and fault labels.
That line may be unavailable; a later payload can also use the same exit
codes, so these are diagnostic hints, not proof of guard identity or
readiness. A trusted manager must separately verify all artifact bytes and root policy before
creating a unit, and must separately identify the actual retained payload
MainPID/exe after guarded replacement: systemd Type=exec confirms the
guard start, not successful payload execution.

## Scoped tests

```sh
cargo test --offline --locked --target x86_64-unknown-linux-musl -p bundle-service-guard --bin bundle-service-guard
```

These are pure argument, proc-status, mountinfo, cgroup-number,
BPF-instruction evaluator, ELF-header, and fixed failure phase/label tests. They do not install a
filter, make probes, start a service, run the guard entrypoint, or execute
a payload. A static build inspection is also not runtime qualification.

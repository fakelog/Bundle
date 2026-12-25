# Service Bundle v1: artifact authoring and verification (S1)

This is a separate **non-executable** artifact for foreground Linux
services. It is not a desktop application manifest, a portable executable,
a systemd unit supplied by a publisher, or permission to install or run.
There is no service installation or execution in S1. No new desktop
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
separate trusted manager and is not implemented by S1.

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
trusted manager; S1 itself does not mount anything. Tree-v1's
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

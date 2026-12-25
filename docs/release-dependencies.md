# What the headless CLI ships and what it still needs

The explicit tree-v1 role checklists describe the small native encoder
and FUSE-less *payload* staging (`packing_tree_v1`, `app_runtime_tree_v1`).
They do not replace the default EROFS checklist or actual Debian Depends,
and are design requirements, not observed installation or readiness.
Tree-v1 needs a trusted matching capable sibling loader, valid signed
locally trusted packages, compatible Bubblewrap/namespace/tmpfs and app ABI;
individual portal workloads may still need FUSE. See [tree-v1](tree-v1.md).

The companion inventory answers a narrow purchasing/operations question: “What can I
verify in these CLI bytes, and what must I provide separately?” It is **not** an
SBOM, a vulnerability scan, a deployment decision, or a claim of parity with
Flatpak/AppImage. The existing [release admission](release-admission.md) and
[Cargo CycloneDX generation](supply-chain.md) remain separate.

Run the following on an **unprivileged, trusted Linux verifier** with the RC14
inventory source, Python 3 with jsonschema/referencing, dpkg-deb, the locally
approved official CycloneDX schemas and GNU readelf at /usr/bin/readelf. This
examiner must match the digest recorded by the approved build; a different
version or an unsupported readelf output layout is refused, never interpreted as
“no dependencies”. No network, root, installation, mount, or application launch is
needed. Both roots may be taken from an unpacked headless evidence kit. The two
hashes and source/target values must come from the operator's independent approval,
not from the kit or a previously generated inventory.

~~~sh
python3 -B ci/release_dependencies.py \
  --release-root "$KIT/release" --proof-root "$KIT/proof" \
  --expected-request-sha256 "$APPROVED_REQUEST_SHA256" \
  --expected-descriptor-sha256 "$APPROVED_DESCRIPTOR_SHA256" \
  --commit "$APPROVED_COMMIT" --tree "$APPROVED_TREE" \
  --target x86_64-unknown-linux-musl --profile cli \
  --schema-dir "$OFFICIAL_SCHEMA_DIR" --output ./dependencies.json
~~~

The default request is admission-request.json under the proof root. With
--output, a **new** file is published only on success; existing files are not
overwritten. Without it, success writes canonical JSON to stdout; refusal writes
a diagnostic only to stderr and exits nonzero. There is no timestamp, host
inventory, or local input path in the document. For confidentiality, the report
does not include interpreter paths or raw RPATH/RUNPATH values.

## Read each group according to its evidence

* **shipped_observed**: archive and Debian bytes are cross-checked by the existing
  release/packaging verifiers. Only two regular files of fixed names are copied
  to a private directory without executable bits. For each, size and SHA-256
  are checked on both sides of bounded readelf inspection (C locale, GNU debug
  link following off, timeout and output cap). The ELF class, byte order,
  machine, type, interpreter/dynamic segments, immediate DT_NEEDED names,
  RPATH/RUNPATH presence, DF_1_PIE and visible GNU version requirements are
  facts about these two files. ET_DYN alone does not distinguish a shared
  library from a PIE requiring a loader or a static PIE. A recorded static
  PIE layout is ET_DYN with DF_1_PIE but without PT_INTERP or DT_NEEDED; it
  can have PT_DYNAMIC. Empty DT_NEEDED does **not** rule out invoking host
  programs, later runtime loading, or unknown statically linked code.
* **build_declared**: target, tool versions and digests come from the verified
  build record. They are not a scan of the operator's toolchain or a full
  link manifest. The version of musl, the exact Rust standard library artifact
  version, and the static component graph remain UNKNOWN. The Cargo workspace
  CycloneDX index is referenced by digest under its own scope, not merged.
* **deb_declared**: the exact package name, version, architecture and direct
  Depends come from the actual first-party control bytes after exact template
  verification. openssl and erofs-utils are Debian requirements, not embedded
  Debian dependency packages or observations of what is installed. There is
  no package-manager resolution, transitive Debian closure, system install or
  distribution signature claim.
* **host_requirements_not_shipped**: a role-specific checklist from Bundle's
  design. Packing, signed verification, app sandbox/mount and optional desktop
  integration have different requirements. This section is not a host or ABI
  preflight and cannot establish support for an arbitrary payload.
* **app_payloads: OUT_OF_SCOPE**: a release inventory does not describe customer
  applications, their libraries, portals, Qt/Wayland support, or their behavior.
  To evaluate those, qualify the actual application and its target separately.

The collector checks the pinned request/subject and verified descriptor,
archive, build, Cargo documents, qualification evidence, actual .deb members,
control, origin and the two ELF digests. It does not re-run the admission decision,
refresh operator drill freshness, assert publisher identity, change any v1
release format, or establish platform support. Never substitute it for the
release gate. The release and packaging verifier source/template and system
tools are part of the trusted verifier; a self-declared hash in an arbitrary
download is not independent approval.

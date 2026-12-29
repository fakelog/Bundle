# Rootless release archives and reproducible builds

`ci/build-release.sh` builds and packages the program. It does **not** install system packages, inspect or mount an application, invoke Bubblewrap/FUSE, or launch a test payload. The existing [VM release tests](release-acceptance.md) still do those tasks as separate acceptance gates.

## Build one distribution

From the **exact clean checkout**, as a normal Linux x86_64 user, use Rust/Cargo **1.100.1**, `x86_64-unknown-linux-musl` rust-std, the native C compiler/linker/binutils, Python 3.11+ and GNU tar/gzip. Install these through the machine's ordinary provider or the official toolchain. The `--desktop` profile needs a C++ compiler, GNU Make, Qt6 Widgets development files and pkg-config, but does not require a running desktop. On the target desktop the resulting Qt manager still needs compatible libraries and the Qt Wayland plugin. Do not infer build success from a packaging-only unit test.

```sh
export RUSTUP_TOOLCHAIN=1.100.1
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
rustup target add --toolchain "$RUSTUP_TOOLCHAIN" x86_64-unknown-linux-musl

# Optional network-enabled dependency preparation on an approved build host:
cargo fetch --locked
# A new output directory under an existing parent (outside checkout recommended):
bash ci/build-release.sh --output /path/to/new-release --offline
# To also build the Qt archive:
bash ci/build-release.sh --output /path/to/new-desktop-release --desktop --offline
```

The result contains `artifacts/bundle-<version>-linux-x86_64.tar.gz` and, if requested, `artifacts/bundle-desktop-<version>-linux-x86_64.tar.gz`, each with a standard separate `.sha256` file. `staged/` preserves the full provenance of the packaging input; `build.json` schema 1 binds each archive, directory mode, staged member and ELF to its SHA-256, mode, and byte size where applicable. It also records Git commit/tree, Cargo.lock SHA-256, `SOURCE_DATE_EPOCH`, target, rustc/cargo/compiler/linker/tool versions and hashes. The desktop staging tree also carries the inert Notification desktop entry under `usr/share/applications`; [system installation is separate](portal-notifications.md). CLI artifacts omit it. Private build paths are not included. The readelf gate proves no INTERP, dynamic NEEDED, or GLIBC symbol versions for the two musl ELF tools. Qt remains a dynamically linked optional tool, not part of that static invariant.

The build output directory is not a registry, an update server, a signing policy, a supply-chain attestation, or a permission audit. Shipping it requires the release acceptance gates. The CLI filename prefix/version and `cli` / `desktop` profile keys are stable contract v1.

## Desktop build path privacy

The desktop release builds a fresh manager in its private, new staging
area. It does not package a previously built developer `bundle-manager`
from Cargo's target directory. A C++17 compiler supporting
`-ffile-prefix-map` is required for this release path. The ordinary
`make -C gui` targets and the CLI-only release are unchanged.

The compiler maps the selected lexical and real checkout, private stage
and build HOME prefixes to `/__bundle_build_source__`,
`/__bundle_build_stage__` and `/__bundle_build_home__`, respectively.
With an explicitly selected, dedicated Qt SDK it maps that root to
`/__bundle_qt_sdk__`. Quoted directory names may contain spaces. Only
directory prefixes with a following slash are mapped; other paths and
neighbor directories are not implicitly rewritten. Unrepresentable,
overly broad, conflicting or unavailable input roots fail closed.
The gate does not strip the ELF, rewrite archived bytes, or disable C++
or Qt assertions. Extra flags that try to override its path maps or
disable assertions/strip binaries are not accepted by this release path.

For stock distribution Qt under `/usr/include`, no Qt SDK remap is needed.
For a dedicated non-system Qt installation, set `BUNDLE_QT_SDK_ROOT` to
the approved absolute installation root (with headers below `include`)
or the dedicated sysroot (with headers below `usr/include`). When
`PKG_CONFIG_SYSROOT_DIR` independently names the same dedicated root,
a separate `BUNDLE_QT_SDK_ROOT` is optional. If both are set they must
resolve to the same root. The build checks that pkg-config actually
selected the QtCore and QtWidgets headers from that root; it never
deduces an SDK root from `PKG_CONFIG_PATH` or maps `/` or `/usr`.
Use the same approved Qt installation and compiler for both cold builds.

Before publication the normal bounded archive reader checks the exact
nested `bundle-manager` ELF and binds it to the just-built size and
digest. A boundary-delimited known build prefix in its decoded bytes, or
a missing, mismatched or unreadable member, rejects the desktop build.
The privacy diagnostic reports only symbolic prefix types and counts.
This is a check for those declared roots in that ELF, not a scan of
user files, arbitrary paths, secrets, other archive content, dependencies,
or app runtime behavior. The archive and build-record formats are unchanged.

## Independently rebuild twice

Prerequisites: Python 3.11+, local Git object database containing the expected commit and tree, the **same installed** toolchain and linker on one host, and populated Cargo registry cache with every archive in Cargo.lock, plus sparse index metadata. This is the verified **locked-cache** variant, not vendoring. It accepts standard crates.io registry packages only; custom registries, git dependencies and unsupported cache formats need an intentionally updated protocol. Defaults use the pinned commit time as the epoch; to use a separately approved integer pass `--source-date-epoch N` to both commands and record it in external release inputs.

```sh
# Obtain these values from the independently approved release record/branch:
commit=FULL_APPROVED_GIT_COMMIT
tree=FULL_APPROVED_GIT_TREE
cache="_absolute_/prepopulated_cargo_home"
python3 ci/rebuild-release.py run --repo . --git-commit "$commit" --git-tree "$tree" \
    --cargo-cache "$cache" --output /path/to/new-proof
python3 ci/rebuild-release.py verify --repo . --git-commit "$commit" --git-tree "$tree" \
    --output /path/to/new-proof
# Add --desktop to both invocations to include the Qt manager and desktop archive
# in addition to the mandatory CLI-only profile.
```

- The runner checks commit/tree before work, obtains **two clean local Git fetches** into different absolute source names, and checks each materialized tree. Neither build uses the caller's checkout worktree, target, staged output, pre-extracted dependency sources, incremental cache or compiler wrapper.
- It copies only registry metadata and the archives enumerated in Cargo.lock, verifies each copied archive against the lock, and takes **two independent Cargo HOME copies** of that snapshot. It never copies existing ELF files or `registry/src`. Supply Cargo/registry paths via the approved input; missing archives are hard preconditions, including currently unused target-specific entries.
- Each build gets independent HOME, temporary directory, target, Cargo cache, and staging tree, identical approved tool binaries, `CARGO_INCREMENTAL=0`, Cargo `--locked --offline` and path remap for source/cache/target/temp. Native compilers use a fixed installed `cc` and explicit GNU BFD link selection where applicable. Git fetch uses only the local filesystem. Cargo offline is an invocation property, **not** a proof of kernel-level network isolation. Dependency preparation may use the network. For stronger assurance, repeat on a disconnected guest and record a separate network-control witness.
- The verifier uses the independently expected full Git commit/tree/epoch. It re-hashes **each** staged ELF and all staged files, checks recorded directory/file modes and exact membership, hashes the compressed archives and checks their sidecar sums. It compares both byte sets, including exact CLI/runtime separately, and additionally Qt manager + desktop archive when requested. The verifier does not trust a single archive hash or an assertion of green embedded in JSON.
- The proof folder contains `rebuild.json` plus independent `build-a/` and `build-b/` outputs. `PASS` means the requested profiles were compiled twice and compared as described. `FAIL` means a requested build, verification or comparison failed; `NOT_RUN` means a required build input was unavailable before a valid attempt. Command exits are 0/1/2 respectively. A failed or missing proof cannot satisfy acceptance. The runtime qualification field remains `NOT_RUN` until separately tested; archiving identical inputs is not an app launch test.

This is reproducibility **under the recorded pinned environment**, not a guarantee across arbitrary distributions, Rust/Qt versions or compiler/linker ABIs. The archive includes rootless tools, not a universal runtime. References: [Cargo build / `--locked` and `--offline`](https://doc.rust-lang.org/cargo/commands/cargo-build.html), [rustc path remapping](https://doc.rust-lang.org/rustc/remap-source-paths.html), [SOURCE_DATE_EPOCH](https://reproducible-builds.org/docs/source-date-epoch/).

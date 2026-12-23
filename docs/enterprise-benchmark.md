# Enterprise qualification and comparative benchmark v1

Protocol: `bundle-enterprise-benchmark/v2`. Use it with the [comparison matrix](enterprise-evaluation.md), [release acceptance](release-acceptance.md), and local operator documentation. The harness uses only operator-built, reviewed, synthetic local fixtures. It does not install dependencies, fetch app artifacts, publish results, or configure a real fleet. An ordinary Linux user is required; tests create private temporary XDG roots. Do **not** benchmark on a real desktop/user profile; use an expendable VM and separate inputs/outputs outside the checkout.

## Gate A: actual operator qualification, no runtime mount required

```sh
cargo build --workspace --locked
bash ci/enterprise-smoke.sh ops "$PWD/target/debug/bundle" "$HOME/qualification-rc3.json"
```

Requires Python 3.11+, GNU userspace, `mkfs.erofs`, OpenSSL, and a trusted `bundle` with its sibling `bundle-runtime`. Builds and signs A/B releases of **three** test apps itself; no execution of their payloads or downloads. Reads canonical machine-readable verified inventory before/A/B/rollback, and checks:

- Inventory and deploy plan leave the private XDG trees unchanged, including when a registry already exists. The snapshot compares names, file bytes, file/directory modes/inodes/mtimes, excluding read atime. The before/after check is evidence about observable writes, not a general syscall audit.
- The policy pins all three publisher fingerprints and exactly six build digests; install/update recognizes the same three allowed apps. Matching portable and managed object **file SHA-256** verifies identical bytes, separately from the Bundle digest used by the registry. The trusted portable launch is checked only by the runtime/benchmark gates below.
- A kit with one missing member and a stale plan after an independent update each fail before registry activation, leaving the registry byte-for-byte and verified inventory identical. Temporary staging writes on failure outside the registry are not treated as database commits.
- One Linux `IN_MOVED_TO` for `$XDG_DATA_HOME/bundle-store/registry.json` is observed each for apply and rollback, and all three selected IDs appear with the expected revisions afterwards. This observes replacement of the *per-user registry entry*, not a power-loss test or a transaction covering grants, data, D-Bus or desktops. The report explicitly labels `scope: user`; it is neither a system-wide enforcement test nor kernel network-isolation proof.

The operator suite uses only local commands and self-generated media and does not fetch from a service. For a separately evidenced offline run, disconnect the guest's network in your VM platform *before* this command and record the guest/network configuration as evidence. The script itself does not change network policy or claim to detect packets at the kernel boundary. If network isolation is required by your acceptance profile, absence of that separate evidence means `NOT_RUN`.

## Gate B: comparative benchmark

Measure the same reviewed workload source and ABI with the same expected useful stdout markers for each method, not distributions of unrelated apps. Prepare A and B releases; run C libraries or Qt fixture workloads where applicable. The `measure` runner times invocations and records one raw JSON row per host/method/thermal condition. Set `local_reviewed_test_fixtures: true` only for your own validated local fixtures. Compare results only on the same baseline image, filesystem/storage, VM RAM/CPU and conditions. Record host and workload recipe digests, the tool/app versions, all hashes, host dependencies and any frozen custodian-approved inputs in the final evidence. Use a fresh image or revert an external snapshot for each independent sample.

### Single portable application (bundle and AppImage)

Use a **native executable** operator-built AppImage with the normal execute bit and required FUSE dependencies, not extract-and-run mode and not an installed GUI wrapper. The Bundle arm verifies the operator-built, hash-pinned example and checks that its embedded executable prefix matches the specified trusted sibling runtime, then executes that same file directly. Use an immutable trusted fixture in an isolated test directory. Verification and pathname execution are separate operations. Do not compare the resulting number to historical CLI-dispatch measurements as the same workload. Flatpak portable-direct is **N/A**: `.flatpak` is an installable bundle rather than an ordinary direct executable. Do not substitute an artificial direct-launch time for Flatpak.

```sh
python3 ci/enterprise_benchmark.py digest /path/to/approved-fixture.bundle
bash ci/enterprise-smoke.sh measure /path/to/portable-trial.json "$HOME/portable-001-result.json"
```

Example spec (replace placeholders; `artifact.sha256` is standard file SHA-256):

```json
{
  "schema": 1,
  "local_reviewed_test_fixtures": true,
  "scenario": "portable",
  "engine": "bundle",
  "temperature": "cold",
  "sample_id": "portable-001",
  "host_baseline_sha256": "<64 hex, VM baseline image or pinned recipe>",
  "workload_sha256": "<64 hex, common workload recipe>",
  "independent_reset": true,
  "declared_prerequisites": ["FUSE", "erofsfuse", "bubblewrap"],
  "artifact": {"path": "/path/to/approved-fixture.bundle", "sha256": "<64 hex>"},
  "tool": "/path/to/trusted/bundle",
  "stdout": "enterprise-fixture-ready"
}
```

For AppImage use `engine: "appimage"` and the `.AppImage` fixture path and supply `engine_version` with the build toolkit/runtime version. Keep technologies' ordinary security settings; do not use comparative performance numbers to rank the safety of the launch modes. The portable benchmark measures from launch to the exact first newline-terminated useful stdout marker. In Bundle arm prior verify overhead isn't hidden: publish the separate verification duration field and, when discussing the whole trust-first workflow, include it.

### Offline delivery of three approved applications (Bundle and Flatpak)

Bundle: create two actual approved kit directories with signed pinned files, policy and independently approved publisher public keys; use ordinary deploy `plan → apply` for install/update, and `rollback` with the exact approved update plan and media. The benchmark only creates trial-local pins from the specified approved keys and never imports a key from the kit descriptor.

Flatpak: on an authorized builder with **your own** installed test refs and correct verified collection/remote metadata for apps **and** runtimes, prepare A and B media by repeating the documented [USB procedure](https://docs.flatpak.org/en/latest/usb-drives.html) at each selected revision. For example:

```sh
flatpak create-usb --user "$media_A" org.example.Enterprise1 org.example.Enterprise2 org.example.Enterprise3
# Change the builder to approved B refs and create a distinct B medium.
flatpak create-usb --user "$media_B" org.example.Enterprise1 org.example.Enterprise2 org.example.Enterprise3
```

Use a local **user-installed** baseline copy containing the approved remote definition, verified keys and matching collection IDs. The fixture app refs are unique IDs; do not use this harness to modify your regular Flatpak installation. The runner uses `flatpak --user install --sideload-repo=... REMOTE IDs...`, then `flatpak --user update --sideload-repo=... IDs...`; app selection is checked via `flatpak info --show-commit`. The rollback arm tries `flatpak --user update --no-pull --commit=HASH ID` for each app, so it needs locally retained revisions. If those objects were pruned, record a failure for this variant rather than quietly switching strategies. An explicitly separate media-assisted rollback, when planned, must report extra media/time. These are documented [Flatpak CLI options](https://docs.flatpak.org/en/latest/flatpak-command-reference.html), and sequential rollback is **not** described as Bundle-style atomic activation. Offline `AppImage` managed batch is **N/A** in this protocol; you can separately measure a defined manual file selection/replacement procedure, not label it a product feature.

For both methods disconnect guest networking before measurement using your VM platform. `offline_control: "operator-disconnected-vm"` records your procedure, not a verified network property. Merely setting a value in JSON does not make a running guest offline. Persist the VM/network witness separately. The harness does not activate interfaces or disable safeguards. The recommended profile starts with all three apps absent for install and expects the approved A/B pair; do not let test app versions be present in the cold/warm seed.

Common measurement keys are as in portable, using `scenario: "offline-three"`, `engine: "bundle"` or `"flatpak"`, and the following extra keys instead of `artifact/stdout`:

```json
{
  "offline_control": "operator-disconnected-vm",
  "media_A": {"path": "/mnt/qualification-A", "sha256": "<tree SHA-256>"},
  "media_B": {"path": "/mnt/qualification-B", "sha256": "<tree SHA-256>"},
  "seed": {"path": "/path/to/prepared-copy-of-test-HOME", "sha256": "<tree SHA-256>"},
  "remote": "approved-fixture-remote",
  "apps": [
    {"id": "org.example.Enterprise1", "a": "<64 hex>", "b": "<64 hex>", "stdout_a": "app-1-a", "stdout_b": "app-1-b"},
    {"id": "org.example.Enterprise2", "a": "<64 hex>", "b": "<64 hex>", "stdout_a": "app-2-a", "stdout_b": "app-2-b"},
    {"id": "org.example.Enterprise3", "a": "<64 hex>", "b": "<64 hex>", "stdout_a": "app-3-a", "stdout_b": "app-3-b"}
  ]
}
```

Interpret `a/b` as **Bundle digest** for Bundle and OSTree commit for Flatpak. `remote/seed` describe the Flatpak user remote; Bundle also accepts a safe fixture seed but expects `policy: {path,sha256}` and a `publisher_keys` object mapping each app ID to its separately approved `{path,sha256}`. No app or public-key artifact is loaded from remote URLs. `tool` is required for Bundle; Flatpak defaults to the ordinary `flatpak` binary. Seed/kit tree hash covers names, regular file modes, bytes, safe symlinks as link values and empty dirs; reject escaping symlinks and special files. Compute hashes separately via `python3 ci/enterprise_benchmark.py digest PATH`. Hashes are independent references, not author authentication.

### What is measured and how to report

- **Cold:** fresh baseline image, no app files or common application runtime unless a required OS prerequisite is disclosed and costed separately. Flatpak cold seed contains trusted remote config not preloaded artifacts. **Warm:** same image with the documented compatible common runtime or shared caches already provisioned, before A is installed. For each update trial baseline is successful A. These labels describe provisioning baseline, not cold page-cache latency: pinning hashes reads the media before timing and Bundle verifies before launch. Cold versus warm is an operator-observed/recorded property; the sample label alone doesn't prove absence/completeness of caches. Use the pinned baseline hash and versioned preparation record.
- Report **disk allocated bytes** (hardlinks counted once inside the temporary HOME) immediately before/after each phase. It is a scoped footprint, excludes external dependencies, tools/media shared elsewhere and any deeper peak write not sampled. `media_bytes` is logical byte count of the exact supplied medium (Bundle rollback reads the same B medium again, not a second physical delivery); not compressed network download, bytes actually read or total cold provisioning cost. Report separate bootstrap/seed/CLI/policy/public-key artifact sizes from raw rows, calculate cold supply totals for winners only on equal scope, and report true network/delta tests separately. Network traffic is **null** unless a specific interface counter is explicitly configured (`"network_interface": "eth0"`); then report interface RX/TX deltas and label them system-wide, not proof of network isolation. Never treat null as zero traffic.
- Install/update wall times include their respective plain commands (Bundle includes plan preparation plus apply and, on first install only, setup of each application-named entry). Rollback counts commands and confirms the old version. The exact useful marker for each app is timed separately after each phase; unexpected/missing marker, invalid digest, missing preconditions, FUSE errors or nonzero exits are visible rather than lost. The harness captures a CLI marker, not an exposed window; run the real Wayland/portal/hardware gates separately.
- `PASS` means all required operations of **that row** worked. `FAIL` means a started attempt or its integrity check failed; `NOT_RUN` means an explicitly missing input/precondition; **`N/A`** means methodology defines no equivalent operation. These may not be mixed into a time distribution as zero. Keep unsuccessful rows, tool versions, prereqs and raw measurements. Review logs before exporting beyond the lab; output may include local CLI diagnostics.
- For each engine/scenario/temperature/baseline/versions/artifact group require **≥30 successful independent trials** for p50 (median) and p95 (nearest rank); failures and N/A stay in counts. The script rejects duplicate sample IDs inside one group and will not aggregate an undeclared reset or a PASS record missing measurements. Different media, code versions, seed, host or workload produce different groups. Independence still requires a real operator reset/evidence. A group with only synthetic tests is not a measurement.

```sh
bash ci/enterprise-smoke.sh summarize /path/to/results/*.json > aggregates.json
```

## Pilot go/no-go

| Condition | GO evidence | NO-GO / present state if not satisfied |
| --- | --- | --- |
| Local operator smoke | All A gates PASS, verified inventories and scoped one-replacement test | Any required failure or missing gate; not solved by benchmarking |
| Named deployment hosts | At least two explicitly offered distro/ABI environments pass untouched artifacts, target release VM gates, applicable KDE/Wayland/portals and hardware workload checks | FUSE/Wayland/cross-distro are NOT RUN in the current cloud |
| Offline site procedure | Approved media and retained rollback versions; network disconnection backed by VM evidence; before/after and incomplete/stale rollback cases retained | No verified site procedure means no offline rollout claim |
| Measured advantage or cost | Reviewed common workload, cold/warm cost and latency with distributions and error counts; organizational thresholds agreed first | Comparative Flatpak/AppImage execution and numerical KPI are NOT RUN here |
| Support ownership | Version/runtimes/security update plan, incident/rollback procedure and accountable operator; required audit/scope controls completed | User-scope JSON and release archive alone are not fleet management |

A headless PASS supports development of a narrowly scoped pilot; it does not qualify enterprise rollout or prove Bundle beats Flatpak/AppImage.

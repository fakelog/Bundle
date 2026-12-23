# Local catalog adoption: signed tar producer → Debian recipient

This is the Catalog Adoption profile of the existing [operations drill](operations-runbook.md), not release admission, production installation, desktop acceptance, or a benchmark for Flatpak/AppImage. It runs on ordinary Debian 13 x86_64 as a non-root user with installed `mkfs.erofs`, OpenSSL, `dpkg-deb`, Python 3.11+ and the offline official CycloneDX schemas used by release verification. It runs **no application payload**, does not install the `.deb`, invokes no installed Debian wrapper and does not modify machine configuration. A copy of the admitted `.deb` is only data-extracted into the temporary rehearsal directory after validating its origin, control records, and embedded ELF against the exact release tar.

## Author and offline recipient

1. Agree on the exact release commit/tree and **independently** pinned release evidence SHA-256, approved publishers and exact application digests. Use the verified tar CLI and its sibling `bundle-runtime`. On a real offline transfer, provision trusted publisher public keys separately; do not take keys or expected hashes from the media being approved. The rehearsal generates one throwaway key and initializes only test roles in empty XDG roots.
2. Prepare reviewed and signed packages and an explicit `stable` and `pilot` [catalog selection](disconnected-catalog.md). Build and inspect the catalog. The author records `catalog.json`'s SHA-256 before transfer in a separate approved record. Send the same catalog bytes and manifest pin via independent paths. Neither channel implies a newer/trusted application or permission to switch; the operator selects exact channel name against the approved manifest and policy.
3. Provision the recipient's verified headless tools through the established [host setup](host-setup.md) procedure; do not assume that a tar extraction or `.deb` archive is a supported desktop installation. During legacy RC7 qualification, for each channel run `ops catalog materialize … --expected-manifest-sha256 … --channel stable|pilot`, `ops kit inspect … --json`, and `ops deploy plan … --json`. Inspect the planned IDs and active/previous digests before explicit apply. For the RC8 recipient, use the reviewed, pinned workflow below instead. No handwritten or edited `kit.json`, automatic activation or trust import. Keep the exact approved pilot plan for rollback and the retained prior objects/policy. Do not erase a publisher pin, prior build, or old launcher as a consequence of a catalog removal.
4. After apply, compare verified inventory and exact installed files to the authored bytes. Per-revision grants must not transfer. On rollback confirm the stable object, its profile and its grants. Back up separately; unit data profiles/permissions and the tool itself are **not** part of the catalog's atomic registry switch.

## Run this scoped exercise

Use a pinned current RC CLI tar **and** its matching Debian package, host-package report and preflight; use an independently approved **previous release** tar supporting `ops kit build` (RC5 for the first baseline). Both descriptor sets must verify against local archives/SBOM and known source identities. Values below are from the operator's independent expected record, not discovered from an untrusted transfer:

```sh
bash ci/operations-drill.sh --adoption \
  --release-root /readonly/current-release --descriptor-sha256 "$current_pin" \
  --commit "$current_commit" --tree "$current_tree" \
  --baseline-release-root /readonly/previous-release --baseline-descriptor-sha256 "$previous_pin" \
  --baseline-commit "$previous_commit" --baseline-tree "$previous_tree" \
  --host-root /readonly/current-host-proof \
  --deb "$deb_filename" --deb-sha256 "$deb_pin" \
  --host-report-sha256 "$host_report_pin" --preflight-sha256 "$preflight_pin" \
  --schema-dir /readonly/official-cyclonedx-schema --output /new/adoption.json
```

Default host-root records: `host-package-report.json` and `preflight.json`; override their relative names with `--host-report` and `--preflight`. No input proofs are generated in the delivery directory. Report creation requires a new path. It contains only stage statuses/durations, exact SHA-256, scoped distro/kernel/tool version, policy-owned fixture IDs, aggregate sizes and controlled reason codes. Temporary payloads, private keys, package copies, profiles, private tool logs, user paths, hostnames, and raw stderr are not included.

```sh
python3 -B ci/operations_evidence.py adoption-check /new/adoption.json \
  --commit "$current_commit" --tree "$current_tree" --descriptor-sha256 "$current_pin" --deb-sha256 "$deb_pin" \
  --baseline-commit "$previous_commit" --baseline-tree "$previous_tree" --baseline-descriptor-sha256 "$previous_pin"
```

The extension remains in the operations evidence tool; it is not a new release descriptor or publication gate. It checks all required stages, exact matching tar/recipient ELF, distinct baseline, manifest/fixture and installed/rollback identity, refusals, measurement accounting and independently pinned subject commit/tree and descriptor digests for both releases. A missing stage, another package pin or an expired report cannot pass. Local recorded results do not attest publisher authentication or physical network isolation. The lab performs no downloads; to assert an offline site procedure record separately that the VM/network was disconnected. FUSE, GUI, wrapper execution, installed system package, application execution and stock competitor comparisons remain `NOT_RUN`.

## Reading the comparison

The same three signed inputs are used in both methods: one application has two revisions and the other is shared byte-for-byte. The actual prior CLI builds two standalone deploy-compatible kits and the prior CLI recipient verifies, plans, applies and rolls back. A baseline with a different workload, archive/fixture set or device does not qualify as the same test.

- Report the logical bytes of unique catalog objects and manifest, and the logical bytes of the two separately transferred standalone kits including their manifests. Don't add the recipient's regenerated kits to both transfer denominators or confuse logical bytes with compressed traffic, physical disk allocations, cache, incremental updates or full fleet cost. Tool distribution (`.tar.gz` and `.deb`) is recorded independently.
- Count successful operator-facing **CLI invocations** in the representative flow. Catalog author: one build; recipient: two materialize, two inspect, two plan, two apply, one rollback (nine). Standalone author: two kit builds; recipient: two inspect, two plan, two apply, one rollback (seven). Both exclude identical fixture signing, keys provisioned independently, transfer logistics, manual approval, diagnostic checks and negative tests. Fewer authoring invocations is not fewer end-to-end commands.
- Wall durations are local sequential stage timings for **one** synthetic trial. Some stages include extra invariant checks; these are not p50/p95, statistically useful latency, or equivalent to the [enterprise benchmark protocol](enterprise-benchmark.md). Do not claim a performance winner from this exercise.

## RC8: compare prepared catalogs and exercise detached retention

For new deployments use an independently approved catalog manifest hash. RC8 prepares an ordinary compatible kit, the exact plan and an inspection summary in one new output directory. This step creates only the specified output outside XDG; it does not install or approve anything.

```sh
bundle ops catalog prepare /readonly/release-catalog --channel stable \
  --expected-manifest-sha256 "$approved_catalog_hash" --policy approved-policy.json ./review-stable
# A human or separate authority reviews review.json and plan.json, then saves
# the independently trusted hash of those exact plan bytes for this approval.
bundle ops deploy apply ./review-stable/kit --policy approved-policy.json \
  --plan ./review-stable/plan.json --expected-plan-sha256 "$approved_plan_hash"
```

Repeat for pilot with a new output and independent approval. For rollback preserve the exact approved pilot kit, plan, policy and trusted prior revision. Verify the retained pilot plan's SHA-256 against its approval record before the explicit `ops deploy rollback … --plan …` call; RC8's expected-plan flag is for **apply** only. Regenerate and review if source data, policy, or relevant registry state changes. The compatibility CLI can still inspect the kit and compute the equivalent plan. Legacy apply is exercised for comparison only, not recommended for this flow.

Run the same adoption command above with **`--prepared-workflow`** and supply the independently approved RC7 tar as the baseline. Validate the result with `adoption-check --require-prepared-workflow` and the same independent pins. Old adoption evidence is still readable, but cannot satisfy this option. The first, historical standalone-kit comparison remains separate. The new result's two sequences are captured from successful invocations of the actual tools:

- RC7 recipient: materialize, inspect, plan, apply per channel, then rollback (**9**).
- RC8 Debian recipient: prepare, approved hash-pinned apply per channel, then rollback (**5**).

Both use the same two-channel catalog and exact output bytes, equivalent initial user-scoped stores, stable → pilot → rollback, unchanged independent provisioning and human approval. The same author catalog build and media transfer are not counted again. Diagnostic invocations, intentional failures and compatibility probes are also not counted; legacy and new steps are recorded in order, not inferred from documentation. The check compares complete results and proves the legacy CLI can inspect the exact RC8 prepared kit and produce the same plan before apply. Fewer commands is not a timing, hardware, bandwidth or competitor result.

The same rehearsal exports a selected installed revision A while B is active. The export is a byte-independent ordinary kit and receipt, not an installer or a backup of user data. After C becomes active and garbage collection demonstrably removes the original A object, the operator explicitly plans and applies a pinned C → A deployment from the detached kit. The drill checks exact restored bytes both in the original XDG and in a separate fresh recipient that never installed A. Existing local grants/profile survive on the original host, while no grant/profile/activation is imported into the second. If policy no longer allows A or the publisher authority is revoked, the export and recovery are refused. See the installed-kit export command help for explicit slot selection; never edit the kit to override a denial.

Both scenarios exercise headless package policy, registry transition and file identity only. No package installation scripts, remote setup, privilege changes, payload execution, Wayland, FUSE or benchmark claims.

## Tool-version boundaries

Treat verified CLI/runtime siblings as one immutable release pair. Never mix new `bundle` with an older `bundle-runtime` or treat a filename as a version pin. Store the prior verified tool version and its proof separately until there are no XDG desktop entries/receipts using it; use the [version coexistence and host setup procedure](host-setup.md). A publisher catalog update affects **tracked app objects**, not the host tool installation, its ABI/desktop support or existing launchers. Prove any explicit launcher retargeting independently and inspect both before removing the old tool tree. This drill reads and mutates only private XDG roles; system upgrade, desktop retarget, and actual app launch are outside its scope.

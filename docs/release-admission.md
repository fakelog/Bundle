# Local release admission: immutable scope gate v1

`ci/release_gate.py` turns **already independently approved evidence** into a fresh, scope-labelled **local** staging directory. It never invokes packaged code, installs a package, provisions a host, changes a policy, grants access, publishes to GitHub, or transfers anything over a network. It does not authenticate witnesses or certify the software. Keep raw observations, signed/approved policy records and expected source/hash pins under the operator's separate trust process. Run as an ordinary user.

| Fixed scope | Required inputs | Deliberately not claimed |
| --- | --- | --- |
| `headless-pilot` | CLI RC. Exact pinned descriptor, official offline CycloneDX schema check, bound reproducible build, headless and operator gate `PASS`; matching Debian 13 amd64 `.deb` and packaging/preflight report; exact headless portability kit and observations; fresh local offline operations/recovery drill for these exact ELF. | System installation, wrapper execution, FUSE application launch, desktop or system-wide policy. The derived `.deb` is a pilot attachment. |
| `desktop-production` | Desktop release. All existing qualification gates `PASS`, including independent distro/security evidence; exact SBOM and rebuild; fresh bound operations/recovery drill; a separately pinned RC trial descriptor of **identical archive and build**; actual pinned mount, execute, KDE Wayland and Documents Portal runs on **every** declared OS/version/ABI/desktop cohort, anchored to existing gate observations. At least CachyOS and a separate OS. | Any undeclared host, an alternative desktop (GTK/GNOME not implemented by this gate), global network/offline/cryptographic assurances, remote publication, or proof that operator-supplied reports are truthful. It is not transferable to another byte-identical-looking path by name. |

`FAIL` means malformed, mismatched or unreadable input, or a staging conflict. `BLOCKED` means a necessary scoped gate did not actually pass, the drill is stale, or a required local capability is absent. A successful `check` prints `ELIGIBLE`; it only uses private temporary files for data inspection and writes no admitted output. A successful `admit` prints `ADMITTED` and atomically creates the **fixed** label below the operator-selected existing directory. There is no force switch, wildcard allowed matrix, headless-to-desktop promotion, or replacement of an existing label. A denied production attempt creates no `desktop-production` directory. Exit codes: 0 success, 1 failure, 2 blocked. For another release use a new parent directory.

## Independently pinned request and proof roots

Prepare the verified release kit as described in [supply-chain evidence](supply-chain.md). Select the exact release Git commit/tree and descriptor SHA-256 from an independent operator record, and do the same for the exact bytes of the admission request. The gate additionally requires the local official schema files given to the existing offline SBOM verifier. File references below the release/proof roots are bounded, normalized relative paths to regular, non-symlink files. A `{path,sha256}` reference always names an **expected independently approved** SHA-256, not an expected value learned from the file being checked. Files in a kit do not confer authorization.

The headless request uses exactly the schema below (digest and Git-ID values are placeholders):

```json
{
  "schema": 1,
  "scope": "headless-pilot",
  "subject": {"source": {"commit": "<commit>", "tree": "<tree>"},
              "target": "x86_64-unknown-linux-musl", "profile": "cli"},
  "release_descriptor": {"path": "release-evidence.json", "sha256": "<sha>"},
  "trial_descriptor": null,
  "matrix": [],
  "proofs": {
    "deb": {"path": "fakelog-bundle_….deb", "sha256": "<sha>"},
    "host_package": {"path": "host-package-report.json", "sha256": "<sha>"},
    "host_preflight": {"path": "host-preflight.json", "sha256": "<sha>"},
    "operations_expected": {"path": "operations-expected.json", "sha256": "<sha>"},
    "operations_drill": {"path": "operations-drill.json", "sha256": "<sha>"},
    "fixture_manifest": {"path": "fixtures/fixture-manifest.json", "sha256": "<sha>"},
    "portability_report": {"path": "headless-portability.json", "sha256": "<sha>"}
  }
}
```

The source package/fixture records come from the [host-distribution guide](host-setup.md), [portability acceptance](release-acceptance.md) and [operations drill](operations-runbook.md). Keep all named fixture files under the manifest's directory. The headless portability report is the real `ci/portability.sh check --headless` result (verify/inspect PASS; no mount, launch or desktop). The drill cannot be older than seven days; real failure, incomplete data or nonmatching candidate commit/tree and ELF prevents admission. Request pin binds the previously independently chosen identity, including the preceding release in the drill comparison.

The headless gate re-reads actual archive members, and uses the installed `dpkg-deb` strictly as a bounded data decoder inside its private work area. It rejects linked/surplus `.deb` members or hooks, control metadata differing from the fixed version/architecture/dependencies template (OpenSSL and erofs-utils), wrapper mismatch, differing private CLI/runtime bytes, wrong archive/source origin, and wrong licensing file. It does not run `dpkg --install`, package scripts, the wrapper or payloads. A genuine headless preflight may and often should report runtime `BLOCKED`; this is not a defect in the headless label and cannot be promoted.

```sh
python3 -B ci/release_gate.py check --scope headless-pilot \
  --release-root /readonly/release --proof-root /readonly/approved \
  --expected-request-sha256 "$approved_request_sha256" \
  --expected-descriptor-sha256 "$approved_release_descriptor_sha256" \
  --commit "$approved_commit" --tree "$approved_tree" \
  --target x86_64-unknown-linux-musl --schema-dir /readonly/cyclonedx-schema
```

Replace `check` by `admit` and add `--output-root /operator/existing-directory` to request a durable `headless-pilot/` below it. It contains `admission.json`, exact approved `.deb` (headless only), and `release/` with the selected original release descriptor plus its exact indexed files (archives/evidence/SBOM included). Source inputs are re-hashed as copied. Do not alter the staged files or serve this directory as a package feed. The request, external qualification proofs and operator approval remain separately retained; the local summary binds their digests rather than copying arbitrary logs.

## Production requires actual results, not a relabelled RC

1. Prepare and approve an **RC trial** descriptor for the final desktop build with a distinct relative file name and qualification file, e.g. `trial-release-evidence.json`. Keep its source commit/tree, build, profile, ELF and archive bytes fixed.
2. Run the [BYO VM pilot](pilot-bring-your-vm.md) on every offered host against this trial descriptor and exact fixtures, including the independently pinned Documents Portal fixture. Keep the scoped JSON. Also obtain `ci/portability.sh check --desktop --evidence …` raw evidence from each same host, using the same externally pinned fixture manifest, exact fixture bytes and executable pair. Bind each real result to precisely that host's OS/version, x86_64, measured libc ABI string and KDE Wayland. A missing real run, a headless/offscreen run, or another host's result does not qualify.
3. Once those and the independent review are actually available, build the later independently approved **production** descriptor, using the **same** build report/archive files and a separate qualification record. Attach each primary host's pilot/portability reports to its `target-vm` gate observation(s), the independent hosts to `independent-distro`, and each pilot report also to `qt-desktop`. Use the existing gate-record tooling; multiple observation proofs can cover a cohort list. Keep both descriptors as separately pinned paths under the release root. An observation binds the trial descriptor used during the run, not the production descriptor that contains that observation; this avoids a circular hash. Existing gate/source attestations must be independently approved.
4. In the request set `scope` to `desktop-production`, subject profile to `desktop`, pin both `release_descriptor` (production) and `trial_descriptor` (prequalification RC), replace the proofs map with **exactly** `operations_expected`, `operations_drill`, `fixture_manifest`, `portal_fixture`, and supply an explicit `matrix`. A matrix entry is:

   ```json
   {
     "os_id": "<cachyos or specifically approved secondary>",
     "os_version": "<exact reported version, e.g. rolling>",
     "architecture": "x86_64",
     "abi": "glibc 2.41",
     "desktop": "kde-wayland",
     "role": "<primary or secondary>",
     "pilot": {"path": "real-pilot-result.json", "sha256": "<sha>"},
     "portability": {"path": "real-portability-result.json", "sha256": "<sha>"}
   }
   ```

   List every support claim, no aliases or duplicate report hashes. Secondary cohort IDs are the explicit [pilot](pilot-bring-your-vm.md) candidates. The gate checks actual raw dispositions for verify, isolated mount, useful execution, exposed Wayland window and document grant/revoke; the raw portability record must agree with the labelled pilot and the original approved release/fixture bytes. The admitted directory, if possible, is exactly `desktop-production/` and contains no Debian pilot attachment.

The existence of this code or a test in CI does not qualify desktop production. FUSE, Wayland, independent distributions and independent security qualification must not be relabelled from `NOT_RUN` to `PASS` without the physical/external evidence.

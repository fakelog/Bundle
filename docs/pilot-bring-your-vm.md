# Bring your own VM: Bundle pilot

**Scope:** an existing, expendable Linux x86_64 guest under the operator's control. The runner does not provision, rent, access or remotely control a VM; it never installs packages, uses sudo, changes sysctl or FUSE permissions, modifies a real desktop profile, opens access to the guest, or downloads fixtures. Use a normal user account and official dependencies installed through the host's established process **before** the test. Use a clean snapshot without secrets, personal files or third-party application packages. Satisfying this pilot is not a support commitment, production qualification or security attestation.

## 1. Prepare the exact inputs outside the guest

1. Obtain the release evidence folder, **independently approved** descriptor SHA-256, release Git commit/tree and profile (`cli` or `desktop`). Do not obtain the expected hash solely from a file alongside the untrusted archive. The runner uses the [release evidence verifier](supply-chain.md) to check its canonical descriptor, build/SBOM/qualification references, archive members and byte hashes. These inputs identify content; they do **not** establish who authored the release or that it is safe.
2. Use the known-good CLI/runtime pair from that exact release on a separate authoring host. Build the three reviewed first-party fixtures **once**, using the checkout at the same release commit and tree:

   ```sh
   bash ci/portability.sh build /verified/archive/bin/bundle /transfer/kit
   sha256sum /transfer/kit/fixture-manifest.json
   ```

   The kit includes a static musl application, an executable linked against a bundled library with declared SONAME and literal `$ORIGIN/../lib`, and a Qt Widgets application that must show a real Wayland window for the KDE gate. Publish the expected fixture-manifest SHA-256 through your separate controlled operator record. The manifest pins **each** fixture package and both CLI ELF, not only names. Copy the exact kit unchanged to every host.
3. To include the real Documents Portal gate, build the reviewed supplemental fixture once and record its ordinary file SHA-256 independently:

   ```sh
   /verified/archive/bin/bundle pack ci/pilot-portal-payload \
       org.example.PilotPortal AppRun /transfer/org.example.PilotPortal.bundle documents
   sha256sum /transfer/org.example.PilotPortal.bundle
   ```

   The authored fixture reads an operator-created synthetic file in an isolated profile. It verifies no document grant before, confirms only the selected document during, then verifies a fresh launch after revocation. This is not a permission grant to a real app or a test of arbitrary document access. Input ZIP/archives are never executed directly; packaged app execution always uses the verified release CLI.

## 2. Plan first, without executing binaries

Run in the guest from a reviewed launcher and keep the JSON outside the source checkout when you later run. A plan opens/hashes regular files, reads OS and capability metadata, and returns JSON to stdout. It does not extract, start the CLI, write XDG, probe a new network connection, open FUSE, or create any durable local evidence itself. Redirection to a chosen path is the operator's action.

```sh
bash ci/pilot-host.sh plan \
  --release-dir /readonly/release --descriptor-sha256 "$trusted_release_sha256" \
  --git-commit "$expected_commit" --git-tree "$expected_tree" --profile cli \
  --fixtures /readonly/kit --fixture-manifest-sha256 "$trusted_fixture_sha256" \
  --portal-package /readonly/org.example.PilotPortal.bundle --portal-sha256 "$trusted_portal_sha256"
```

For the primary cohort the host must be CachyOS x86_64 and provide actual access to the existing `/dev/fuse`, the system Bubblewrap binary and usual desktop helpers, including Wayland/KWin, user D-Bus, desktop-entry tooling and erofsfuse. For package launch and document tests, also provide the compatible system runtime ABI, Qt Widgets/Wayland, xdg-desktop-portal with KDE backend, Python GI/AT-SPI, /usr/bin/xdg-dbus-proxy >= 0.1.9 for notifications or desktop-settings, and the ordinary sandbox requirements listed in [release acceptance](release-acceptance.md). Existence or read/write bits on a device are **not a mount success**, and offscreen Qt is deliberately not KDE/Wayland evidence.

On Debian 13 x86_64 optionally pass `--host-preflight /local/preflight.json`, emitted by `ci/host-package.sh preflight /verified/archive/bin/bundle --json`. Only the schema/profile, matching OS/kernel, and stable capability statuses are read. The pilot retains the distinction between headless packaging PASS and runtime BLOCKED; it cannot use the Debian report to promote a host/loader to runtime PASS. The primary requires CachyOS regardless of Debian's packaging result.

Passed archive reads in a `BLOCKED` report are useful: media identity is valid, but this guest cannot execute the trial. Missing FUSE or a Wayland precondition is recorded; do not work around sandbox protections, change permissions or run in extract-only/offscreen mode to obtain a false PASS. Fail on missing/mismatched pinned inputs instead of substituting new files.

## 3. Execute only on a confirmed disposable VM

Repeat the exact command using `run --ack-disposable-vm` instead of `plan`. The checker requires a clean local checkout at the same approved Git commit/tree as the artifacts; it never fetches a checkout. `--repo` selects such a local checkout when needed. The acknowledgment is an operator assertion and does not certify how the VM or its networking is configured.

After reconfirming all pins, the runner selects only verified regular ELF members into a new private temp tree, rehashes them and copies the exact fixture bytes to the same private working area. It runs the existing portability checks using the trusted CLI only. The evidence records:

- `release_archive_read`: verified bytes and archive membership only.
- Separate `verify`, `mount` (successful isolated EROFS read), and `execute` (expected exact stdout) for each static, bundled-library and Qt fixture.
- `kde_wayland`: isolated session + actual KWin view, menu registration/launch, and marker for a real exposed Wayland window. No X11/offscreen substitution.
- `documents_portal`: after the base gates, the independently pinned fixture and existing KDE accessibility driver run with a **synthetic** selected file, revoke it and verify the denied state. If no supplementary fixture is supplied the gate is `NOT_RUN`; if capability is missing the report is `BLOCKED`. An explicit test failure is `FAIL`.

`PASS` means only the selected role's actual runtime/desktop/portal gates succeeded. `FAIL` is a mismatch or an attempted failure; `BLOCKED` means prior capabilities or authorization were unavailable; `NOT_RUN` means the execution gate was not attempted (including a read-only plan). Exit codes: 0 for scoped PASS or nonblocked plan, 1 for FAIL, 2 for BLOCKED or incomplete run. Reports omit usernames, machine names, raw environment, private paths and child stderr; they contain digest pins, OS/version/kernel/architecture, filtered product versions, outcome and controlled reason labels only. Save JSON with the corresponding VM/host version record. The runner does not prove that network access was physically blocked.

### Keep the exact raw portability report (optional)

Add `--retain-portability-evidence /private/results/cachyos-portability.json`
to the **run** command above, alongside `--ack-disposable-vm`. The parent
must already exist, be owned by the running user with mode `0700`, and be
outside the source checkout, verified release and fixture directories,
any separately selected Portal fixture and host-preflight input directories,
XDG trees and trial workspace. Use an absolute, new path without symlinked
parents. An existing file or symlink is never replaced. Choose a local
filesystem that supports ordinary hard links and file/directory syncs.

This saves the exact bytes produced by the existing portability check only
after its fixture and KDE/Wayland gates **and** the separately pinned
Documents Portal gate all pass. It uses the same single bounded read for
the pilot projection and the retained report, with no second run. The copy
is mode `0600`. A missing, oversized, mismatched or malformed report,
unknown fields or unsupported tool-version text fail closed; output
collisions and publication errors are distinct controlled failure labels.
A failed, incomplete, unacknowledged or blocked trial does not create a
retained report. Without this flag the standard pilot behavior is unchanged.

Retain the normal pilot JSON from stdout alongside the raw report. The
raw portability schema records binaries/fixture pins, host, fixture
execution and KDE results, **not** the Documents Portal result; that result
and the supplemental package pin appear in the pilot JSON. Both reports
record host OS and kernel identifiers; uncommon version/build identifiers
can fingerprint the test machine even when no pathname is present. Review
both files before sharing and share only with the intended recipients. Keep
the original retained bytes unchanged for verification. Neither file is
a signature, deployment approval, independent host attestation, proof of
network isolation, or evidence of a comparator. For cross-distro
validation use the independent OS evidence from the same media and pins.

Cross-distro: repeat **the same artifacts and pins** on an independent supported candidate using `--role secondary --secondary-os debian|fedora|arch|ubuntu`, with the same scope checks (KDE for this test). This is an explicit comparison cohort, not a list of guaranteed platforms. Warehouse unchanged media and both reports; record missing capabilities as separate blockers. If the runtime + KDE stack is not available on that second system, it does not qualify. No GTK/GNOME sample is fabricated: `gtk_gnome` remains `NOT_RUN` until separately built and executed on a real matching host. GPU, portals other than this Documents fixture, scaling and independent security audit are separate requirements.

## 4. Comparative handoff, not a winner

Use the [enterprise benchmark harness](enterprise-benchmark.md) in separate pinned trials with the **same authored workload/ABI and marker**. Build an AppImage from that source, use the standard native direct invocation, and use Bundle's trusted CLI for its exact artifact. Do not swap in AppImage extract/offscreen mode or invent a direct Flatpak procedure. For three apps prepare A/B releases including dependencies with official Flatpak `create-usb` and test `--sideload-repo`, against [approved Bundle media](offline-deployment.md). Disconnect network under the operator's documented VM procedure if evaluating offline deployment. Do not fetch third-party applications. See the official [AppImage runtime guide](https://docs.appimage.org/user-guide/run-appimages.html) and [Flatpak USB/sideload guide](https://docs.flatpak.org/en/latest/usb-drives.html).

Publish raw rows, hashes, fixture revisions, host and tool versions, and actual cold/warm provisioning/independence evidence only if the matching technologies were run. This pilot runner reports comparator gates `NOT_RUN`; it does not simulate competitors or publish p50/p95 from incomplete trials. Reject an enterprise rollout if the target platform's required runtime/desktop/portal or external audit still lacks evidence.

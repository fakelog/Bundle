# Recover live file grants after a supervisor crash

This is a **host operation for the exact signed build**. It is separate from
reviewing a grant of a [running editor](live-file-grant-review-design.md),
and from persistent Documents entries. It never launches the package,
deletes a document, queries every application on the portal, exposes a
host path to the sandbox, or restores any grants to a new instance.

With `files-v1` there is one host-only receipt for each declared file lane
(read and/or write); a `directory-write-v1` launch has one workspace receipt.
There are none for an OpenURI-only or non-live launch. Each receipt lives
in the verified digest profile, **outside** the sandbox data/cache/config
directories. Before exposing its view or permitting exports, the runtime
writes and syncs a 0600 unnamed regular file, links it without replacement
and syncs the directory. This requires Linux O_TMPFILE and same-directory
link support on the native state filesystem; if unavailable the runtime
fails before the chooser grants anything. The receipt stores the build
digest, lane, nonce, derived recipient seal, original Documents epoch
fingerprint, unresolved-export flag and review generation, **not** source paths, file bytes or a
list of other recipients. The scoped recipient is derived using the verified
build's profile-v2 binding and the exact profile and receipt inode identities.

An exclusive kernel flock on the receipt stays with its host supervisor
and is released on death. Recovery never competes with a busy receipt.
On normal exit the runtime checks the original Documents owner and an
empty recipient inventory before removing the receipt. A preparation or
cleanup failure may leave an inactive receipt, even with zero entries.
There is no background retry.

Before the first positive export RPC (including the first member of a
batch), its lane durably marks a possibly outstanding export. This sync
precedes the short publisher guard; the actual dispatch still rechecks
authority and cancellation. Only a verified terminal success for the
whole grant, or a known no-dispatch cancellation, can clear the mark.
A supervisor killed with this mark leaves an unresolved receipt even if
a later List is empty: a late export on the original connection is possible.

## Review and clean one inactive record

Use the unchanged, signed package and its content SHA-256. Run as its
ordinary non-root user in the original canonical native state and desktop
session. **Do not** enter the application sandbox or use a new private bus.

```sh
bundle documents live recovery-list --sha256 DIGEST editor.bundle --json
bundle documents live recovery-inspect --sha256 DIGEST editor.bundle RECORD --json
bundle documents live recovery-cleanup --sha256 DIGEST --if-record-state TOKEN editor.bundle RECORD --json
```

1. List returns `inactive` records with scope, plus counts of busy and
   unverified slots. Busy can mean another manager is inspecting the
   receipt. A slot with an unverified identity is never a cleanup target.
   RECORD is a 32-hex handle, not a filename, PID or Documents app ID.
2. Inspect lists document IDs, exact rights and basename bytes in hex for
   **one** inactive recipient. Review these entries and scope. There is no
   effect on a second instance's independent grant to the same original.
3. To revoke all entries of **only the reviewed inactive receipt**, supply
   its 64-hex `state` as TOKEN. Fresh inventory and rights must match. The review includes
   `unresolved_export`. A new receipt generation is synced **before** the first mutation.
   RevokePermissions targets just the exact document ID, recipient and
   previously observed rights. Each step checks the remaining inventory
   and absence of those rights. No `Delete`, auto-retry or path-based grant.
   Only `status: confirmed_empty` means that the authenticated recipient
   was seen empty, no earlier positive dispatch was unresolved, and the
   matching local receipt removal was synced. `observed_empty_retained`
   (nonzero exit) means only that the reviewed rights were absent at this
   observation; an earlier in-flight export was never conclusively settled.
   The receipt stays available for future review and is never force-cleared.

If the operation fails partway, earlier reductions need not roll back;
retain the record and **inspect again** before deciding on further action.
Do not infer successful cleanup from termination, timeout or a vanished
backend. Cleanup neither reverses previous edits/copies nor forcibly
closes descriptors held by another process.

**Limits:** recovery requires the **original authenticated Documents
owner and bus** (including the native socket identity). After an owner
restart, socket replacement, reboot, inaccessible profile, or unrecognized
rights, the old receipt stays unconfirmed and the tool will not clear it
against a different service. There are at most 64 slots per build profile
(active and unresolved combined); a full journal rejects additional live
file launches rather than dropping old records. Keep the original profile
until outstanding recovery work finishes. Old pre-journal launches cannot
be reconstructed; reports never mean that pre-existing or imported state
was inventoried. There is deliberately no force-clear or global sweep.

## Native acceptance

On a disposable graphical Wayland guest with FUSE, use
`BUNDLE_DISPOSABLE_VM=1 bash tests/live-file-recovery-vm.sh /absolute/path/to/bundle`
with the matching runtime, real portals and synthetic inputs only. Check
actual supervisor death, authenticated recipient rights before/after,
ineligible active sibling, and a new instance without inherited rights.
A receipt merely disappearing, a synthetic unit test, or a successful
normal exit is not evidence for this crash scenario. Native run: **NOT RUN
in the development environment**.

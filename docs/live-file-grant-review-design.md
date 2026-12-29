# Selective withdrawal of live file grants

This describes the selective host-side review and reduction for live file grants. Native multi-instance Documents Portal/FUSE acceptance remains **NOT RUN**. The
`files-v1` FileChooser mode uses an isolated transient Documents Portal
recipient, never the persistent `documents` or `documents-write` grants
managed by older CLI commands. Do not present a saved marker, a global
Documents list, or an instance count as the live file inventory.

## Review authority

1. Continue using the ordinary signed, locally trusted, managed launch
   contract. Before making FileChooser available, associate a host-side
   control endpoint with the already registered supervisor lease.
2. The socket uses a dedicated private, pinned control directory,
   `.live-controls-v1` next to (not inside) `.instances-v1`. The existing
   lease scanner treats unexpected entries as unknown; do not put socket
   leaves in that scanner's namespace. Derive its name from the *actual*
   validated random lease basename, never a caller-provided host path.
   The endpoint and any descriptors must remain outside both sandbox
   stages, under the authenticated profile, and close on exec.
3. A host CLI starts from a verified immutable Bundle snapshot (expected
   canonical SHA-256) and extends the existing kernel lease/candidate and
   pidfd verification, including its actual peer snapshot and executable.
   It opens only the corresponding pinned private socket endpoint,
   verifies the socket leaf metadata and provenance, and independently
   compares UNIX peer credentials with the exact still-live verified
   process. The coordinator verifies the candidate immediately before and
   after the bounded exchange. Reuse the established native-profile,
   protected-directory and descriptor-exclusion checks; do not use a new
   unauthenticated filesystem route.
4. The supervisor accepts only bounded structured read/reduction requests
   from the same host user/PID namespace. No positive grants, raw paths,
   caller-supplied recipient names, forwarding, arbitrary method names or
   FD transfer. The application does not receive a control address or host
   profile handle. The normal instance-stop protocol remains independent.

## Wire shape and UI

Host CLI (all commands require the exact immutable build digest and JSON):

- `bundle documents live inventory --sha256 DIGEST FILE --json`: enumerate
  independently verified supervisor endpoints, then return a bounded list
  of rows carrying an opaque instance token, exact opaque grant token,
  canonical document ID, scope, safe basename and confirmed rights.
  `status=unconfirmed` means partial/unknown observations, never an empty
  inventory assertion. No source host
  paths, recipient identities supplied by the sandbox, or raw portal
  replies in the output.
- `bundle documents live inspect --sha256 DIGEST FILE INSTANCE GRANT --json`:
  verify one current instance/entry and return a short exact-state review
  token bound to the generation, recipient, ID, scope, source identity,
  known rights and current portal epoch. Give the user a fresh reviewed
  row; a stale, absent or uncertain entry cannot enable the action.
- `bundle documents live revoke --sha256 DIGEST --if-entry-state TOKEN FILE INSTANCE GRANT --json`:
  require a fresh exact review; the broker resolves opaque grant IDs in
  its own ledger, not from a client-provided document recipient. Validate
  the original verified instance, then return `confirmed`, `stale`,
  `blocked` or `unconfirmed` with explicit attempted/acknowledged/
  selected-absent evidence. No unconditional fallback. A timeout after
  sending is unknown, not equivalent to a failed mutation.

The Manager offers a distinct live inventory action and does not invoke
the persistent document commands. It strictly parses
the new bounded schema, never displays raw D-Bus errors or untrusted rich
text, shows the selected build/instance/scope/basename/rights and warns that
an entry withdrawal does not close previously opened descriptors. Confirm
only the selected row; update once after a verified result. Unexpected
schema, stale state or uncertain delivery disables mutation until a new
explicit observation. Whole-instance termination must be a separately
labeled command with an unsaved-work warning.

## Broker ownership and exact withdrawal

Maintain an instance-only ledger of each verified fresh export: unique
generation, immutable recipient authority, scope, ID, source identity,
expected exact read/write rights; never reconstruct grant authority from a
global Documents list. Persist no positive decisions. Serialize review and
reduction against pending chooser/export/cleanup, using the same
linearization discipline as Request.Close: a late result cannot silently
re-export under the old token. A later *new* user selection may create a
new grant independently.

For one reviewed entry:

- Revalidate the held host recipient/FUSE and portal epoch; check the
  exact ID/source/rights against the held ledger and compare the review
  generation. Observe the exact recipient's bounded List and Info before
  mutation; unexpected additions, changed rights or identity block.
- Ask the authenticated Documents service to revoke only that recipient's
  known rights for the selected ID (never Delete, never touch the
  recipient's other grants or another recipient sharing a document ID).
  Confirm the precise absence, no other inventory delta and unchanged
  endpoint; only then mark the ledger row withdrawn.
- Missing/restarted backend, uncertain mutation or mismatching postimage
  is not confirmation. No blind retry and no broad revoke. The existing
  fail-closed supervisor behavior remains available if isolation cannot be
  established.
- A successful per-entry reduction removes that portal entry's future
  accesses; it does not undo prior writes/copies, invalidate already-open
  file descriptions or eliminate independent grants to the same original
  file. Normal confirmed selective reduction does not request a stop. Uncertain
  mutation may cause the supervisor to terminate the affected instance
  to preserve isolation; unsaved work can be lost. Whole-instance
  stop/reap can end authority held by the supervised
  process, but does not itself prove remote portal cleanup or erase data.
  Require separate authenticated empty-inventory evidence for cleanup.

## Cleanup and validation

For normal exit inspect and reduce only the held instance recipient.
Authenticated empty List evidence is needed before saying cleanup is
confirmed. Crash recovery is not implemented; it is its own follow-up: keep a private,
source-independent journal of exact derived recipient identity/nonce,
scope and verified build before the first export; preserve uncertain
records for reviewed cleanup and remove them only on authenticated empty
inventory. Never scan arbitrary portal IDs or manufacture a new grant to
recover an old one.

The dedicated native runner
[`tests/live-file-revoke-vm.sh`](../tests/live-file-revoke-vm.sh)
has NOT RUN here. Unit and real Linux tests should cover two simultaneous verified
instances of the same signed build; same source separately selected by
each; read-only and writable choices; selected-name/ID reuse; stale
review after re-selection; denied publish; endpoint replacement; wrong
digest; malformed tokens and forged receipts; chooser/withdraw/exit races;
host unavailable before and after sending; and no host source-path leak.
Verify on native Documents Portal + FUSE that future reads/opens under the
withdrawn name fail while unrelated selected grants and the other instance
still work. Record an already-open descriptor observation separately.
Partial/unknown status and normal exit cleanup must not be called PASS
without the corresponding native evidence.

## Public JSON receipt schema

All responses identify schema 1, exact app `id`, lowercase build
`sha256`, and the operation; only a confirmed operation exits zero.
The inventory uses `operation: "live_file_inventory"`, `status` equal
to `ok` or `unconfirmed`, an `unknown` count, and bounded `entries`.
Each entry has `instance` (validated supervisor lease token), `grant`
(32 lowercase hex), `scope` (`documents` or `documents-write`),
`document_id`, `basename_utf8_hex` (safe UTF-8 basename encoded as
lowercase hex, or null), `rights` (exactly `["read"]` or
`["read","write"]`), and `entry_state: null`. These are host-side
identifiers, not paths or permissions supplied by the sandbox.

Inspect uses `operation: "live_file_inspect"`, exact `instance` and
`grant`, `status` and `entry`. Status `ok` includes the same row
with a fresh opaque 32-lowercase-hex `entry_state`; use it as
`--if-entry-state` only after reviewing the currently described row.
A new inspection or intervening mutation may invalidate the token.
Other statuses expose no reviewed entry.

Revoke uses `operation: "live_file_revoke"`, exact `instance` and
`grant`, `status`, and nullable boolean `attempted`, `acknowledged`,
`selected_absent`. `confirmed` requires all three true. A `stale`
or `blocked` response has all three false. If transport cannot establish an outcome,
evidence fields are null, not false. `unconfirmed`
explicitly lacks confirmed absence; a transport failure after a
request may have occurred cannot prove no mutation. Reject unknown
schema/fields, malformed tokens or contradictory evidence. The CLI
prints safe fixed-status receipts; a data-less error is not a
successful empty inventory. Manager displays no raw backend diagnostics.
Neither the CLI nor the GUI retries a mutating operation automatically.

`SaveFiles` and crash-recovery cleanup remain separate work; this is
not full FileChooser v3 conformance.

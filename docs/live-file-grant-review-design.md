# Design for selective withdrawal of live file grants

This is a **follow-up design, not an implemented interface**. The
`files-v1` FileChooser mode uses an isolated transient Documents Portal
recipient, never the persistent `documents` or `documents-write` grants
managed by older CLI commands. Do not present a saved marker, a global
Documents list, or an instance count as the live file inventory.

## Review authority

1. Continue using the ordinary signed, locally trusted, managed launch
   contract. Before making FileChooser available, associate a host-side
   control endpoint with the already registered supervisor lease.
2. Put its socket in a dedicated private, pinned control directory, e.g.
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

Provisional CLI names (not presently usable):

- `bundle documents live inventory --sha256 DIGEST FILE --json`: enumerate
  independently verified supervisor endpoints, then return a bounded list
  of rows carrying an opaque instance token, exact opaque grant token,
  canonical document ID, scope, safe basename and confirmed rights.
  Include coverage status and unknown/unavailable counts. No source host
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

The Manager should offer a distinct read-only live inventory action, not
reuse the persistent PortalItemsDialog commands. It must strictly parse
the new bounded schema, never display raw D-Bus errors or untrusted rich
text, show the selected build/instance/scope/basename/rights and warn that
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
  file. Whole-instance stop/reap can end authority held by the supervised
  process, but does not itself prove remote portal cleanup or erase data.
  Require separate authenticated empty-inventory evidence for cleanup.

## Cleanup and validation

For normal exit inspect and reduce only the held instance recipient.
Authenticated empty List evidence is needed before saying cleanup is
confirmed. Crash recovery is its own follow-up: keep a private,
source-independent journal of exact derived recipient identity/nonce,
scope and verified build before the first export; preserve uncertain
records for reviewed cleanup and remove them only on authenticated empty
inventory. Never scan arbitrary portal IDs or manufacture a new grant to
recover an old one.

Unit and real Linux tests should cover two simultaneous verified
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

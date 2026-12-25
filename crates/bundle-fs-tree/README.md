# tree-v1 native authoring and isolated backend

This crate provides the bounded local encoder and final output capability,
a static held-loader ELF capability check, and the `FilesystemBackend`
adapter for the independent `bundle-sandbox` tree checker. The cycle-free
codec lives in `bundle-fs`. The checker accepts only a genuinely fully
sealed anonymous snapshot; the runtime establishes package signature and
local publisher trust before using it. No arbitrary extraction or FUSE-driver
fallback is provided. See [tree-v1 format and operational limits](../../docs/tree-v1.md)
for explicit CLI use and launch requirements.

## Source contract

* At least one and at most 256 explicit records (the root is implicit).
  Regular-file content totals at most 128 MiB. Aggregate encoded relative
  path bytes: at most 64 KiB. Individual UTF-8 relative paths have at most
  1024 bytes, 32 components and 255 bytes per component. The canonical
  codec validates the exact path grammar and binary image; no lexical
  path aliases, symlinks, special objects, implicit missing parents, or hard-linked
  regular files are accepted.
* Source and temporary output selections must be actual directory routes
  without symlink components or parent (`..`) traversal. An explicitly
  selected root may be on a native local mount; there must be no mount
  crossings below the source root, including bind mounts. External route
  lengths are separately bounded (4096 bytes, at most 128 components).
* The authoring descriptor route supports the explicit local filesystem
  types in `native.rs`: ext2/3/4, XFS, Btrfs, F2FS, ZFS, overlayfs,
  tmpfs, ramfs, EROFS, SquashFS, NILFS, JFS, UBIFS and bcachefs.
  These are classification gates, not claims that every host or mount
  option is qualified. FUSE, automount, unknown, pseudo and network
  filesystems are not accepted. If either the source root or output parent
  is overlayfs, their actual mount identities must be the same: distinct
  overlay views/direct backing exports cannot establish a reliable overlap
  exclusion merely through visible directory inode numbers. `openat2`, statx mount identities and a
  genuine kernel procfs FD route must be available (no permissive fallback).
* Directory and file readers use `O_NOATIME` with no fallback; the author
  needs ownership of the readable selected entries or suitable
  `CAP_FOWNER` and normal read/search permissions. No content, mode,
  ownership or timestamps are intentionally modified at the source.
* The root and directories denote mode 0755 in the canonical image.
  A regular file denotes 0755 if any original execute bit is set, otherwise
  0644. No other source mode bits, UID/GID, xattrs, host security labels,
  timestamps or ACLs are represented. Source setuid/setgid modes are
  rejected. The exact held readable descriptors are queried for
  `security.capability` and `system.posix_acl_access`, and directories also
  for `system.posix_acl_default`; presence (even an empty attribute) is an
  error. Only ENODATA confirms absence. EOPNOTSUPP, permission errors and
  other unverifiable security metadata fail closed. No attribute contents
  or arbitrary attribute inventories are read. Other ordinary metadata is
  intentionally not preserved.

## Staging and verification contract

`pack_open(source, output)` supplies the standalone private image interface;
for an authored Bundle destination use the prepared capability below. It accepts a previously nonexistent temporary filename in the
caller's controlled staging directory. All source entries and limits are
checked before creation. Every actual output parent ancestor is compared
against every retained source directory inode, ignoring mount ID for the
overlap exclusion (including direct bind aliases of interior directories).
A same-name existing output is never truncated, replaced or adopted.

The bounded scan retains the selected directories and exact regular-file
FDs. It hashes files from those descriptors, sorts the canonical index,
and copies the same exact declared lengths in a second pass with another
hash and EOF check. Named and held mount/device/inode and file metadata
stamps, directory name sets and security metadata are rechecked. No source
contents are reconstructed from a name or extracted onto the host.
This is not an atomic source snapshot or a proof against arbitrary concurrent
same-UID or privileged mount/namespace changes; observed drift stops
authoring. The resulting image represents the exact verified bytes, not a
claim that all original files were immutable during the whole operation.

Output is an exclusively created private 0600 staging inode. Upon completion
the author sets the output to 0400, synchronizes it, opens the exact inode
read-only via the authenticated procfd route, closes its sole owned writable
FD and verifies the entire image's canonical index, every file hash, lengths
and EOF from that very read-only FD. It returns that FD rewound and the
matching canonical `Plan`. This is not an immutable-file seal: the caller
must retain control of the staging directory, assemble from the returned FD
rather than reopen a pathname, verify the complete assembled artifact, and
require the exact manifest entry to be a nonempty executable file from its
verified plan. No loader, publisher trust or launch authorization is inferred
by this operation alone.

On any error, the staging filename may contain an incomplete output or an
unconfirmed image. The author does not blindly remove the name, retry a
mutation, or publish an artifact. The caller's private staging directory owns
cleanup. The path-only trait `pack` wrapper is still dormant; isolated
`check_entry` is deliberately not implemented here.

## Prepared final-destination capability (private integration contract)

Use `prepare(source, destination, entry)` for an authored package. Pass the
actual user-selected source and final output path, not a canonicalized source
that may have hidden symlink resolution. It reads and hashes the bounded
source, retains all source FDs, validates the exact nonempty executable
manifest entry on the canonical Plan, and proves the original final parent
route and absent destination leaf **before any staging directory/file
creation**. The final parent is root/current-user-owned and must not be
group/world-writable unless sticky (for example a normal root-owned /tmp).
The capability holds both the actual parent directory authority and its
independent exact read/sync FD; it does not depend on a new pathname lookup.

1. `PreparedAuthor::plan()` and `entry()` expose the expected canonical
   metadata and exact entry. The caller must check the intended manifest and
   bounded runtime/prefix and package geometry before any assembly write.
2. `pack_image()` exclusively creates one random private sibling on the
   held external parent, writes and fully verifies the image as above,
   removes only the confirmed staging name, verifies the retained 0400
   read-only image FD is unlinked (nlink 0), and syncs the held parent.
   The caller receives that exact FD rewound, not an image pathname.
3. `prepare_output()` exclusively creates a new random private 0600
   assembly sibling on the same held parent. The caller receives
   `StagedOutput::file_mut()`, a stream on that exact FD, not a reusable
   pathname. Assemble the intended Bundle from the retained image FD.
4. `publish_output(staged, verify)` consumes the exact stage tied to this
   author. The trusted CLI verification callback
   `FnOnce(&mut File, &tree::Plan, &str) -> Result<ImageSection>`
   must verify the **complete assembled Bundle** on that original FD:
   framing, exact digest, intended manifest and entry, and actual canonical
   tree image/entry. It must not modify the file. Return its verified image
   region as `ImageSection { offset, size }`. The capability does not treat
   this region as trust: it checks outer size bounds, independently
   re-verifies the entire tree section, compares the exact canonical Plan
   (including all per-file hashes), and rechecks the exact entry. It verifies
   stable held/named file authority around these operations.
5. The verified assembly inode is set to owner-executable 0700 (matching
   the existing normal authored Bundle mode), synced, reopened read-only
   through its exact authenticated procfd, and its owned writer closed.
   After rechecking source, original parent, stage identity and absent
   destination, a single same-parent renameat2 NOREPLACE attempts publication.
   The inode and final name are confirmed and the exact retained parent
   sync FD is synchronized. No publisher trust, consent or launch authority
   is asserted by this capability.

No path-based staging mkdir/create is needed. Named temporary siblings
may remain after an error; no RAII pathname deletion, blind rollback or
retry is performed. An ambiguous image unlink or final rename/sync is a
distinct unconfirmed outcome: inspect the actual destination and staging
before taking another action. The overlap exclusion refers to the original
visible directory tree and exact retained mounts; it does not establish
universal underlying filesystem/backing aliases or eliminate adversarial
same-UID/privileged concurrent rename and mount races.

# MED-153: DwarFS feasibility

In QEMU/KVM, the official Linux x86-64 DwarFS 0.15.10 release provided
separate `mkdwarfs`, `dwarfsck`, and `dwarfs` executables, with no
unresolved dynamic dependencies in the CachyOS guest. Keep them as
external tools; do not bundle or link the upstream binaries into Bundle.
Use only the official release or distro packages. See the [upstream
release](https://github.com/mhx/dwarfs/releases/tag/v0.15.10) and
[repository license](https://github.com/mhx/dwarfs).

A synthetic image passed `dwarfsck`. In a private Bubblewrap test namespace
its FUSE driver read a file from a container containing a prefix and a
trailer, using both explicit `offset` and `imagesize`. The observed
mount type was `fuse.dwarfs` with `ro,nosuid,nodev,noexec` even when
`subtype=driver` was requested. The output started with version 2.5.
This was a feasibility probe, not a test of the complete Bundle runtime
or its seccomp filter.

Integration requirements:

- Select DwarFS explicitly; keep EROFS the default and do not fall back
  on a missing or failed driver.
- Pass the verified Bundle offset and exact image size, never auto-scan.
  Validate DwarFS section boundaries in the bounded view before mounting.
- Verify the exact mount type and flags. Keep the existing isolation,
  seccomp filters and resource limits; do not relax them to pass a test.
- In QEMU/KVM, check interpreter/argument forwarding, no access to the
  caller's files or network by default, damaged input rejection, and
  namespace cleanup after killing the owner. Re-run EROFS and SquashFS.


## Bundle integration

`--filesystem dwarfs` selects the external backend. Bundle checks section
numbers and exact boundaries for DwarFS 2.5 and hands the verified offset
and size to FUSE. It does not auto-detect the payload or fall back to a
different backend. EROFS remains the default.

In one QEMU/KVM run, the same Mixdog 1.5.8 input and manifest produced a
348,823,619-byte DwarFS Bundle in 18.0 s. Isolated `bundle check` passed.
For comparison, the previous SquashFS run yielded 284,989,287 bytes in
45.7 s. These are single import runs, not a controlled benchmark or a
successful Mixdog GUI test.

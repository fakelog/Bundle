# MED-151: Mixdog 1.5.8 conversion in QEMU/KVM

Input: x86-64 AppImage Type 2, 288,150,621 bytes. The stock launcher is a shell script that may disable Electron's sandbox when it cannot create a user namespace. It was inspected but not executed. Automatic import correctly rejected it.

The explicit Native Bundle manifest selected the existing `mixdog-desktop` ELF, `--ozone-platform=wayland`, and optional Wayland access. No network, host home, credentials, or other permissions were provided. No Bundle or Electron sandbox rule was changed. This exercised the declarative path, not a launcher-script fallback.

| Check | Observed |
| --- | --- |
| Import and size | 22.5 s in one run; Native Bundle 864,930,084 bytes (3.00× the source) |
| Structure, payload and entry point | `bundle verify` and isolated `bundle check` passed |
| Desktop integration | Generated entry validated; commands pin the tested package digest |
| GUI | Private virtual KWin passed `wayland-info`. Mixdog exited 133 twice, in approximately 15 s; the guest kernel confirmed `SIGTRAP` in `mixdog-desktop`. No browser or application diagnostic was emitted, even with stderr logging requested. |
| Settings and startup comparison | Private data/config/cache directories were created, but settings persistence and time to usable window could not be accepted. The source AppImage was not launched for comparison. |

Do not accept MED-151 yet. First determine why the converted application traps with both sandboxes intact; do not reuse the AppImage's fallback. Separately, assess a compressed filesystem backend before drawing launch-performance or size conclusions.


## MED-152: same input with SquashFS

The identical manifest and original AppImage produced a 284,989,287-byte
SquashFS Bundle in 45.7 s on the same QEMU/KVM guest. The EROFS Bundle
was 864,930,084 bytes (22.5 s); the original AppImage was 288,150,621 bytes.
This is one import per backend, not a startup benchmark. Isolated
`bundle check` passed for the SquashFS output. The default guest
`/tmp` exceeded its quota; the successful run used a private, disk-backed
`TMPDIR`. Compression does not change the application sandbox.

The compressed package also reached the private virtual KWin test but exited
133 before showing a window (5.7 s to process exit, not launch time). The
filesystem choice therefore does not resolve the GUI failure.

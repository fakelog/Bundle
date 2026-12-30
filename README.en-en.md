# Bundle

[Русский](README.md) · English

**A single-file Linux application format with a sandboxed runtime, explicit permissions and publisher signatures.**

Bundle packages an application, its resources, a manifest and an executable runtime into one `.bundle` file. Applications can be distributed as individual files, run without installation or root privileges, and integrated into the desktop. The runtime and packaging tools are written in Rust.

[Download Bundle 0.3.0](https://github.com/fakelog/Bundle/releases/tag/v0.3.0) · [Package format and threat model](docs/format.md) · [Report an issue](https://github.com/fakelog/Bundle/issues)

## Why Bundle?

- **Users:** run portable applications with declared, individually managed access to host resources.
- **Developers:** package a prepared AppDir, specify required and optional permissions in TOML or JSON, and sign releases with Ed25519.
- **Desktop integration:** create launchers, register the Bundle file type and manage permissions using the CLI or Qt graphical manager.
- **Distribution maintainers:** the development version provides explicit system application admission, local managed installations, updates, rollback and offline deployment plans.

Bundle is AppImage-like in the way it distributes a single application file. Its explicit permission model addresses some of the same goals as Flatpak. It is a separate format and runtime, not a compatible AppImage or Flatpak loader, and does not replace their repositories or SDKs.

A signed, locally trusted installed IDE can opt into [a selected writable project folder](docs/workspaces.md) through the XDG Documents Portal. An ordinary launch does not mount previous projects.
An independent opt-in [live directory chooser](docs/live-file-chooser.md) exposes a limited private FileChooser D-Bus interface to a running IDE, with fresh user confirmation and instance-only grants. It is not full Desktop Portal compatibility.
The independent [`files-v1` mode](docs/live-files.md) supports read-only `OpenFile` (single or multiple), `SaveFile` (existing file or new name), and [`SaveFiles`](docs/live-files.md#пакетное-сохранение-savefiles) (1–8 new filenames with separate confirmation of the exact list, without granting their parent directory). Temporary per-instance grants can be [reviewed and revoked individually via CLI or Bundle Manager](docs/live-files.md#остановка-отзыв-и-повторный-запуск) without stopping the app when withdrawal is confirmed. Withdrawal does not guarantee closure of existing descriptors or undo copies and edits; uncertain mutations may terminate the affected instance.
A separate [crash-recovery journal](docs/live-file-recovery.md) allows host-side review and withdrawal for an exact inactive recipient of a signed build, only on the original authenticated Documents owner and bus. Unconfirmed records are retained, including after a backend restart or reboot; pre-journal grants cannot be reconstructed.
The runtime is independent of GTK/Qt. Native Wayland/FUSE acceptance of these file workflows is still **NOT RUN**.
The same private portal can expose a separately granted, restricted standardized appearance Settings interface; ordinary applications retain their existing filtered-bus settings contract.
See the [XDG Desktop Portal compatibility matrix and roadmap](docs/xdg-portal-compatibility.md) (Russian) for implemented subsets and outstanding interfaces.

## Get started (development version)

Build the trusted CLI and runtime together from the same checkout using
the [instructions below](#build-the-development-version). This example
creates your own small console application, using the default EROFS format.

```sh
bundle doctor --for pack
bundle doctor --for run
mkdir AppDir
printf '#!/bin/bash\necho "Hello from Bundle"\n' > AppDir/AppRun
chmod +x AppDir/AppRun
bundle pack AppDir -o org.example.Hello.bundle
bundle inspect org.example.Hello.bundle
bundle verify org.example.Hello.bundle
./org.example.Hello.bundle
```

The application is its own executable. For a signed, verified and trusted
package (see [signing and trust below](#permissions-and-signing)), install it
as a managed application and open its own menu shortcut
or executable launcher:

```sh
bundle app install org.example.Hello-signed.bundle
bundle app shortcut org.example.Hello
entry=$(bundle app launcher-path org.example.Hello) && "$entry"
```

A configured desktop handler offers “Open with Bundle”, dispatching the
file as data to the trusted [Bundle Portal](docs/bundle-portal.md). MIME
cache refresh and handler choice remain the distributor's/user's responsibility.
For small native Linux x86_64 payloads there is also the explicit [tree-v1](docs/tree-v1.md)
format without a payload FUSE driver. EROFS remains the default. A tree-v1
package must have a valid signature and an already trusted local publisher
before checking its sandbox or launching.

Bundle does not automatically resolve or bundle dependencies;
for tree-v1, supported entries and modes are normalized as described in its specification. Package required shared libraries and resources where
appropriate. Never directly execute an unknown download: its embedded ELF
runs before the sandbox exists.

### Published v0.3.0 (legacy interface)

The separate published [v0.3.0 release for Linux x86_64](https://github.com/fakelog/Bundle/releases/tag/v0.3.0)
contains the older CLI and runtime. It does not contain tree-v1 or the
development-version managed and Portal launch features.

| Archive | Includes |
| --- | --- |
| `bundle-0.3.0-linux-x86_64.tar.gz` | CLI and runtime |
| `bundle-desktop-0.3.0-linux-x86_64.tar.gz` | CLI, runtime and Qt permission manager; requires Qt 6.12 Widgets and a Wayland plugin |

```sh
sha256sum -c bundle-0.3.0-linux-x86_64.tar.gz.sha256
tar -xzf bundle-0.3.0-linux-x86_64.tar.gz
cd bundle-0.3.0-linux-x86_64
export PATH="$PWD:$PATH"
bundle doctor
```

For the older interface and its launch command, follow the
[version-pinned v0.3.0 guide](https://github.com/fakelog/Bundle/blob/v0.3.0/README.md).
It requires `mkfs.erofs`, Bubblewrap, FUSE and `erofsfuse`. Keep the CLI and
runtime from the same release.

### Package a graphical app

A manifest describes the application ID, its entry point and the resources it requests. For example, prepare a payload directory with an executable at `bin/calculator` and save the following as `bundle.toml`:

```toml
[application]
version = 1
id = "org.example.Calculator"
entrypoint = "bin/calculator"

[permission.required]
wayland = true
device.dri = true
```

```sh
bundle pack payload --manifest bundle.toml -o Calculator.bundle
bundle inspect --manifest Calculator.bundle
bundle verify Calculator.bundle
bundle permissions Calculator.bundle
```

Create desktop integration with `bundle install Calculator.bundle` (a shortcut tied to that file's path and digest). Review and grant the requested permissions before launching; a manifest declaration alone is not consent. With the published desktop tools, open `bundle-manager Calculator.bundle` to manage permissions. See the [format and manifest reference](docs/format.md).

A real example under development is the [Medusa/Cutefish Calculator](https://github.com/repo-medusa/calculator/releases/tag/experimental-9-3), an experimental Arch Linux x86_64 build made with the current development runtime. It is unsigned, not a demonstration of publisher trust or compatibility with the older CLI.

In the development version, desktop integration registers `application/vnd.bundle.package` (Bundle application package). The previous MIME name is no longer registered. Existing `.bundle` files do not need repacking. Re-run `bundle install FILE` with the updated trusted CLI to refresh owned desktop metadata; if needed, choose a default application for the new type again. The new MIME name has not yet been registered with IANA.

## Permissions and signing

The development runtime requests consent directly from a supported KDE/GTK AccessDialog backend. A trusted executable package built with this runtime does not need a separate Bundle Portal installation to ask. The optional trusted [host opener](docs/bundle-portal.md), `bundle-portal open FILE.bundle`, treats a package as data instead of executing its embedded ELF. Its v1 D-Bus service remains available for already-built loaders that require it. The standard portal install also stages a system-wide desktop entry and the independent Bundle MIME definition, so Bundle can be offered in “Open With”; the distributor refreshes the caches and the user chooses the handler. Registration does not set defaults or guarantee double-click routing. Publisher enrollment requires explicit fingerprint confirmation.

The installed application’s own launcher (`bundle app shortcut ID`) uses the trusted CLI, not the embedded ELF. An eligible desktop launch can request pending **required** permissions through the native dialog for the active revision selected when it opened. It never enrolls a publisher, silently grants access, or changes revisions during the dialog. Headless launches and file/pipe stdin use saved decisions only, as does a portable shortcut pinned to one digest.

Permissions are associated with an exact build. Requests can be required or optional and are not granted merely because the application declares them. Available resources include Wayland, network, selected documents, notifications, audio and DRM render devices. Audio access can include microphone and system audio capture. Direct device access should only be granted to trusted applications.

Sign with a privately held Ed25519 key:

```sh
bundle sign Calculator.bundle publisher.key -o Calculator-signed.bundle
bundle verify Calculator-signed.bundle
```

Obtain the publisher's public key and confirm its fingerprint independently before trusting it for the application ID:

```sh
openssl pkey -pubin -in publisher.pem -outform DER | openssl dgst -sha256
bundle trust org.example.Calculator publisher.pem
```

An unsigned bundle has no verified publisher identity. A valid signature is not by itself evidence that code is safe or that the key belongs to the expected publisher.

> **Security model:** directly executing a downloaded `.bundle` runs its embedded ELF runtime before sandbox creation. Do not directly execute unknown downloads. Use trusted installed tools for inspection and managed launch, and verify the publisher and artifact before running it. The sandbox has not received an independent security audit.

## Development status

| Version | Status |
| --- | --- |
| [0.3.0](https://github.com/fakelog/Bundle/releases/tag/v0.3.0) | Published release |
| `0.4.1` (`main`) | The DRM profile supports sync_file and DMA-BUF synchronization; native desktop and independent qualification remain incomplete |
| `0.5.0-alpha.1` (`v0.5.0-service`) | Experimental personal revision deployment; execution and native qualification remain incomplete |

The primary target is CachyOS x86_64 with KDE Plasma 6 and Wayland. Other Linux configurations require testing. The project is not a universal Linux application runtime or a production-audited security boundary.

### Build the development version

The CI toolchain is Rust 1.100.1. Install Rustup, the musl linker tools and the host prerequisites described in [host setup](docs/host-setup.md), then build the CLI and runtime from the same checkout:

```sh
git clone https://github.com/fakelog/Bundle.git
cd Bundle
rustup toolchain install 1.100.1 --profile minimal --target x86_64-unknown-linux-musl
cargo +1.100.1 build --locked --release --target x86_64-unknown-linux-musl
export PATH="$PWD/target/x86_64-unknown-linux-musl/release:$PATH"
bundle doctor --for run
bundle doctor --for pack
```

The Qt graphical manager is optional and is built separately with C++17, GNU Make, pkg-config and Qt 6 Widgets development headers:

```sh
make -C gui PROFILE=x86_64-unknown-linux-musl/release
```

See [CI and release acceptance](docs/release-acceptance.md) for validation and its limitations. Updating the host CLI does not update the runtime embedded in previously created standalone bundles.

### Explore development features

- [Application lifecycle and rollback](docs/lifecycle.md)
- [Permission comparison](docs/permissions-diff.md) and [launch diagnostics](docs/permissions-explain.md)
- [Publisher SDK and dependency inspection](docs/publisher-sdk.md)
- [AppImage Type 2 import](README.md#импорт-appimage-type-2) (supported x86-64 SquashFS inputs only; does not execute the original ELF)
- [EROFS](docs/erofs.md), [SquashFS](README.md#squashfs-и-dwarfs-вместо-erofs), [DwarFS](docs/dwarfs.md) and explicit [tree-v1](docs/tree-v1.md) filesystem support
- [System applications](docs/system-apps.md), [OS image integration](docs/os-app-seed.md) and [offline deployment](docs/offline-deployment.md)
- [Profile backup and data recovery](docs/data-recovery.md)
- [Reproducible builds](docs/build-inputs.md) and [supply-chain verification](docs/supply-chain.md)

These are development features. Check the linked documentation for prerequisites, supported versions and limitations. The full detailed guide is available in [Russian](README.md).

## Contributing

Report a reproducible issue with the Bundle revision, distribution, desktop session, architecture and exact error message. Include a relevant, redacted diagnostic output if available. Do not post private keys, personal paths or unredacted logs. Contributions and portability testing are welcome.

The project is released under the [MIT License](LICENSE).

The independently granted [text-only XDG Notification subset](docs/portal-notifications.md) supports add, replace and withdraw through the private portal on signed managed launches. It requires the packaged inert system desktop identity. It is not the legacy `notifications` filtered bus permission. Actual desktop presentation has not been verified here.

### Service Bundle v1 (v0.5.0-service branch)

A separate non-executable artifact: [strict manifest, pack, sign, verify and explicit root-only file installation](docs/service-v1.md). Installation requires administrator-provisioned local storage, account and exact signed-artifact approval. A separate explicit root-only definition creates only a disabled systemd unit. Explicit start and restart require fresh current admission plans; restart additionally requires the actual running signed payload. Passive status and stop use exact historical ownership. A separate exact disabled offline-v2 boot-enable plan/grant configures a persistent systemd boot link; historical disable reduces it without starting, stopping, or reloading. An explicit historical deactivation removes only the exact disabled, genuinely unloaded generated definition after a fresh reviewed plan; installation and persistent state/config remain. No auto-retry or readiness claim. Desktop Bundle rejects service artifacts.

Experimental `bundle service personal --help` provides ordinary-user signed revision selection, update, rollback and logical removal while retaining data and history. Its store is separate from system services. This stage manages artifacts and revisions only: no process start, stop or automatic boot.

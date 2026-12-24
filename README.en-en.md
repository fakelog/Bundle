# Bundle

[Русский](README.md) · English

**A portable Linux application format: one file, a sandboxed runtime, explicit permissions and publisher signatures.**

A developer publishes a `.bundle` file. The user downloads and opens it like an ordinary application. No unpacking, per-application system installation or packaging commands are required.

[Releases](https://github.com/fakelog/Bundle/releases) · [For developers](#for-developers) · [Format and threat model](docs/format.md) · [Report an issue](https://github.com/fakelog/Bundle/issues)

> **Status:** the published release is [0.3.0](https://github.com/fakelog/Bundle/releases/tag/v0.3.0). This page describes the development version `0.4.0-rc2` on `main`. Bundle Portal is implemented, but a standalone stable portal package has not yet been released, and real KDE/GNOME/GTK dialogs and target environments still need acceptance testing. See the [0.3.0 documentation](https://github.com/fakelog/Bundle/blob/v0.3.0/README.md) for the published release.

## For users

Once a distribution provides **Bundle Portal** and associates `.bundle` files with it, the normal workflow is:

1. Download an application from a trusted publisher's website.
2. Double-click the `.bundle` file in your file manager.
3. On the first opening of a signed application, compare the publisher fingerprint with one obtained independently. Confirm trust only if they match.
4. Review the requested permissions and approve only the access you intend to grant. The application opens in an isolated environment.

No `bundle install`, SDK, Qt manager or manual executable-bit changes are required for this workflow. The operating system needs one support component, **`bundle-portal`**, and its system dependencies. If your OS does not yet provide it, graphical opening still requires distribution integration. See [distribution integration](#for-distributions).

### Permissions

The portal presents a system consent dialog. Selecting “Allow access” grants access for one launch; also selecting “Remember the decision for this build” saves that choice for the exact build. An explicit persistent denial is possible. Cancellation, window closure and dialog failures neither grant access nor record a denial.

Missing required permissions prevent launch. Optional permissions remain unavailable unless granted. Automatic requests for additional permissions from an already running application are not supported yet. Saved decisions are tied to the exact build, so a new version may require new consent. Revoking access does not automatically terminate access already held by a running process.

If an application does not open, do not disable isolation. Ask your OS maintainer to check the portal, dependencies and saved decisions. See the [consent protocol](docs/bundle-portal.md) and [diagnostics for maintainers](docs/permissions-explain.md).

### Security

Bundle Portal verifies the file and launches the payload using its trusted installed runtime **without executing the downloaded file's embedded ELF**. Prefer opening through the handler. Direct execution, such as `./App.bundle`, is only for an executable file you created or already trust: its embedded loader runs before the sandbox is established.

A signature verifies integrity and the identity of a pinned publisher; it is not proof that an application is safe. Unsigned packages have no verified publisher identity. Manifest declarations are requests, not grants. The sandbox has not received an independent security audit.

## For developers

Applications can be written in Rust, C++, Go or another language. Prepare a payload tree containing the executable entry point, resources and necessary libraries. Bundle does not automatically download application dependencies.

### Build the tools

For the current source version, use a single checkout (Linux x86_64, Rust 1.100.1, a musl toolchain and `mkfs.erofs` from erofs-utils):

```sh
git clone https://github.com/fakelog/Bundle.git
cd Bundle
rustup toolchain install 1.100.1 --profile minimal --target x86_64-unknown-linux-musl
cargo +1.100.1 build --locked --release --target x86_64-unknown-linux-musl -p bundle-cli -p bundle-runtime
export PATH="$PWD/target/x86_64-unknown-linux-musl/release:$PATH"
bundle doctor --for pack
```

Keep the `bundle` CLI and adjacent `bundle-runtime` from the same build. Runtime tests need host dependencies. See [host requirements](docs/host-setup.md).

### Package and sign

For a graphical application with its entry point at `payload/bin/calculator`, create `bundle.toml`:

```toml
[application]
version = 1
id = "org.example.Calculator"
entrypoint = "bin/calculator"

[permission.required]
wayland = true
device.dri = true
```

Declare only the permissions the application needs. See the [manifest specification](docs/format.md#нативный-манифест-v1).

```sh
bundle sdk inspect payload --manifest bundle.toml --json
bundle pack payload --manifest bundle.toml -o Calculator-unsigned.bundle
bundle sign Calculator-unsigned.bundle publisher.key -o Calculator.bundle
bundle verify Calculator.bundle
```

Use your own Ed25519 private key, `publisher.key` in the example, and keep it securely outside the application tree. Create it once with OpenSSL for a first release and reuse it for subsequent versions. Publish the signed `Calculator.bundle` and the public key or independently verifiable fingerprint, never the private key. See [publisher signatures](docs/advanced-guide.md#подписи-издателей) and [publisher SDK](docs/publisher-sdk.md).

Export the public key and fingerprint of an existing key:

```sh
openssl pkey -in publisher.key -pubout -out publisher.pem
openssl pkey -pubin -in publisher.pem -outform DER | openssl dgst -sha256
```

Test the completed file on the target system using Bundle Portal. For repeatable testing without relying on a MIME association:

```sh
bundle-portal open Calculator.bundle
```

This is an integration and testing entry point, not a command ordinary users need to type.

## For distributions

Provide `bundle-portal`, which includes the trusted runtime, with its D-Bus activation file and system dependencies: compatible Bubblewrap, the relevant FUSE driver, OpenSSL and a suitable XDG AccessDialog backend. The developer tools and optional Qt manager are not required for the ordinary user workflow.

- Build: `cargo build --locked --release -p bundle-portal`.
- Stage packaging: `make -C packaging/bundle-portal install DESTDIR=/absolute/staging/path`.
- MIME: `application/vnd.bundle.package`; extension: `.bundle`; description: `Bundle application package`.
- Trusted handler: `bundle-portal open FILE.bundle` (desktop entry: `Exec=bundle-portal open %f`).

The distribution configures the MIME association. The portal does not register it. The development version no longer registers the previous MIME type; the new type has not been registered with IANA. A stable standalone support package has not been published yet.

[Bundle Portal integration](docs/bundle-portal.md) · [Host requirements](docs/host-setup.md) · [Target environment acceptance](docs/release-acceptance.md).

## Compatibility and documentation

The primary target is Linux x86_64. Bundle resembles AppImage in single-file distribution, and addresses some of Flatpak's goals with sandboxing and explicit permissions. It is its own format, not an AppImage or Flatpak-compatible loader. Specific kernel, desktop, ABI and driver combinations require testing.

- [Advanced guide](docs/advanced-guide.md) (Russian): optional CLI, version management, launchers, Qt manager, diagnostics, data migration and system app delivery.
- [Format and manifest](docs/format.md), [EROFS filesystem](docs/erofs.md), [trust model](docs/format.md#подпись-и-доверие-m19).
- [Limitations and maintenance matrix](docs/maintenance-matrix.md).
- [Reproducible builds](docs/build-inputs.md) and [supply-chain verification](docs/supply-chain.md).

Bundle is released under the [MIT License](LICENSE).

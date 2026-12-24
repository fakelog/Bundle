# Migrating a publisher-controlled Flatpak recipe

Start here if you own an application's source/build process and want to prepare a Bundle edition. This command takes a **local Flatpak Builder JSON recipe**, not a published Flatpak or the contents of an installed application. Its output is a review report; it does not build, convert, install or launch an app.

## 1. Inventory the recipe without running it

```sh
bundle sdk migrate flatpak plan org.example.Hello.json --json
```

For example, this recipe fragment is enough for a plan (not a complete upstream build):

```json
{
  "id": "org.example.Hello",
  "runtime": "org.freedesktop.Platform",
  "runtime-version": "24.08",
  "sdk": "org.freedesktop.Sdk",
  "command": "hello",
  "finish-args": ["--share=network", "--socket=wayland"],
  "modules": ["modules/hello.json"]
}
```

The result is `PLAN_ONLY`. It identifies the app, labels the declared SDK/runtime, counts one external module reference and lists one network and one socket declaration. It **does not read** `modules/hello.json`, fetch sources, run build commands, give the application network access, or select `hello` as the Bundle entrypoint. There is no generated Bundle manifest. Finish-argument counts are inventory labels, not grants: positive and negative flags both count and unknown flags fall into `other`. Paths, URLs, shell snippets and raw finish-args are not copied into the report. Only recognized character sets are echoed for runtime/SDK/branch labels.

Read the `review` list even when the command succeeds. Bundling dependencies, checking the target host ABI, handling Flatpak `/app` paths, runtime/base layers, extensions, portals and desktop/AppStream exports are separate publisher decisions. The presence of a source or a build directive does not prove it can be translated. Module and source references (including inline definitions with path, URL or script contents) are **never dereferenced**. Flatpak's [manifest guide](https://docs.flatpak.org/en/latest/manifests.html), [Builder reference](https://docs.flatpak.org/en/latest/flatpak-builder-command-reference.html) and [permissions guide](https://docs.flatpak.org/en/latest/sandbox-permissions.html) describe its semantics; this planner does not implement them.

## 2. Validate a separately prepared payload

Prepare your own AppDir and Bundle manifest with your trusted build process, outside this command. For an AppDir containing an executable at `usr/bin/hello-launcher`, a minimal `bundle.toml` is:

```toml
version = 1
id = "org.example.Hello"
entrypoint = "usr/bin/hello-launcher"
```

```sh
bundle sdk migrate flatpak plan org.example.Hello.json \
  --appdir AppDir --bundle-manifest bundle.toml --json
```

`PREPARED_APPDIR_VALIDATED` means only that the explicitly selected Bundle manifest passed native validation, the app IDs match exactly, and its named entrypoint resolves to an executable regular file within the AppDir. The author selects the entrypoint, which may differ from the Flatpak command. The planner does not certify the executable format, dependency closure, ABI, permissions, successful launch or desktop behavior. Explicitly chosen Bundle permissions remain the author's responsibility; `requested_permissions: []` describes **auto-imports**, not the contents of the author's manifest. A mismatched ID, invalid selection, missing executable, or only one of the two options causes an error rather than a ready result.

## 3. Review, then package explicitly

```sh
bundle sdk inspect AppDir --manifest bundle.toml --json
bundle pack AppDir --manifest bundle.toml -o Hello.bundle
bundle verify Hello.bundle
bundle inspect --manifest Hello.bundle
```

Use the separate `bundle sdk metadata --help` workflow for desktop/AppStream validation. Use a compatible test host for a launch and portal/graphics testing before distribution. Neither the planner nor `verify` performs that test. An unsigned artifact that passes structural verification is not a trusted publisher artifact.

## Accepted input and limits

* Explicit ordinary `.json` source file, and optional ordinary `.toml` Bundle manifest. Choose the underlying manifest rather than a final symlink. Paths are native Linux path bytes; the JSON itself must be UTF-8.
* Strict JSON only (no YAML, comments, duplicate object keys, trailing commas or multiple documents). Unknown fields are not executable. Both `id` and the deprecated `app-id` are accepted individually; supplying both is an error. The ID must be representable in Bundle's existing manifest format. Acceptance is not a full Flatpak Builder schema validation.
* Source limit: 256 KiB; at most 32 nested levels below the root, 16,384 value nodes, 8,192 bytes per decoded string/key, 512 module entries and 2,048 source entries. Limits apply to the entire document, including ignored data, except module/source counts, which apply to the explicit module tree.
* No YAML conversion, installed OSTree reading, `.flatpak` or `.flatpakref` parsing, reference expansion, SDK downloads, permission translation, or binary compatibility claim. Source-only plans require no Flatpak installation. No project, home, or XDG files are written by the planner.
  In particular, Bundle's explicit [local X11 permission](x11.md) is not
  a translation of Flatpak's `--socket=x11` or `--socket=fallback-x11`:
  it cannot coexist with a Wayland declaration or effective network access,
  accepts only a narrowly checked local authorization record, and provides
  no automatic fallback. Bundle's explicit [CUPS permission](cups.md) is
  likewise not an automatic translation of `--socket=cups`: it uses a fixed
  protected local scheduler socket and a minimal synthetic account record,
  requires an individually approved signed build, and does not filter IPP
  operations or guarantee printing. Bundle's explicit [PC/SC permission](pcsc.md)
  is not an automatic translation of `--socket=pcsc`. It uses only the fixed
  protected local pcscd pathname socket and an individually approved signed build,
  not a per-reader or per-operation filter. Review the workload and publisher
  recipe separately.

## Check a stock Builder's reading of the example

To see whether Bundle's planner reads the example the same way as a native Flatpak
Builder, run this optional check with a trusted Builder that you have already
provisioned. The test never installs or downloads tools, an SDK or a runtime.

```sh
python3 tests/stock-flatpak-manifest.py ./target/debug/bundle --builder /usr/bin/flatpak-builder
```

Use an unprivileged Linux x86-64 host with Python 3.11+, a C compiler with static
libc, and system Git.
With no `--builder`, an absent system Builder returns JSON `NOT_RUN` and exit
77. A supplied but broken tool or mismatched result is an error, not a skip.

The test copies the pinned, publisher-owned `examples/metadata-app/flatpak.json`
and its four local file sources. It prepares a minimal executable AppDir with an
explicit compiler invocation. Then it asks stock Builder **only** for
[`--show-manifest`](https://docs.flatpak.org/en/latest/flatpak-builder-command-reference.html)
and feeds both the original and the displayed JSON to Bundle with the same
AppDir and authored `bundle.toml`. Do not replace the fixture with arbitrary
recipes: unlike Bundle's planner, stock Builder can expand includes. Git configs
from the user and system are excluded. In display mode Builder 1.4.4 can still
query Git for default author information. This check does not audit system calls
or certify network isolation.

The pass criterion is agreement on app ID, runtime name and branch, SDK,
command and finish-args in the two recipes; and identical public migration
semantics, including one inline module, four file sources, the author's
selected entrypoint and **zero automatically imported grants**. Different JSON
bytes or a different spelling of the ID field need not mean a different plan.
This is one publisher's source recipe, not a stock build, a Flathub application
survey, a binary conversion, or evidence of runtime or performance equivalence.

Observed on Debian trixie amd64 with the native [1.4.4-2 package](https://packages.debian.org/trixie/amd64/flatpak-builder):
the original and stock-displayed recipes both produced `PREPARED_APPDIR_VALIDATED`
for `org.example.BundleHello`. Both plans classified one network and one socket
declaration, requested no grants, and resolved `usr/bin/bundle-meta-hello`.
The source tree, prepared AppDir and test registry did not change. This result
does not require Flatpak Builder to use the planner itself.

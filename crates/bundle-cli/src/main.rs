mod app;
mod appdir;
mod appimage;
mod data;
mod devices;
mod doctor;
mod documents;
mod instances;
mod ops;
mod permission_diff;
mod permission_explain;
mod permission_withdraw;
mod sdk;
mod system_apps;
mod tree_author;
use bundle_core::{Manifest, Permission, Result};
use bundle_format::assemble;
use bundle_fs::FilesystemBackend;
use bundle_fs_erofs::{Erofs, ErofsProfile};
use bundle_runtime::verify;
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::File,
    io::Read,
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
};

fn fingerprint(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "expected UTF-8 text for this argument".into())
}

fn permissions(requests: &[OsString]) -> Result<Vec<Permission>> {
    requests
        .iter()
        .map(|value| {
            let permission = Permission::parse(text(value)?)?;
            if matches!(
                permission,
                Permission::X11 | Permission::Cups | Permission::Pcsc
            ) {
                return Err(format!(
                    "{} requires an explicit grouped JSON or TOML manifest (--manifest)",
                    permission.name()
                )
                .into());
            }
            Ok(permission)
        })
        .collect()
}

fn read_manifest(path: &Path) -> Result<Manifest> {
    read_manifest_from(path, File::open(path)?)
}

fn read_manifest_from(path: &Path, file: File) -> Result<Manifest> {
    let mut bytes = Vec::new();
    file.take(u64::from(bundle_format::MAX_JSON) + 1)
        .read_to_end(&mut bytes)?;
    if path.extension().is_some_and(|ext| ext == "toml") {
        if bytes.len() > bundle_format::MAX_JSON as usize {
            return Err("manifest too large".into());
        }
        let mut table: toml::Table = toml::from_str(std::str::from_utf8(&bytes)?)?;
        if let Some(section) = table.remove("application") {
            let toml::Value::Table(fields) = section else {
                return Err("expected [application] table".into());
            };
            for (name, value) in fields {
                if table.insert(name, value).is_some() {
                    return Err("duplicate application field".into());
                }
            }
        }
        let manifest: Manifest = table.try_into()?;
        manifest.validate()?;
        return Ok(manifest);
    }
    bundle_format::native_manifest(&bytes)
}

fn expected_digest(value: &str) -> Result<String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid expected SHA-256".into());
    }
    Ok(value.to_ascii_lowercase())
}

fn integrate(path: &Path, expected: Option<&str>, install: bool) -> Result<()> {
    let expected = expected.map(expected_digest).transpose()?;
    let mut file = File::open(path)?;
    let package = verify(&mut file)?;
    let key = package.key();
    if expected.as_ref().is_some_and(|digest| digest != &key) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    if install {
        bundle_runtime::require_trust(&package)?;
        if package.filesystem == bundle_fs::tree::NAME {
            let actual = bundle_runtime::verify_snapshot(&mut file)?;
            if actual.filesystem != package.filesystem
                || actual.digest != package.digest
                || actual.publisher != package.publisher
                || actual.manifest.id != package.manifest.id
                || actual.offset != package.offset
                || actual.size != package.size
            {
                return Err("tree-v1 package changed before registration".into());
            }
            bundle_runtime::require_tree_execution(&actual)?;
        }
    }
    let source = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    bundle_xdg::integrate(&source, &package.manifest, &key, install)?;
    Ok(())
}

// Pin and check the inode before opening a user-supplied bundle for I/O.
fn open_regular_bundle(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
        .map_err(|_| "cannot open bundle input")?;
    if !pin.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err("expected a regular bundle file".into());
    }
    File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
        .map_err(|_| "cannot read bundle input".into())
}

fn change_permissions(path: &Path, expected: Option<&str>, name: &str, grant: bool) -> Result<()> {
    if name == "document-folders-write" {
        return Err(if grant {
            "use the installed application's --bundle-edit-folder or opted-in live FileChooser; no generic workspace grant"
        } else {
            "review and revoke a saved workspace entry with bundle documents workspaces; end the live chooser instance to withdraw its session access"
        }.into());
    }
    let digest = expected.map(expected_digest).transpose()?;
    if let Some(name) = name
        .strip_prefix("--")
        .unwrap_or(name)
        .strip_prefix("device=")
        && name != "dri"
    {
        return bundle_runtime::change_named_device(
            &mut bundle_runtime::open_explain_input(path)?,
            digest.as_deref(),
            name,
            grant,
        );
    }
    // Validate scalar names before acquiring a writable profile. In
    // particular, --documents / --documents-write are not aliases; only
    // typed device names support the optional -- prefix above.
    Permission::parse(name)?;
    if name == "open-uri-https" || name == "portal-notifications" {
        let mut file = bundle_runtime::open_explain_input(path)?;
        if grant && name == "portal-notifications" {
            bundle_runtime::grant_portal_notifications_pinned(&mut file, digest.as_deref())?;
            eprintln!(
                "Notification requests enabled for future managed launches. Display is up to the desktop."
            );
        } else if grant {
            bundle_runtime::grant_open_uri_pinned(&mut file, digest.as_deref())?;
            eprintln!(
                "HTTPS handoff enabled for future managed launches. Opening each URL requires separate confirmation."
            );
        } else {
            let (_, policy) = bundle_runtime::policy_pinned(&mut file, digest.as_deref())?;
            policy.change(name, false)?;
        }
        return Ok(());
    }
    if name == "pcsc" {
        // This scope's new explicit commands authenticate a regular inode
        // before any data open; never open a caller-supplied device or FIFO.
        let mut file = bundle_runtime::open_explain_input(path)?;
        if grant {
            bundle_runtime::grant_pcsc_pinned(&mut file, digest.as_deref())?;
            eprintln!(
                "Warning: PC/SC exposes the shared local smart-card service and all cards authorized by the daemon. It may read/write card data, authenticate, sign, use unlocked cards, issue reader control commands and PIN attempts, including locking cards. Per-operation consent is not guaranteed. Revocation affects future launches."
            );
        } else {
            let (_, policy) = bundle_runtime::policy_pinned(&mut file, digest.as_deref())?;
            // Revocation remains independent of current publisher trust.
            policy.change(name, false)?;
        }
        return Ok(());
    }
    let document_scope = matches!(name, "documents" | "document-folders" | "documents-write");
    let (package, policy) = if document_scope {
        bundle_runtime::document_policy_pinned(&mut File::open(path)?, digest.as_deref())?
    } else if grant && name == "network" {
        bundle_runtime::network_grant_policy_pinned(&mut File::open(path)?, digest.as_deref())?
    } else {
        bundle_runtime::policy_pinned(&mut File::open(path)?, digest.as_deref())?
    };
    if grant && name == "documents-write" {
        return policy.choose_writable_document_verified(
            &package.manifest,
            &package.digest,
            package.publisher.as_ref(),
        );
    }
    if grant && package.manifest.document_recipient_profile_v2() {
        match name {
            "documents" => {
                let selection = policy.choose_read_document(
                    &package.manifest,
                    &package.digest,
                    package.publisher.as_ref(),
                )?;
                println!("Document: {}", selection.info().document_id);
                return Ok(());
            }
            "document-folders" => {
                let selection = policy.choose_read_folder(
                    &package.manifest,
                    &package.digest,
                    package.publisher.as_ref(),
                )?;
                println!("Document: {}", selection.info().folder_id);
                return Ok(());
            }
            _ => {}
        }
    }
    if grant && name == "cups" {
        let publisher = package
            .publisher
            .as_ref()
            .ok_or("cups requires a signed, locally trusted publisher")?;
        policy.grant_cups(publisher)?;
        eprintln!(
            "Warning: CUPS access discloses your local account name and UID/GID to the app. Raw scheduler access is not print-only: server policy may permit queue/job inspection, printing, printer administration or configuration changes. The server may use its own credentials and remote backends."
        );
        return Ok(());
    }
    let native_local_grant =
        !document_scope && package.manifest.profile_contract().requires_native_local();
    if grant {
        if !native_local_grant {
            bundle_runtime::require_trust(&package)?;
        }
        if name == "x11" && package.publisher.is_none() {
            return Err("x11 requires a signed, locally trusted publisher".into());
        }
    }
    if grant && native_local_grant {
        policy.change_verified(name, package.publisher.as_ref())?;
    } else {
        policy.change(name, grant)?;
    }
    if grant && name == "audio" {
        eprintln!(
            "Warning: shared PulseAudio access includes microphone and system audio capture."
        );
    }
    if grant && name == "x11" {
        eprintln!(
            "Warning: shared X11 access can expose other applications' input, clipboard and window contents; revoke to remove the permission for future launches."
        );
    }
    Ok(())
}

fn retry_permission(path: &Path, expected: Option<&str>, scope: &str) -> Result<()> {
    let digest = expected.map(expected_digest).transpose()?;
    let mut file = if scope == "pcsc" {
        bundle_runtime::open_explain_input(path)?
    } else {
        File::open(path)?
    };
    bundle_runtime::retry_permission(&mut file, digest.as_deref(), scope)?;
    println!("{scope}: pending; no access granted");
    Ok(())
}

// Typed serial has no valid wide state. Keep a damaged/old broad record
// visible for withdrawal, without treating it as an empty or selected grant.
fn serial_access_observation(
    mode: Result<bundle_runtime::DeviceGrantMode>,
) -> (Option<bool>, &'static str, Vec<String>) {
    match mode {
        Ok(bundle_runtime::DeviceGrantMode::None) => (Some(false), "none", Vec::new()),
        Ok(bundle_runtime::DeviceGrantMode::SelectedPaths(paths))
            if (1..=16).contains(&paths.len())
                && paths
                    .iter()
                    .all(|path| bundle_core::serial_node(path).is_some()) =>
        {
            (Some(true), "selected_paths", paths.into_iter().collect())
        }
        _ => (None, "unknown", Vec::new()),
    }
}

fn live_chooser_scope_is_transient(manifest: &Manifest, scope: Permission) -> bool {
    (manifest.live_file_chooser_files_v1()
        && matches!(scope, Permission::Documents | Permission::DocumentsWrite))
        || (manifest.live_file_chooser_shared_network_v1()
            && scope == Permission::DocumentFoldersWrite)
}

fn report_permissions(path: &Path) -> Result<()> {
    let (package, policy) = bundle_runtime::inspect_permissions(&mut File::open(path)?)?;
    let allowed = bundle_runtime::require_trust(&package).is_ok()
        && bundle_runtime::require_tree_execution(&package).is_ok();
    // Desktop metadata is independent of the permissions policy. A damaged
    // shortcut receipt must not hide grants or prevent the UI from revoking them.
    let key = package.key();
    let (installed, desktop_status) = match bundle_xdg::installed(&key) {
        Ok(installed) => match bundle_xdg::desktop_status(&key, path) {
            Ok(status) => (installed, status),
            Err(error) => {
                eprintln!("cannot determine shortcut status: {error}");
                (installed, "unknown")
            }
        },
        Err(error) => {
            eprintln!("cannot determine shortcut status: {error}");
            (false, "unknown")
        }
    };
    let scope_row = |key: &str| -> Result<serde_json::Value> {
        let (granted, decision) = policy.scope_status(key)?;
        let mut row = serde_json::json!({"name": key, "granted": granted});
        if let Some(decision) = decision {
            row["decision"] = decision.as_str().into();
        }
        Ok(row)
    };
    let mut permissions: Vec<serde_json::Value> = Vec::new();
    let mut seen = Vec::new();
    for p in package.manifest.builtins() {
        if seen.contains(&p) {
            continue;
        }
        seen.push(p);
        // New live file declarations describe eligibility to ask. An old
        // local marker is not evidence of active, per-instance rights.
        let mut row = if live_chooser_scope_is_transient(&package.manifest, p) {
            serde_json::json!({"name": p.name(), "granted": false})
        } else {
            scope_row(p.name())?
        };
        if package.manifest.permission.is_some() {
            row["required"] = package.manifest.required(p).into();
        }
        permissions.push(row);
    }
    for (name, selector, required) in package.manifest.devices() {
        let key = format!("device={name}");
        if selector.is_serial() {
            let (granted, mode, paths) = serial_access_observation(policy.device_mode(&key));
            permissions.push(serde_json::json!({
                "name": key,
                "granted": granted,
                "required": required,
                "selector": selector,
                "device_access": mode,
                "selected_paths": paths,
            }));
            continue;
        }
        let mut row = scope_row(&key)?;
        row["required"] = required.into();
        row["selector"] = serde_json::to_value(selector)?;
        let mode = policy.device_mode(&key)?;
        row["device_access"] = mode.as_str().into();
        row["selected_paths"] = match &mode {
            bundle_runtime::DeviceGrantMode::SelectedPaths(paths) => serde_json::to_value(paths)?,
            _ => serde_json::json!([]),
        };
        permissions.push(row);
    }
    let mut report = serde_json::json!({
        "id": &package.manifest.id,
        "sha256": key,
        "desktop_name": package.manifest.desktop.as_ref().map(|d| d.name.as_str()),
        "publisher_sha256": package.publisher.as_ref().map(fingerprint),
        "allowed": allowed,
        "installed": installed,
        "desktop_status": desktop_status,
        "permissions": permissions,
    });
    // Passive declaration only. Per-launch FileChooser recipient grants
    // are not saved grants and must not be presented as such by the manager.
    if (package.manifest.open_uri_https() || package.manifest.portal_notifications())
        && let Some(profile) = package.manifest.local_profile
    {
        report["local_profile"] = serde_json::to_value(profile)?;
    }
    if let Some(mode) = package.manifest.live_file_chooser {
        report["live_file_chooser"] = serde_json::to_value(mode)?;
    }
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

fn payload_root(root: &Path, manifest: &Manifest) -> Result<PathBuf> {
    manifest.validate()?;
    let root = root.canonicalize()?;
    let exe = root.join(&manifest.entrypoint).canonicalize()?;
    let meta = exe.metadata()?;
    if !exe.starts_with(&root) || !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("entry must be executable inside payload".into());
    }
    Ok(root)
}

fn lint(root: &Path, id: &str) -> Result<()> {
    let manifest = appdir::import(root, id, Vec::new())?;
    payload_root(root, &manifest)?;
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}

struct Reproducible {
    epoch: u32,
    mkfs_sha256: String,
}

struct AuthoredPackOptions<'a> {
    dest: &'a Path,
    repro: Option<Reproducible>,
    backend: &'static dyn FilesystemBackend,
    profile: Option<ErofsProfile>,
}

fn authored_pack_options(args: &[OsString]) -> Result<AuthoredPackOptions<'_>> {
    let (mut output, mut epoch, mut digest) = (None, None, None);
    let mut backend = None;
    let mut reproducible = false;
    let mut erofs_profile = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "-o" && output.is_none() {
            output = Some(Path::new(args.next().ok_or("missing output")?));
        } else if arg == "--filesystem" && backend.is_none() {
            let name = text(args.next().ok_or("missing filesystem")?)?;
            backend = Some(if name == bundle_fs::tree::NAME {
                &bundle_fs_tree::Tree as &'static dyn FilesystemBackend
            } else {
                bundle_runtime::filesystem(name)?
            });
        } else if arg == "--erofs-profile" && erofs_profile.is_none() {
            erofs_profile = Some(ErofsProfile::parse(text(
                args.next().ok_or("missing EROFS profile")?,
            )?)?);
        } else if arg == "--reproducible" && !reproducible {
            reproducible = true;
        } else if arg == "--source-date-epoch" && epoch.is_none() {
            let s = text(args.next().ok_or("missing epoch")?)?;
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err("epoch must be a non-negative decimal integer".into());
            }
            epoch = Some(
                s.parse::<u32>()
                    .map_err(|_| "epoch out of range (0..4294967295)")?,
            );
        } else if arg == "--mkfs-sha256" && digest.is_none() {
            digest = Some(expected_digest(text(
                args.next().ok_or("missing mkfs SHA-256")?,
            )?)?);
        } else {
            return Err("unknown or repeated authored pack option".into());
        }
    }
    let options = match (reproducible, epoch, digest) {
        (false, None, None) => None,
        (true, Some(epoch), Some(mkfs_sha256)) => Some(Reproducible { epoch, mkfs_sha256 }),
        _ => {
            return Err(
                "use --reproducible, --source-date-epoch and --mkfs-sha256 together".into(),
            );
        }
    };
    let backend = backend.unwrap_or(&Erofs);
    if options.is_some() && backend.name() != "erofs" {
        return Err("reproducible packing requires EROFS".into());
    }
    if erofs_profile.is_some() && (backend.name() != "erofs" || options.is_some()) {
        return Err("EROFS compression profile requires EROFS without reproducible options".into());
    }
    Ok(AuthoredPackOptions {
        dest: output.ok_or("missing -o OUTPUT")?,
        repro: options,
        backend,
        profile: erofs_profile,
    })
}

fn pack_with(
    root: &Path,
    manifest: Manifest,
    dest: &Path,
    backend: &dyn FilesystemBackend,
    repro: Option<&Reproducible>,
) -> Result<()> {
    pack_with_profile(root, manifest, dest, backend, repro, None)
}

fn pack_with_profile(
    root: &Path,
    manifest: Manifest,
    dest: &Path,
    backend: &dyn FilesystemBackend,
    repro: Option<&Reproducible>,
    erofs_profile: Option<ErofsProfile>,
) -> Result<()> {
    if erofs_profile.is_some() && (backend.name() != "erofs" || repro.is_some()) {
        return Err("EROFS compression profile requires EROFS without reproducible options".into());
    }
    if backend.id() == bundle_fs::tree::ID {
        if backend.name() != bundle_fs::tree::NAME || repro.is_some() {
            return Err("tree-v1 requires the explicit manifest authoring route without EROFS reproducible options".into());
        }
        // Never use payload_root or create the old path-based tempdir:
        // strict authoring proves raw source and actual final-parent overlap
        // before any staging write, including interior bind aliases.
        return tree_author::pack(root, manifest, dest);
    }
    if repro.is_some() && !root.symlink_metadata()?.is_dir() {
        return Err("reproducible pack requires a non-symlink payload directory".into());
    }
    let root = payload_root(root, &manifest)?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    if parent.starts_with(&root) {
        return Err("output inside payload".into());
    }
    let temp = tempfile::tempdir_in(&parent)?;
    let image = temp.path().join("image");
    if let Some(r) = repro {
        Erofs::pack_reproducible(&root, &image, r.epoch, &r.mkfs_sha256)?;
    } else if let Some(profile) = erofs_profile {
        Erofs::pack_profile(&root, &image, profile)?;
    } else {
        backend.pack(&root, &image)?;
    }
    let runtime = env::current_exe()?.with_file_name("bundle-runtime");
    let mut out = tempfile::NamedTempFile::new_in(parent)?;
    assemble(
        out.as_file_mut(),
        &mut File::open(runtime)?,
        &mut File::open(image)?,
        &manifest,
        backend,
    )?;
    out.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o700))?;
    out.persist_noclobber(dest)?;
    Ok(())
}

const HELP: &str = "Bundle — Linux application containers
  bundle import-appimage INPUT ID -o OUTPUT
  bundle import-appimage INPUT --manifest FILE [--filesystem erofs|squashfs|dwarfs] -o OUTPUT
  bundle app --help
  bundle ops --help
  bundle system-apps list --json
  bundle system-apps inspect ID --json
  bundle doctor [--for run|pack|desktop] [--filesystem tree-v1] [--json]
  bundle sdk inspect APPDIR [--id ID | --manifest FILE] [--json]
  bundle sdk migrate --help
  bundle lint APPDIR [--id ID]
  bundle pack APPDIR -o OUTPUT [network] [wayland] [--device=dri] [audio] [documents] [notifications]
  bundle pack PAYLOAD --manifest FILE [--filesystem erofs|squashfs|dwarfs|tree-v1] -o OUTPUT [--erofs-profile lz4|lz4-dedupe | --reproducible --source-date-epoch SECONDS --mkfs-sha256 DIGEST]
  bundle pack PAYLOAD ID ENTRY OUTPUT [network] [wayland] [--device=dri] [audio] [documents] [notifications]
  bundle sign FILE PRIVATE.pem -o OUTPUT
  bundle trust ID PUBLIC.pem
  bundle untrust ID
  bundle inspect [--manifest] FILE
  bundle verify|check FILE
  bundle data --help
  bundle documents --help
  bundle devices list [--sha256 DIGEST] FILE NAME [--json]
  bundle devices grant-paths [--sha256 DIGEST] FILE NAME -- /dev/node [...]
  bundle devices grant-paths --sha256 DIGEST --if-state TOKEN FILE NAME -- /dev/node [...]
  bundle permissions [--json] FILE
  bundle permissions diff OLD NEW [--json]
  bundle permissions explain FILE [--json]
  bundle permissions retry [--sha256 DIGEST] FILE SCOPE
  bundle permissions revoke-all --plan FILE [--json]
  bundle permissions revoke-all --sha256 DIGEST FILE --confirm [--json]
  bundle instances [--json] FILE | --digest DIGEST
  bundle stop [--sha256 DIGEST] FILE | --digest DIGEST
  bundle grant|revoke [--sha256 DIGEST] FILE PERMISSION
  bundle install|uninstall [--sha256 DIGEST] FILE
  bundle uninstall --digest DIGEST

audio grants shared PulseAudio access, including microphone and system audio capture.
x11 requires a signed, locally trusted build and an explicit grouped manifest.
x11 grants access to a shared local X server (input, clipboard and window contents);
it cannot be used with effective network access or with a Wayland declaration.
cups requires a signed, locally trusted build and an explicit grouped manifest.
cups grants access to the shared local CUPS scheduler, not print-only access.
pcsc requires a signed, locally trusted build and an explicit grouped manifest.
pcsc exposes the shared local smart-card service, including daemon-authorized
authentication, signing, reader control, card writes and PIN attempts.
Use --device=dri for DRI, or grant/revoke --device=NAME declared in a JSON or TOML manifest.
A typed serial selector requires a signed, locally trusted build. Select 1..16 exact
eligible /dev/ttyUSB<N> or /dev/ttyACM<N> paths with devices grant-paths and the
reviewed --sha256 DIGEST; no wide grant.
Raw serial data and hardware control can be exposed; see bundle devices --help.
open-uri-https allows an installed, signed, locally trusted app to request a host HTTPS
handoff via the private portal. Each URL still requires confirmation. No network grant.
portal-notifications allows plain notifications via the private portal, not legacy host bus access.
Outside the private portal, notifications and desktop-settings use a filtered local session bus.
The addressed service calls are restricted; outgoing destinationless broadcast
signals may pass. This is not a read-only or all-message D-Bus filter.
tree-v1 is manifest-only pack; it does not support AppImage import or EROFS reproducible options.
Tree-v1 execution and positive activation require a signed, locally trusted publisher.
An unsigned authored tree-v1 package can be inspected, signed and verified subject to local trust policy.
Open an application via its own executable or registered application entry.
Only directly execute a portable .bundle from a source you trust.";

fn main() -> Result<()> {
    // Sample stdin only on the fixed managed route, before a closed 0 could
    // be reused by registry, package or runtime descriptors.
    let managed_cmd = Some(OsStr::new("--internal-managed-v1"));
    let is_managed = env::args_os().nth(1).as_deref() == managed_cmd;
    let managed_input = is_managed.then(bundle_runtime::ManagedInput::capture);
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|command| command == "app") {
        return app::command(&args[1..]);
    }
    match args.as_slice() {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [flag] if flag == "--version" => println!("bundle {}", env!("CARGO_PKG_VERSION")),
        [cmd, path, private, flag, output] if cmd == "sign" && flag == "-o" => {
            bundle_runtime::sign(&mut File::open(path)?, private.as_ref(), output.as_ref())?;
        }
        [cmd, id, public] if cmd == "trust" => {
            let id = text(id)?;
            let key = bundle_format::publisher(public.as_ref())?;
            bundle_runtime::set_publisher(id, Some(&key))?;
            println!("trusted {id} {}", fingerprint(&key));
        }
        [cmd, id] if cmd == "untrust" => {
            let id = text(id)?;
            bundle_runtime::set_publisher(id, None)?;
            println!("revoked publisher for {id}");
        }
        [cmd, path] if cmd == "check" => {
            let filesystem = bundle_runtime::check(&mut File::open(path)?)?;
            let label = match filesystem {
                "erofs" => "EROFS",
                "squashfs" => "SquashFS",
                "dwarfs" => "DwarFS",
                _ => filesystem,
            };
            println!("OK (isolated {label} read)");
        }
        // Internal desktop ABI. These are generated entrypoints, not user launch
        // commands. Opaque application arguments are never parsed as policy options.
        [cmd, path] if cmd == "--internal-open-v1" => std::process::exit(
            bundle_runtime::run_desktop(&mut open_regular_bundle(path.as_ref())?)?,
        ),
        [cmd, key, path, rest @ ..] if cmd == "--internal-pinned-v1" => {
            let digest = expected_digest(text(key)?)?;
            std::process::exit(bundle_runtime::run_pinned(
                &mut open_regular_bundle(path.as_ref())?,
                rest,
                Some(&digest),
            )?)
        }
        [cmd, scope, id, rest @ ..] if cmd == "--internal-managed-v1" => {
            let input = managed_input.ok_or("missing managed launcher input observation")?;
            std::process::exit(app::open_entry(scope, id, rest, input)?)
        }
        [cmd, ..] if cmd == "run" || cmd == "run-pinned" || cmd == "desktop-open" => {
            return Err("obsolete launch command; open the application's executable or a registered entry; refresh existing Bundle shortcuts".into());
        }
        [cmd, flag, digest] if cmd == "uninstall" && flag == "--digest" => {
            bundle_xdg::uninstall_registered(&expected_digest(text(digest)?)?)?
        }
        [cmd, path] if cmd == "install" || cmd == "uninstall" => {
            integrate(path.as_ref(), None, cmd == "install")?
        }
        [cmd, flag, digest, path]
            if (cmd == "install" || cmd == "uninstall") && flag == "--sha256" =>
        {
            integrate(path.as_ref(), Some(text(digest)?), cmd == "install")?
        }
        [cmd, args @ ..] if cmd == "devices" => devices::command(args)?,
        [cmd, args @ ..] if cmd == "data" => data::command(args)?,
        [cmd, args @ ..] if cmd == "documents" => documents::command(args)?,
        [cmd, args @ ..] if cmd == "instances" || cmd == "stop" => {
            instances::command(cmd == "stop", args)?
        }
        [cmd, verb, args @ ..] if cmd == "permissions" && verb == "revoke-all" => {
            let code = permission_withdraw::command(args)?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        [cmd, verb, args @ ..] if cmd == "permissions" && verb == "explain" => {
            permission_explain::command(args)?
        }
        [cmd, verb, args @ ..] if cmd == "permissions" && verb == "diff" && !args.is_empty() => {
            permission_diff::command(args)?
        }
        [cmd, verb, path, scope] if cmd == "permissions" && verb == "retry" => {
            retry_permission(path.as_ref(), None, text(scope)?)?
        }
        [cmd, verb, flag, digest, path, scope]
            if cmd == "permissions" && verb == "retry" && flag == "--sha256" =>
        {
            retry_permission(path.as_ref(), Some(text(digest)?), text(scope)?)?
        }
        [cmd, path] if cmd == "permissions" => {
            let (package, policy) = bundle_runtime::inspect_permissions(&mut File::open(path)?)?;
            println!("{} {}", package.manifest.id, package.key());
            for p in package.manifest.builtins() {
                let key = p.name();
                if live_chooser_scope_is_transient(&package.manifest, p) {
                    println!(
                        "{key}: independent per-request live selection (no saved grant; running instance not inspected)"
                    );
                    continue;
                }
                let (granted, decision) = policy.scope_status(key)?;
                if let Some(decision) = decision {
                    println!("{key}: {granted} (required) [{}]", decision.as_str());
                } else {
                    println!("{key}: {granted}");
                }
            }
            for (name, selector, required) in package.manifest.devices() {
                let key = format!("device={name}");
                if selector.is_serial() {
                    let (granted, mode, _) = serial_access_observation(policy.device_mode(&key));
                    let observed = match granted {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "unknown",
                    };
                    println!(
                        "{key}: {observed} (optional, {mode}) {}",
                        serde_json::to_string(selector)?
                    );
                    continue;
                }
                let (granted, decision) = policy.scope_status(&key)?;
                let suffix = decision.map_or(String::new(), |d| format!(" [{}]", d.as_str()));
                println!(
                    "{key}: {granted} ({}, {}) {}{suffix}",
                    if required { "required" } else { "optional" },
                    policy.device_mode(&key)?.as_str(),
                    serde_json::to_string(selector)?
                );
            }
        }
        [cmd, flag, path] if cmd == "permissions" && flag == "--json" => {
            report_permissions(Path::new(path))?
        }
        [cmd, path, name] if cmd == "grant" || cmd == "revoke" => {
            change_permissions(path.as_ref(), None, text(name)?, cmd == "grant")?
        }
        [cmd, flag, digest, path, name]
            if (cmd == "grant" || cmd == "revoke") && flag == "--sha256" =>
        {
            change_permissions(
                path.as_ref(),
                Some(text(digest)?),
                text(name)?,
                cmd == "grant",
            )?
        }
        [cmd, flag, path] if cmd == "inspect" && flag == "--manifest" => {
            let p = verify(&mut File::open(path)?)?;
            println!("{}", serde_json::to_string(&p.manifest)?);
        }
        [cmd, path] if cmd == "inspect" || cmd == "verify" => {
            let p = verify(&mut File::open(path)?)?;
            if cmd == "inspect" {
                println!("sha256={}", p.key());
                if let Some(key) = &p.publisher {
                    println!("publisher-sha256={}", fingerprint(key));
                } else {
                    println!("unsigned");
                }
                println!(
                    "v{} x86_64 {} offset={} size={} {}",
                    if p.publisher.is_some() { 2 } else { 1 },
                    p.filesystem,
                    p.offset,
                    p.size,
                    serde_json::to_string(&p.manifest)?
                );
            } else {
                bundle_runtime::require_trust(&p)?;
                if let Some(key) = &p.publisher {
                    println!("OK (trusted Ed25519 publisher {})", fingerprint(key));
                } else {
                    println!("OK (unsigned, SHA-256 and structure only)");
                }
            }
        }
        [
            cmd,
            input,
            manifest_flag,
            manifest,
            fs_flag,
            name,
            flag,
            dest,
        ] if cmd == "import-appimage"
            && manifest_flag == "--manifest"
            && fs_flag == "--filesystem"
            && flag == "-o" =>
        {
            if text(name)? == bundle_fs::tree::NAME {
                return Err(
                    "tree-v1 is supported only for explicit manifest packing, not AppImage import"
                        .into(),
                );
            }
            let manifest = read_manifest(manifest.as_ref())?;
            appimage::convert(
                input.as_ref(),
                appimage::Launch::Explicit(Box::new(manifest)),
                dest.as_ref(),
                bundle_runtime::filesystem(text(name)?)?,
            )?
        }
        [cmd, input, manifest_flag, manifest, flag, dest]
            if cmd == "import-appimage" && manifest_flag == "--manifest" && flag == "-o" =>
        {
            let manifest = read_manifest(manifest.as_ref())?;
            appimage::convert(
                input.as_ref(),
                appimage::Launch::Explicit(Box::new(manifest)),
                dest.as_ref(),
                bundle_runtime::filesystem("erofs")?,
            )?
        }
        [cmd, input, id, flag, dest] if cmd == "import-appimage" && flag == "-o" => {
            appimage::convert(
                input.as_ref(),
                appimage::Launch::Detect(text(id)?),
                dest.as_ref(),
                bundle_runtime::filesystem("erofs")?,
            )?
        }
        [cmd, root] if cmd == "lint" => lint(root.as_ref(), "org.example.Preview")?,
        [cmd, root, flag, id] if cmd == "lint" && flag == "--id" => lint(root.as_ref(), text(id)?)?,
        [cmd, root, flag, file, options @ ..] if cmd == "pack" && flag == "--manifest" => {
            let AuthoredPackOptions {
                dest,
                repro,
                backend,
                profile,
            } = authored_pack_options(options)?;
            pack_with_profile(
                root.as_ref(),
                read_manifest(file.as_ref())?,
                dest,
                backend,
                repro.as_ref(),
                profile,
            )?
        }
        [cmd, root, flag, dest, requests @ ..] if cmd == "pack" && flag == "-o" => {
            let id = Path::new(dest)
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or("invalid output name")?;
            let manifest = appdir::import(root.as_ref(), id, permissions(requests)?)?;
            pack_with(root.as_ref(), manifest, dest.as_ref(), &Erofs, None)?
        }
        [cmd, root, id, entry, dest, requests @ ..] if cmd == "pack" && id != "--manifest" => {
            let manifest = Manifest::new(
                text(id)?.into(),
                text(entry)?.into(),
                permissions(requests)?,
            );
            pack_with(root.as_ref(), manifest, dest.as_ref(), &Erofs, None)?
        }
        [cmd, options @ ..] if cmd == "system-apps" => system_apps::command(options)?,
        [cmd, options @ ..] if cmd == "ops" => ops::command(options)?,
        [cmd, options @ ..] if cmd == "sdk" => sdk::command(options)?,
        [cmd, options @ ..] if cmd == "doctor" => doctor::run(options)?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_network_folder_reporting_is_transient_not_a_saved_grant() {
        let mut manifest: Manifest = serde_json::from_value(serde_json::json!({
            "version":1,"id":"org.example.Project","entrypoint":"app",
            "document_recipient":"profile-v2",
            "live_file_chooser":"directory-write-shared-network-v1",
            "permission":{"required":{"network":true},"optional":{"document-folders-write":true}}
        }))
        .unwrap();
        manifest.validate().unwrap();
        assert!(live_chooser_scope_is_transient(
            &manifest,
            Permission::DocumentFoldersWrite
        ));
        assert!(!live_chooser_scope_is_transient(
            &manifest,
            Permission::Network
        ));
        manifest.live_file_chooser = None;
        assert!(!live_chooser_scope_is_transient(
            &manifest,
            Permission::DocumentFoldersWrite
        ));
    }

    #[test]
    fn authored_pack_requires_complete_unambiguous_options() {
        let sha = "89ab".repeat(16);
        let opts = |s: &str| s.split_whitespace().map(OsString::from).collect::<Vec<_>>();
        let default_args = opts("-o dest");
        let default = authored_pack_options(&default_args).unwrap();
        assert!(default.repro.is_none() && default.profile.is_none());
        assert_eq!(default.backend.name(), "erofs");
        for (name, expected) in [
            ("lz4", ErofsProfile::Lz4),
            ("lz4-dedupe", ErofsProfile::Lz4Dedupe),
        ] {
            let profile_args = opts(&format!("-o dest --erofs-profile {name}"));
            let parsed = authored_pack_options(&profile_args).unwrap();
            assert!(parsed.repro.is_none());
            assert_eq!(parsed.backend.name(), "erofs");
            assert_eq!(parsed.profile, Some(expected));
        }
        let valid = opts(&format!(
            "--mkfs-sha256 {sha} -o dest --source-date-epoch 0 --reproducible"
        ));
        let parsed = authored_pack_options(&valid).unwrap();
        assert!(parsed.profile.is_none());
        assert_eq!(parsed.backend.name(), "erofs");
        let config = parsed.repro.unwrap();
        assert_eq!(
            (parsed.dest, config.epoch, config.mkfs_sha256),
            (Path::new("dest"), 0, sha.clone())
        );
        for s in [
            "",
            "-o",
            "-o dest -o other",
            "-o dest --reproducible",
            "-o dest --source-date-epoch 0",
            "-o dest --source-date-epoch -1",
            "-o dest --source-date-epoch +1",
            "-o dest --source-date-epoch 4294967296",
            "-o dest --mkfs-sha256 123",
            "-o dest --unknown",
            "-o dest --filesystem",
            "-o dest --filesystem unknown",
            "-o dest --filesystem erofs --filesystem squashfs",
            "-o dest --reproducible --reproducible",
            "-o dest --erofs-profile",
            "-o dest --erofs-profile lz4hc",
            "-o dest --erofs-profile dedupe",
            "-o dest --erofs-profile lz4 --erofs-profile lz4-dedupe",
            "-o dest --erofs-profile lz4 --filesystem squashfs",
            "-o dest --erofs-profile lz4 --filesystem dwarfs",
            "-o dest --erofs-profile lz4 --filesystem tree-v1",
        ] {
            assert!(authored_pack_options(&opts(s)).is_err(), "{s}");
        }
        for extra in [
            "-o other",
            "--reproducible",
            "--source-date-epoch 1",
            &format!("--mkfs-sha256 {sha}"),
            "--erofs-profile lz4",
        ] {
            let mut args = valid.clone();
            args.extend(opts(extra));
            assert!(authored_pack_options(&args).is_err(), "{extra}");
        }
    }

    fn parse(text: &str) -> Result<Manifest> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("app.toml");
        std::fs::write(
            &file,
            format!("version=1\nid='org.demo'\nentrypoint='app'\n{text}"),
        )?;
        read_manifest(&file)
    }

    #[test]
    fn typed_requests_roundtrip_through_package_json() {
        let manifest = parse(
            r#"
            [permission.required]
            network=true
            wayland=true
            audio=true
            notifications=true
            device.dri=true
            device.compute.paths=["/dev/nvidia[0-9]*", "/dev/nvidiactl"]
            [permission.optional]
            documents=true
            [permission.optional.device.scanner]
            subsystem="usb"
            vendor="046D"
            product="c534"
        "#,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let decoded = bundle_format::native_manifest(&bytes).unwrap();
        for p in [
            Permission::Network,
            Permission::Wayland,
            Permission::DeviceDri,
            Permission::Audio,
            Permission::Notifications,
        ] {
            assert!(decoded.required(p), "{p:?}");
        }
        assert!(!decoded.required(Permission::Documents));
        assert!(decoded.builtins().any(|p| p == Permission::Documents));
        assert_eq!(
            decoded
                .devices()
                .map(|(n, _, r)| (n, r))
                .collect::<Vec<_>>(),
            [("compute", true), ("scanner", false)]
        );
        let optional = parse(
            r#"
            [permission.optional]
            audio=true
            notifications=true
        "#,
        )
        .unwrap();
        for p in [Permission::Audio, Permission::Notifications] {
            assert!(!optional.required(p), "{p:?}");
            assert!(optional.builtins().any(|item| item == p));
        }
    }

    #[test]
    fn reject_ambiguous_or_invalid_requests() {
        for text in [
            "permission.required.documents=true",
            "permission.optional.record=true",
            "permission.optional.playback=true",
            "permission.optional.network=true\npermission.required.network=true",
            "permission.required.wayland=true\npermission.optional.wayland=true",
            "permission.required.device.dri=true\npermission.optional.device.dri=true",
            "permission.required.audio=true\npermission.optional.audio=true",
            "permission.required.notifications=true\npermission.optional.notifications=true",
            "permission.required.device.a.paths=['/dev/a']\npermission.optional.device.a.paths=['/dev/b']",
            "permission.optional.device.dri.paths=['/dev/test']",
            "permission.optional.device.fake=true",
            "permission.optional.device.a.paths=['/dev/../etc/passwd']",
            "permission.optional.device.a.paths=['/dev/*']",
            "permission.optional.device.a.paths=['/dev/foo/*/bar']",
            "permission.optional.device.a={subsystem='usb',vendor='12',product='2345'}",
            "permission.optional.device.a={subsystem='usb',vendor='1234',product='2345',paths=['/dev/foo']}",
            "permissions=['network']\npermission.optional.wayland=true",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}

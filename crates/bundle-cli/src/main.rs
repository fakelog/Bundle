mod appdir;
mod appimage;
use bundle_core::{Manifest, Permission, Result};
use bundle_format::assemble;
use bundle_fs::FilesystemBackend;
use bundle_runtime::verify;
use std::{
    env,
    fs::File,
    io::Read,
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
};

fn fingerprint(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn permissions(requests: &[String]) -> Result<Vec<Permission>> {
    requests
        .iter()
        .map(|value| Permission::parse(value))
        .collect()
}

fn read_manifest(path: &Path) -> Result<Manifest> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(u64::from(bundle_format::MAX_JSON) + 1)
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

fn integrate(path: &str, expected: Option<&str>, install: bool) -> Result<()> {
    let expected = expected.map(expected_digest).transpose()?;
    let mut file = File::open(path)?;
    let package = verify(&mut file)?;
    let key = package.key();
    if expected.as_ref().is_some_and(|digest| digest != &key) {
        return Err("package SHA-256 does not match expected digest".into());
    }
    if install {
        bundle_runtime::require_trust(&package)?;
    }
    let source = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    bundle_xdg::integrate(&source, &package.manifest, &key, install)?;
    Ok(())
}

fn change_permissions(path: &str, expected: Option<&str>, name: &str, grant: bool) -> Result<()> {
    let digest = expected.map(expected_digest).transpose()?;
    let (package, policy) =
        bundle_runtime::policy_pinned(&mut File::open(path)?, digest.as_deref())?;
    if grant {
        bundle_runtime::require_trust(&package)?;
    }
    policy.change(name, grant)?;
    if grant && name == "audio" {
        eprintln!(
            "Warning: shared PulseAudio access includes microphone and system audio capture."
        );
    }
    Ok(())
}

fn report_permissions(path: &Path) -> Result<()> {
    let (package, policy) = bundle_runtime::policy(&mut File::open(path)?)?;
    let allowed = bundle_runtime::require_trust(&package).is_ok();
    let installed = bundle_xdg::installed(&package.key())?;
    let mut permissions: Vec<serde_json::Value> = Vec::new();
    let mut seen = Vec::new();
    for p in package.manifest.builtins() {
        if seen.contains(&p) {
            continue;
        }
        seen.push(p);
        let granted = policy.allows(p)?;
        let mut row = serde_json::json!({"name": p.name(),"granted": granted});
        if package.manifest.permission.is_some() {
            row["required"] = package.manifest.required(p).into();
        }
        permissions.push(row);
    }
    for (name, selector, required) in package.manifest.devices() {
        let key = format!("device={name}");
        let granted = policy.allows_device(&key)?;
        permissions.push(serde_json::json!({"name":key,"required":required,"granted":granted,"selector":selector}));
    }
    let report = serde_json::json!({
        "id": &package.manifest.id,
        "sha256": package.key(),
        "desktop_name": package.manifest.desktop.as_ref().map(|d| d.name.as_str()),
        "publisher_sha256": package.publisher.as_ref().map(fingerprint),
        "allowed": allowed,
        "installed": installed,
        "permissions": permissions,
    });
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

fn pack(root: &Path, manifest: Manifest, dest: &Path) -> Result<()> {
    pack_with(root, manifest, dest, bundle_runtime::filesystem("erofs")?)
}

fn pack_with(
    root: &Path,
    manifest: Manifest,
    dest: &Path,
    backend: &dyn FilesystemBackend,
) -> Result<()> {
    manifest.validate()?;
    let root = root.canonicalize()?;
    let exe = root.join(&manifest.entrypoint).canonicalize()?;
    let meta = exe.metadata()?;
    if !exe.starts_with(&root) || !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("entry must be executable inside payload".into());
    }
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
    backend.pack(&root, &image)?;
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
  bundle doctor
  bundle import-appimage INPUT ID -o OUTPUT
  bundle import-appimage INPUT --manifest FILE [--filesystem erofs|squashfs|dwarfs] -o OUTPUT
  bundle pack APPDIR -o OUTPUT [network] [wayland] [--device=dri] [audio] [documents] [notifications]
  bundle pack PAYLOAD --manifest FILE [--filesystem erofs|squashfs|dwarfs] -o OUTPUT
  bundle pack PAYLOAD ID ENTRY OUTPUT [network] [wayland] [--device=dri] [audio] [documents] [notifications]
  bundle sign FILE PRIVATE.pem -o OUTPUT
  bundle trust ID PUBLIC.pem
  bundle untrust ID
  bundle inspect [--manifest] FILE
  bundle verify|check FILE
  bundle run FILE [ARGS...]
  bundle permissions [--json] FILE
  bundle grant|revoke [--sha256 DIGEST] FILE PERMISSION
  bundle install|uninstall [--sha256 DIGEST] FILE

audio grants shared PulseAudio access, including microphone and system audio capture.
Use --device=dri for DRI, or grant/revoke --device=NAME declared in a JSON or TOML manifest.
Only execute trusted builds directly. Use bundle run in a test VM.";

fn main() -> Result<()> {
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [flag] if flag == "--version" => println!("bundle {}", env!("CARGO_PKG_VERSION")),
        [cmd, path, private, flag, output] if cmd == "sign" && flag == "-o" => {
            bundle_runtime::sign(&mut File::open(path)?, private.as_ref(), output.as_ref())?;
        }
        [cmd, id, public] if cmd == "trust" => {
            let key = bundle_format::publisher(public.as_ref())?;
            bundle_runtime::set_publisher(id, Some(&key))?;
            println!("trusted {id} {}", fingerprint(&key));
        }
        [cmd, id] if cmd == "untrust" => {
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
        [cmd, path, rest @ ..] if cmd == "run" => {
            std::process::exit(bundle_runtime::run(&mut File::open(path)?, rest)?)
        }
        [cmd, key, path] if cmd == "run-pinned" => std::process::exit(bundle_runtime::run_pinned(
            &mut File::open(path)?,
            &[],
            Some(key),
        )?),
        [cmd, path] if cmd == "install" || cmd == "uninstall" => {
            integrate(path, None, cmd == "install")?
        }
        [cmd, flag, digest, path]
            if (cmd == "install" || cmd == "uninstall") && flag == "--sha256" =>
        {
            integrate(path, Some(digest), cmd == "install")?
        }
        [cmd, path] if cmd == "permissions" => {
            let (package, policy) = bundle_runtime::policy(&mut File::open(path)?)?;
            println!("{} {}", package.manifest.id, package.key());
            for p in package.manifest.builtins() {
                let suffix = if package.manifest.required(p) {
                    " (required)"
                } else {
                    ""
                };
                println!("{}: {}{suffix}", p.name(), policy.allows(p)?);
            }
            for (name, selector, required) in package.manifest.devices() {
                let key = format!("device={name}");
                println!(
                    "{key}: {} ({}) {}",
                    policy.allows_device(&key)?,
                    if required { "required" } else { "optional" },
                    serde_json::to_string(selector)?
                );
            }
        }
        [cmd, flag, path] if cmd == "permissions" && flag == "--json" => {
            report_permissions(Path::new(path))?
        }
        [cmd, path, name] if cmd == "grant" || cmd == "revoke" => {
            change_permissions(path, None, name, cmd == "grant")?
        }
        [cmd, flag, digest, path, name]
            if (cmd == "grant" || cmd == "revoke") && flag == "--sha256" =>
        {
            change_permissions(path, Some(digest), name, cmd == "grant")?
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
            let manifest = read_manifest(manifest.as_ref())?;
            appimage::convert(
                input.as_ref(),
                appimage::Launch::Explicit(Box::new(manifest)),
                dest.as_ref(),
                bundle_runtime::filesystem(name)?,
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
                appimage::Launch::Detect(id),
                dest.as_ref(),
                bundle_runtime::filesystem("erofs")?,
            )?
        }
        [cmd, root, flag, file, fs_flag, name, out, dest]
            if cmd == "pack"
                && flag == "--manifest"
                && fs_flag == "--filesystem"
                && out == "-o" =>
        {
            pack_with(
                root.as_ref(),
                read_manifest(file.as_ref())?,
                dest.as_ref(),
                bundle_runtime::filesystem(name)?,
            )?
        }
        [cmd, root, flag, file, out, dest]
            if cmd == "pack" && flag == "--manifest" && out == "-o" =>
        {
            pack(root.as_ref(), read_manifest(file.as_ref())?, dest.as_ref())?
        }
        [cmd, root, flag, dest, requests @ ..] if cmd == "pack" && flag == "-o" => {
            let id = Path::new(dest)
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or("invalid output name")?;
            let manifest = appdir::import(root.as_ref(), id, permissions(requests)?)?;
            pack(root.as_ref(), manifest, dest.as_ref())?
        }
        [cmd, root, id, entry, dest, requests @ ..] if cmd == "pack" && id != "--manifest" => {
            let manifest = Manifest::new(id.clone(), entry.clone(), permissions(requests)?);
            pack(root.as_ref(), manifest, dest.as_ref())?
        }
        [cmd] if cmd == "doctor" => {
            let mut ready = match bundle_runtime::driver("erofs") {
                Ok((path, _)) => {
                    println!("erofsfuse: {}", path.display());
                    true
                }
                Err(error) => {
                    println!("erofsfuse: {error}");
                    false
                }
            };
            match bundle_runtime::driver("squashfs") {
                Ok((path, _)) => println!("squashfuse_ll: {} (optional)", path.display()),
                Err(error) => println!("squashfuse_ll: {error} (optional)"),
            }
            match bundle_runtime::driver("dwarfs") {
                Ok((path, _)) => println!("dwarfs: {} (optional)", path.display()),
                Err(error) => println!("dwarfs: {error} (optional)"),
            }
            for name in [
                "mkfs.erofs",
                "bwrap",
                "xdg-dbus-proxy",
                "update-desktop-database",
                "update-mime-database",
            ] {
                let optional = matches!(
                    name,
                    "xdg-dbus-proxy" | "update-desktop-database" | "update-mime-database"
                );
                let found = env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|p| {
                    p.is_absolute()
                        && p.join(name)
                            .metadata()
                            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                });
                println!(
                    "{}{}: {}",
                    name,
                    if optional { " (optional)" } else { "" },
                    found
                );
                ready &= optional || found;
            }
            let fuse = File::options()
                .read(true)
                .write(true)
                .open("/dev/fuse")
                .is_ok();
            println!("/dev/fuse: {fuse}");
            let runtime = env::current_exe()?
                .with_file_name("bundle-runtime")
                .is_file();
            println!("bundle-runtime: {runtime}");
            if !ready || !fuse || !runtime {
                return Err("missing Bundle prerequisites".into());
            }
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            device.compute.paths=["/dev/nvidia[0-9]*", "/dev/nvidiactl"]
            [permission.optional]
            device.dri=true
            audio=true
            [permission.optional.device.scanner]
            subsystem="usb"
            vendor="046D"
            product="c534"
        "#,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let decoded = bundle_format::native_manifest(&bytes).unwrap();
        assert!(decoded.required(Permission::Network));
        assert!(!decoded.required(Permission::Audio));
        assert!(decoded.builtins().any(|p| p == Permission::DeviceDri));
        assert_eq!(
            decoded
                .devices()
                .map(|(n, _, r)| (n, r))
                .collect::<Vec<_>>(),
            [("compute", true), ("scanner", false)]
        );
    }

    #[test]
    fn reject_ambiguous_or_invalid_requests() {
        for text in [
            "permission.required.audio=true",
            "permission.optional.record=true",
            "permission.optional.playback=true",
            "permission.optional.network=true\npermission.required.network=true",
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

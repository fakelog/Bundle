mod appdir;
use bundle_core::{Manifest, Permission, Result};
use bundle_format::assemble;
use bundle_fs::FilesystemBackend;
use bundle_fs_erofs::Erofs;
use bundle_runtime::verify;
use std::{env, fs::File, io::Read, os::unix::fs::PermissionsExt, path::Path};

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
    bundle_format::native_manifest(&bytes)
}

fn pack(root: &Path, manifest: Manifest, dest: &Path) -> Result<()> {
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
    Erofs.pack(&root, &image)?;
    let runtime = env::current_exe()?.with_file_name("bundle-runtime");
    let mut out = tempfile::NamedTempFile::new_in(parent)?;
    assemble(
        out.as_file_mut(),
        &mut File::open(runtime)?,
        &mut File::open(image)?,
        &manifest,
        &Erofs,
    )?;
    out.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o700))?;
    out.persist_noclobber(dest)?;
    Ok(())
}

const HELP: &str = "Bundle — Linux application containers
  bundle doctor
  bundle pack APPDIR -o OUTPUT [network] [wayland] [gpu] [playback] [record] [documents] [notifications]
  bundle pack PAYLOAD --manifest FILE -o OUTPUT
  bundle pack PAYLOAD ID ENTRY OUTPUT [network] [wayland] [gpu] [playback] [record] [documents] [notifications]
  bundle sign FILE PRIVATE.pem -o OUTPUT
  bundle trust ID PUBLIC.pem
  bundle untrust ID
  bundle inspect [--manifest] FILE
  bundle verify|check FILE
  bundle run FILE [ARGS...]
  bundle permissions FILE
  bundle grant|revoke FILE PERMISSION
  bundle install|uninstall FILE

Only execute trusted builds directly. Use bundle run in a test VM.";

fn main() -> Result<()> {
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [flag] if flag == "--version" => println!("bundle {}", env!("CARGO_PKG_VERSION")),
        [cmd, path, private, flag, output] if cmd == "sign" && flag == "-o" => {
            bundle_format::sign(
                &mut File::open(path)?,
                private.as_ref(),
                output.as_ref(),
                &Erofs,
            )?;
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
            bundle_runtime::check(&mut File::open(path)?)?;
            println!("OK (isolated EROFS read)");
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
            let package = verify(&mut File::open(path)?)?;
            if cmd == "install" {
                bundle_runtime::require_trust(&package)?;
            }
            bundle_xdg::integrate(
                Path::new(path),
                &package.manifest,
                &package.key(),
                cmd == "install",
            )?;
        }
        [cmd, path] if cmd == "permissions" => {
            let (package, policy) = bundle_runtime::policy(&mut File::open(path)?)?;
            println!("{} {}", package.manifest.id, package.key());
            for p in package.manifest.permissions {
                println!("{}: {}", p.name(), policy.allows(p)?);
            }
        }
        [cmd, path, name] if cmd == "grant" || cmd == "revoke" => {
            let (package, policy) = bundle_runtime::policy(&mut File::open(path)?)?;
            if cmd == "grant" {
                bundle_runtime::require_trust(&package)?;
            }
            policy.set(Permission::parse(name)?, cmd == "grant")?;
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
            let mut ready = match bundle_fs_erofs::driver_path() {
                Ok(path) => {
                    println!("erofsfuse: {}", path.display());
                    true
                }
                Err(error) => {
                    println!("erofsfuse: {error}");
                    false
                }
            };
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

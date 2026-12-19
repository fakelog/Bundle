use bundle_core::{Manifest, Permission, Result};
use bundle_format::assemble;
use bundle_fs::FilesystemBackend;
use bundle_fs_erofs::Erofs;
use bundle_runtime::verify;
use std::{env, fs::File, os::unix::fs::PermissionsExt, path::Path};

fn pack(root: &Path, id: &str, entry: &str, dest: &Path, requests: &[String]) -> Result<()> {
    let permissions = requests
        .iter()
        .map(|value| Permission::parse(value))
        .collect::<Result<Vec<_>>>()?;
    let manifest = Manifest {
        permissions,
        id: id.into(),
        entry: entry.into(),
    };
    manifest.validate()?;
    let root = root.canonicalize()?;
    let exe = root.join(entry).canonicalize()?;
    let meta = exe.metadata()?;
    if !exe.starts_with(&root) || !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("entry must be executable inside AppDir".into());
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    if parent.starts_with(&root) {
        return Err("output inside AppDir".into());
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
  bundle pack APPDIR -o OUTPUT [network] [wayland] [notifications]
  bundle pack APPDIR ID ENTRY OUTPUT [network] [wayland] [notifications]
  bundle inspect|verify|check FILE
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
            bundle_xdg::integrate(
                Path::new(path),
                &package.manifest.id,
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
            let (_, policy) = bundle_runtime::policy(&mut File::open(path)?)?;
            policy.set(Permission::parse(name)?, cmd == "grant")?;
        }
        [cmd, path] if cmd == "inspect" || cmd == "verify" => {
            let p = verify(&mut File::open(path)?)?;
            if cmd == "inspect" {
                println!("sha256={}", p.key());
                println!(
                    "v1 x86_64 {} offset={} size={} {}",
                    p.filesystem,
                    p.offset,
                    p.size,
                    serde_json::to_string(&p.manifest)?
                );
            } else {
                println!("OK (SHA-256 and structure)");
            }
        }
        [cmd, root, flag, dest, requests @ ..] if cmd == "pack" && flag == "-o" => {
            let id = Path::new(dest)
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or("invalid output name")?;
            pack(root.as_ref(), id, "AppRun", dest.as_ref(), requests)?
        }
        [cmd, root, id, entry, dest, requests @ ..] if cmd == "pack" => {
            pack(root.as_ref(), id, entry, dest.as_ref(), requests)?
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

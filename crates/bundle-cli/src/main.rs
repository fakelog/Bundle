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

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "check" => {
            bundle_runtime::check(&mut File::open(path)?)?;
            println!("OK (isolated EROFS read)");
        }
        [cmd, path, rest @ ..] if cmd == "run" => {
            std::process::exit(bundle_runtime::run(&mut File::open(path)?, rest)?)
        }
        [cmd, path] if cmd == "permissions" => {
            let (package, policy) = bundle_runtime::policy(&mut File::open(path)?)?;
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
            for name in [
                "mkfs.erofs",
                "erofsfuse",
                "fusermount3",
                "bwrap",
                "setpriv",
                "timeout",
                "bash",
            ] {
                let found = env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|p| {
                    p.join(name)
                        .metadata()
                        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                });
                println!("{name}: {found}");
            }
            println!("/dev/fuse: {}", Path::new("/dev/fuse").exists());
        }
        _ => {
            return Err(
                "bundle doctor | run FILE [ARGS...] | permissions FILE | grant/revoke FILE NAME | check FILE | inspect FILE | verify FILE | pack APPDIR -o OUTPUT | pack APPDIR ID ENTRY OUTPUT".into(),
            );
        }
    }
    Ok(())
}

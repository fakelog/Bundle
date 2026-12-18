use bundle::{Manifest, Result, assemble, verify};
use std::{
    env,
    fs::File,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};

fn pack(root: &Path, id: &str, entry: &str, dest: &Path) -> Result<()> {
    let manifest = Manifest {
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
    if !Command::new("mkfs.erofs")
        .arg(&image)
        .arg(&root)
        .status()?
        .success()
    {
        return Err("mkfs.erofs failed".into());
    }
    let mut out = tempfile::NamedTempFile::new_in(parent)?;
    assemble(
        out.as_file_mut(),
        &mut File::open("/proc/self/exe")?,
        &mut File::open(image)?,
        &manifest,
    )?;
    out.persist_noclobber(dest)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "inspect" || cmd == "verify" => {
            let p = verify(&mut File::open(path)?)?;
            if cmd == "inspect" {
                println!(
                    "v1 x86_64 erofs offset={} size={} {}",
                    p.offset,
                    p.size,
                    serde_json::to_string(&p.manifest)?
                );
            } else {
                println!("OK (SHA-256 and structure)");
            }
        }
        [cmd, root, id, entry, dest] if cmd == "pack" => {
            pack(root.as_ref(), id, entry, dest.as_ref())?
        }
        [cmd] if cmd == "doctor" => {
            for name in ["mkfs.erofs", "erofsfuse", "fusermount3", "bwrap"] {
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
                "bundle doctor | inspect FILE | verify FILE | pack APPDIR ID ENTRY OUTPUT".into(),
            );
        }
    }
    Ok(())
}

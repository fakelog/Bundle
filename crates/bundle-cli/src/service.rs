//! Separate data-only Service Bundle authoring and verification. No
//! management, service startup, desktop opener or trust enrollment.
use bundle_core::{Result, service::Manifest};
use bundle_format::service::{self, IMAGE_OFFSET};
use bundle_fs_tree::ImageSection;
use std::{ffi::OsString, io::Read, path::Path};

const HELP: &str =
    "Bundle service-v1 artifacts (tree-v1, static x86_64 ELF, non-executable package)
  bundle service pack ROOT --manifest JSON -o FILE
  bundle service sign FILE --key KEY -o FILE
  bundle service verify FILE [--json]

Pack and sign are ordinary non-root authoring operations.
Verify supports root and ordinary users; verification is sealed in memory.
Unsigned verification is structural only; a signature does not enroll a
publisher or authorize an installation. There is no service install/start
command in this artifact-authoring stage.";

fn regular(path: &Path) -> Result<std::fs::File> {
    // Explicit no-symlink regular O_PATH acquisition, native inode stamp,
    // authenticated procfd reopen and recheck. No opens of special input.
    bundle_runtime::open_service_candidate_input(path)
}

fn manifest(path: &Path) -> Result<Manifest> {
    let mut bytes = Vec::new();
    regular(path)?
        .take(u64::from(bundle_format::MAX_JSON) + 1)
        .read_to_end(&mut bytes)?;
    service::native_manifest(&bytes)
}

fn pack(root: &Path, manifest: &Manifest, output: &Path) -> Result<()> {
    manifest.validate()?;
    let expected_manifest = serde_json::to_vec(manifest)?;
    let author = bundle_fs_tree::prepare(root, output, &manifest.entrypoint)?;
    let mut image = author.pack_image()?;
    let mut stage = author.prepare_output()?;
    service::assemble(stage.file_mut(), &mut image, manifest)?;
    author.publish_data_output(stage, |file, plan, entry| {
        let checked = service::verify(file)?;
        let package = checked.package();
        if package.publisher().is_some()
            || package.offset() != IMAGE_OFFSET
            || package.size() != plan.image_size()
            || package.plan() != plan
            || package.manifest() != manifest
            || package.manifest().entrypoint != entry
            || package.manifest_bytes() != expected_manifest.as_slice()
        {
            return Err("assembled service differs from intended source tree or manifest".into());
        }
        Ok(ImageSection {
            offset: package.offset(),
            size: package.size(),
        })
    })
}

fn verify(path: &Path, json: bool) -> Result<()> {
    let checked = service::verify(&mut regular(path)?)?;
    let package = checked.package();
    let publisher = package.publisher().map(super::fingerprint);
    if json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "sha256": package.key(),
                "publisher_sha256": publisher,
                "signed": package.publisher().is_some(),
                "filesystem": bundle_fs::tree::NAME,
                "offset": package.offset(),
                "size": package.size(),
                "manifest": package.manifest(),
            }))?
        );
    } else {
        println!("service {} sha256={}", package.manifest().id, package.key());
        if let Some(publisher) = publisher {
            println!("OK (verified Ed25519 publisher {publisher}; not enrolled or installed)");
        } else {
            println!("OK (unsigned, SHA-256 and structure only; not installable)");
        }
    }
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [cmd, root, mf, source, out, output]
            if cmd == "pack" && mf == "--manifest" && out == "-o" =>
        {
            service::require_author()?;
            pack(root.as_ref(), &manifest(source.as_ref())?, output.as_ref())?;
        }
        [cmd, path, key_flag, key, out, output]
            if cmd == "sign" && key_flag == "--key" && out == "-o" =>
        {
            service::require_author()?;
            service::sign(&mut regular(path.as_ref())?, key.as_ref(), output.as_ref())?;
        }
        [cmd, path] if cmd == "verify" => verify(path.as_ref(), false)?,
        [cmd, path, flag] if cmd == "verify" && flag == "--json" => verify(path.as_ref(), true)?,
        _ => return Err("invalid service command (see bundle service --help)".into()),
    }
    Ok(())
}

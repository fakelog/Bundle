//! Document management is a host operation. Never launch or mount the package.
use super::{expected_digest, text};
use bundle_core::{Permission, Result};
use std::{ffi::OsString, fs::File, path::Path};

pub(super) const HELP: &str = "  bundle documents list FILE [--json]
  bundle documents revoke [--sha256 DIGEST] FILE DOC_ID";

fn list(path: &Path, json: bool) -> Result<()> {
    let (package, view) = bundle_runtime::inspect_permissions(&mut File::open(path)?)?;
    if !package
        .manifest
        .builtins()
        .any(|p| p == Permission::Documents)
    {
        return Err("documents permission not requested".into());
    }
    let enabled = view.allows(Permission::Documents)?;
    let ids = view.document_ids();
    if json {
        let report = serde_json::json!({
            "schema": 1, "id": &package.manifest.id, "sha256": package.key(),
            "local_enabled": enabled,
            "portal_status": if ids.is_ok() { "ok" } else { "unavailable" },
            "documents": ids.as_ref().ok(),
        });
        println!("{}", serde_json::to_string(&report)?);
        ids?;
    } else {
        println!(
            "{} {} (local documents permission: {})",
            package.manifest.id,
            package.key(),
            enabled
        );
        let ids = ids?;
        if ids.is_empty() {
            println!("No document entries for this build.");
        }
        for id in ids {
            println!("{id}");
        }
    }
    Ok(())
}

fn revoke(path: &Path, expected: Option<&str>, id: &str) -> Result<()> {
    let expected = expected.map(expected_digest).transpose()?;
    let (package, policy) =
        bundle_runtime::policy_pinned(&mut File::open(path)?, expected.as_deref())?;
    // Match permission cleanup semantics: revocation is allowed after untrust.
    policy.revoke_document(id)?;
    println!(
        "Revoked document read access: {id} (build {})",
        package.key()
    );
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [op, file] if op == "list" => list(file.as_ref(), false)?,
        [op, file, flag] if op == "list" && flag == "--json" => list(file.as_ref(), true)?,
        [op, flag, file] if op == "list" && flag == "--json" => list(file.as_ref(), true)?,
        [op, file, id] if op == "revoke" => revoke(file.as_ref(), None, text(id)?)?,
        [op, flag, digest, file, id] if op == "revoke" && flag == "--sha256" => {
            revoke(file.as_ref(), Some(text(digest)?), text(id)?)?
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

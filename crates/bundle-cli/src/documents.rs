//! Document management is a host operation. Never launch or mount the package.
use super::{expected_digest, text};
use bundle_core::{Permission, Result};
use std::{ffi::OsString, fs::File, path::Path};

pub(super) const HELP: &str = "  bundle documents list FILE [--json]
  bundle documents revoke [--sha256 DIGEST] FILE DOC_ID
  bundle documents folders list FILE [--json]
  bundle documents folders revoke [--sha256 DIGEST] FILE FOLDER_ID
  bundle documents writable list FILE [--json]
  bundle documents writable revoke [--sha256 DIGEST] FILE DOC_ID";

fn list(path: &Path, json: bool, permission: Permission) -> Result<()> {
    let (package, view) = bundle_runtime::inspect_permissions(&mut File::open(path)?)?;
    if !package.manifest.builtins().any(|p| p == permission) {
        return Err(format!("{} permission not requested", permission.name()).into());
    }
    let enabled = view.allows(permission)?;
    let ids = view.portal_item_ids(permission);
    if json {
        let mut report = serde_json::json!({
            "schema": 1, "id": &package.manifest.id, "sha256": package.key(),
            "local_enabled": enabled,
            "portal_status": if ids.is_ok() { "ok" } else { "unavailable" },
        });
        let key = match permission {
            Permission::DocumentFolders => "folders",
            Permission::DocumentsWrite => "writable_documents",
            _ => "documents",
        };
        report[key] = serde_json::to_value(ids.as_ref().ok())?;
        println!("{}", serde_json::to_string(&report)?);
        ids?;
    } else {
        println!(
            "{} {} (local {} permission: {})",
            package.manifest.id,
            package.key(),
            permission.name(),
            enabled
        );
        let ids = ids?;
        if ids.is_empty() {
            println!("No entries for this build and {} scope.", permission.name());
        }
        for id in ids {
            println!("{id}");
        }
    }
    Ok(())
}

fn revoke(path: &Path, expected: Option<&str>, id: &str, permission: Permission) -> Result<()> {
    let expected = expected.map(expected_digest).transpose()?;
    let (package, policy) =
        bundle_runtime::policy_pinned(&mut File::open(path)?, expected.as_deref())?;
    // Match permission cleanup semantics: revocation is allowed after untrust.
    policy.revoke_portal_item(permission, id)?;
    println!(
        "Revoked {} access: {id} (scope {}, build {})",
        if permission == Permission::DocumentsWrite {
            "read/write"
        } else {
            "read"
        },
        permission.name(),
        package.key()
    );
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    let (permission, args) = match args {
        [scope, rest @ ..] if scope == "writable" => (Permission::DocumentsWrite, rest),
        [scope, rest @ ..] if scope == "folders" => (Permission::DocumentFolders, rest),
        _ => (Permission::Documents, args),
    };
    match args {
        [] => println!("{HELP}"),
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [op, file] if op == "list" => list(file.as_ref(), false, permission)?,
        [op, file, flag] if op == "list" && flag == "--json" => {
            list(file.as_ref(), true, permission)?
        }
        [op, flag, file] if op == "list" && flag == "--json" => {
            list(file.as_ref(), true, permission)?
        }
        [op, file, id] if op == "revoke" => revoke(file.as_ref(), None, text(id)?, permission)?,
        [op, flag, digest, file, id] if op == "revoke" && flag == "--sha256" => {
            revoke(file.as_ref(), Some(text(digest)?), text(id)?, permission)?
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

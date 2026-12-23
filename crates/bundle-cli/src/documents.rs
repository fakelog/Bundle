//! Document management is a host operation. Never launch or mount the package.
mod choose_many;

use super::{expected_digest, text};
use bundle_core::{Permission, Result};
use std::{ffi::OsString, fs::File, path::Path};

pub(super) const HELP: &str = "  bundle documents choose [--sha256 DIGEST] FILE [--json]
  bundle documents choose-many [--sha256 DIGEST] FILE [--json]
  bundle documents path FILE DOC_ID [--json]
  bundle documents list FILE [--json]
  bundle documents revoke [--sha256 DIGEST] FILE DOC_ID
  bundle documents folders choose [--sha256 DIGEST] FILE [--json]
  bundle documents folders path FILE FOLDER_ID [--json]
  bundle documents folders list FILE [--json]
  bundle documents folders revoke [--sha256 DIGEST] FILE FOLDER_ID
  bundle documents writable list FILE [--json]
  bundle documents writable revoke [--sha256 DIGEST] FILE DOC_ID\n  bundle documents writable reserve [--sha256 DIGEST] FILE [--json]\n  bundle documents writable path FILE DOC_ID [--json]";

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
        match permission {
            Permission::DocumentFolders => "all recorded",
            Permission::DocumentsWrite => "read/write",
            _ => "read",
        },
        permission.name(),
        package.key()
    );
    Ok(())
}

fn receipt(app: &str, digest: &str, id: &str, name: &str, enabled: bool, json: bool) -> Result<()> {
    // id and name are validated single components. No host path is included.
    let uid = unsafe { libc::geteuid() };
    let relative = format!("{id}/{name}");
    let sandbox = format!("/run/user/{uid}/bundle-writable-documents/{relative}");
    if json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "schema": 1, "id": app, "sha256": digest, "document_id": id,
                "relative_path": relative, "sandbox_path": sandbox, "local_enabled": enabled,
            }))?
        );
    } else {
        println!("{sandbox}");
        if !enabled {
            eprintln!(
                "The local documents-write grant is disabled; this path is not mounted on next launch."
            );
        }
    }
    Ok(())
}

// A choose/path pair shares one scope-specific receipt. A query opens only the
// read-only view: it must not create a profile or re-enable an old grant.
enum ReadAction<'a> {
    Choose(Option<&'a str>),
    Path(&'a str),
}

fn print_read_path(
    info: &impl serde::Serialize,
    sandbox_path: &str,
    enabled: bool,
    permission: Permission,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string(info)?);
    } else {
        println!("{sandbox_path}");
        if !enabled {
            eprintln!(
                "The local {} grant is disabled; this path is not mounted on next launch.",
                permission.name()
            );
        }
    }
    Ok(())
}

fn read_path(
    file: &Path,
    action: ReadAction<'_>,
    permission: Permission,
    json: bool,
) -> Result<()> {
    let mut file = File::open(file)?;
    match action {
        ReadAction::Choose(expected) => {
            let digest = expected.map(expected_digest).transpose()?;
            let (pkg, policy) = bundle_runtime::policy_pinned(&mut file, digest.as_deref())?;
            if permission == Permission::DocumentFolders {
                let selected = policy.choose_read_folder(
                    &pkg.manifest,
                    &pkg.digest,
                    pkg.publisher.as_ref(),
                )?;
                let info = selected.info();
                print_read_path(
                    info,
                    &info.sandbox_path,
                    info.local_enabled,
                    permission,
                    json,
                )
            } else {
                let selected = policy.choose_read_document(
                    &pkg.manifest,
                    &pkg.digest,
                    pkg.publisher.as_ref(),
                )?;
                let info = selected.info();
                print_read_path(
                    info,
                    &info.sandbox_path,
                    info.local_enabled,
                    permission,
                    json,
                )
            }
        }
        ReadAction::Path(id) => {
            let (_, view) = bundle_runtime::inspect_permissions(&mut file)?;
            if permission == Permission::DocumentFolders {
                let info = view.read_folder_path(id)?;
                print_read_path(
                    &info,
                    &info.sandbox_path,
                    info.local_enabled,
                    permission,
                    json,
                )
            } else {
                let info = view.read_document_path(id)?;
                print_read_path(
                    &info,
                    &info.sandbox_path,
                    info.local_enabled,
                    permission,
                    json,
                )
            }
        }
    }
}

fn reserve(path: &Path, expected: Option<&str>, json: bool) -> Result<()> {
    let digest = expected.map(expected_digest).transpose()?;
    let (package, policy) =
        bundle_runtime::policy_pinned(&mut File::open(path)?, digest.as_deref())?;
    let (id, name) = policy.reserve_writable_document(package.publisher.as_ref())?;
    receipt(&package.manifest.id, &package.key(), &id, &name, true, json)
}

fn writable_path(path: &Path, id: &str, json: bool) -> Result<()> {
    let (package, view) = bundle_runtime::inspect_permissions(&mut File::open(path)?)?;
    let name = view.writable_document_basename(id)?;
    receipt(
        &package.manifest.id,
        &package.key(),
        id,
        &name,
        view.allows(Permission::DocumentsWrite)?,
        json,
    )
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
        [op, tail @ ..] if permission == Permission::Documents && op == "choose-many" => {
            choose_many::command(tail)?
        }
        [op, tail @ ..]
            if matches!(
                permission,
                Permission::Documents | Permission::DocumentFolders
            ) && (op == "choose" || op == "path") =>
        {
            let (tail, json) = match tail {
                [args @ .., flag] if flag == "--json" => (args, true),
                _ => (tail, false),
            };
            match (op.to_str(), tail) {
                (Some("choose"), [file]) => {
                    read_path(file.as_ref(), ReadAction::Choose(None), permission, json)?
                }
                (Some("choose"), [flag, digest, file]) if flag == "--sha256" => read_path(
                    file.as_ref(),
                    ReadAction::Choose(Some(text(digest)?)),
                    permission,
                    json,
                )?,
                (Some("path"), [file, id]) => {
                    read_path(file.as_ref(), ReadAction::Path(text(id)?), permission, json)?
                }
                _ => return Err(HELP.into()),
            }
        }
        [op, tail @ ..]
            if permission == Permission::DocumentsWrite && (op == "reserve" || op == "path") =>
        {
            let (tail, json) = match tail {
                [a @ .., flag] if flag == "--json" => (a, true),
                _ => (tail, false),
            };
            match (op.to_str(), tail) {
                (Some("reserve"), [file]) => reserve(file.as_ref(), None, json)?,
                (Some("reserve"), [flag, digest, file]) if flag == "--sha256" => {
                    reserve(file.as_ref(), Some(text(digest)?), json)?
                }
                (Some("path"), [file, id]) => writable_path(file.as_ref(), text(id)?, json)?,
                _ => return Err(HELP.into()),
            }
        }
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

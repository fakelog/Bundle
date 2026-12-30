//! Document management is a host operation. Never launch or mount the package.
mod choose_many;
mod live;
mod live_recovery;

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
  bundle documents writable revoke [--sha256 DIGEST] FILE DOC_ID\n  bundle documents writable reserve [--sha256 DIGEST] FILE [--json]\n  bundle documents writable path FILE DOC_ID [--json]
  bundle documents workspaces list FILE [--json]
  bundle documents [folders|writable|workspaces] inventory --sha256 DIGEST FILE --json
  bundle documents [folders|writable|workspaces] inspect --sha256 DIGEST FILE DOC_ID --json
  bundle documents [folders|writable|workspaces] revoke --sha256 DIGEST --if-entry-state TOKEN FILE DOC_ID --json
  bundle documents live recovery-list --sha256 DIGEST FILE --json
  bundle documents live recovery-inspect --sha256 DIGEST FILE RECORD --json
  bundle documents live recovery-cleanup --sha256 DIGEST --if-record-state TOKEN FILE RECORD --json
  bundle documents live inventory --sha256 DIGEST FILE --json
  bundle documents live inspect --sha256 DIGEST FILE INSTANCE GRANT --json
  bundle documents live revoke --sha256 DIGEST --if-entry-state TOKEN FILE INSTANCE GRANT --json";

fn list(path: &Path, json: bool, permission: Permission) -> Result<()> {
    let mut file = if permission == Permission::DocumentFoldersWrite {
        bundle_runtime::open_explain_input(path)?
    } else {
        File::open(path)?
    };
    let (package, view) = bundle_runtime::inspect_document_permissions(&mut file)?;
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
            Permission::DocumentFoldersWrite => "workspaces",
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
        bundle_runtime::document_policy_pinned(&mut File::open(path)?, expected.as_deref())?;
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
            let (pkg, policy) =
                bundle_runtime::document_policy_pinned(&mut file, digest.as_deref())?;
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
            let (_, view) = bundle_runtime::inspect_document_permissions(&mut file)?;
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
        bundle_runtime::document_policy_pinned(&mut File::open(path)?, digest.as_deref())?;
    let (id, name) = policy.reserve_writable_document_verified(
        &package.manifest,
        &package.digest,
        package.publisher.as_ref(),
    )?;
    receipt(&package.manifest.id, &package.key(), &id, &name, true, json)
}

fn writable_path(path: &Path, id: &str, json: bool) -> Result<()> {
    let (package, view) = bundle_runtime::inspect_document_permissions(&mut File::open(path)?)?;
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

// The new exact review/reduction interface is intentionally more strict
// than the old convenience SHA option: the displayed digest/token must be
// the canonical, lowercase value, not silently normalized or omitted.
fn canonical_sha(value: &str) -> Result<&str> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected canonical lowercase SHA-256".into());
    }
    Ok(value)
}

enum ReviewAction<'a> {
    Inventory,
    Inspect(&'a str),
    Revoke { id: &'a str, state: &'a str },
}

fn verified_review_package(path: &Path, digest: &str) -> Result<bundle_format::Package> {
    // SAFETY: these credential queries have no preconditions. Never even
    // verify a review package as root or a different effective account.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("expected the target non-root user".into());
    }
    let mut source = bundle_runtime::open_explain_input(path)
        .map_err(|_| "cannot open an authenticated regular Bundle input")?;
    // Retain the exact original source observation through immutable copying.
    // Recognized trees must pass sealed verification without disk scratch,
    // including inputs within the legacy memfd limit. Keep reviewed native
    // scratch for large legacy inputs, with no implicit TMPDIR or HOME
    // fallback. Neither path confers profile or portal rights.
    let preparation = bundle_runtime::prepare_snapshot(&mut source)
        .map_err(|_| "cannot verify immutable Bundle snapshot")?;
    let tree = preparation.recognized_tree();
    let scratch = if preparation.needs_disk_scratch() {
        Some(
            crate::ops::DiagnosticScratch::prepare()
                .map_err(|_| "safe anonymous verification scratch unavailable")?,
        )
    } else {
        None
    };
    let package = bundle_runtime::verify_snapshot_pinned_scratch_prepared(
        &mut source,
        scratch.as_ref().map(crate::ops::DiagnosticScratch::file),
        preparation,
    )
    .map_err(|_| "cannot verify immutable Bundle snapshot")?;
    if tree && package.filesystem != bundle_fs::tree::NAME {
        return Err("cannot verify immutable Bundle snapshot".into());
    }
    if let Some(scratch) = &scratch {
        scratch
            .check()
            .map_err(|_| "verification scratch changed")?;
    }
    if package.key() != digest {
        return Err("verified build SHA-256 differs; review the current package again".into());
    }
    Ok(package)
}

fn exact_review(
    path: &Path,
    digest: &str,
    scope: Permission,
    action: ReviewAction<'_>,
) -> Result<()> {
    let digest = canonical_sha(digest)?;
    // Parse and reject malformed entry identifiers/token before any input,
    // profile or portal observation. Legacy commands are not routed here.
    match &action {
        ReviewAction::Inventory => {}
        ReviewAction::Inspect(id) => bundle_permissions::validate_existing_document_id(id)?,
        ReviewAction::Revoke { id, state } => {
            bundle_permissions::validate_existing_document_id(id)?;
            canonical_sha(state)?;
        }
    }
    let package = verified_review_package(path, digest)?;
    if package.manifest.live_file_chooser_files_v1() {
        return Err(
            "files-v1 uses transient instance grants, not persistent document entries".into(),
        );
    }
    match action {
        ReviewAction::Inventory => {
            let report =
                bundle_permissions::document_inventory(&package.manifest, &package.digest, scope)?;
            println!("{}", serde_json::to_string(&report)?);
            if report.portal_status != "ok" {
                return Err("document inventory unavailable; no empty-list claim".into());
            }
        }
        ReviewAction::Inspect(id) => {
            let report = bundle_permissions::document_inspect(
                &package.manifest,
                &package.digest,
                scope,
                id,
            )?;
            println!("{}", serde_json::to_string(&report)?);
            if report.status != "present" {
                return Err(
                    "document entry not confirmed present; review a fresh inventory".into(),
                );
            }
        }
        ReviewAction::Revoke { id, state } => {
            let report = bundle_permissions::document_revoke_if(
                &package.manifest,
                &package.digest,
                scope,
                id,
                state,
            )?;
            println!("{}", serde_json::to_string(&report)?);
            if report.status != "confirmed" {
                return Err("document entry withdrawal not confirmed; observe the current inventory and decide anew".into());
            }
        }
    }
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if let [scope, rest @ ..] = args
        && scope == "live"
    {
        return live::command(rest);
    }
    let (permission, args) = match args {
        [scope, rest @ ..] if scope == "writable" => (Permission::DocumentsWrite, rest),
        [scope, rest @ ..] if scope == "folders" => (Permission::DocumentFolders, rest),
        [scope, rest @ ..] if scope == "workspaces" => (Permission::DocumentFoldersWrite, rest),
        _ => (Permission::Documents, args),
    };
    // A malformed conditional invocation must never fall through to the
    // legacy unconditional revoke. Reserve this new control flag in revoke
    // syntax; exact legacy paths can still be spelled with a ./ prefix.
    if args.first().is_some_and(|op| op == "revoke")
        && args.iter().skip(1).any(|arg| {
            arg == "--if-entry-state" || arg.as_encoded_bytes().starts_with(b"--if-entry-state=")
        })
    {
        return match args {
            [op, sha, digest, condition, token, file, id, json]
                if op == "revoke"
                    && sha == "--sha256"
                    && condition == "--if-entry-state"
                    && json == "--json" =>
            {
                exact_review(
                    file.as_ref(),
                    text(digest)?,
                    permission,
                    ReviewAction::Revoke {
                        id: text(id)?,
                        state: text(token)?,
                    },
                )
            }
            _ => Err(HELP.into()),
        };
    }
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
        [op, sha, digest, file, json]
            if op == "inventory" && sha == "--sha256" && json == "--json" =>
        {
            exact_review(
                file.as_ref(),
                text(digest)?,
                permission,
                ReviewAction::Inventory,
            )?
        }
        [op, sha, digest, file, id, json]
            if op == "inspect" && sha == "--sha256" && json == "--json" =>
        {
            exact_review(
                file.as_ref(),
                text(digest)?,
                permission,
                ReviewAction::Inspect(text(id)?),
            )?
        }
        [op, file] if op == "list" => list(file.as_ref(), false, permission)?,
        [op, file, flag] if op == "list" && flag == "--json" => {
            list(file.as_ref(), true, permission)?
        }
        [op, flag, file] if op == "list" && flag == "--json" => {
            list(file.as_ref(), true, permission)?
        }
        [op, file, id] if op == "revoke" && permission != Permission::DocumentFoldersWrite => {
            revoke(file.as_ref(), None, text(id)?, permission)?
        }
        [op, flag, digest, file, id]
            if op == "revoke"
                && flag == "--sha256"
                && permission != Permission::DocumentFoldersWrite =>
        {
            revoke(file.as_ref(), Some(text(digest)?), text(id)?, permission)?
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    #[test]
    fn management_cannot_grant_or_blindly_revoke_a_workspace() {
        // These all reject grammar before opening a package or contacting a portal.
        for tail in [
            vec!["choose", "missing.bundle"],
            vec!["choose-many", "missing.bundle"],
            vec!["path", "missing.bundle", "1234"],
            vec!["reserve", "missing.bundle"],
            vec!["revoke", "missing.bundle", "1234"],
            vec!["revoke", "--sha256", "a", "missing.bundle", "1234"],
            vec!["revoke", "--if-entry-state=x", "missing.bundle", "1234"],
        ] {
            let args: Vec<OsString> = std::iter::once("workspaces")
                .chain(tail)
                .map(OsString::from)
                .collect();
            assert_eq!(command(&args).unwrap_err().to_string(), HELP);
        }
    }
}

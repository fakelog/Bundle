//! A host-side request. No subprocess, package entry point or sandbox is started.
use super::expected_digest;
use bundle_core::Result;
use bundle_runtime::BatchFailure;
use serde_json::json;
use std::{ffi::OsString, fs::File, path::Path};

/// Emit one failure envelope even if the command failed before verifying a
/// package. Never echo an unverified path, package ID, digest or portal reply.
fn failed(error: BatchFailure, identity: Option<(&str, &str)>, json_output: bool) -> Result<()> {
    if json_output {
        let mut report = serde_json::to_value(&error)?;
        report["schema"] = json!(1);
        report["scope"] = json!("read_documents_batch");
        report["id"] = json!(identity.map(|i| i.0));
        report["sha256"] = json!(identity.map(|i| i.1));
        println!("{}", serde_json::to_string(&report)?);
    }
    Err(error.into())
}

pub(super) fn command(tail: &[OsString]) -> Result<()> {
    let (args, json_output) = match tail {
        [args @ .., flag] if flag == "--json" => (args, true),
        _ => (tail, false),
    };
    let early_failure = |message| {
        failed(
            BatchFailure::new("failed", message, None),
            None,
            json_output,
        )
    };
    let (path, expected) = match args {
        [file] if file != "--sha256" && file != "--json" => (file, None),
        [flag, digest, file] if flag == "--sha256" => {
            let Some(validated) = digest.to_str().and_then(|s| expected_digest(s).ok()) else {
                return early_failure("invalid expected SHA-256");
            };
            (file, Some(validated))
        }
        _ => {
            return early_failure(
                "usage: bundle documents choose-many [--sha256 DIGEST] FILE [--json]",
            );
        }
    };
    let Ok(mut fd) = File::open(Path::new(path)) else {
        return early_failure("could not open the package");
    };
    let Ok((package, policy)) =
        bundle_runtime::document_policy_pinned(&mut fd, expected.as_deref())
    else {
        return early_failure(
            "could not verify the package, expected digest, or permission profile",
        );
    };
    let digest = package.key();
    let selection = match policy.choose_read_documents(
        &package.manifest,
        &package.digest,
        package.publisher.as_ref(),
    ) {
        Ok(batch) => batch,
        Err(error) => return failed(error, Some((&package.manifest.id, &digest)), json_output),
    };
    if json_output {
        let documents: Vec<_> = selection
            .documents()
            .iter()
            .map(|doc| {
                json!({
                    "document_id": &doc.document_id,
                    "relative_path": &doc.relative_path,
                    "sandbox_path": &doc.sandbox_path,
                })
            })
            .collect();
        let report = json!({
            "schema": 1, "scope": "read_documents_batch", "status": "confirmed",
            "id": &package.manifest.id, "sha256": digest, "local_enabled": true,
            "documents": documents,
        });
        println!("{}", serde_json::to_string(&report)?);
    } else {
        for doc in selection.documents() {
            println!("{}", doc.sandbox_path);
        }
    }
    Ok(())
}

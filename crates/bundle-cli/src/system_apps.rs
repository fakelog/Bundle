//! Read-only inventory and selected diagnosis of the canonical system slot.
//! Never take an arbitrary path or run a bundle. The separately explicit
//! canonical required-right reduction can provision only its exact missing
//! profile/choices under the existing protected canonical root. A separate
//! positive retry-review/retry lane requires the exact trusted signer and
//! valid revision of a saved denial; it can arm a prompt, never grant access.
//! An independent grant-review/grant lane can explicitly save one exact
//! formerly denied right with its own token and literal acknowledgement.
//! Reaffirming a legacy denial may initialize only its missing revision,
//! independently of publisher trust, without changing permission markers.
//! Separate optional review/revoke observes exactly the selected saved
//! grant and temporary request rendezvous, without required decision writes.
use bundle_core::{Permission, Result};
use bundle_runtime::{
    SystemOptionalReductionRequest, SystemRequiredGrantRequest, SystemRequiredReaffirmRequest,
    SystemRequiredReductionRequest, SystemRequiredRetryRequest,
};
use serde::Serialize;
use std::{
    cell::RefCell,
    ffi::OsString,
    io::{self, Write},
};

const HELP: &str = "bundle system-apps list --json\nbundle system-apps inspect ID --json\nbundle system-apps permissions --help";
const PERMISSIONS_HELP: &str = "bundle system-apps permissions review --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY ID SCOPE --json\nbundle system-apps permissions revoke --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY --if-state TOKEN ID SCOPE --json\nbundle system-apps permissions retry-review --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY ID SCOPE --json\nbundle system-apps permissions retry --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY --if-retry-state TOKEN ID SCOPE --json\nbundle system-apps permissions grant-review --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY ID SCOPE --json\nbundle system-apps permissions grant --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY --if-grant-state TOKEN --confirm-persistent-grant ID SCOPE --json\nbundle system-apps permissions reaffirm-denied-review --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY ID SCOPE --json\nbundle system-apps permissions reaffirm-denied-revision --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY --if-reaffirm-state TOKEN ID SCOPE --json\nbundle system-apps permissions optional-review --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY ID SCOPE --json\nbundle system-apps permissions optional-revoke --sha256 DIGEST --publisher-sha256 SIGNER --policy-sha256 POLICY --if-optional-state TOKEN ID SCOPE --json";
const LIST_LIMIT: usize = 512 * 1024;
const INSPECT_LIMIT: usize = 256 * 1024;

fn output(report: &impl Serialize, limit: usize, ok: bool) -> Result<()> {
    let mut bytes = serde_json::to_vec(report)?;
    bytes.push(b'\n');
    if bytes.len() > limit {
        return Err("system application observation report exceeds its bounded size".into());
    }
    {
        let mut out = io::stdout().lock();
        out.write_all(&bytes)?;
        out.flush()?;
    }
    // Unknown/unavailable may provide a complete structured report, but is
    // not a successful empty inventory or an observed artifact.
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

struct ReductionArgs<'a> {
    id: &'a str,
    digest: [u8; 32],
    publisher: [u8; 32],
    policy: [u8; 32],
    scope: Permission,
    token: Option<[u8; 32]>,
}

fn exact_sha(arg: &OsString) -> Result<[u8; 32]> {
    let value = arg.to_str().ok_or("expected exact lowercase SHA-256")?;
    if !crate::app::store::is_digest(value) {
        return Err("expected exact SHA-256: 64 lowercase hexadecimal digits".into());
    }
    // ASCII/lowercase fixed length already validated above.
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(bytes)
}

fn reduction_args(args: &[OsString]) -> Result<ReductionArgs<'_>> {
    let (digest, publisher, policy, id, scope, token) = match args {
        [verb, a, digest, b, publisher, c, policy, id, scope, json]
            if verb == "review"
                && a == "--sha256"
                && b == "--publisher-sha256"
                && c == "--policy-sha256"
                && json == "--json" =>
        {
            (digest, publisher, policy, id, scope, None)
        }
        [
            verb,
            a,
            digest,
            b,
            publisher,
            c,
            policy,
            d,
            token,
            id,
            scope,
            json,
        ] if verb == "revoke"
            && a == "--sha256"
            && b == "--publisher-sha256"
            && c == "--policy-sha256"
            && d == "--if-state"
            && json == "--json" =>
        {
            (
                digest,
                publisher,
                policy,
                id,
                scope,
                Some(exact_sha(token)?),
            )
        }
        _ => return Err(PERMISSIONS_HELP.into()),
    };
    let id = id
        .to_str()
        .ok_or("expected canonical system application ID")?;
    bundle_runtime::validate_system_slot_id(id)?;
    let scope = bundle_runtime::validate_system_reduction_scope(
        scope.to_str().ok_or("expected canonical required scope")?,
    )?;
    Ok(ReductionArgs {
        id,
        digest: exact_sha(digest)?,
        publisher: exact_sha(publisher)?,
        policy: exact_sha(policy)?,
        scope,
        token,
    })
}

struct RetryArgs<'a> {
    id: &'a str,
    digest: [u8; 32],
    publisher: [u8; 32],
    policy: [u8; 32],
    scope: Permission,
    retry_token: Option<[u8; 32]>,
}

fn retry_args(args: &[OsString]) -> Result<RetryArgs<'_>> {
    // This positive operation deliberately has a separate grammar and
    // token; no alias for reduction --if-state and no generic retry path.
    let (digest, publisher, policy, id, scope, retry_token) = match args {
        [verb, a, digest, b, publisher, c, policy, id, scope, json]
            if verb == "retry-review"
                && a == "--sha256"
                && b == "--publisher-sha256"
                && c == "--policy-sha256"
                && json == "--json" =>
        {
            (digest, publisher, policy, id, scope, None)
        }
        [
            verb,
            a,
            digest,
            b,
            publisher,
            c,
            policy,
            d,
            token,
            id,
            scope,
            json,
        ] if verb == "retry"
            && a == "--sha256"
            && b == "--publisher-sha256"
            && c == "--policy-sha256"
            && d == "--if-retry-state"
            && json == "--json" =>
        {
            (
                digest,
                publisher,
                policy,
                id,
                scope,
                Some(exact_sha(token)?),
            )
        }
        _ => return Err(PERMISSIONS_HELP.into()),
    };
    let id = id
        .to_str()
        .ok_or("expected canonical system application ID")?;
    bundle_runtime::validate_system_slot_id(id)?;
    let scope = bundle_runtime::validate_system_reduction_scope(
        scope
            .to_str()
            .ok_or("expected canonical grouped required scope")?,
    )?;
    Ok(RetryArgs {
        id,
        digest: exact_sha(digest)?,
        publisher: exact_sha(publisher)?,
        policy: exact_sha(policy)?,
        scope,
        retry_token,
    })
}

fn retry_permissions(args: &[OsString]) -> Result<()> {
    // Validate the exact invocation and every supplied hash before any
    // filesystem observation. Keep the original anonymous scratch proof
    // throughout signature verification, review, mutation and receipt.
    let args = retry_args(args)?;
    let request = SystemRequiredRetryRequest {
        id: args.id,
        digest: &args.digest,
        publisher: &args.publisher,
        policy_sha256: &args.policy,
        scope: args.scope,
    };
    let scratch = RefCell::new(None::<crate::ops::DiagnosticScratch>);
    let provide = || {
        let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
        guard.check().ok()?;
        let file = guard.file().try_clone().ok()?;
        *scratch.borrow_mut() = Some(guard);
        Some(file)
    };
    let check = || -> Result<()> {
        if let Some(guard) = scratch.borrow().as_ref() {
            guard.check()?;
        }
        Ok(())
    };
    if let Some(token) = &args.retry_token {
        let mut report =
            bundle_runtime::retry_system_required_permission(&request, token, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "confirmed";
        output(&report, INSPECT_LIMIT, ok)
    } else {
        let mut report = bundle_runtime::review_system_required_retry(&request, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "observed";
        output(&report, INSPECT_LIMIT, ok)
    }
}

struct GrantArgs<'a> {
    id: &'a str,
    digest: [u8; 32],
    publisher: [u8; 32],
    policy: [u8; 32],
    scope: Permission,
    grant_token: Option<[u8; 32]>,
}

fn grant_args(args: &[OsString]) -> Result<GrantArgs<'_>> {
    // Explicit persistent access is a separate reviewed operation. The
    // literal acknowledgement is mandatory in precisely the mutating
    // grammar, not inferred from a review or any other scope selection.
    let (digest, publisher, policy, id, scope, grant_token) = match args {
        [verb, a, digest, b, publisher, c, policy, id, scope, json]
            if verb == "grant-review"
                && a == "--sha256"
                && b == "--publisher-sha256"
                && c == "--policy-sha256"
                && json == "--json" =>
        {
            (digest, publisher, policy, id, scope, None)
        }
        [
            verb,
            a,
            digest,
            b,
            publisher,
            c,
            policy,
            d,
            token,
            confirm,
            id,
            scope,
            json,
        ] if verb == "grant"
            && a == "--sha256"
            && b == "--publisher-sha256"
            && c == "--policy-sha256"
            && d == "--if-grant-state"
            && confirm == "--confirm-persistent-grant"
            && json == "--json" =>
        {
            (
                digest,
                publisher,
                policy,
                id,
                scope,
                Some(exact_sha(token)?),
            )
        }
        _ => return Err(PERMISSIONS_HELP.into()),
    };
    let id = id
        .to_str()
        .ok_or("expected canonical system application ID")?;
    bundle_runtime::validate_system_slot_id(id)?;
    let scope = bundle_runtime::validate_system_reduction_scope(
        scope
            .to_str()
            .ok_or("expected canonical grouped required scope")?,
    )?;
    Ok(GrantArgs {
        id,
        digest: exact_sha(digest)?,
        publisher: exact_sha(publisher)?,
        policy: exact_sha(policy)?,
        scope,
        grant_token,
    })
}

fn grant_permissions(args: &[OsString]) -> Result<()> {
    // No root/profile/scratch observation until the exact grammar, hashes,
    // ID, one required builtin key and (for grant) acknowledgement match.
    let args = grant_args(args)?;
    let request = SystemRequiredGrantRequest {
        id: args.id,
        digest: &args.digest,
        publisher: &args.publisher,
        policy_sha256: &args.policy,
        scope: args.scope,
    };
    let scratch = RefCell::new(None::<crate::ops::DiagnosticScratch>);
    let provide = || {
        let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
        guard.check().ok()?;
        let file = guard.file().try_clone().ok()?;
        *scratch.borrow_mut() = Some(guard);
        Some(file)
    };
    let check = || -> Result<()> {
        if let Some(guard) = scratch.borrow().as_ref() {
            guard.check()?;
        }
        Ok(())
    };
    if let Some(token) = &args.grant_token {
        let mut report =
            bundle_runtime::grant_system_required_permission(&request, token, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "confirmed";
        output(&report, INSPECT_LIMIT, ok)
    } else {
        let mut report = bundle_runtime::review_system_required_grant(&request, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "observed";
        output(&report, INSPECT_LIMIT, ok)
    }
}

struct ReaffirmArgs<'a> {
    id: &'a str,
    digest: [u8; 32],
    publisher: [u8; 32],
    policy: [u8; 32],
    scope: Permission,
    reaffirm_token: Option<[u8; 32]>,
}

fn reaffirm_args(args: &[OsString]) -> Result<ReaffirmArgs<'_>> {
    // Exact and distinct grammar: review never writes, reaffirm never
    // consumes a reduction, retry or grant token.
    let (digest, publisher, policy, id, scope, reaffirm_token) = match args {
        [verb, a, digest, b, publisher, c, policy, id, scope, json]
            if verb == "reaffirm-denied-review"
                && a == "--sha256"
                && b == "--publisher-sha256"
                && c == "--policy-sha256"
                && json == "--json" =>
        {
            (digest, publisher, policy, id, scope, None)
        }
        [
            verb,
            a,
            digest,
            b,
            publisher,
            c,
            policy,
            d,
            token,
            id,
            scope,
            json,
        ] if verb == "reaffirm-denied-revision"
            && a == "--sha256"
            && b == "--publisher-sha256"
            && c == "--policy-sha256"
            && d == "--if-reaffirm-state"
            && json == "--json" =>
        {
            (
                digest,
                publisher,
                policy,
                id,
                scope,
                Some(exact_sha(token)?),
            )
        }
        _ => return Err(PERMISSIONS_HELP.into()),
    };
    let id = id
        .to_str()
        .ok_or("expected canonical system application ID")?;
    bundle_runtime::validate_system_slot_id(id)?;
    let scope = bundle_runtime::validate_system_reduction_scope(
        scope
            .to_str()
            .ok_or("expected canonical grouped required scope")?,
    )?;
    Ok(ReaffirmArgs {
        id,
        digest: exact_sha(digest)?,
        publisher: exact_sha(publisher)?,
        policy: exact_sha(policy)?,
        scope,
        reaffirm_token,
    })
}

fn reaffirm_permissions(args: &[OsString]) -> Result<()> {
    // Validate all arguments before observing root slot/policy or profile.
    // The selected immutable verification's original scratch proof remains
    // live for all prepublication/postpublication checks and output.
    let args = reaffirm_args(args)?;
    let request = SystemRequiredReaffirmRequest {
        id: args.id,
        digest: &args.digest,
        publisher: &args.publisher,
        policy_sha256: &args.policy,
        scope: args.scope,
    };
    let scratch = RefCell::new(None::<crate::ops::DiagnosticScratch>);
    let provide = || {
        let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
        guard.check().ok()?;
        let file = guard.file().try_clone().ok()?;
        *scratch.borrow_mut() = Some(guard);
        Some(file)
    };
    let check = || -> Result<()> {
        if let Some(guard) = scratch.borrow().as_ref() {
            guard.check()?;
        }
        Ok(())
    };
    if let Some(token) = &args.reaffirm_token {
        let mut report = bundle_runtime::reaffirm_system_required_denied_revision(
            &request, token, provide, check,
        )?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "confirmed";
        output(&report, INSPECT_LIMIT, ok)
    } else {
        let mut report = bundle_runtime::review_system_required_reaffirm(&request, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "observed";
        output(&report, INSPECT_LIMIT, ok)
    }
}

struct OptionalArgs<'a> {
    id: &'a str,
    digest: [u8; 32],
    publisher: [u8; 32],
    policy: [u8; 32],
    scope: Permission,
    optional_token: Option<[u8; 32]>,
}

fn optional_args(args: &[OsString]) -> Result<OptionalArgs<'_>> {
    // A distinct grammar and comparison domain for nonportal optional
    // reduction; no route to a required, portal or positive writer.
    let (digest, publisher, policy, id, scope, optional_token) = match args {
        [verb, a, digest, b, publisher, c, policy, id, scope, json]
            if verb == "optional-review"
                && a == "--sha256"
                && b == "--publisher-sha256"
                && c == "--policy-sha256"
                && json == "--json" =>
        {
            (digest, publisher, policy, id, scope, None)
        }
        [
            verb,
            a,
            digest,
            b,
            publisher,
            c,
            policy,
            d,
            token,
            id,
            scope,
            json,
        ] if verb == "optional-revoke"
            && a == "--sha256"
            && b == "--publisher-sha256"
            && c == "--policy-sha256"
            && d == "--if-optional-state"
            && json == "--json" =>
        {
            (
                digest,
                publisher,
                policy,
                id,
                scope,
                Some(exact_sha(token)?),
            )
        }
        _ => return Err(PERMISSIONS_HELP.into()),
    };
    let id = id
        .to_str()
        .ok_or("expected canonical system application ID")?;
    bundle_runtime::validate_system_slot_id(id)?;
    let scope = bundle_runtime::validate_system_optional_reduction_scope(
        scope
            .to_str()
            .ok_or("expected canonical grouped optional scope")?,
    )?;
    Ok(OptionalArgs {
        id,
        digest: exact_sha(digest)?,
        publisher: exact_sha(publisher)?,
        policy: exact_sha(policy)?,
        scope,
        optional_token,
    })
}

fn optional_permissions(args: &[OsString]) -> Result<()> {
    // Verify the grammar and every hash before observing a root slot,
    // package or selected local profile. Retain the original bounded
    // immutable verification's scratch proof through the final receipt.
    let args = optional_args(args)?;
    let request = SystemOptionalReductionRequest {
        id: args.id,
        digest: &args.digest,
        publisher: &args.publisher,
        policy_sha256: &args.policy,
        scope: args.scope,
    };
    let scratch = RefCell::new(None::<crate::ops::DiagnosticScratch>);
    let provide = || {
        let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
        guard.check().ok()?;
        let file = guard.file().try_clone().ok()?;
        *scratch.borrow_mut() = Some(guard);
        Some(file)
    };
    let check = || -> Result<()> {
        if let Some(guard) = scratch.borrow().as_ref() {
            guard.check()?;
        }
        Ok(())
    };
    if let Some(token) = &args.optional_token {
        let mut report =
            bundle_runtime::revoke_system_optional_permission(&request, token, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "confirmed";
        output(&report, INSPECT_LIMIT, ok)
    } else {
        let mut report =
            bundle_runtime::review_system_optional_permission(&request, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "observed";
        output(&report, INSPECT_LIMIT, ok)
    }
}

fn required_permissions(args: &[OsString]) -> Result<()> {
    if args.is_empty() || matches!(args, [help] if help == "--help" || help == "-h") {
        println!("{PERMISSIONS_HELP}");
        return Ok(());
    }
    if args
        .first()
        .is_some_and(|verb| verb == "retry-review" || verb == "retry")
    {
        return retry_permissions(args);
    }
    if args
        .first()
        .is_some_and(|verb| verb == "grant-review" || verb == "grant")
    {
        return grant_permissions(args);
    }
    if args
        .first()
        .is_some_and(|verb| verb == "reaffirm-denied-review" || verb == "reaffirm-denied-revision")
    {
        return reaffirm_permissions(args);
    }
    if args
        .first()
        .is_some_and(|verb| verb == "optional-review" || verb == "optional-revoke")
    {
        return optional_permissions(args);
    }
    // Check every argument before ever observing a slot or policy.
    let args = reduction_args(args)?;
    let request = SystemRequiredReductionRequest {
        id: args.id,
        digest: &args.digest,
        publisher: &args.publisher,
        policy_sha256: &args.policy,
        scope: args.scope,
    };
    // The original checked scratch witness outlives immutable verification,
    // and this mandatory callback is reused BEFORE any local mutation as
    // well as afterwards. A small snapshot never provisions scratch.
    let scratch = RefCell::new(None::<crate::ops::DiagnosticScratch>);
    let provide = || {
        let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
        guard.check().ok()?;
        let file = guard.file().try_clone().ok()?;
        *scratch.borrow_mut() = Some(guard);
        Some(file)
    };
    let check = || -> Result<()> {
        if let Some(guard) = scratch.borrow().as_ref() {
            guard.check()?;
        }
        Ok(())
    };
    if let Some(token) = &args.token {
        let mut report =
            bundle_runtime::revoke_system_required_permission(&request, token, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "confirmed";
        output(&report, INSPECT_LIMIT, ok)
    } else {
        let mut report =
            bundle_runtime::review_system_required_permission(&request, provide, check)?;
        if check().is_err() {
            report.invalidate_scratch();
        }
        let ok = report.status == "observed";
        output(&report, INSPECT_LIMIT, ok)
    }
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{HELP}");
            Ok(())
        }
        [help] if help == "--help" || help == "-h" => {
            println!("{HELP}");
            Ok(())
        }
        [verb, rest @ ..] if verb == "permissions" => required_permissions(rest),
        [verb, json] if verb == "list" && json == "--json" => {
            let report = bundle_runtime::list_system_slots();
            let ok = matches!(report.status, "observed" | "absent");
            output(&report, LIST_LIMIT, ok)
        }
        [verb, id, json] if verb == "inspect" && json == "--json" => {
            let id = id
                .to_str()
                .ok_or("expected canonical system application ID")?;
            // Invalid arguments are refused before any filesystem probe.
            bundle_runtime::validate_system_slot_id(id)?;
            let mut scratch = None;
            let mut report = bundle_runtime::inspect_system_slot_with_scratch(id, || {
                // An already valid >64 MiB selected slot may request exactly
                // the existing checked anonymous disk scratch path. Keep the
                // original witness alive until verification/diagnosis finish.
                let guard = crate::ops::DiagnosticScratch::prepare().ok()?;
                guard.check().ok()?;
                let file = guard.file().try_clone().ok()?;
                scratch = Some(guard);
                Some(file)
            })?;
            if let Some(guard) = scratch {
                // Never present a successful earlier observation if the
                // scratch proof changed while doing this selected operation.
                if guard.check().is_err() {
                    report.invalidate_scratch();
                }
            }
            let ok = report.status == "observed";
            output(&report, INSPECT_LIMIT, ok)
        }
        _ => Err(HELP.into()),
    }
}

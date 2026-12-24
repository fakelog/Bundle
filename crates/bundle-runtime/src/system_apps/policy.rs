//! Exact per-build admission and bounded, required-only administrator approval.
use bundle_core::{Permission, Result, validate_id};
use bundle_format::Package;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_SYSTEM_POLICY_BYTES: usize = 128 * 1024;
pub(super) const MAX_POLICY_BYTES: usize = MAX_SYSTEM_POLICY_BYTES;
const MAX_BUILDS: usize = 32;
const MAX_COMPONENT: usize = 255; // Linux NAME_MAX (bytes).

/// Owned schema-1 document for candidate generation. These fields describe
/// requests for administrator review, not trusted authority or a grant.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemPolicy {
    pub schema: u32,
    pub id: String,
    pub builds: Vec<SystemPolicyBuild>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemPolicyBuild {
    pub digest: String,
    pub publisher: String,
    pub allowed_requested_scopes: Vec<String>,
    pub preapproved_required: Vec<String>,
}

fn exact_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A selected, verified policy tuple only. Never expose other build rules.
pub(super) struct MatchedRule {
    pub digest: String,
    pub publisher: String,
    pub allowed: Vec<&'static str>,
    pub preapproved: Vec<Permission>,
}

#[derive(Debug)]
pub(super) struct PolicyFailure {
    pub code: &'static str,
    message: &'static str,
}
impl std::fmt::Display for PolicyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}
impl std::error::Error for PolicyFailure {}

fn failure(code: &'static str, message: &'static str) -> PolicyFailure {
    PolicyFailure { code, message }
}

fn validate_system_id(id: &str) -> std::result::Result<(), PolicyFailure> {
    validate_id(id)
        .map_err(|_| failure("system_policy_invalid_id", "invalid system application ID"))?;
    if id.len() + ".bundle".len() > MAX_COMPONENT || id.len() + ".json".len() > MAX_COMPONENT {
        return Err(failure(
            "system_policy_invalid_id",
            "system application ID exceeds the filename limit",
        ));
    }
    Ok(())
}

/// Validate only policy declarations, with no claims about an artifact.
fn checked_scopes(
    build: &SystemPolicyBuild,
) -> std::result::Result<(BTreeSet<&'static str>, Vec<Permission>), PolicyFailure> {
    let mut scopes = BTreeSet::new();
    for scope in &build.allowed_requested_scopes {
        let permission = Permission::parse(scope).map_err(|_| {
            failure(
                "system_policy_invalid_scope",
                "unknown system application policy scope",
            )
        })?;
        // The permission parser also accepts CLI aliases, but policy
        // values must use the canonical manifest spelling.
        if permission.name() != scope.as_str() || !scopes.insert(permission.name()) {
            return Err(failure(
                "system_policy_invalid_scope",
                "noncanonical or duplicate system application policy scope",
            ));
        }
    }
    let mut approved = BTreeSet::new();
    for scope in &build.preapproved_required {
        if !bundle_permissions::batch_scope_allowed(scope)
            || !scopes.contains(scope.as_str())
            || !approved.insert(scope.as_str())
        {
            return Err(failure(
                "system_policy_invalid_preapproval",
                "invalid, duplicate or outside-ceiling system preapproval",
            ));
        }
    }
    let preapproved = approved
        .into_iter()
        .map(|scope| {
            Permission::parse(scope).map_err(|_| {
                failure(
                    "system_policy_invalid_preapproval",
                    "invalid system preapproval scope",
                )
            })
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok((scopes, preapproved))
}

/// Parse the complete exact JSON document independently of any package.
fn parse_validated(bytes: &[u8]) -> std::result::Result<SystemPolicy, PolicyFailure> {
    if bytes.len() > MAX_SYSTEM_POLICY_BYTES {
        return Err(failure(
            "system_policy_too_large",
            "system application policy exceeds 128 KiB",
        ));
    }

    // Derived struct deserializers accept positional arrays as well as named
    // fields. Require objects at both levels, then decode the original bytes
    // again so duplicate keys cannot be silently collapsed by Value.
    let shape: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| {
        failure(
            "system_policy_invalid_json",
            "invalid system application policy JSON",
        )
    })?;
    let builds = shape
        .as_object()
        .and_then(|object| object.get("builds"))
        .and_then(|builds| builds.as_array())
        .ok_or_else(|| {
            failure(
                "system_policy_invalid_shape",
                "expected system application policy object with builds array",
            )
        })?;
    if !(1..=MAX_BUILDS).contains(&builds.len()) || builds.iter().any(|item| !item.is_object()) {
        return Err(failure(
            "system_policy_invalid_shape",
            "expected 1 to 32 system application build objects",
        ));
    }
    drop(shape);
    let policy: SystemPolicy = serde_json::from_slice(bytes).map_err(|_| {
        failure(
            "system_policy_invalid_fields",
            "invalid, missing, duplicate or unknown system application policy field",
        )
    })?;
    if policy.schema != 1 {
        return Err(failure(
            "system_policy_schema_unsupported",
            "unsupported system application policy schema",
        ));
    }
    validate_system_id(&policy.id)?;

    let mut digests = BTreeSet::new();
    for build in &policy.builds {
        if !exact_hex(&build.digest) || !exact_hex(&build.publisher) {
            return Err(failure(
                "system_policy_invalid_identity",
                "expected exact lowercase Bundle digest and publisher fingerprint",
            ));
        }
        if !digests.insert(build.digest.as_str()) {
            return Err(failure(
                "system_policy_duplicate_build",
                "duplicate system application build digest",
            ));
        }
        checked_scopes(build)?;
    }
    drop(digests);
    Ok(policy)
}

/// Validate a schema-1 document's structure, identities and declared scopes.
/// Acceptance of this document alone says nothing about an actual artifact,
/// filesystem authority or user consent.
pub fn parse_system_policy(bytes: &[u8]) -> Result<SystemPolicy> {
    Ok(parse_validated(bytes)?)
}

/// Reuse the complete parser and exact selected-rule evaluator used by the
/// embedded launch and diagnosis paths. The caller supplies a verified package.
pub fn check_system_policy(bytes: &[u8], id: &str, package: &Package) -> Result<()> {
    evaluate(bytes, id, package)?;
    Ok(())
}

/// Admit only an already verified package. Validate the entire file, not
/// just the selected rule. Evaluation has no local trust/consent side effect.
pub(super) fn evaluate(
    bytes: &[u8],
    id: &str,
    package: &Package,
) -> std::result::Result<MatchedRule, PolicyFailure> {
    validate_system_id(id)?;
    let policy = parse_validated(bytes)?;
    if policy.id != id || package.manifest.id != id {
        return Err(failure(
            "system_policy_id_mismatch",
            "system application ID does not match package and policy",
        ));
    }

    let digest = package.key();
    let build = policy
        .builds
        .iter()
        .find(|build| build.digest == digest)
        .ok_or_else(|| {
            failure(
                "system_build_not_admitted",
                "system application build is not admitted",
            )
        })?;
    let (scopes, preapproved) = checked_scopes(build)?;
    let publisher = package.publisher.as_ref().ok_or_else(|| {
        failure(
            "system_signature_required",
            "system application must be signed",
        )
    })?;
    // Package.publisher is the already verified SHA-256 fingerprint of the
    // DER public key; compare its hex encoding, not a hash of the fingerprint.
    let fingerprint: String = publisher.iter().map(|b| format!("{b:02x}")).collect();
    if build.publisher != fingerprint {
        return Err(failure(
            "system_publisher_not_admitted",
            "system application publisher is not admitted for this build",
        ));
    }
    if package.manifest.devices().next().is_some() {
        return Err(failure(
            "system_named_devices_unsupported",
            "named device requests are not supported by system application policy",
        ));
    }
    if package
        .manifest
        .builtins()
        .any(|permission| !scopes.contains(permission.name()))
    {
        return Err(failure(
            "system_request_outside_ceiling",
            "system application requests a scope outside its policy ceiling",
        ));
    }
    // Legacy flat declarations cannot be preapproved. Inspect the exact
    // verified manifest's grouped required entries, never optional requests.
    for &permission in &preapproved {
        if !package.manifest.required(permission)
            || !package.manifest.builtins().any(|p| p == permission)
        {
            return Err(failure(
                "system_preapproval_not_grouped_required",
                "system preapproval must name a declared grouped required builtin",
            ));
        }
    }
    Ok(MatchedRule {
        digest,
        publisher: fingerprint,
        allowed: scopes.into_iter().collect(),
        preapproved,
    })
}

/// The real launch must consume exactly the same evaluator as diagnosis.
pub(super) fn admit(bytes: &[u8], id: &str, package: &Package) -> Result<Vec<Permission>> {
    Ok(evaluate(bytes, id, package)?.preapproved)
}

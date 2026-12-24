//! Exact per-build admission and bounded, required-only administrator approval.
use bundle_core::{Permission, Result, validate_id};
use bundle_format::Package;
use serde::Deserialize;
use std::collections::BTreeSet;

pub(super) const MAX_POLICY_BYTES: usize = 128 * 1024;
const MAX_BUILDS: usize = 32;
const MAX_COMPONENT: usize = 255; // Linux NAME_MAX (bytes).

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: u32,
    id: String,
    builds: Vec<Build>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    digest: String,
    publisher: String,
    allowed_requested_scopes: Vec<String>,
    preapproved_required: Vec<String>,
}

fn exact_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Admit only an already verified package. Validate the entire file, not
/// just the selected rule. Return only the explicit canonical preapproval
/// names of the exact admitted signed build; local consent is separate.
pub(super) fn admit(bytes: &[u8], id: &str, package: &Package) -> Result<Vec<Permission>> {
    validate_id(id)?;
    if id.len() + ".bundle".len() > MAX_COMPONENT || id.len() + ".json".len() > MAX_COMPONENT {
        return Err("system application ID exceeds the filename limit".into());
    }
    if bytes.len() > MAX_POLICY_BYTES {
        return Err("system application policy exceeds 128 KiB".into());
    }

    // Derived struct deserializers accept positional arrays as well as named
    // fields. Require objects at both levels, then decode the original bytes
    // again so duplicate keys cannot be silently collapsed by Value.
    let shape: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid system application policy JSON")?;
    let builds = shape
        .as_object()
        .and_then(|object| object.get("builds"))
        .and_then(|builds| builds.as_array())
        .ok_or("expected system application policy object with builds array")?;
    if !(1..=MAX_BUILDS).contains(&builds.len()) || builds.iter().any(|item| !item.is_object()) {
        return Err("expected 1 to 32 system application build objects".into());
    }
    drop(shape);
    let policy: Policy = serde_json::from_slice(bytes)
        .map_err(|_| "invalid, missing, duplicate or unknown system application policy field")?;
    if policy.schema != 1 {
        return Err("unsupported system application policy schema".into());
    }
    if policy.id != id || package.manifest.id != id {
        return Err("system application ID does not match package and policy".into());
    }

    let digest = package.key();
    let mut digests = BTreeSet::new();
    let mut selected = None;
    for build in &policy.builds {
        if !exact_hex(&build.digest) || !exact_hex(&build.publisher) {
            return Err("expected exact lowercase Bundle digest and publisher fingerprint".into());
        }
        if !digests.insert(build.digest.as_str()) {
            return Err("duplicate system application build digest".into());
        }
        let mut scopes = BTreeSet::new();
        for scope in &build.allowed_requested_scopes {
            let permission =
                Permission::parse(scope).map_err(|_| "unknown system application policy scope")?;
            // The permission parser also accepts CLI aliases, but policy
            // values must use the canonical manifest spelling.
            if permission.name() != scope.as_str() || !scopes.insert(permission.name()) {
                return Err("noncanonical or duplicate system application policy scope".into());
            }
        }
        let mut approved = BTreeSet::new();
        for scope in &build.preapproved_required {
            if !bundle_permissions::batch_scope_allowed(scope)
                || !scopes.contains(scope.as_str())
                || !approved.insert(scope.as_str())
            {
                return Err("invalid, duplicate or outside-ceiling system preapproval".into());
            }
        }
        if build.digest == digest {
            selected = Some((build, scopes, approved));
        }
    }

    let (build, scopes, approved) = selected.ok_or("system application build is not admitted")?;
    let publisher = package
        .publisher
        .as_ref()
        .ok_or("system application must be signed")?;
    // Package.publisher is the already verified SHA-256 fingerprint of the
    // DER public key; compare its hex encoding, not a hash of the fingerprint.
    let fingerprint: String = publisher.iter().map(|b| format!("{b:02x}")).collect();
    if build.publisher != fingerprint {
        return Err("system application publisher is not admitted for this build".into());
    }
    if package.manifest.devices().next().is_some() {
        return Err("named device requests are not supported by system application policy".into());
    }
    if package
        .manifest
        .builtins()
        .any(|permission| !scopes.contains(permission.name()))
    {
        return Err("system application requests a scope outside its policy ceiling".into());
    }
    // Legacy flat declarations cannot be preapproved. Inspect the exact
    // verified manifest's grouped required entries, never optional requests.
    let mut result = Vec::new();
    for scope in approved {
        let permission = Permission::parse(scope)?;
        if !package.manifest.required(permission)
            || !package.manifest.builtins().any(|p| p == permission)
        {
            return Err("system preapproval must name a declared grouped required builtin".into());
        }
        result.push(permission);
    }
    Ok(result)
}

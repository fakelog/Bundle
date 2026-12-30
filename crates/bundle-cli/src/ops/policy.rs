//! Explicit, opt-in local policy. This neither grants permissions nor creates trust.
use crate::app::store::is_digest;
use bundle_core::{Manifest, Result, validate_id};
use bundle_format::Package;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::Read,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

pub const MAX_POLICY_BYTES: usize = 256 * 1024;
const MAX_RULES: usize = 1024;
const MAX_ALLOWLIST_ITEMS: usize = 128;
const BUILTINS: &[&str] = &[
    "audio",
    "cups",
    "desktop-settings",
    "device=dri",
    "document-folders",
    "document-folders-write",
    "documents",
    "documents-write",
    "network",
    "notifications",
    "open-uri-https",
    "pcsc",
    "portal-notifications",
    "regional-settings",
    "user-fonts",
    "wayland",
    "x11",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: u32,
    require_signed: bool,
    apps: Vec<RuleInput>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleInput {
    id: String,
    digests: Vec<String>,
    publishers: Vec<String>,
    allowed_scopes: Vec<String>,
}
#[derive(Debug)]
struct Rule {
    digests: BTreeSet<String>,
    publishers: BTreeSet<String>,
    allowed_scopes: BTreeSet<String>,
}
#[derive(Debug)]
pub struct Policy {
    require_signed: bool,
    apps: BTreeMap<String, Rule>,
}
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Violation {
    pub id: String,
    pub code: &'static str,
    pub detail: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'static str>,
}

fn checked_list(values: Vec<String>, valid: impl Fn(&str) -> bool) -> Result<BTreeSet<String>> {
    if values.len() > MAX_ALLOWLIST_ITEMS || values.iter().any(|v| !valid(v)) {
        return Err("invalid or oversized policy allowlist".into());
    }
    let count = values.len();
    let unique: BTreeSet<_> = values.into_iter().collect();
    if unique.len() != count {
        return Err("duplicate policy allowlist item".into());
    }
    Ok(unique)
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_with_bytes(path).map(|(policy, _)| policy)
    }
    /// Both results describe the exact same bytes. A caller must never open
    /// the policy a second time merely to calculate an approval identity.
    pub fn load_with_bytes(path: &Path) -> Result<(Self, Vec<u8>)> {
        let fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| "cannot open local policy file")?;
        let meta = fd
            .metadata()
            .map_err(|_| "cannot read policy file metadata")?;
        if !meta.is_file() || meta.len() > MAX_POLICY_BYTES as u64 {
            return Err(
                "policy must be a regular non-symlink JSON file within the size limit".into(),
            );
        }
        let mut bytes = Vec::new();
        File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .and_then(|file| {
                file.take(MAX_POLICY_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|_| "cannot read local policy file")?;
        if bytes.len() as u64 != meta.len() {
            return Err("policy file changed while being read".into());
        }
        Ok((Self::parse_bytes(&bytes)?, bytes))
    }
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err("policy JSON exceeds 256 KiB".into());
        }
        // Serde-derived structs also accept sequences. Reject positional
        // arrays explicitly; keep named-field duplicate detection below.
        let shape: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| "invalid policy JSON")?;
        let rules = shape
            .as_object()
            .and_then(|p| p.get("apps"))
            .and_then(|v| v.as_array())
            .ok_or("expected policy object with apps array")?;
        if rules.len() > MAX_RULES || rules.iter().any(|v| !v.is_object()) {
            return Err("expected policy app rule objects within the count limit".into());
        }
        let input: Input = serde_json::from_slice(bytes)
            .map_err(|_| "invalid, unknown, duplicate or missing policy field")?;
        if input.schema != 1 {
            return Err("unsupported policy schema".into());
        }
        let mut apps = BTreeMap::new();
        for r in input.apps {
            validate_id(&r.id)?;
            let digests = checked_list(r.digests, is_digest)?;
            if digests.is_empty() {
                return Err("every app rule needs at least one exact Bundle digest".into());
            }
            let publishers = checked_list(r.publishers, is_digest)?;
            let allowed_scopes = checked_list(r.allowed_scopes, |scope| BUILTINS.contains(&scope))?;
            if input.require_signed && publishers.is_empty() {
                return Err(
                    "signed-only policy rule requires an allowed publisher fingerprint".into(),
                );
            }
            if apps
                .insert(
                    r.id,
                    Rule {
                        digests,
                        publishers,
                        allowed_scopes,
                    },
                )
                .is_some()
            {
                return Err("duplicate application rule".into());
            }
        }
        Ok(Self {
            require_signed: input.require_signed,
            apps,
        })
    }
    /// Whether this declaration is on the app's schema-1 allowlist. This
    /// does not imply that the artifact is admitted or the scope is granted.
    pub(super) fn declaration_allowed(&self, id: &str, name: &str) -> bool {
        self.apps
            .get(id)
            .is_some_and(|rule| rule.allowed_scopes.contains(name))
    }

    pub fn check(&self, package: &Package) -> Vec<Violation> {
        self.check_revision(
            &package.manifest.id,
            &package.key(),
            package
                .publisher
                .as_ref()
                .map(crate::fingerprint)
                .as_deref(),
            Some(&package.manifest),
        )
    }
    pub(super) fn check_revision(
        &self,
        id: &str,
        digest: &str,
        publisher: Option<&str>,
        manifest: Option<&Manifest>,
    ) -> Vec<Violation> {
        let mut violations = Vec::new();
        let mut add = |code, detail, scope| {
            violations.push(Violation {
                id: id.into(),
                code,
                detail,
                scope,
            })
        };
        let Some(rule) = self.apps.get(id) else {
            add("app_not_admitted", "application ID is not admitted", None);
            return violations;
        };
        if !rule.digests.contains(digest) {
            add(
                "digest_not_admitted",
                "Bundle digest is not admitted for this ID",
                None,
            );
        }
        match publisher {
            None if self.require_signed => add(
                "signature_required",
                "the policy requires a signed build",
                None,
            ),
            Some(p) if !rule.publishers.contains(p) => add(
                "publisher_not_admitted",
                "publisher fingerprint is not admitted for this ID",
                None,
            ),
            _ => {}
        }
        if let Some(manifest) = manifest {
            for scope in requested_scopes(manifest) {
                if scope == "device=custom" {
                    add(
                        "custom_device_not_admitted",
                        "custom device selectors are not supported by schema 1",
                        Some(scope),
                    );
                } else if !rule.allowed_scopes.contains(scope) {
                    add(
                        "requested_scope_forbidden",
                        "the manifest requests a scope not admitted by the policy",
                        Some(scope),
                    );
                }
            }
        }
        violations.sort_unstable();
        violations
    }
}
pub(super) fn requested_scopes(m: &Manifest) -> BTreeSet<&'static str> {
    let mut scopes: BTreeSet<_> = m.builtins().map(|p| p.name()).collect();
    // A developer-controlled device name alone says nothing about its
    // selector; do not allow that label to grant a device class.
    if m.devices().next().is_some() {
        scopes.insert("device=custom");
    }
    scopes
}

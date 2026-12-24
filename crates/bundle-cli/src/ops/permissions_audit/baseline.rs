//! An independently approved, exact snapshot of *expected* persistent choices.
//! Never serialize these types or include expectation input in error messages:
//! narrowed device paths are private, even when the comparison fails.
use crate::{
    app::store::is_digest,
    ops::deploy::{MAX_APPS, hash, open_regular},
};
use bundle_core::{Permission, Result, validate_id};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

const LIMIT: u64 = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: u32,
    policy_sha256: String,
    artifacts: Vec<ArtifactInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactInput {
    id: String,
    digest: String,
    publisher_fingerprint: String,
    scopes: Vec<ScopeInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeInput {
    name: String,
    kind: String,
    state: String,
    mode: Option<String>,
    selected_paths: Option<Vec<String>>,
}

pub(super) struct Baseline {
    artifacts: BTreeMap<(String, String, String), ExpectedArtifact>,
}

pub(super) struct ExpectedArtifact {
    scopes: BTreeMap<String, ExpectedScope>,
}

struct ExpectedScope {
    kind: String,
    state: String,
    mode: Option<String>,
    selected_paths: Option<BTreeSet<String>>,
}

impl Baseline {
    pub(super) fn load(
        path: &Path,
        approved: &str,
        policy_sha256: &str,
    ) -> std::result::Result<Self, &'static str> {
        if !is_digest(approved) || !is_digest(policy_sha256) {
            return Err("expectations_invalid");
        }
        let file = open_regular(path).map_err(|_| "expectations_unreadable")?;
        let len = file
            .metadata()
            .map_err(|_| "expectations_unreadable")?
            .len();
        if len > LIMIT {
            return Err("expectations_oversized");
        }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "expectations_unreadable")?;
        if bytes.len() as u64 > LIMIT {
            return Err("expectations_oversized");
        }
        if bytes.len() as u64 != len {
            return Err("expectations_changed");
        }
        if hash(&bytes) != approved {
            return Err("expectations_sha256_mismatch");
        }

        Self::parse_bytes(&bytes, policy_sha256)
    }

    // Shared with the candidate writer. Validate the exact serialized bytes,
    // including the size bound, before any output inode can be created.
    pub(super) fn parse_bytes(
        bytes: &[u8],
        policy_sha256: &str,
    ) -> std::result::Result<Self, &'static str> {
        if bytes.len() as u64 > LIMIT {
            return Err("expectations_oversized");
        }
        // Derived struct deserializers also accept positional sequences and
        // Option<T> silently accepts null. Require the documented object shape;
        // then deserialize AGAIN from bytes, not from Value, to detect duplicates.
        let shape: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| "expectations_invalid")?;
        let artifacts = shape
            .as_object()
            .and_then(|fields| fields.get("artifacts"))
            .and_then(|v| v.as_array())
            .ok_or("expectations_invalid")?;
        if !(1..=MAX_APPS).contains(&artifacts.len()) {
            return Err("expectations_invalid");
        }
        for artifact in artifacts {
            let scopes = artifact
                .as_object()
                .and_then(|fields| fields.get("scopes"))
                .and_then(|v| v.as_array())
                .ok_or("expectations_invalid")?;
            for scope in scopes {
                let fields = scope.as_object().ok_or("expectations_invalid")?;
                if fields.get("mode").is_some_and(|v| !v.is_string())
                    || fields.get("selected_paths").is_some_and(|v| !v.is_array())
                {
                    return Err("expectations_invalid");
                }
            }
        }
        drop(shape);
        let input: Input = serde_json::from_slice(bytes).map_err(|_| "expectations_invalid")?;
        if input.schema != 1 || !is_digest(&input.policy_sha256) {
            return Err("expectations_invalid");
        }
        if input.policy_sha256 != policy_sha256 {
            return Err("expectations_policy_mismatch");
        }
        let mut artifacts = BTreeMap::new();
        for artifact in input.artifacts {
            validate_id(&artifact.id).map_err(|_| "expectations_invalid")?;
            if !is_digest(&artifact.digest) || !is_digest(&artifact.publisher_fingerprint) {
                return Err("expectations_invalid");
            }
            let mut scopes = BTreeMap::new();
            for input_scope in artifact.scopes {
                let (name, expected) =
                    input_scope.validate().map_err(|_| "expectations_invalid")?;
                if scopes.insert(name, expected).is_some() {
                    return Err("expectations_invalid");
                }
            }
            let key = (artifact.id, artifact.digest, artifact.publisher_fingerprint);
            if artifacts.insert(key, ExpectedArtifact { scopes }).is_some() {
                return Err("expectations_invalid");
            }
        }
        Ok(Self { artifacts })
    }

    pub(super) fn identities(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.artifacts
            .keys()
            .map(|(id, digest, fingerprint)| (id.as_str(), digest.as_str(), fingerprint.as_str()))
    }

    pub(super) fn artifact(
        &self,
        id: &str,
        digest: &str,
        publisher: &str,
    ) -> Option<&ExpectedArtifact> {
        self.artifacts
            .get(&(id.to_owned(), digest.to_owned(), publisher.to_owned()))
    }
}

impl ScopeInput {
    fn validate(self) -> Result<(String, ExpectedScope)> {
        // Only canonical names from a manifest. Permission::parse also accepts
        // the CLI flag "--device=dri", which is not a manifest key.
        let builtin = Permission::parse(&self.name)
            .ok()
            .filter(|p| p.name() == self.name);
        let named = builtin.is_none()
            && self.name.strip_prefix("device=").is_some_and(|label| {
                (1..=64).contains(&label.len())
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            });
        if builtin.is_none() && !named {
            return Err("unknown or invalid expected scope name".into());
        }
        let valid_state = match self.kind.as_str() {
            "required" => matches!(
                self.state.as_str(),
                "granted" | "undecided" | "denied" | "retry_pending"
            ),
            "optional" | "legacy" => matches!(self.state.as_str(), "granted" | "not_granted"),
            _ => false,
        };
        if !valid_state
            || ((named
                || matches!(
                    builtin,
                    Some(Permission::X11 | Permission::Cups | Permission::Pcsc)
                ))
                && self.kind == "legacy")
        {
            return Err("invalid expected scope kind or state".into());
        }
        let selected_paths = match (named, self.mode.as_deref(), self.selected_paths) {
            (false, None, None) => None,
            (true, Some("none"), None) if self.state != "granted" => None,
            (true, Some("all_matching"), None) if self.state == "granted" => None,
            (true, Some("selected_paths"), Some(paths)) if self.state == "granted" => {
                // Same syntax, cardinality and encoded size limits as persisted
                // named-device grants. Order is immaterial; duplicates are not.
                let count = paths.len();
                let encoded_len = "BUNDLE-DEVICE-PATHS-v1\n".len()
                    + paths.iter().map(|p| p.len() + 1).sum::<usize>();
                if !(1..=256).contains(&count)
                    || encoded_len > 64 * 1024
                    || !paths.iter().all(|p| bundle_runtime::valid_device_path(p))
                {
                    return Err("invalid expected selected device paths".into());
                }
                let set: BTreeSet<_> = paths.into_iter().collect();
                if set.len() != count {
                    return Err("duplicate expected selected device path".into());
                }
                Some(set)
            }
            _ => return Err("inconsistent expected device mode, paths or state".into()),
        };
        Ok((
            self.name,
            ExpectedScope {
                kind: self.kind,
                state: self.state,
                mode: self.mode,
                selected_paths,
            },
        ))
    }
}

impl ExpectedArtifact {
    pub(super) fn scope_names(&self) -> impl Iterator<Item = &str> {
        self.scopes.keys().map(String::as_str)
    }

    pub(super) fn compare(
        &self,
        name: &str,
        kind: &str,
        state: &str,
        mode: Option<&str>,
        selected_paths: Option<&BTreeSet<String>>,
    ) -> BTreeSet<&'static str> {
        let mut mismatches = BTreeSet::new();
        let Some(expected) = self.scopes.get(name) else {
            mismatches.insert("unexpected_scope");
            return mismatches;
        };
        if expected.kind != kind {
            mismatches.insert("scope_kind_mismatch");
        }
        if expected.state != state {
            mismatches.insert("scope_state_mismatch");
        }
        if expected.mode.as_deref() != mode {
            mismatches.insert("device_mode_mismatch");
        } else if expected.selected_paths.as_ref() != selected_paths {
            mismatches.insert("selected_paths_mismatch");
        }
        mismatches
    }
}

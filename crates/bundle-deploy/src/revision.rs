use bundle_core::Result;
use bundle_format::service::VerifiedServiceSnapshot;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::fmt;

const INVALID: &str = "invalid service revision record";

fn valid_sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Exact format digest and verified publisher fingerprint. These are metadata,
/// not a trust decision or authority to install, select or execute a revision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RevisionId {
    sha256: String,
    publisher: String,
}
impl RevisionId {
    pub fn new(sha256: &str, publisher: &str) -> Result<Self> {
        let result = Self {
            sha256: sha256.to_owned(),
            publisher: publisher.to_owned(),
        };
        result.validate()?;
        Ok(result)
    }
    pub fn from_service(snapshot: &VerifiedServiceSnapshot) -> Result<Self> {
        let publisher: String = snapshot
            .require_signed()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Self::new(&snapshot.package().key(), &publisher)
    }
    pub fn validate(&self) -> Result<()> {
        if !valid_sha(&self.sha256) || !valid_sha(&self.publisher) {
            return Err(INVALID.into());
        }
        Ok(())
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn publisher(&self) -> &str {
        &self.publisher
    }
}
impl<'de> Deserialize<'de> for RevisionId {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            sha256: String,
            publisher: String,
        }
        struct Named;
        impl<'de> Visitor<'de> for Named {
            type Value = Wire;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a named service revision object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<Wire, A::Error> {
                Wire::deserialize(MapAccessDeserializer::new(map))
            }
        }
        let w = de.deserialize_map(Named)?;
        Self::new(&w.sha256, &w.publisher).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_canonical_revision_identity() {
        let digest = "a".repeat(64);
        let publisher = "1".repeat(64);
        let identity = RevisionId::new(&digest, &publisher).unwrap();
        let wire = format!(r#"{{"sha256":"{digest}","publisher":"{publisher}"}}"#);
        assert_eq!(serde_json::to_string(&identity).unwrap(), wire);
        assert_eq!(serde_json::from_str::<RevisionId>(&wire).unwrap(), identity);
        for bad in [
            format!(r#"["{digest}","{publisher}"]"#),
            format!(r#"{{"sha256":"{digest}"}}"#),
            format!(r#"{{"sha256":"{digest}","publisher":"{publisher}","uid":1}}"#),
            format!(r#"{{"sha256":"{digest}","sha256":"{digest}","publisher":"{publisher}"}}"#),
            format!(
                r#"{{"sha256":"{}","publisher":"{publisher}"}}"#,
                digest.to_uppercase()
            ),
        ] {
            assert!(serde_json::from_str::<RevisionId>(&bad).is_err());
        }
        assert!(RevisionId::new("short", &publisher).is_err());
        assert!(RevisionId::new(&digest, &"g".repeat(64)).is_err());
    }
}

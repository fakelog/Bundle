//! The deliberately separate service-v1 manifest. This type neither
//! declares desktop permissions nor carries authority to install or run a
//! service. It must never be accepted by the desktop Manifest parser.
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{fmt, marker::PhantomData};

use crate::Result;

pub const VERSION: u32 = 1;
pub const MIN_MEMORY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MEMORY_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Profile {
    #[serde(rename = "service")]
    Service,
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(de)?;
        match value.as_str() {
            "service" => Ok(Self::Service),
            _ => Err(D::Error::unknown_variant(&value, &["service"])),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Network {
    #[serde(rename = "none")]
    None,
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(de)?;
        match value.as_str() {
            "none" => Ok(Self::None),
            _ => Err(D::Error::unknown_variant(&value, &["none"])),
        }
    }
}

// Serde's default derived struct visitor accepts arrays as positional
// structs. Use a map-only reader for both strict objects. The derived
// field reader still rejects duplicate/unknown fields and missing values.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> std::result::Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a named service manifest object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    de.deserialize_map(Object(PhantomData))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Resources {
    pub network: Network,
    pub cpu_quota_percent: u32,
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
}

impl<'de> Deserialize<'de> for Resources {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            network: Network,
            cpu_quota_percent: u32,
            memory_max_bytes: u64,
            tasks_max: u32,
        }
        let fields: Fields = object(de)?;
        let value = Self {
            network: fields.network,
            cpu_quota_percent: fields.cpu_quota_percent,
            memory_max_bytes: fields.memory_max_bytes,
            tasks_max: fields.tasks_max,
        };
        value.validate().map_err(D::Error::custom)?;
        Ok(value)
    }
}

impl Resources {
    pub fn validate(&self) -> Result<()> {
        if !(1..=1000).contains(&self.cpu_quota_percent) {
            return Err("service cpu_quota_percent must be 1..=1000".into());
        }
        if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&self.memory_max_bytes) {
            return Err("service memory_max_bytes must be between 16 MiB and 1 TiB".into());
        }
        if !(1..=1024).contains(&self.tasks_max) {
            return Err("service tasks_max must be 1..=1024".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Manifest {
    pub version: u32,
    pub profile: Profile,
    pub id: String,
    pub entrypoint: String,
    pub resources: Resources,
}

impl<'de> Deserialize<'de> for Manifest {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            version: u32,
            profile: Profile,
            id: String,
            entrypoint: String,
            resources: Resources,
        }
        let fields: Fields = object(de)?;
        let value = Self {
            version: fields.version,
            profile: fields.profile,
            id: fields.id,
            entrypoint: fields.entrypoint,
            resources: fields.resources,
        };
        value.validate().map_err(D::Error::custom)?;
        Ok(value)
    }
}

/// A canonical lower-case ASCII service identifier suitable for future
/// deterministic systemd-unit derivation, never an arbitrary unit name.
pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || id.split('.').any(|part| {
            !part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                || !part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err("invalid service id".into());
    }
    Ok(())
}

/// A stricter subset of the tree-v1 name grammar, suitable for a future
/// fixed absolute ExecStart path without escaping or specifier expansion.
pub fn validate_entrypoint(entry: &str) -> Result<()> {
    if entry.is_empty()
        || entry.len() > 1024
        || entry.split('/').count() > 32
        || entry.split('/').any(|part| {
            matches!(part, "" | "." | "..")
                || part.len() > 255
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
    {
        return Err("invalid service entrypoint".into());
    }
    Ok(())
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.version != VERSION {
            return Err("unsupported service manifest version".into());
        }
        validate_id(&self.id)?;
        validate_entrypoint(&self.entrypoint)?;
        self.resources.validate()
    }
}

use serde::{Deserialize, Serialize};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<Permission>,
    pub id: String,
    pub entry: String,
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.id.len() > 255
            || self
                .id
                .split('.')
                .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err("invalid app id".into());
        }
        if self.entry.len() > 4095
            || self.entry.chars().any(char::is_control)
            || self.entry.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err("invalid relative entry path".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Network,
    Wayland,
    Notifications,
}

impl Permission {
    pub fn name(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Wayland => "wayland",
            Self::Notifications => "notifications",
        }
    }
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "network" => Ok(Self::Network),
            "wayland" => Ok(Self::Wayland),
            "notifications" => Ok(Self::Notifications),
            _ => Err("unknown permission".into()),
        }
    }
}

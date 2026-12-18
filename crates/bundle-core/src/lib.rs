use serde::{Deserialize, Serialize};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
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

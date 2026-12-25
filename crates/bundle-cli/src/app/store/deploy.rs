use super::{DurableRevision, Revision, Store};
use bundle_core::Result;
use std::fs::File;

impl Store {
    /// Store verified and durable bytes as an unreachable object, retaining
    /// the exact object witness through the staged registry activation.
    pub(crate) fn stage_deploy(
        &self,
        source: &mut File,
        id: &str,
        revision: &Revision,
    ) -> Result<DurableRevision> {
        let (temporary, effective, mark) = self.stage_open(source)?;
        if effective.manifest.id != id || Revision::from_package(&effective) != *revision {
            return Err(format!("kit package for {id} changed while staging").into());
        }
        self.publish(id, revision, temporary, effective, mark)
    }
}

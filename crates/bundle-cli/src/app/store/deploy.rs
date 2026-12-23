use super::{Entry, Revision, Store};
use bundle_core::Result;
use bundle_format::Package;
use std::fs::File;

impl Store {
    /// Store verified bytes as an unreachable object. A failed activation or
    /// interrupted copy can leave only an orphan, reclaimed by the normal GC.
    pub(crate) fn stage_deploy(
        &self,
        source: &mut File,
        id: &str,
        revision: &Revision,
    ) -> Result<Package> {
        let (temporary, effective) = self.stage_open(source)?;
        if effective.manifest.id != id || Revision::from_package(&effective) != *revision {
            return Err(format!("kit package for {id} changed while staging").into());
        }
        self.publish(id, revision, temporary)?;
        Ok(effective)
    }

    /// One registry write and rename protects all changed managed IDs.
    /// The caller holds the exclusive store lock and has rechecked trust in
    /// a separate, existing shared publisher lock. No objects are removed.
    pub(crate) fn activate_many(&mut self, changes: Vec<(String, Entry)>) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        self.registry.apps.extend(changes);
        self.save()
    }
}

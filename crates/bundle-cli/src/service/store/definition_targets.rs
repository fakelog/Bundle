//! Dormant, passive fixed local definition targets. The exact protected
//! activation directory and native unit parent are only one component of a
//! later composite proof: absence here does not mean absence in systemd's
//! actual UnitPath, manager, aliases, drop-ins, masks or dependency links.
//! No stage/file creation, lock upgrade, manager call or publication API.
#![allow(dead_code)] // Dormant until exact positive/negative proof integration.
use super::{
    Leaf, MAX_RECORDS, Root, Witness,
    native::{self, Admin, CHANGED, Identity, Stamp, UnitDirectory},
    policy::valid_sha,
};
use bundle_core::Result;
use std::{collections::BTreeSet, ffi::CString};

const DOMAIN: &[u8] = b"Bundle.ServiceLocalDefinitionTargets.v1\0";

/// Pure stage contract for a future typed publication transition. Both
/// stages must start root:root0600 with an inert exclusively created name;
/// the final unit is readable 0644, the root record remains 0600. This
/// enum has no file access, staging or rename operation.
#[derive(Clone, Copy)]
enum FileRole {
    ActivationRecord,
    UnitDefinition,
}
impl FileRole {
    fn initial_mode(self) -> u32 {
        0o600
    }
    fn final_mode(self) -> u32 {
        match self {
            Self::ActivationRecord => 0o600,
            Self::UnitDefinition => 0o644,
        }
    }
    fn leaf(self, token: &str) -> Result<CString> {
        if !valid_sha(token) {
            return Err("invalid service definition identity token".into());
        }
        let name = match self {
            Self::ActivationRecord => format!("{token}.json"),
            Self::UnitDefinition => format!("bundle-service-{token}.service"),
        };
        native::name(&name)
    }
}
/// Strict grammar shared with native::random_stage's inert hidden names.
/// No valid systemd unit suffix or actual destination leaf can result.
fn inert_stage_name(name: &str) -> bool {
    name.strip_prefix(".stage-").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
struct Names {
    token: String,
    record: CString,
    unit: CString,
}
impl Names {
    fn new(token: &str) -> Result<Self> {
        Ok(Self {
            token: token.to_owned(),
            record: FileRole::ActivationRecord.leaf(token)?,
            unit: FileRole::UnitDefinition.leaf(token)?,
        })
    }
}

/// Unknown entries and incomplete record stages cannot be silently adopted
/// or retried. Do not read any unrelated activation record's bytes here. A
/// complete historical pair is not treated as absent or another creation.
fn check_activation_index(entries: &BTreeSet<String>, target: &str) -> Result<()> {
    if entries.len() >= MAX_RECORDS {
        return Err("service activation record capacity reached".into());
    }
    for name in entries {
        if !name.strip_suffix(".json").is_some_and(valid_sha) {
            return Err(
                "unexpected or staged service activation record; inspect before definition".into(),
            );
        }
        if name == target {
            return Err(
                "service activation record already exists; explicit inspection required".into(),
            );
        }
    }
    Ok(())
}

/// Retains original fixed native directory proofs under the same borrowed
/// Store lock. The token originates from InstalledAuthority, not a caller
/// supplied path. A later transaction must authenticate actual guard and
/// manager-negative facts and acquire the positive proof exclusively; this
/// local hash is not a composite activation-plan approval.
pub(in crate::service) struct LocalDefinitionTargets<'a> {
    admin: &'a Admin,
    root: &'a Root,
    activations: Leaf,
    units: UnitDirectory,
    names: Names,
    local_sha256: [u8; 32],
}
impl<'a> LocalDefinitionTargets<'a> {
    pub(super) fn capture(admin: &'a Admin, root: &'a Root, token: &str) -> Result<Self> {
        let names = Names::new(token)?;
        root.current(admin)?;
        // This optional S3 directory must have been deliberately provisioned;
        // S2 file install/plan never requires or creates it.
        let activations = Leaf::directory(root.var.end(), "activations", 0, 0, 0o700)?;
        let units = UnitDirectory::open(admin)?;
        let local_sha256 = witness(root, &activations, &units, &names);
        let targets = Self {
            admin,
            root,
            activations,
            units,
            names,
            local_sha256,
        };
        targets.current_absent()?;
        Ok(targets)
    }
    pub(in crate::service) fn token(&self) -> &str {
        &self.names.token
    }
    pub(in crate::service) fn unit_name(&self) -> Result<&str> {
        Ok(self.names.unit.to_str()?)
    }
    /// The future qualified UnitPath walk must identify its actual protected
    /// `/etc/systemd/system` directory with this same held physical inode.
    /// No path spelling or synthetic identity can substitute for this check.
    pub(super) fn unit_parent_identity(&self) -> Result<Identity> {
        self.current_absent()?;
        Ok(Stamp::fd(self.units.end())?.id)
    }
    /// Component only: the manager-negative UnitPath/aliases/drop-ins/links
    /// and actual trusted guard proof are still mandatory before publication.
    pub(in crate::service) fn local_target_authority_sha256(&self) -> &[u8; 32] {
        &self.local_sha256
    }
    pub(in crate::service) fn current_absent(&self) -> Result<()> {
        let parents = || -> Result<()> {
            self.root.current(self.admin)?;
            self.activations.current(self.root.var.end())?;
            self.units.current(self.admin)
        };
        let absent = || -> Result<()> {
            let entries = native::names(&self.activations.file, MAX_RECORDS + 1)?;
            check_activation_index(&entries, self.names.record.to_str()?)?;
            native::ensure_absent(&self.activations.file, &self.names.record)?;
            native::ensure_absent(self.units.end(), &self.names.unit)
        };
        parents()?;
        absent()?;
        parents()?;
        absent()?;
        if witness(self.root, &self.activations, &self.units, &self.names) != self.local_sha256 {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

fn witness(root: &Root, activations: &Leaf, units: &UnitDirectory, names: &Names) -> [u8; 32] {
    let mut h = Witness::with_domain(DOMAIN);
    for stamp in root.var.stamps() {
        h.dir(stamp);
    }
    h.dir(activations.stamp);
    h.u64(units.flags());
    for stamp in units.stamps() {
        h.dir(stamp);
    }
    h.field(names.token.as_bytes());
    h.field(b"local-record-absent");
    h.field(names.record.as_bytes());
    h.field(b"local-unit-absent");
    h.field(names.unit.as_bytes());
    h.finish_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_and_inert_stage_grammar_are_disjoint() {
        let t = "a".repeat(64);
        let n = Names::new(&t).unwrap();
        assert_eq!(n.record.to_str().unwrap(), format!("{t}.json"));
        assert_eq!(
            n.unit.to_str().unwrap(),
            format!("bundle-service-{t}.service")
        );
        for bad in ["../unit", "", &"A".repeat(64), &"a".repeat(63)] {
            assert!(Names::new(bad).is_err());
        }
        let stage = format!(".stage-{}", "1".repeat(32));
        assert!(inert_stage_name(&stage));
        assert!(!inert_stage_name(n.record.to_str().unwrap()));
        assert!(!inert_stage_name(n.unit.to_str().unwrap()));
        assert!(!inert_stage_name(&(stage + ".service")));
        assert_eq!(FileRole::ActivationRecord.initial_mode(), 0o600);
        assert_eq!(FileRole::UnitDefinition.initial_mode(), 0o600);
        assert_eq!(FileRole::ActivationRecord.final_mode(), 0o600);
        assert_eq!(FileRole::UnitDefinition.final_mode(), 0o644);
    }
    #[test]
    fn passive_new_definition_rejects_stages_existing_and_capacity() {
        let target = format!("{}.json", "a".repeat(64));
        let known = format!("{}.json", "b".repeat(64));
        assert!(check_activation_index(&BTreeSet::new(), &target).is_ok());
        assert!(check_activation_index(&[known].into_iter().collect(), &target).is_ok());
        assert!(check_activation_index(&[target.clone()].into_iter().collect(), &target).is_err());
        assert!(
            check_activation_index(
                &[format!(".stage-{}", "2".repeat(32))].into_iter().collect(),
                &target
            )
            .is_err()
        );
        assert!(
            check_activation_index(&["unknown".to_owned()].into_iter().collect(), &target).is_err()
        );
        let full = (0..MAX_RECORDS).map(|i| format!("{i:064x}.json")).collect();
        assert!(check_activation_index(&full, &target).is_err());
    }
}

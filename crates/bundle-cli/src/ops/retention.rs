//! Archive explicitly selected installed package bytes, never user profiles,
//! trust, or grants. The result is an envelope around the unchanged deploy kit.
use super::{
    deploy::{MAX_APPS, MAX_KIT, SCHEMA, check_package, hash, open_regular},
    kit::{AppReport, Envelope, FileStamp, Report, include_size, stage_open_kit, verify_live},
    policy::Policy,
};
use crate::app::store::{Revision, Store, is_digest};
use bundle_core::{Result, validate_id};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{DirBuilder, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

pub(super) const USAGE: &str =
    "bundle ops kit export-installed OUT --policy POLICY --selection SELECTION";
const MAX_RECEIPT: usize = 256 << 10;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Slot {
    Active,
    Previous,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selected {
    id: String,
    slot: Slot,
    digest: String,
    publisher: String,
}

impl Selected {
    fn revision(&self, store: &Store) -> Result<Revision> {
        let entry = store.get(&self.id)?;
        let revision = match self.slot {
            Slot::Active => Some(&entry.active),
            Slot::Previous => entry.previous.as_ref(),
        };
        let revision = revision
            .filter(|r| r.digest == self.digest && r.publisher.as_ref() == Some(&self.publisher))
            .ok_or_else(|| format!("selected installed slot differs for {}", self.id))?;
        Ok(revision.clone())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: u32,
    apps: Vec<Selected>,
}

fn selection_bytes(path: &Path) -> Result<Vec<u8>> {
    let file = open_regular(path).map_err(|_| "selection must be a regular local JSON file")?;
    let before = FileStamp::read(&file)?;
    if before.len() > MAX_KIT {
        return Err("selection exceeds 256 KiB".into());
    }
    let mut bytes = Vec::new();
    (&file).take(MAX_KIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != before.len() || FileStamp::read(&file)? != before {
        return Err("selection changed while reading".into());
    }
    Ok(bytes)
}

fn parse_selection(bytes: &[u8]) -> Result<Selection> {
    let shape: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid retention selection JSON")?;
    if !shape
        .as_object()
        .and_then(|root| root.get("apps"))
        .and_then(|apps| apps.as_array())
        .is_some_and(|apps| apps.iter().all(serde_json::Value::is_object))
    {
        return Err("expected retention selection object with named application entries".into());
    }
    let selection: Selection = serde_json::from_slice(bytes)
        .map_err(|_| "invalid, unknown, duplicate or missing retention selection field")?;
    if selection.schema != SCHEMA || selection.apps.is_empty() || selection.apps.len() > MAX_APPS {
        return Err("unsupported retention selection schema or application count".into());
    }
    let mut last = None;
    for item in &selection.apps {
        validate_id(&item.id)?;
        if last.is_some_and(|id: &str| id >= item.id.as_str())
            || !is_digest(&item.digest)
            || !is_digest(&item.publisher)
        {
            return Err(
                "selection needs unique sorted app IDs and lowercase exact digests and publishers"
                    .into(),
            );
        }
        last = Some(item.id.as_str());
    }
    Ok(selection)
}

#[derive(Serialize)]
struct Retained {
    #[serde(flatten)]
    artifact: AppReport,
    slot: Slot,
}

#[derive(Serialize)]
struct Receipt {
    schema: u32,
    scope: &'static str,
    selection_sha256: String,
    policy_sha256: String,
    kit_sha256: String,
    apps: Vec<Retained>,
}

impl Receipt {
    fn new(selection: &Selection, raw_selection: &[u8], report: Report) -> Result<Self> {
        if report.apps.len() != selection.apps.len()
            || selection
                .apps
                .iter()
                .zip(&report.apps)
                .any(|(s, p)| s.id != p.id || s.digest != p.digest || s.publisher != p.publisher)
        {
            return Err(
                "copied verified package identities differ from selected installed revisions"
                    .into(),
            );
        }
        Ok(Self {
            schema: SCHEMA,
            scope: "installed_packages_only",
            selection_sha256: hash(raw_selection),
            policy_sha256: report.policy_sha256,
            kit_sha256: report.kit_sha256,
            apps: selection
                .apps
                .iter()
                .zip(report.apps)
                .map(|(s, artifact)| Retained {
                    artifact,
                    slot: s.slot,
                })
                .collect(),
        })
    }

    fn write(&self, stage: &Path) -> Result<()> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_RECEIPT {
            return Err("retention receipt exceeds 256 KiB".into());
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(stage.join("retention.json"))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }
}

fn export(output: &Path, policy_path: &Path, selection_path: &Path) -> Result<Receipt> {
    let mut envelope = Envelope::new(output)?;
    envelope.reject_overlap(policy_path)?;
    envelope.reject_overlap(selection_path)?;
    let raw_selection = selection_bytes(selection_path)?;
    let selection = parse_selection(&raw_selection)?;
    let (policy, raw_policy) = Policy::load_with_bytes(policy_path)?;

    // The shared lock selects and opens the files; an open descriptor remains
    // anchored even if another operation rotates the registry or runs GC.
    // The staged kit verifier checks the bytes copied from those descriptors.
    let mut sources = Store::with_read(|store| {
        let store = store.ok_or("no installed application registry")?;
        let mut total = 0;
        selection
            .apps
            .iter()
            .map(|item| {
                let revision = item.revision(store)?;
                let file = store
                    .open_revision(&revision)
                    .map_err(|e| format!("cannot open installed package {}: {e}", item.id))?;
                let stamp = FileStamp::read(&file)?;
                include_size(&mut total, stamp.len())?;
                Ok((file, stamp))
            })
            .collect::<Result<Vec<_>>>()
    })?;
    // Match the verified source to the selected registry identity before
    // consulting its publisher pin or allocating the output tree. Reverify
    // the independent staged copy with the common KIT verifier.
    for (selected, (file, stamp)) in selection.apps.iter().zip(&mut sources) {
        let package = bundle_runtime::verify(file)
            .map_err(|e| format!("cannot verify installed package {}: {e}", selected.id))?;
        let revision = Revision::from_package(&package);
        if package.manifest.id != selected.id
            || revision.digest != selected.digest
            || revision.publisher.as_ref() != Some(&selected.publisher)
            || FileStamp::read(file)? != *stamp
        {
            return Err(format!(
                "verified installed package changed or differs for {}",
                selected.id
            )
            .into());
        }
        check_package(&policy, &selected.id, &package)?;
        file.rewind()?;
    }
    let stamps: Vec<_> = sources.iter().map(|(_, stamp)| *stamp).collect();
    let stage = envelope.stage()?.to_owned();
    let kit = stage.join("kit");
    DirBuilder::new().mode(0o700).create(&kit)?;
    let (inputs, report) = stage_open_kit(&kit, policy_path, &policy, &raw_policy, sources)?;
    let receipt = Receipt::new(&selection, &raw_selection, report)?;
    receipt.write(&stage)?;
    // Complete and sync the private tree before acquiring either lock.
    // The shared kit writer has already synced the nested directory and files.
    envelope.sync_stage()?;

    Store::with_read(|store| {
        let store = store.ok_or("installed application registry changed before export")?;
        for (selected, stamp) in selection.apps.iter().zip(stamps) {
            let revision = selected.revision(store)?;
            let file = store
                .open_revision(&revision)
                .map_err(|e| format!("installed package changed for {}: {e}", selected.id))?;
            if FileStamp::read(&file)? != stamp {
                return Err(format!("installed package changed for {}", selected.id).into());
            }
        }
        // Lock order agrees with deployment. No package verification, copying,
        // tmp writes, or durability sync while the publisher lock is held.
        bundle_runtime::with_existing_publisher_lock(|| {
            verify_live(&inputs)?;
            if selection_bytes(selection_path)? != raw_selection {
                return Err("selection bytes changed before export".into());
            }
            if Policy::load_with_bytes(policy_path)?.1 != raw_policy {
                return Err("policy bytes changed before export".into());
            }
            envelope.rename()
        })
    })?;
    envelope.finish()?;
    Ok(receipt)
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [out, pflag, policy, sflag, selection] if pflag == "--policy" && sflag == "--selection" => {
            super::output(
                &export(Path::new(out), Path::new(policy), Path::new(selection))?,
                0,
            )
        }
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [help] if help == "--help" || help == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

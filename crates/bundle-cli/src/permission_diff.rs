//! Compare requests in two packages, not any installed or effective grants.
use super::fingerprint;
use bundle_core::{Device, Manifest, Result};
use bundle_format::Package;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::File,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const HELP: &str = "  bundle permissions diff OLD NEW [--json]";

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Selector {
    Paths {
        paths: Vec<String>,
    },
    Hardware {
        subsystem: String,
        vendor: String,
        product: String,
    },
    Serial {
        serial: bool,
    },
}

impl Selector {
    fn from_device(device: &Device) -> Result<Self> {
        Ok(match device {
            Device::Paths { paths } => {
                let mut paths = paths.clone();
                paths.sort_unstable();
                paths.dedup();
                Self::Paths { paths }
            }
            Device::Hardware {
                subsystem,
                vendor,
                product,
            } => Self::Hardware {
                subsystem: subsystem.clone(),
                vendor: vendor.to_ascii_lowercase(),
                product: product.to_ascii_lowercase(),
            },
            Device::Serial { serial: true } => Self::Serial { serial: true },
            Device::Serial { serial: false } => return Err("invalid typed serial selector".into()),
            Device::Dri(_) => return Err("expected a named device selector".into()),
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct Request {
    required: bool,
    selector: Option<Selector>,
}

fn requests(manifest: &Manifest) -> Result<BTreeMap<String, Request>> {
    let mut requests = BTreeMap::new();
    for p in manifest.builtins() {
        requests.insert(
            p.name().into(),
            Request {
                required: manifest.required(p),
                selector: None,
            },
        );
    }
    for (name, selector, required) in manifest.devices() {
        requests.insert(
            format!("device={name}"),
            Request {
                required,
                selector: Some(Selector::from_device(selector)?),
            },
        );
    }
    Ok(requests)
}

#[derive(Serialize)]
pub(crate) struct Revision {
    sha256: String,
    publisher_sha256: Option<String>,
}

pub(crate) fn revision(package: &Package) -> Revision {
    Revision {
        sha256: package.key(),
        publisher_sha256: package.publisher.as_ref().map(fingerprint),
    }
}

#[derive(Serialize)]
struct NamedRequest {
    name: String,
    #[serde(flatten)]
    request: Request,
}

#[derive(Serialize)]
struct Change {
    name: String,
    before: Request,
    after: Request,
    requirement_changed: bool,
    selector_changed: bool,
}

#[derive(Serialize)]
pub(crate) struct Report {
    schema: u32,
    id: String,
    before: Revision,
    after: Revision,
    publisher_changed: bool,
    added: Vec<NamedRequest>,
    removed: Vec<NamedRequest>,
    changed: Vec<Change>,
}

fn open(path: &Path) -> Result<Package> {
    // A package must be regular; nonblocking open also avoids waiting on an
    // accidentally supplied FIFO before snapshot() can check the file type.
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    bundle_runtime::verify_snapshot(&mut file)
}

pub(crate) fn compare(before: &Package, after: &Package) -> Result<Report> {
    if before.manifest.id != after.manifest.id {
        return Err("permission diff requires two builds with the same application ID".into());
    }
    let older = requests(&before.manifest)?;
    let newer = requests(&after.manifest)?;
    let keys: BTreeSet<_> = older.keys().chain(newer.keys()).collect();
    let mut report = Report {
        schema: 1,
        id: before.manifest.id.clone(),
        before: revision(before),
        after: revision(after),
        publisher_changed: before.publisher != after.publisher,
        added: Vec::new(),
        removed: Vec::new(),
        changed: Vec::new(),
    };
    for name in keys {
        match (older.get(name), newer.get(name)) {
            (None, Some(request)) => report.added.push(NamedRequest {
                name: name.clone(),
                request: request.clone(),
            }),
            (Some(request), None) => report.removed.push(NamedRequest {
                name: name.clone(),
                request: request.clone(),
            }),
            (Some(a), Some(b)) if a != b => report.changed.push(Change {
                name: name.clone(),
                before: a.clone(),
                after: b.clone(),
                requirement_changed: a.required != b.required,
                selector_changed: a.selector != b.selector,
            }),
            _ => (),
        }
    }
    Ok(report)
}

fn describe(request: &Request) -> Result<String> {
    let kind = if request.required {
        "required"
    } else {
        "optional"
    };
    Ok(match &request.selector {
        None => kind.into(),
        Some(selector) => format!("{kind} {}", serde_json::to_string(selector)?),
    })
}

fn run(old: &Path, new: &Path, json: bool) -> Result<()> {
    let before = open(old).map_err(|error| format!("cannot verify old package: {error}"))?;
    let after = open(new).map_err(|error| format!("cannot verify new package: {error}"))?;
    let report = compare(&before, &after)?;
    if json {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "{} {} -> {}",
            report.id, report.before.sha256, report.after.sha256
        );
        if report.publisher_changed {
            println!(
                "Package publisher: {} -> {} (local trust not checked)",
                report
                    .before
                    .publisher_sha256
                    .as_deref()
                    .unwrap_or("unsigned"),
                report
                    .after
                    .publisher_sha256
                    .as_deref()
                    .unwrap_or("unsigned")
            );
        }
        if report.added.is_empty() && report.removed.is_empty() && report.changed.is_empty() {
            println!("No declared permission changes.");
        }
        for added in report.added {
            println!("+ {}: {}", added.name, describe(&added.request)?);
        }
        for removed in report.removed {
            println!("- {}: {}", removed.name, describe(&removed.request)?);
        }
        for changed in report.changed {
            println!(
                "~ {}: {} -> {}",
                changed.name,
                describe(&changed.before)?,
                describe(&changed.after)?
            );
        }
    }
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [flag] if flag == "--help" || flag == "-h" => println!("{HELP}"),
        [old, new] => run(old.as_ref(), new.as_ref(), false)?,
        [old, new, flag] if flag == "--json" => run(old.as_ref(), new.as_ref(), true)?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}

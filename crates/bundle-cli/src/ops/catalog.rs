//! Curated local channel sets; channel names confer neither trust nor ordering.
use super::{
    deploy::{Inputs, MAX_APPS, PreparedPlan, check_package, hash, open_regular},
    kit::{
        AppReport, Envelope, FileStamp, begin_output, build_checked, fd_path, include_size,
        parent_path, prepare_member, publish, stage_open_kit, verify_live,
    },
    policy::Policy,
};
use crate::{app::store::is_digest, permission_diff};
use bundle_core::{Result, validate_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const SCHEMA: u32 = 1;
const MAX_CHANNELS: usize = 8;
const MAX_MANIFEST: u64 = 512 << 10;
const MAX_METADATA: usize = 1 << 20;
const USE: &str = "bundle ops catalog build OUT --policy POLICY --selection SELECTION -- FILE...\n\
bundle ops catalog list CATALOG --json\n\
bundle ops catalog diff OLD NEW --json\n\
bundle ops catalog materialize CATALOG --channel NAME --expected-manifest-sha256 HASH --policy POLICY OUT\n\
bundle ops catalog prepare CATALOG --channel NAME --expected-manifest-sha256 HASH --policy POLICY OUT [--permission-review]";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pick {
    id: String,
    digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Channel {
    name: String,
    apps: Vec<Pick>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: u32,
    channels: Vec<Channel>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    id: String,
    digest: String,
    publisher: String,
    file_sha256: String,
    package_bytes: u64,
}
impl Object {
    fn filename(&self) -> String {
        format!("{}.bundle", self.digest)
    }
    fn report(&self) -> AppReport {
        AppReport {
            id: self.id.clone(),
            digest: self.digest.clone(),
            publisher: self.publisher.clone(),
            file: self.filename(),
            file_sha256: self.file_sha256.clone(),
            package_bytes: self.package_bytes,
        }
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    channels: Vec<Channel>,
    objects: Vec<Object>,
}

fn channel_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() <= 32
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'-')
}
fn validate_channels(schema: u32, channels: &[Channel]) -> Result<BTreeMap<String, String>> {
    if schema != SCHEMA || channels.is_empty() || channels.len() > MAX_CHANNELS {
        return Err("unsupported catalog schema or channel count".into());
    }
    let mut chosen = BTreeMap::new();
    let mut prior_channel = None;
    for channel in channels {
        if !channel_name(&channel.name)
            || prior_channel.is_some_and(|p: &str| p >= channel.name.as_str())
            || channel.apps.is_empty()
            || channel.apps.len() > MAX_APPS
        {
            return Err(
                "channel names must be unique, sorted ASCII labels; one to 128 entries each".into(),
            );
        }
        prior_channel = Some(channel.name.as_str());
        let mut prior_id = None;
        for p in &channel.apps {
            validate_id(&p.id)?;
            if !is_digest(&p.digest) || prior_id.is_some_and(|id: &str| id >= p.id.as_str()) {
                return Err(
                    "channel entries must contain unique sorted IDs and exact lowercase digests"
                        .into(),
                );
            }
            prior_id = Some(p.id.as_str());
            if chosen
                .insert(p.digest.clone(), p.id.clone())
                .is_some_and(|id| id != p.id)
            {
                return Err("one digest cannot identify two different applications".into());
            }
        }
    }
    if chosen.len() > MAX_APPS {
        return Err("catalog contains more than 128 distinct objects".into());
    }
    Ok(chosen)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_regular(path)?;
    let stamp = FileStamp::read(&file)?;
    if stamp.len() > MAX_MANIFEST {
        return Err("catalog or selection metadata exceeds 512 KiB".into());
    }
    let mut bytes = vec![];
    (&mut file).take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != stamp.len() || FileStamp::read(&file)? != stamp {
        return Err("catalog or selection changed while reading".into());
    }
    Ok(bytes)
}
fn named_channels(data: &[u8]) -> Result<()> {
    let v: Value = serde_json::from_slice(data)?;
    if !v
        .as_object()
        .and_then(|o| o.get("channels"))
        .and_then(Value::as_array)
        .is_some_and(|rows| {
            rows.iter().all(|c| {
                c.as_object()
                    .and_then(|o| o.get("apps"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().all(Value::is_object))
            })
        })
    {
        return Err("expected a named catalog or selection object".into());
    }
    Ok(())
}
fn canonical(m: &Manifest) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(m)?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err("catalog manifest exceeds 512 KiB".into());
    }
    Ok(bytes)
}
fn manifest_checked(bytes: &[u8]) -> Result<Manifest> {
    named_channels(bytes)?;
    let m: Manifest = serde_json::from_slice(bytes)?;
    if canonical(&m)? != bytes {
        return Err("catalog manifest must be canonical JSON".into());
    }
    let chosen = validate_channels(m.schema, &m.channels)?;
    if m.objects.len() != chosen.len() {
        return Err("catalog object set differs from selected entries".into());
    }
    let mut total = 0;
    let mut previous = None;
    for o in &m.objects {
        if !is_digest(&o.publisher)
            || !is_digest(&o.file_sha256)
            || chosen.get(&o.digest) != Some(&o.id)
            || previous.is_some_and(|p: &str| p >= o.digest.as_str())
        {
            return Err("invalid or duplicate catalog object identity".into());
        }
        previous = Some(o.digest.as_str());
        include_size(&mut total, o.package_bytes)?;
    }
    Ok(m)
}
fn dir(path: &Path) -> Result<File> {
    let (parent, name) = parent_path(path)?;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent.join(name))?)
}
struct Catalog {
    directory: File,
    manifest: Manifest,
    sha256: String,
}
impl Catalog {
    fn open(path: &Path) -> Result<Self> {
        let directory = dir(path)?;
        let bytes = read_bounded(&fd_path(&directory).join("catalog.json"))?;
        Ok(Self {
            directory,
            sha256: hash(&bytes),
            manifest: manifest_checked(&bytes)?,
        })
    }
    fn recheck(&self) -> Result<()> {
        if hash(&read_bounded(
            &fd_path(&self.directory).join("catalog.json"),
        )?) != self.sha256
        {
            return Err("catalog manifest changed during operation".into());
        }
        Ok(())
    }
    fn entries(&self) -> BTreeMap<(&str, &str), &Object> {
        let objects: BTreeMap<_, _> = self
            .manifest
            .objects
            .iter()
            .map(|o| (o.digest.as_str(), o))
            .collect();
        self.manifest
            .channels
            .iter()
            .flat_map(|c| {
                c.apps
                    .iter()
                    .map(|r| ((c.name.as_str(), r.id.as_str()), objects[r.digest.as_str()]))
            })
            .collect()
    }
}

fn file_hash(file: &mut File, expected: u64) -> Result<String> {
    file.rewind()?;
    let mut digest = Sha256::new();
    if io::copy(&mut file.take(expected + 1), &mut digest)? != expected {
        return Err("package length changed while calculating file hash".into());
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn build(
    output: &Path,
    policy_path: &Path,
    selection_path: &Path,
    paths: &[OsString],
) -> Result<Value> {
    let selection_bytes = read_bounded(selection_path)?;
    named_channels(&selection_bytes)?;
    let selection: Selection = serde_json::from_slice(&selection_bytes)?;
    let chosen = validate_channels(selection.schema, &selection.channels)?;
    if paths.len() != chosen.len() {
        return Err(
            "catalog needs one explicit regular input file per distinct selected digest".into(),
        );
    }
    let (policy, policy_bytes) = Policy::load_with_bytes(policy_path)?;
    let policy_sha256 = hash(&policy_bytes);
    let (parent, name, stage) = begin_output(output, ".bundle-catalog-")?;
    let objects = stage.path().join("objects");
    fs::DirBuilder::new().mode(0o700).create(&objects)?;
    let mut total = 0;
    let mut inputs = Vec::new();
    let mut copied = BTreeMap::new();
    let mut packages = Vec::new();
    for path in paths {
        if path.as_bytes().windows(3).any(|w| w == b"://") {
            return Err("catalog source must be a local file".into());
        }
        let path = Path::new(path);
        let mut file = open_regular(path)?;
        let stamp = FileStamp::read(&file)?;
        include_size(&mut total, stamp.len())?;
        let (mut temp, p) = prepare_member(&mut file, stamp, &objects, &policy)?;
        let digest = p.key();
        let id = p.manifest.id.clone();
        if chosen.get(&digest) != Some(&id) {
            return Err("catalog input not selected by exact ID and digest".into());
        }
        if copied.contains_key(&digest) {
            return Err("duplicate catalog input digest; supply each object once".into());
        }
        let publisher = crate::fingerprint(p.publisher.as_ref().ok_or("missing signed publisher")?);
        let object = Object {
            id,
            digest: digest.clone(),
            publisher,
            file_sha256: file_hash(temp.as_file_mut(), stamp.len())?,
            package_bytes: stamp.len(),
        };
        temp.as_file()
            .set_permissions(Permissions::from_mode(0o400))?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(objects.join(object.filename()))?;
        copied.insert(digest, object);
        packages.push(p);
        inputs.push((path, file, stamp));
    }
    if copied.len() != chosen.len() {
        return Err("catalog objects are incomplete".into());
    }
    let manifest = Manifest {
        schema: SCHEMA,
        channels: selection.channels,
        objects: copied.into_values().collect(),
    };
    let bytes = canonical(&manifest)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(stage.path().join("catalog.json"))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    File::open(&objects)?.sync_all()?;
    File::open(stage.path())?.sync_all()?;
    let label = stage
        .path()
        .file_name()
        .ok_or("missing staged catalog directory")?;
    bundle_runtime::with_existing_publisher_lock(|| {
        if hash(&Policy::load_with_bytes(policy_path)?.1) != policy_sha256
            || read_bounded(selection_path)? != selection_bytes
        {
            return Err("policy or selection changed while building catalog".into());
        }
        for (path, before, stamp) in &inputs {
            if FileStamp::read(before)? != *stamp
                || FileStamp::read(&open_regular(path)?)? != *stamp
            {
                return Err("catalog input changed before publication".into());
            }
        }
        for p in &packages {
            check_package(&policy, &p.manifest.id, p)?;
        }
        publish(&parent, label, &name)
    })?;
    let _ = stage.keep();
    parent.sync_all().map_err(|e|format!("catalog already published, but persistence after power loss could not be confirmed: {e}"))?;
    let raw_by_digest: BTreeMap<_, _> = manifest
        .objects
        .iter()
        .map(|o| (o.digest.as_str(), o.package_bytes))
        .collect();
    let channel_bytes: u64 = manifest
        .channels
        .iter()
        .flat_map(|c| &c.apps)
        .map(|p| raw_by_digest[p.digest.as_str()])
        .sum();
    Ok(
        json!({"schema":SCHEMA,"scope":"verified_local_catalog","manifest_sha256":hash(&bytes),
        "policy_sha256":policy_sha256,"object_count":manifest.objects.len(),"channel_count":manifest.channels.len(),
        "distinct_object_bytes":total,"logical_channel_object_bytes":channel_bytes}),
    )
}

fn list(path: &Path) -> Result<Value> {
    let c = Catalog::open(path)?;
    Ok(
        json!({"schema":SCHEMA,"scope":"manifest_only","manifest_sha256":c.sha256,
        "channels":c.manifest.channels,"objects":c.manifest.objects}),
    )
}

fn diff(old: &Path, new: &Path) -> Result<Value> {
    let old = Catalog::open(old)?;
    let new = Catalog::open(new)?;
    let prior = old.entries();
    let after = new.entries();
    let keys: BTreeSet<_> = prior.keys().chain(after.keys()).copied().collect();
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    for (channel, id) in keys {
        let key = (channel, id);
        match (prior.get(&key), after.get(&key)) {
            (None, Some(v)) => added.push(json!({"channel":channel,"id":id,"after":v})),
            (Some(v), None) => removed.push(json!({"channel":channel,"id":id,"before":v})),
            (Some(a), Some(b)) if a != b => {
                changed.push(json!({"channel":channel,"id":id,"before":a,"after":b}))
            }
            _ => (),
        }
    }
    old.recheck()?;
    new.recheck()?;
    Ok(
        json!({"schema":SCHEMA,"scope":"manifest_only","old_manifest_sha256":old.sha256,"new_manifest_sha256":new.sha256,
        "added":added,"changed":changed,"removed":removed}),
    )
}

struct Selected<'a> {
    source: &'a Path,
    label: &'a str,
    catalog: Catalog,
    catalog_stamp: FileStamp,
    objects: File,
    objects_stamp: FileStamp,
    sources: Vec<(File, FileStamp)>,
    paths: Vec<OsString>,
    expected_reports: Vec<AppReport>,
}
impl<'a> Selected<'a> {
    fn open(source: &'a Path, channel: &'a str, expected: &str) -> Result<Self> {
        if !is_digest(expected) || !channel_name(channel) {
            return Err(
                "supply an exact independent lowercase catalog manifest SHA-256 and valid channel"
                    .into(),
            );
        }
        let catalog = Catalog::open(source)?;
        if catalog.sha256 != expected {
            return Err("catalog manifest does not match independently expected SHA-256".into());
        }
        let selected = catalog
            .manifest
            .channels
            .iter()
            .find(|c| c.name == channel)
            .ok_or("unknown catalog channel")?;
        let catalog_stamp = FileStamp::read(&catalog.directory)?;
        let objects = dir(&fd_path(&catalog.directory).join("objects"))?;
        let objects_stamp = FileStamp::read(&objects)?;
        let lookup: BTreeMap<_, _> = catalog
            .manifest
            .objects
            .iter()
            .map(|o| (o.digest.as_str(), o))
            .collect();
        let (mut expected_reports, mut sources, mut paths) = (Vec::new(), Vec::new(), Vec::new());
        let mut total = 0;
        for pick in &selected.apps {
            let o = lookup[pick.digest.as_str()];
            let path = fd_path(&objects).join(o.filename());
            let file = open_regular(&path)?;
            let stamp = FileStamp::read(&file)?;
            if stamp.len() != o.package_bytes {
                return Err("catalog object size differs from approved manifest".into());
            }
            include_size(&mut total, stamp.len())?;
            expected_reports.push(o.report());
            paths.push(path.into_os_string());
            sources.push((file, stamp));
        }
        Ok(Self {
            source,
            label: channel,
            catalog,
            catalog_stamp,
            objects,
            objects_stamp,
            sources,
            paths,
            expected_reports,
        })
    }
    fn recheck(&self) -> Result<()> {
        self.catalog.recheck()?;
        if FileStamp::read(&self.catalog.directory)? != self.catalog_stamp
            || FileStamp::read(&dir(self.source)?)? != self.catalog_stamp
        {
            return Err("catalog directory changed before publication".into());
        }
        let objects_path = fd_path(&self.catalog.directory).join("objects");
        if FileStamp::read(&self.objects)? != self.objects_stamp
            || FileStamp::read(&dir(&objects_path)?)? != self.objects_stamp
        {
            return Err("catalog object directory changed before publication".into());
        }
        for ((fd, stamp), path) in self.sources.iter().zip(&self.paths) {
            if FileStamp::read(fd)? != *stamp
                || FileStamp::read(&open_regular(Path::new(path))?)? != *stamp
            {
                return Err("catalog object changed before publication".into());
            }
        }
        Ok(())
    }
    fn check_reports(&self, reports: &[AppReport]) -> Result<()> {
        if self.expected_reports != reports {
            return Err("verified kit differs from catalog manifest (bytes or identity)".into());
        }
        Ok(())
    }
}

fn materialize(
    catalog: &Path,
    channel: &str,
    expected: &str,
    policy: &Path,
    output: &Path,
) -> Result<Value> {
    let selected = Selected::open(catalog, channel, expected)?;
    let report = build_checked(
        output,
        policy,
        &selected.paths,
        |r| selected.check_reports(&r.apps),
        || selected.recheck(),
    )?;
    Ok(
        json!({"schema":SCHEMA,"scope":"verified_local_kit","catalog_manifest_sha256":selected.catalog.sha256,
        "channel":selected.label,"kit":report}),
    )
}

fn stage_metadata(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_METADATA {
        return Err("prepared deployment metadata exceeds 1 MiB".into());
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn omitted_permission_review() -> Value {
    json!({"schema":1,"scope":"declared_permissions","status":"omitted_size_limit"})
}

fn permission_review(planned: &PreparedPlan, inputs: &Inputs<'_>) -> Result<Value> {
    let staged: BTreeMap<_, _> = inputs
        .packages
        .iter()
        .map(|candidate| (candidate.package.manifest.id.as_str(), &candidate.package))
        .collect();
    let mut apps = Vec::new();
    let mut rows_size = 0;
    for action in &planned.plan.actions {
        let after = staged
            .get(action.id.as_str())
            .copied()
            .filter(|package| action.matches_target(package))
            .ok_or("missing verified target for permission review")?;
        let row = match planned.review_baseline(action)? {
            None => json!({
                "id":action.id,"status":"no_baseline","before":null,
                "after":permission_diff::revision(after),"diff":null,
            }),
            Some(before) => json!({
                "id":action.id,"status":"compared","before":permission_diff::revision(before),
                "after":permission_diff::revision(after),"diff":permission_diff::compare(before, after)?,
            }),
        };
        // Row bytes alone are a lower bound for the final document.
        // Do not accumulate an unbounded collection just to omit it.
        rows_size += serde_json::to_vec(&row)?.len();
        if rows_size > MAX_METADATA {
            return Ok(omitted_permission_review());
        }
        apps.push(row);
    }
    Ok(json!({"schema":1,"scope":"declared_permissions","status":"complete","apps":apps}))
}

fn prepare(
    catalog: &Path,
    channel: &str,
    expected: &str,
    policy_path: &Path,
    output: &Path,
    include_permission_review: bool,
) -> Result<Value> {
    let selected = Selected::open(catalog, channel, expected)?;
    let (policy, policy_bytes) = Policy::load_with_bytes(policy_path)?;
    let mut envelope = Envelope::new(output)?;
    envelope.reject_overlap(catalog)?;
    envelope.reject_overlap(policy_path)?;
    let stage = envelope.stage()?.to_owned();
    let kit = stage.join("kit");
    fs::DirBuilder::new().mode(0o700).create(&kit)?;
    let sources = selected
        .sources
        .iter()
        .map(|(fd, stamp)| Ok((fd.try_clone()?, *stamp)))
        .collect::<Result<Vec<_>>>()?;
    let (inputs, kit_report) = stage_open_kit(&kit, policy_path, &policy, &policy_bytes, sources)?;
    selected.check_reports(&kit_report.apps)?;
    let planned = PreparedPlan::read(&inputs)?;
    let bytes = planned.bytes()?;
    let apps = planned
        .plan
        .actions
        .iter()
        .zip(&kit_report.apps)
        .map(|(a, r)| {
            json!({
                "id":a.id,"action":a.action,"rollback":a.rollback,"digest":r.digest,
                "publisher":r.publisher,"file_sha256":r.file_sha256,"package_bytes":r.package_bytes,
            })
        })
        .collect::<Vec<_>>();
    let mut review = json!({"schema":SCHEMA,"scope":"local_deployment_preparation",
        "catalog_manifest_sha256":selected.catalog.sha256,"channel":channel,
        "policy_sha256":kit_report.policy_sha256,"kit_sha256":kit_report.kit_sha256,
        "plan_sha256":hash(&bytes),"apps":apps});
    if include_permission_review {
        review["permission_review"] = permission_review(&planned, &inputs)?;
    }
    let mut review_bytes = serde_json::to_vec(&review)?;
    if include_permission_review && review_bytes.len() >= MAX_METADATA {
        // Include the trailing newline in the existing file size limit.
        review["permission_review"] = omitted_permission_review();
        review_bytes = serde_json::to_vec(&review)?;
    }
    review_bytes.push(b'\n');
    stage_metadata(&stage.join("plan.json"), &bytes)?;
    stage_metadata(&stage.join("review.json"), &review_bytes)?;
    envelope.sync_stage()?;
    planned.finalize(|| {
        selected.recheck()?;
        verify_live(&inputs)?;
        envelope.rename()
    })?;
    envelope.finish()?;
    Ok(review)
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    let report = match args {
        [] => {
            println!("{USE}");
            return Ok(());
        }
        [h] if h == "-h" || h == "--help" => {
            println!("{USE}");
            return Ok(());
        }
        [verb, out, pf, policy, sf, selection, sep, files @ ..]
            if verb == "build" && pf == "--policy" && sf == "--selection" && sep == "--" =>
        {
            build(
                Path::new(out),
                Path::new(policy),
                Path::new(selection),
                files,
            )?
        }
        [verb, path, json] if verb == "list" && json == "--json" => list(Path::new(path))?,
        [verb, old, new, json] if verb == "diff" && json == "--json" => {
            diff(Path::new(old), Path::new(new))?
        }
        [
            verb,
            path,
            cf,
            channel,
            df,
            digest,
            pf,
            policy,
            out,
            extra @ ..,
        ] if (verb == "materialize" || verb == "prepare")
            && cf == "--channel"
            && df == "--expected-manifest-sha256"
            && pf == "--policy" =>
        {
            let input = Path::new(path);
            let channel = channel.to_str().ok_or("invalid channel")?;
            let digest = digest.to_str().ok_or("invalid manifest SHA-256")?;
            let policy = Path::new(policy);
            let out = Path::new(out);
            match (verb.to_str(), extra) {
                (Some("materialize"), []) => materialize(input, channel, digest, policy, out)?,
                (Some("prepare"), []) => prepare(input, channel, digest, policy, out, false)?,
                (Some("prepare"), [flag]) if flag == "--permission-review" => {
                    prepare(input, channel, digest, policy, out, true)?
                }
                _ => return Err(USE.into()),
            }
        }
        _ => return Err(USE.into()),
    };
    super::output(&report, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn item(name: &str, digest: &str) -> Pick {
        Pick {
            id: name.into(),
            digest: digest.repeat(64),
        }
    }
    #[test]
    fn shared_revision_is_one_object_and_must_name_the_same_app() {
        let a = item("org.A", "a");
        let b = item("org.B", "b");
        let mut channels = vec![
            Channel {
                name: "stable".into(),
                apps: vec![a.clone(), b.clone()],
            },
            Channel {
                name: "test".into(),
                apps: vec![a, b],
            },
        ];
        assert_eq!(validate_channels(1, &channels).unwrap().len(), 2);
        channels[1].apps[0].id = "org.AA".into();
        assert!(validate_channels(1, &channels).is_err());
    }
    #[test]
    fn catalog_schema_rejects_unknown_or_nondeterministic_fields() {
        let bytes=br#"{"schema":1,"channels":[{"name":"one","apps":[{"id":"org.A","digest":"bad"}]}],"objects":[],"source":"local-only"}"#;
        assert!(manifest_checked(bytes).is_err());
        assert!(named_channels(br#"{"schema":1,"channels":[["one",[]]]}"#).is_err());
        assert!(!channel_name("../other"));
    }
}

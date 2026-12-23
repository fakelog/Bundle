//! Per-user store. The registry is the only activation authority. Installed
//! bytes are verified before publication and kept separate from runtime profiles.
pub(crate) mod deploy;
pub(super) mod gc_plan;

use bundle_core::{Result, validate_id};
use bundle_format::Package;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
use tempfile::{Builder, NamedTempFile};

// Bound local metadata, not packages: real applications can be very large.
const MAX_REGISTRY: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub digest: String,
    pub publisher: Option<String>,
}
impl Revision {
    pub fn from_package(p: &Package) -> Self {
        Self {
            digest: p.key(),
            publisher: p.publisher.as_ref().map(super::super::fingerprint),
        }
    }
    fn validate(&self) -> Result<()> {
        if !is_digest(&self.digest) || self.publisher.as_ref().is_some_and(|s| !is_digest(s)) {
            return Err("invalid revision in app registry".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub active: Revision,
    pub previous: Option<Revision>,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    version: u32,
    #[serde(deserialize_with = "unique_apps")]
    apps: BTreeMap<String, Entry>,
}

fn unique_apps<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<BTreeMap<String, Entry>, D::Error> {
    struct Visitor;
    impl<'de> de::Visitor<'de> for Visitor {
        type Value = BTreeMap<String, Entry>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("registry app object with unique IDs")
        }
        fn visit_map<A: de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut apps = BTreeMap::new();
            while let Some((id, entry)) = map.next_entry()? {
                if apps.insert(id, entry).is_some() {
                    return Err(de::Error::custom("duplicate application ID in registry"));
                }
            }
            Ok(apps)
        }
    }
    input.deserialize_map(Visitor)
}

pub fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn private_dir(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    Ok(check_private(path)?)
}
fn check_private(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    // SAFETY: geteuid() takes no arguments.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "expected a private user-owned directory: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}
pub(super) fn data_home() -> Result<PathBuf> {
    env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/share"))
        })
        .ok_or_else(|| "missing XDG data home".into())
}
fn plain_read(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_PATH)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular file",
        ));
    }
    File::open(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

fn registry_bytes(root: &Path) -> Result<Option<Vec<u8>>> {
    let mut f = match plain_read(&root.join("registry.json")) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = vec![];
    (&mut f).take(MAX_REGISTRY + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REGISTRY {
        return Err("registry too large".into());
    }
    Ok(Some(bytes))
}

fn parse_registry(bytes: Option<&[u8]>) -> Result<Registry> {
    let Some(bytes) = bytes else {
        return Ok(Registry {
            version: 1,
            apps: BTreeMap::new(),
        });
    };
    let registry: Registry = serde_json::from_slice(bytes)?;
    if registry.version != 1 {
        return Err("unsupported app registry version".into());
    }
    for (id, entry) in &registry.apps {
        validate_id(id)?;
        entry.active.validate()?;
        if let Some(previous) = &entry.previous {
            previous.validate()?;
            if previous.publisher != entry.active.publisher
                || previous.digest == entry.active.digest
            {
                return Err("inconsistent registration history".into());
            }
        }
    }
    Ok(registry)
}

fn read_registry(root: &Path) -> Result<Registry> {
    parse_registry(registry_bytes(root)?.as_deref())
}

pub fn audit() -> Result<Value> {
    let root = data_home()?.join("bundle-store");
    match check_private(&root) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(json!({"schema": 1, "apps": []}));
        }
        Err(e) => return Err(e.into()),
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&root)?;
    directory.lock_shared()?;
    let registry = read_registry(&root)?;
    let objects = root.join("objects");
    let condition = match check_private(&objects) {
        Ok(()) => "ok",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
        Err(_) => "unreadable",
    };
    let apps: Vec<_> = registry
        .apps
        .iter()
        .map(|(id, e)| {
            json!({"id": id, "active": audit_revision(id, &e.active, &objects, condition),
            "previous": e.previous.as_ref().map(|r| audit_revision(id, r, &objects, condition))})
        })
        .collect();
    Ok(json!({"schema": 1, "apps": apps}))
}

fn audit_revision(id: &str, revision: &Revision, root: &Path, tree: &'static str) -> Value {
    let (integrity, trust) = if tree == "ok" {
        match plain_read(&root.join(&revision.digest)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => ("missing", "not_checked"),
            Err(e)
                if e.kind() == io::ErrorKind::InvalidData
                    || e.raw_os_error() == Some(libc::ELOOP) =>
            {
                ("invalid", "not_checked")
            }
            Err(_) => ("unreadable", "not_checked"),
            Ok(mut f) => match bundle_runtime::verify(&mut f) {
                Ok(p) if p.manifest.id == id && Revision::from_package(&p) == *revision => (
                    "ok",
                    bundle_runtime::publisher_status(&p).unwrap_or("unavailable"),
                ),
                Ok(_) => ("invalid", "not_checked"),
                // A failed verifier can also mean a missing host dependency.
                // Do not assert damage nor trust without sufficient evidence.
                Err(_) => ("verification_failed", "not_checked"),
            },
        }
    } else {
        (tree, "not_checked")
    };
    json!({"digest":revision.digest,"integrity":integrity,"trust":trust})
}

pub struct Store {
    root: PathBuf,
    objects: PathBuf,
    directory: File, // owns the flock until the Store is dropped
    registry: Registry,
}
impl Store {
    pub fn open() -> Result<Self> {
        let parent = data_home()?;
        fs::create_dir_all(&parent)?;
        let root = parent.canonicalize()?.join("bundle-store");
        private_dir(&root)?;
        let directory = File::open(&root)?;
        directory.lock()?;
        let objects = root.join("objects");
        private_dir(&objects)?;
        let registry = read_registry(&root)?;
        Ok(Self {
            root,
            objects,
            directory,
            registry,
        })
    }
    /// Read a coherent registry under a shared lock without creating any directories.
    pub fn with_read<T>(read: impl FnOnce(Option<&Self>) -> Result<T>) -> Result<T> {
        let root = data_home()?.join("bundle-store");
        match check_private(&root) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return read(None),
            Err(e) => return Err(e.into()),
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&root)?;
        directory.lock_shared()?;
        let registry = read_registry(&root)?;
        let store = Self {
            objects: root.join("objects"),
            root,
            directory,
            registry,
        };
        read(Some(&store))
    }

    pub fn open_revision(&self, revision: &Revision) -> io::Result<File> {
        if !is_digest(&revision.digest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid revision digest",
            ));
        }
        check_private(&self.objects)?;
        plain_read(&self.path(revision))
    }

    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.registry.apps
    }
    pub fn get(&self, id: &str) -> Result<&Entry> {
        validate_id(id)?;
        self.registry
            .apps
            .get(id)
            .ok_or_else(|| format!("application is not installed: {id}").into())
    }
    pub fn path(&self, r: &Revision) -> PathBuf {
        self.objects.join(&r.digest)
    }

    pub fn verify_revision(&self, id: &str, r: &Revision) -> Result<(File, Package)> {
        let mut f = self.open_revision(r)?;
        let p = bundle_runtime::verify(&mut f)?;
        if p.manifest.id != id || Revision::from_package(&p) != *r {
            return Err("installed object does not match app registry".into());
        }
        f.rewind()?;
        Ok((f, p))
    }
    pub fn load(&self, id: &str, r: &Revision) -> Result<(File, Package)> {
        let (f, p) = self.verify_revision(id, r)?;
        bundle_runtime::require_trust(&p)?;
        Ok((f, p))
    }
    // The source may disappear as soon as we return. Never register its path.
    fn stage(&self, path: &Path) -> Result<(NamedTempFile, Package)> {
        let mut source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        self.stage_open(&mut source)
    }
    fn stage_open(&self, source: &mut File) -> Result<(NamedTempFile, Package)> {
        source.rewind()?;
        let meta = source.metadata()?;
        if !meta.is_file() {
            return Err("expected regular package file".into());
        }
        let mut out = Builder::new()
            .prefix(".incoming-")
            .tempfile_in(&self.objects)?;
        if io::copy(
            &mut source.take(meta.len().saturating_add(1)),
            out.as_file_mut(),
        )? != meta.len()
        {
            return Err("package length changed during copy".into());
        }
        let p = bundle_runtime::verify(out.as_file_mut())?;
        bundle_runtime::require_trust(&p)?;
        Ok((out, p))
    }
    fn publish(&self, id: &str, r: &Revision, temp: NamedTempFile) -> Result<()> {
        let dest = self.path(r);
        match dest.try_exists()? {
            true => {
                self.load(id, r)?;
            }
            false => {
                temp.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o400))?;
                temp.as_file().sync_all()?;
                temp.persist_noclobber(dest)?;
                File::open(&self.objects)?.sync_all()?;
            }
        }
        Ok(())
    }
    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.registry)?;
        if bytes.len() as u64 >= MAX_REGISTRY {
            return Err("registry too large".into());
        }
        let mut out = Builder::new()
            .prefix(".registry-")
            .tempfile_in(&self.root)?;
        out.write_all(&bytes)?;
        out.write_all(b"\n")?;
        out.as_file().sync_all()?;
        out.persist(self.root.join("registry.json"))?;
        self.directory
            .sync_all()
            .map_err(|e| format!("registry renamed, cannot confirm durability: {e}"))?;
        Ok(())
    }
    pub fn install(
        &mut self,
        path: &Path,
        target: Option<&str>,
        allow_unsigned: bool,
        from: Option<&str>,
    ) -> Result<String> {
        if let Some(id) = target {
            let existing = self.get(id)?;
            if from.is_some_and(|h| h != existing.active.digest) {
                return Err("active version changed; nothing updated".into());
            }
            self.load(id, &existing.active)?;
        }
        let (tmp, p) = self.stage(path)?;
        let id = p.manifest.id.clone();
        if target.is_some_and(|expected| expected != id) {
            return Err("update has a different application ID".into());
        }
        let next = Revision::from_package(&p);
        let previous = self.registry.apps.get(&id).cloned();
        if let Some(old) = &previous {
            if old.active == next {
                self.load(&id, &next)?;
                return Ok(id);
            }
            if target.is_none() {
                return Err("app already installed; use app update".into());
            }
            if old.active.publisher != next.publisher {
                return Err("cannot change publisher of installed app".into());
            }
            if next.publisher.is_none() && !allow_unsigned {
                return Err("unsigned update has no authenticated publisher; inspect it and explicitly pass --allow-unsigned".into());
            }
        }
        self.publish(&id, &next, tmp)?;
        self.registry.apps.insert(
            id.clone(),
            Entry {
                active: next,
                previous: previous.map(|e| e.active),
            },
        );
        self.save()?;
        Ok(id)
    }
    pub fn rollback(&mut self, id: &str) -> Result<()> {
        let prev = self
            .get(id)?
            .previous
            .clone()
            .ok_or("no previous version")?;
        self.load(id, &prev)?;
        let e = self.registry.apps.get_mut(id).expect("validated entry");
        e.previous = Some(std::mem::replace(&mut e.active, prev));
        self.save()
    }
    pub fn remove(&mut self, id: &str) -> Result<()> {
        self.get(id)?;
        self.registry.apps.remove(id);
        self.save()
    }
    pub fn gc(&self) -> Result<usize> {
        // Never inspect/remove runtime profiles or manually named user files.
        let reachable: BTreeSet<&str> = self
            .entries()
            .values()
            .flat_map(|e| std::iter::once(&e.active).chain(&e.previous))
            .map(|r| r.digest.as_str())
            .collect();
        let mut removed = 0;
        for entry in fs::read_dir(&self.objects)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && ((is_digest(s) && !reachable.contains(s)) || s.starts_with(".incoming-"))
                && entry.file_type()?.is_file()
            {
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        if removed > 0 {
            File::open(&self.objects)?.sync_all()?;
        }
        // Atomic registry writes can leave only a staging file after interruption.
        for e in fs::read_dir(&self.root)? {
            let e = e?;
            if e.file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(".registry-"))
                && e.file_type()?.is_file()
            {
                fs::remove_file(e.path())?;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod registry_decode_tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_duplicate_registry_fields_and_apps() {
        let revision = |digest: char| {
            format!(
                r#"{{"active":{{"digest":"{}","publisher":null}},"previous":null}}"#,
                digest.to_string().repeat(64)
            )
        };
        let a = revision('a');
        let b = revision('b');
        let good =
            format!(r#"{{"version":1,"apps":{{"org.example.Alpha":{a},"org.example.Beta":{b}}}}}"#);
        assert_eq!(parse_registry(Some(good.as_bytes())).unwrap().apps.len(), 2);
        let duplicate_app = format!(
            r#"{{"version":1,"apps":{{"org.example.Alpha":{a},"org.example.Alpha":{b}}}}}"#
        );
        let error = parse_registry(Some(duplicate_app.as_bytes())).unwrap_err();
        assert!(error.to_string().contains("duplicate application ID"));
        for duplicate in [
            br#"{"version":1,"apps":{},"apps":{}}"#.as_slice(),
            br#"{"version":1,"version":1,"apps":{}}"#.as_slice(),
        ] {
            let error = parse_registry(Some(duplicate)).unwrap_err();
            assert!(error.to_string().contains("duplicate field"));
        }
    }
}

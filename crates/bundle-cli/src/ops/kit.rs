//! Local kit assembly; no executables are run or publisher state changed.
use super::{
    deploy::{Inputs, Kit, KitApp, MAX_APPS, MAX_KIT, SCHEMA, check_package, hash, open_regular},
    policy::Policy,
};
use bundle_core::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{CString, OsStr, OsString},
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

const USAGE: &str = "bundle ops kit build OUT --policy POLICY -- FILE...\nbundle ops kit inspect KIT --policy POLICY --json\n\
bundle ops kit export-installed OUT --policy POLICY --selection SELECTION";
const MAX_PACKAGE_BYTES: u64 = 4 << 30;
const MAX_TOTAL_BYTES: u64 = 16 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileStamp {
    bytes: u64,
    device: u64,
    inode: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl FileStamp {
    pub(super) fn read(file: &File) -> io::Result<Self> {
        let m = file.metadata()?;
        Ok(Self {
            bytes: m.len(),
            device: m.dev(),
            inode: m.ino(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }
    pub(super) fn len(self) -> u64 {
        self.bytes
    }
}

pub(super) fn include_size(total: &mut u64, bytes: u64) -> Result<()> {
    if !(64..=MAX_PACKAGE_BYTES).contains(&bytes) {
        return Err("kit member size outside 64 bytes to 4 GiB".into());
    }
    *total = total
        .checked_add(bytes)
        .filter(|&n| n <= MAX_TOTAL_BYTES)
        .ok_or("kit package bytes exceed 16 GiB")?;
    Ok(())
}

#[derive(Serialize)]
pub(super) struct Report {
    schema: u32,
    scope: &'static str,
    pub(super) kit_sha256: String,
    pub(super) policy_sha256: String,
    pub(super) apps: Vec<AppReport>,
}
#[derive(Serialize, PartialEq, Eq)]
pub(super) struct AppReport {
    pub(super) id: String,
    pub(super) digest: String,
    pub(super) publisher: String,
    pub(super) file: String,
    pub(super) package_bytes: u64,
    pub(super) file_sha256: String,
}

fn report(inputs: &mut Inputs<'_>) -> Result<Report> {
    let mut apps = Vec::new();
    for c in &mut inputs.packages {
        if FileStamp::read(&c.file)? != c.stamp {
            return Err("kit member changed before reporting".into());
        }
        let mut digest = Sha256::new();
        if io::copy(&mut (&mut c.file).take(c.bytes + 1), &mut digest)? != c.bytes
            || FileStamp::read(&c.file)? != c.stamp
        {
            return Err("kit member changed while calculating its file SHA-256".into());
        }
        let package = &c.package;
        let digest_key = package.key();
        apps.push(AppReport {
            id: package.manifest.id.clone(),
            file: format!("{digest_key}.bundle"),
            digest: digest_key,
            publisher: crate::fingerprint(
                package
                    .publisher
                    .as_ref()
                    .ok_or("missing signed publisher")?,
            ),
            package_bytes: c.bytes,
            file_sha256: format!("{:x}", digest.finalize()),
        });
    }
    Ok(Report {
        schema: SCHEMA,
        scope: "user",
        kit_sha256: inputs.kit_sha256.clone(),
        policy_sha256: inputs.policy_sha256.clone(),
        apps,
    })
}

pub(super) fn verify_live(inputs: &Inputs<'_>) -> Result<()> {
    inputs.check_metadata()?;
    for c in &inputs.packages {
        if FileStamp::read(&c.file)? != c.stamp {
            return Err("kit member changed before final verification".into());
        }
        check_package(&inputs.policy, &c.package.manifest.id, &c.package)?;
    }
    Ok(())
}

pub(super) fn parent_path(path: &Path) -> Result<(&Path, &OsStr)> {
    let name = path.file_name().ok_or("supply a named output directory")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((parent, name))
}

pub(super) fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub(super) fn publish(parent: &File, staged: &OsStr, output: &OsStr) -> Result<()> {
    let staged = CString::new(staged.as_bytes())?;
    let output = CString::new(output.as_bytes())?;
    // SAFETY: both C strings and the same open directory descriptor remain
    // live for the synchronous call. Names do not contain slash components.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            parent.as_raw_fd(),
            staged.as_ptr(),
            parent.as_raw_fd(),
            output.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

pub(super) fn open_output(output: &Path) -> Result<(File, OsString)> {
    let (parent, name) = parent_path(output)?;
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    let meta = parent.metadata()?;
    // SAFETY: geteuid takes no arguments.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(
            "output parent must be user-owned and not writable by group or other users".into(),
        );
    }
    match fs::symlink_metadata(fd_path(&parent).join(name)) {
        Ok(_) => return Err("output already exists".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok((parent, name.to_owned()))
}

fn private_stage(parent: &File, prefix: &str) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(fd_path(parent))
}

pub(super) fn begin_output(
    output: &Path,
    prefix: &str,
) -> Result<(File, OsString, tempfile::TempDir)> {
    let (parent, name) = open_output(output)?;
    let stage = private_stage(&parent, prefix)?;
    Ok((parent, name, stage))
}

// Canonicalize existing ancestors (including symlinks) and normalize a
// missing suffix without creating it. Relative symlink targets resolve
// against their actual parent. The recursion cap makes loops fail closed.
pub(super) fn resolved_path(path: &Path, remaining_links: u32) -> Result<PathBuf> {
    if remaining_links == 0 {
        return Err("too many symlinks while resolving protected paths".into());
    }
    let mut current = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        env::current_dir()?
    };
    for component in path.components() {
        match component {
            Component::RootDir => current = PathBuf::from("/"),
            Component::CurDir => (),
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(name) => {
                let next = current.join(name);
                match fs::symlink_metadata(&next) {
                    Ok(m) if m.is_symlink() => {
                        current = resolved_path(
                            &current.join(fs::read_link(&next)?),
                            remaining_links - 1,
                        )?
                    }
                    Ok(_) => current = next,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => current = next,
                    Err(e) => return Err(e.into()),
                }
            }
            _ => return Err("expected a Unix path".into()),
        }
    }
    Ok(current)
}

pub(super) fn overlaps(destination: &Path, protected: &Path) -> Result<bool> {
    if destination.starts_with(protected) || protected.starts_with(destination) {
        return Ok(true);
    }
    // A bind-mount alias may reach the same already existing root without
    // sharing its lexical ancestry. Directory identities catch that case.
    let meta = match protected.metadata() {
        Ok(m) if m.is_dir() => m,
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    for parent in destination.ancestors().skip(1) {
        let p = parent.metadata()?;
        if p.dev() == meta.dev() && p.ino() == meta.ino() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn reject_persistent_destination(destination: &Path) -> Result<()> {
    let absolute = |name| {
        env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let home = absolute("HOME");
    for (var, fallback) in [
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_RUNTIME_DIR", ""),
    ] {
        let path = absolute(var).or_else(|| {
            if fallback.is_empty() {
                // SAFETY: geteuid takes no arguments.
                Some(PathBuf::from(format!("/run/user/{}", unsafe {
                    libc::geteuid()
                })))
            } else {
                home.as_ref().map(|home| home.join(fallback))
            }
        });
        if let Some(path) = path {
            let protected = resolved_path(&path, 32)?;
            if overlaps(destination, &protected)? {
                return Err("output must be outside resolved XDG data, state, config, cache and runtime roots".into());
            }
        }
    }
    Ok(())
}

// The established signature verifier uses short-lived system temporary
// files. Check its *prospective* child path without creating an entry.
fn verification_scratch_probe() -> Result<PathBuf> {
    Ok(env::temp_dir()
        .canonicalize()?
        .join(".bundle-signature-scratch"))
}

pub(super) fn check_verifier_scratch() -> Result<()> {
    reject_persistent_destination(&verification_scratch_probe()?)
}

pub(super) struct Envelope {
    parent: File,
    name: OsString,
    destination: PathBuf,
    stage: Option<tempfile::TempDir>,
    renamed: bool,
}
impl Envelope {
    /// Validate without creating the destination or temporary data.
    pub(super) fn new(output: &Path) -> Result<Self> {
        let (parent, name) = open_output(output)?;
        let destination = fd_path(&parent).canonicalize()?.join(&name);
        reject_persistent_destination(&destination)?;
        check_verifier_scratch()?;
        Ok(Self {
            parent,
            name,
            destination,
            stage: None,
            renamed: false,
        })
    }
    /// Call before creating the stage. Input is an existing named local item.
    pub(super) fn reject_overlap(&self, input: &Path) -> Result<()> {
        let input = input.canonicalize()?;
        if overlaps(&self.destination, &input)? {
            return Err("output must not overlap a resolved input".into());
        }
        if overlaps(&verification_scratch_probe()?, &input)? {
            return Err("temporary directory must be outside the resolved inputs".into());
        }
        Ok(())
    }
    pub(super) fn stage(&mut self) -> Result<&Path> {
        if self.renamed {
            return Err("envelope already published".into());
        }
        if self.stage.is_none() {
            self.validate_destination()?;
            self.stage = Some(private_stage(&self.parent, ".bundle-envelope-")?);
        }
        Ok(self.stage.as_ref().expect("stage allocated").path())
    }
    fn validate_destination(&self) -> Result<()> {
        if fd_path(&self.parent).canonicalize()?.join(&self.name) != self.destination {
            return Err("output parent moved before publication".into());
        }
        reject_persistent_destination(&self.destination)
    }
    /// Persist staging metadata before taking any Store/publisher locks.
    pub(super) fn sync_stage(&self) -> Result<()> {
        File::open(self.stage.as_ref().ok_or("missing output stage")?.path())?.sync_all()?;
        Ok(())
    }
    /// Short commit; sync_stage first and finish outside unrelated locks.
    pub(super) fn rename(&mut self) -> Result<()> {
        let stage = self.stage.as_ref().ok_or("missing output stage")?;
        self.validate_destination()?;
        let name = stage
            .path()
            .file_name()
            .ok_or("missing stage directory name")?;
        publish(&self.parent, name, &self.name)?;
        let _ = self
            .stage
            .take()
            .expect("stage present during rename")
            .keep();
        self.renamed = true;
        Ok(())
    }
    pub(super) fn finish(self) -> Result<()> {
        if !self.renamed {
            return Err("output not published".into());
        }
        self.parent.sync_all().map_err(|e|format!("output already published, but persistence after power loss could not be confirmed: {e}").into())
    }
}

impl Drop for Envelope {
    fn drop(&mut self) {
        // TempDir has an anchored /proc/self/fd/<parent> path. Clean up
        // the owned stage *while* the directory descriptor is still open.
        // After successful rename the stage has already been disarmed.
        drop(self.stage.take());
    }
}

pub(super) fn prepare_member(
    source: &mut File,
    stamp: FileStamp,
    directory: &Path,
    policy: &Policy,
) -> Result<(tempfile::NamedTempFile, bundle_format::Package)> {
    // Apply the same recognized tree-only geometry bound before any
    // member staging, including catalog callers. Retain the existing kit
    // stamp and full private staged verification for every format.
    let observed = source.metadata()?;
    let tree_layout = bundle_format::preflight_tree_copy(source, &observed)?;
    if let Some(layout) = &tree_layout
        && (layout.observed_len() != stamp.len() || FileStamp::read(source)? != stamp)
    {
        return Err("tree-v1 kit source changed before copying".into());
    }
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    if let Some(layout) = &tree_layout {
        layout.copy_bounded(source, temporary.as_file_mut())?;
        if FileStamp::read(source)? != stamp {
            return Err("package source changed during copying".into());
        }
    } else if io::copy(
        &mut (&mut *source).take(stamp.len() + 1),
        temporary.as_file_mut(),
    )? != stamp.len()
        || FileStamp::read(source)? != stamp
    {
        return Err("package source changed during copying".into());
    }
    let p = bundle_runtime::verify(temporary.as_file_mut())?;
    if let Some(layout) = tree_layout {
        layout.check_verified(&p)?;
    }
    check_package(policy, &p.manifest.id, &p)?;
    Ok((temporary, p))
}

pub(super) fn stage_kit<'a>(
    stage: &Path,
    policy_path: &'a Path,
    paths: &[OsString],
) -> Result<(Inputs<'a>, Report)> {
    if paths.is_empty() || paths.len() > MAX_APPS {
        return Err("kit requires one to 128 explicit source files".into());
    }
    let (policy, original_policy) = Policy::load_with_bytes(policy_path)?;
    let mut total: u64 = 0;
    let mut sources = Vec::new();
    for path in paths {
        if path.as_bytes().windows(3).any(|w| w == b"://") {
            return Err("kit input must be a local file, not a URL".into());
        }
        let source = open_regular(Path::new(path))?;
        let stamp = FileStamp::read(&source)?;
        include_size(&mut total, stamp.len())?;
        sources.push((source, stamp));
    }
    stage_open_kit(stage, policy_path, &policy, &original_policy, sources)
}

pub(super) fn stage_open_kit<'a>(
    stage: &Path,
    policy_path: &'a Path,
    policy: &Policy,
    original_policy: &[u8],
    sources: Vec<(File, FileStamp)>,
) -> Result<(Inputs<'a>, Report)> {
    if sources.is_empty() || sources.len() > MAX_APPS {
        return Err("kit requires one to 128 explicit source files".into());
    }
    let mut total = 0;
    for (file, stamp) in &sources {
        include_size(&mut total, stamp.len())?;
        if FileStamp::read(file)? != *stamp {
            return Err("kit input changed before copying".into());
        }
    }
    let mut apps = BTreeMap::new();
    let mut digests = BTreeSet::new();
    for (mut source, stamp) in sources {
        let (temp, p) = prepare_member(&mut source, stamp, stage, policy)?;
        let id = p.manifest.id.clone();
        let digest = p.key();
        if apps.contains_key(&id) || !digests.insert(digest.clone()) {
            return Err("duplicate application ID or digest in kit inputs".into());
        }
        let publisher = crate::fingerprint(p.publisher.as_ref().ok_or("missing signed publisher")?);
        temp.as_file()
            .set_permissions(Permissions::from_mode(0o400))?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(stage.join(format!("{digest}.bundle")))?;
        apps.insert(
            id.clone(),
            KitApp {
                id,
                digest,
                publisher,
            },
        );
    }
    let mut bytes = serde_json::to_vec(&Kit {
        schema: SCHEMA,
        apps: apps.into_values().collect(),
    })?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_KIT {
        return Err("kit manifest exceeds limit".into());
    }
    let mut manifest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(stage.join("kit.json"))?;
    manifest.write_all(&bytes)?;
    manifest.sync_all()?;
    File::open(stage)?.sync_all()?;
    // Reuse the same strict verifier as deploy for the complete staged kit;
    // this also verifies that the now-canonical filenames match their bytes.
    let mut inputs = Inputs::open_for_inspect(stage, policy_path)?;
    if hash(original_policy) != inputs.policy_sha256 {
        return Err("policy changed while building kit".into());
    }
    let report = report(&mut inputs)?;
    Ok((inputs, report))
}

pub(super) fn build_checked(
    output: &Path,
    policy_path: &Path,
    paths: &[OsString],
    check_report: impl FnOnce(&Report) -> Result<()>,
    recheck: impl FnOnce() -> Result<()>,
) -> Result<Report> {
    let (parent, name, stage) = begin_output(output, ".bundle-kit-")?;
    let (inputs, report) = stage_kit(stage.path(), policy_path, paths)?;
    check_report(&report)?;
    let stage_name = stage
        .path()
        .file_name()
        .ok_or("missing stage directory name")?;
    bundle_runtime::with_existing_publisher_lock(|| {
        verify_live(&inputs)?;
        recheck()?;
        publish(&parent, stage_name, &name)
    })?;
    let _published_stage = stage.keep();
    parent.sync_all().map_err(|e| {
        format!(
            "kit already published, but persistence after power loss could not be confirmed: {e}"
        )
    })?;
    Ok(report)
}

fn build(output: &Path, policy_path: &Path, paths: &[OsString]) -> Result<Report> {
    build_checked(output, policy_path, paths, |_| Ok(()), || Ok(()))
}

fn inspect(kit: &Path, policy: &Path) -> Result<Report> {
    let mut inputs = Inputs::open_for_inspect(kit, policy)?;
    let report = report(&mut inputs)?;
    bundle_runtime::with_existing_publisher_lock(|| verify_live(&inputs))?;
    Ok(report)
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    let report = match args {
        [] => {
            println!("{USAGE}");
            return Ok(());
        }
        [help] if help == "--help" || help == "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        [verb, out, flag, policy, sep, inputs @ ..]
            if verb == "build" && flag == "--policy" && sep == "--" =>
        {
            build(Path::new(out), Path::new(policy), inputs)?
        }
        [verb, kit, flag, policy, format]
            if verb == "inspect" && flag == "--policy" && format == "--json" =>
        {
            inspect(Path::new(kit), Path::new(policy))?
        }
        _ => return Err(USAGE.into()),
    };
    super::output(&report, 0)
}

#[cfg(test)]
mod envelope_tests {
    use super::*;

    #[test]
    fn failed_publication_cleans_owned_stage_but_not_existing_output() {
        let lab = tempfile::tempdir().unwrap();
        let out = lab.path().join("out");
        let mut e = Envelope::new(&out).unwrap();
        let stage = e.stage().unwrap().to_owned();
        fs::write(stage.join("private"), b"test staged file").unwrap();
        e.sync_stage().unwrap();
        // Another ordinary operation legitimately claimed OUT first.
        fs::create_dir(&out).unwrap();
        fs::write(out.join("retained"), b"existing").unwrap();
        assert!(e.rename().is_err());
        let physical = stage.canonicalize().unwrap();
        drop(e);
        assert!(!physical.exists());
        assert_eq!(fs::read(out.join("retained")).unwrap(), b"existing");
    }
}

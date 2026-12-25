//! Bounded two-pass deterministic authoring. The canonical index is fixed
//! only after scanning/validating the entire source and hashing each retained
//! file. The second pass copies the very same FDs and checks each hash again.
use super::{
    PackError as E, PackResult as Result,
    native::{self, ProcFd, Route, Stamp},
};
use bundle_fs::tree::{self, RecordKind, RecordSpec};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::File,
    io::{ErrorKind, Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, PermissionsExt},
    },
    path::Path,
};

type Inode = ((u32, u32), u64);

struct Node {
    path: String,
    name: CString,
    parent: Option<usize>,
    file: File,
    stamp: Stamp,
    children: Option<Vec<String>>,
}

struct Source {
    route: Route,
    root: Stamp,
    root_names: Vec<String>,
    nodes: Vec<Node>,
    inodes: BTreeSet<Inode>,
    dirs: BTreeSet<Inode>,
    discovered: usize,
    data_bytes: u64,
    path_bytes: usize,
}

impl Source {
    fn open(path: &Path, proc: &ProcFd) -> Result<Self> {
        let route = Route::open(path)?;
        let root = Stamp::fd(route.end())?;
        root.source_entry(route.end_id())?;
        if !root.is_dir() {
            return Err(E::UnsupportedEntry);
        }
        let mut this = Self {
            route,
            root,
            root_names: Vec::new(),
            nodes: Vec::new(),
            inodes: BTreeSet::from([root.id.inode()]),
            dirs: BTreeSet::from([root.id.inode()]),
            discovered: 0,
            data_bytes: 0,
            path_bytes: 0,
        };
        this.root_names = this.walk(None, "", proc)?;
        if this.nodes.is_empty() || this.nodes.len() != this.discovered {
            return Err(E::Bounds);
        }
        this.validate()?;
        Ok(this)
    }

    fn directory(&self, index: Option<usize>) -> (&File, Stamp) {
        match index {
            None => (self.route.end(), self.root),
            Some(index) => {
                let node = &self.nodes[index];
                (&node.file, node.stamp)
            }
        }
    }

    fn check_dir(&self, parent: Option<usize>) -> Result<()> {
        match parent {
            None => {
                self.route.current()?;
                self.root.check(self.route.end())
            }
            Some(index) => self.check_node(index),
        }
    }

    fn check_node(&self, index: usize) -> Result<()> {
        let node = &self.nodes[index];
        let (parent, stamp) = self.directory(node.parent);
        stamp.check(parent)?;
        node.stamp.check_named(parent, &node.name, &node.file)
    }

    fn checked_path(&mut self, prefix: &str, name: &str) -> Result<String> {
        let bytes = prefix
            .len()
            .checked_add(name.len())
            .and_then(|n| n.checked_add((!prefix.is_empty()) as usize))
            .ok_or(E::Bounds)?;
        if bytes > tree::MAX_PATH_BYTES {
            return Err(E::Bounds);
        }
        self.path_bytes = self
            .path_bytes
            .checked_add(bytes)
            .filter(|n| *n <= tree::MAX_TOTAL_PATH_BYTES)
            .ok_or(E::Bounds)?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        tree::validate_path(&path)?;
        Ok(path)
    }

    fn walk(&mut self, parent: Option<usize>, prefix: &str, proc: &ProcFd) -> Result<Vec<String>> {
        self.check_dir(parent)?;
        let (dir, stamp) = self.directory(parent);
        let remaining = tree::MAX_ENTRIES
            .checked_sub(self.discovered)
            .ok_or(E::Bounds)?;
        let path_budget = tree::MAX_TOTAL_PATH_BYTES
            .checked_sub(self.path_bytes)
            .ok_or(E::Bounds)?;
        let listing = native::names(dir, stamp, remaining, prefix.len(), path_budget)?;
        // Reserve ALL discovered siblings before descending. A deep branch
        // cannot collect a separate maximum-sized listing at each level.
        self.discovered = self
            .discovered
            .checked_add(listing.len())
            .filter(|n| *n <= tree::MAX_ENTRIES)
            .ok_or(E::Bounds)?;
        let paths = listing
            .iter()
            .map(|name| self.checked_path(prefix, name))
            .collect::<Result<Vec<_>>>()?;
        for (name, path) in listing.iter().zip(paths) {
            if self.nodes.len() >= self.discovered {
                return Err(E::Bounds);
            }
            let leaf = native::leaf(name.as_bytes())?;
            self.check_dir(parent)?;
            let (pin, stamp) = {
                let (dir, _) = self.directory(parent);
                native::pin_source(dir, &leaf, self.root.id)?
            };
            if !self.inodes.insert(stamp.id.inode()) {
                return Err(E::UnsupportedEntry);
            }
            let directory = stamp.is_dir();
            let file = if directory {
                self.dirs.insert(stamp.id.inode());
                pin
            } else {
                self.data_bytes = self
                    .data_bytes
                    .checked_add(stamp.bytes)
                    .filter(|n| *n <= tree::MAX_DATA_BYTES)
                    .ok_or(E::Bounds)?;
                // Classify and bound before any file-data open.
                let file = proc.regular_reader(&pin, stamp)?;
                let (dir, _) = self.directory(parent);
                stamp.check_named(dir, &leaf, &file)?;
                file
            };
            let index = self.nodes.len();
            self.nodes.push(Node {
                path: path.clone(),
                name: leaf,
                parent,
                file,
                stamp,
                children: None,
            });
            if directory {
                let names = self.walk(Some(index), &path, proc)?;
                self.nodes[index].children = Some(names);
            }
            self.check_node(index)?;
        }
        self.check_dir(parent)?;
        Ok(listing)
    }

    fn check_names(&self, index: Option<usize>, expected: &[String]) -> Result<()> {
        self.check_dir(index)?;
        let (dir, stamp) = self.directory(index);
        let prefix_bytes = index.map_or(0, |i| self.nodes[i].path.len());
        let exact_budget = expected.iter().try_fold(0usize, |sum, name| {
            sum.checked_add(prefix_bytes)
                .and_then(|n| n.checked_add((prefix_bytes != 0) as usize))
                .and_then(|n| n.checked_add(name.len()))
                .ok_or(E::Bounds)
        })?;
        let current = native::names(dir, stamp, expected.len(), prefix_bytes, exact_budget)
            .map_err(|e| {
                if matches!(e, E::Bounds) {
                    E::Changed
                } else {
                    e
                }
            })?;
        if current != expected {
            return Err(E::Changed);
        }
        self.check_dir(index)
    }

    fn validate(&self) -> Result<()> {
        // Named+held stamp, complete bounded directory sets, privilege
        // metadata, and a second named+held check. A path never substitutes
        // a new inode for the held descriptor.
        self.check_dir(None)?;
        for i in 0..self.nodes.len() {
            self.check_node(i)?;
        }
        self.check_names(None, &self.root_names)?;
        for (i, node) in self.nodes.iter().enumerate() {
            if node.stamp.is_dir() {
                self.check_names(Some(i), node.children.as_deref().ok_or(E::Changed)?)?;
            } else {
                native::security_metadata(&node.file, node.stamp)?;
            }
        }
        for i in 0..self.nodes.len() {
            self.check_node(i)?;
        }
        self.check_dir(None)
    }

    fn exclude_output(&self, parent: &Route) -> Result<()> {
        self.check_dir(None)?;
        parent.current()?;
        // Visible directory identities cannot prove absence of aliases
        // between distinct overlay views and their direct backing trees.
        // For the strict first profile do not accept cross-mount overlay I/O.
        if (native::overlay(self.route.end())? || native::overlay(parent.end())?)
            && self.root.id.mount != parent.end_id().mount
        {
            return Err(E::Overlap);
        }
        // Include ALL source directories, ignoring the mount ID for this
        // exclusion. A bind alias of an interior directory must not become
        // an output ancestor simply because its mount ID differs.
        if parent
            .identities()
            .any(|id| self.dirs.contains(&id.inode()))
        {
            return Err(E::Overlap);
        }
        parent.current()?;
        self.check_dir(None)
    }

    fn stream(&self, index: usize, mut sink: impl FnMut(&[u8]) -> Result<()>) -> Result<[u8; 32]> {
        let node = &self.nodes[index];
        if node.stamp.id.kind != libc::S_IFREG {
            return Err(E::UnsupportedEntry);
        }
        self.check_node(index)?;
        native::security_metadata(&node.file, node.stamp)?;
        let mut digest = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut offset = 0u64;
        while offset < node.stamp.bytes {
            // The exact preflight maximum makes this conversion bounded.
            let available = usize::try_from((node.stamp.bytes - offset).min(buf.len() as u64))
                .map_err(|_| E::Bounds)?;
            let count = read_at(&node.file, &mut buf[..available], offset)?;
            if count == 0 || count > available {
                return Err(E::Changed);
            }
            digest.update(&buf[..count]);
            sink(&buf[..count])?;
            offset += count as u64;
        }
        let mut tail = [0u8; 1];
        if read_at(&node.file, &mut tail, node.stamp.bytes)? != 0 {
            return Err(E::Changed);
        }
        native::security_metadata(&node.file, node.stamp)?;
        self.check_node(index)?;
        Ok(digest.finalize().into())
    }

    fn specs(&self, order: &[usize]) -> Result<Vec<RecordSpec>> {
        let mut specs = Vec::with_capacity(order.len());
        for &index in order {
            let node = &self.nodes[index];
            let kind = if node.stamp.is_dir() {
                RecordKind::Directory
            } else {
                RecordKind::File {
                    // Any executable bit is intentional; the resulting
                    // image stores only regular 0644 or 0755, never source
                    // ownership, mode extras or security metadata.
                    executable: node.stamp.mode & 0o111 != 0,
                    len: node.stamp.bytes,
                    digest: self.stream(index, |_| Ok(()))?,
                }
            };
            specs.push(RecordSpec {
                path: node.path.clone(),
                kind,
            });
        }
        Ok(specs)
    }
}

fn read_at(file: &File, bytes: &mut [u8], offset: u64) -> Result<usize> {
    loop {
        match file.read_at(bytes, offset) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(E::Source),
        }
    }
}

struct Output<'p> {
    parent: &'p Route,
    name: CString,
    file: File,
    original: Stamp,
    written: u64,
    readonly: bool,
}

impl<'p> Output<'p> {
    fn create(
        parent: &'p Route,
        name: CString,
        source: &Source,
        authority: &impl Fn() -> Result<()>,
    ) -> Result<Self> {
        source.validate()?;
        source.exclude_output(parent)?;
        authority()?;
        let (file, stamp) = native::create_output(parent, &name)?;
        authority()?;
        let output = Self {
            parent,
            name,
            file,
            original: stamp,
            written: 0,
            readonly: false,
        };
        output.current()?;
        source.exclude_output(output.parent)?;
        // Creation must not have changed any source namespace or inode.
        source.validate()?;
        Ok(output)
    }

    fn current(&self) -> Result<Stamp> {
        self.parent.current()?;
        let stamp = Stamp::fd(&self.file)?;
        if !self.original.same_regular_authority(stamp)
            || stamp.bytes != self.written
            || stamp.mode & 0o7777 != if self.readonly { 0o400 } else { 0o600 }
        {
            return Err(E::Changed);
        }
        stamp.check_named(self.parent.end(), &self.name, &self.file)?;
        self.parent.current()?;
        Ok(stamp)
    }

    fn write(&mut self, bytes: &[u8], image_size: u64) -> Result<()> {
        if self.readonly {
            return Err(E::Changed);
        }
        let after = self
            .written
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= image_size)
            .ok_or(E::Bounds)?;
        self.file.write_all(bytes).map_err(|_| E::Output)?;
        self.written = after;
        Ok(())
    }

    fn verify(&mut self, plan: &tree::Plan, proc: &ProcFd) -> Result<Stamp> {
        if self.readonly || self.written != plan.image_size() {
            return Err(E::Changed);
        }
        self.current()?;
        // Freeze our private staging name and obtain the exact read-only
        // inode before verifying the FD that will actually be returned.
        // This is NOT an fs seal against a malicious same-UID writer.
        self.file
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|_| E::Output)?;
        self.readonly = true;
        self.current()?;
        self.file.sync_all().map_err(|_| E::Output)?;
        let expected = self.current()?;
        let reader = proc.regular_reader(&self.file, expected)?;
        expected.check_named(self.parent.end(), &self.name, &reader)?;
        self.file = reader; // drop the only writable FD this packer owns
        self.file.rewind().map_err(|_| E::Output)?;
        let verified = tree::check_image(&mut self.file, plan.image_size())?;
        if verified.plan().header_index() != plan.header_index()
            || verified.plan().image_size() != plan.image_size()
        {
            return Err(E::Changed);
        }
        self.file.rewind().map_err(|_| E::Output)?;
        expected.check_named(self.parent.end(), &self.name, &self.file)?;
        if self.current()? != expected {
            return Err(E::Changed);
        }
        Ok(expected)
    }
}

fn output_location(output: &Path) -> Result<(Route, CString)> {
    // file_name() alone strips trailing separators and dot components.
    // Require an actual terminal file component in the caller's spelling.
    let raw = output.as_os_str().as_bytes();
    let name = raw.rsplit(|b| *b == b'/').next().ok_or(E::Path)?;
    let name = native::leaf(name)?;
    if output.file_name().map(|n| n.as_bytes()) != Some(name.to_bytes()) {
        return Err(E::Path);
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((Route::open(parent)?, name))
}

struct Prepared {
    source: Source,
    proc: ProcFd,
    order: Vec<usize>,
    specs: Vec<RecordSpec>,
    plan: tree::Plan,
}
impl Prepared {
    fn open(path: &Path) -> Result<Self> {
        let proc = ProcFd::open()?;
        let source = Source::open(path, &proc)?;
        // Keep parent indices stable; sort separate bounded indices by raw
        // UTF-8 bytes, exactly the codec's canonical record order.
        let mut order: Vec<_> = (0..source.nodes.len()).collect();
        order.sort_unstable_by(|a, b| {
            source.nodes[*a]
                .path
                .as_bytes()
                .cmp(source.nodes[*b].path.as_bytes())
        });
        source.validate()?;
        let specs = source.specs(&order)?;
        let (plan, _) = tree::encode_index(&specs)?;
        if plan.data_len() != source.data_bytes {
            return Err(E::Changed);
        }
        source.validate()?;
        Ok(Self {
            source,
            proc,
            order,
            specs,
            plan,
        })
    }

    fn write_image<'p>(
        &self,
        parent: &'p Route,
        name: CString,
        authority: impl Fn() -> Result<()>,
    ) -> Result<(Output<'p>, Stamp)> {
        self.source.validate()?;
        self.source.exclude_output(parent)?;
        let mut output = Output::create(parent, name, &self.source, &authority)?;
        output.write(self.plan.header_index(), self.plan.image_size())?;
        for (&index, record) in self.order.iter().zip(&self.specs) {
            if let RecordKind::File { digest, .. } = &record.kind {
                self.source.exclude_output(output.parent)?;
                authority()?;
                output.current()?;
                let actual = self
                    .source
                    .stream(index, |bytes| output.write(bytes, self.plan.image_size()))?;
                if &actual != digest {
                    return Err(E::Changed);
                }
                output.current()?;
                authority()?;
            }
        }
        self.source.validate()?;
        self.source.exclude_output(output.parent)?;
        authority()?;
        let verified = output.verify(&self.plan, &self.proc)?;
        self.source.validate()?;
        self.source.exclude_output(output.parent)?;
        authority()?;
        if output.current()? != verified {
            return Err(E::Changed);
        }
        Ok((output, verified))
    }
}

pub(super) fn author(source: &Path, output: &Path) -> Result<(File, tree::Plan)> {
    let prepared = Prepared::open(source)?;
    let (parent, name) = output_location(output)?;
    let (output, _) = prepared.write_image(&parent, name, || parent.current())?;
    Ok((output.file, prepared.plan))
}

/// Region obtained by the trusted caller's complete assembled-package
/// verification. This is geometry, not a trust token or a pathname.
pub struct ImageSection {
    pub offset: u64,
    pub size: u64,
}

/// Exact source plan, retained source descriptors, and final destination
/// authority. Construction performs no staging or destination write.
pub struct PreparedAuthor {
    prepared: Prepared,
    entry: String,
    parent: Route,
    parent_sync: File,
    parent_witness: Stamp,
    destination: CString,
}

impl PreparedAuthor {
    pub fn prepare(source: &Path, destination: &Path, entry: &str) -> bundle_core::Result<Self> {
        Ok(Self::open(source, destination, entry)?)
    }

    fn open(source: &Path, destination: &Path, entry: &str) -> Result<Self> {
        let prepared = Prepared::open(source)?;
        prepared.plan.require_entry(entry)?;
        let (parent, destination) = output_location(destination)?;
        prepared.source.exclude_output(&parent)?;
        let (parent_sync, parent_witness) = native::destination_parent(&parent)?;
        let result = Self {
            prepared,
            entry: entry.to_owned(),
            parent,
            parent_sync,
            parent_witness,
            destination,
        };
        result.before_stage()?;
        Ok(result)
    }

    pub fn plan(&self) -> &tree::Plan {
        &self.prepared.plan
    }
    pub fn entry(&self) -> &str {
        &self.entry
    }

    fn parent_current(&self) -> Result<()> {
        native::check_destination_parent(&self.parent, &self.parent_sync, self.parent_witness)?;
        self.prepared.source.exclude_output(&self.parent)
    }

    fn before_stage(&self) -> Result<()> {
        self.prepared.source.validate()?;
        self.parent_current()?;
        native::absent(&self.parent, &self.destination)
    }

    /// A random exclusive private image in the already-proven final
    /// parent. Fully verify from a read-only FD, then remove only that
    /// exact staging name and return the original anonymous inode.
    pub fn pack_image(&self) -> bundle_core::Result<File> {
        self.before_stage()?;
        let name = native::random_stage(".bundle-tree-image-")?;
        if name == self.destination {
            return Err(E::Output.into());
        }
        let (output, verified) = self
            .prepared
            .write_image(&self.parent, name, || self.parent_current())?;
        self.before_stage()?;
        if output.current()? != verified {
            return Err(E::Changed.into());
        }
        let unlinked = native::unlink_image(&self.parent, &output.name, &output.file, verified)?;
        // After unlink, any further failure means cleanup was not fully
        // confirmed; never use a new name or attempt another unlink.
        let confirmed = (|| -> Result<()> {
            self.parent_sync.sync_all().map_err(|_| E::CleanupUnknown)?;
            self.parent_current()?;
            native::absent(&self.parent, &output.name)?;
            unlinked.check(&output.file)
        })();
        confirmed.map_err(|_| E::CleanupUnknown)?;
        // Cleanup is confirmed. A later source or destination drift
        // blocks authoring without inventing an ambiguous removal.
        self.before_stage()?;
        unlinked.check(&output.file)?;
        Ok(output.file)
    }

    /// The caller writes an assembled Bundle to this retained exclusive
    /// sibling FD. No path or reusable publication token is exposed.
    pub fn prepare_output(&self) -> bundle_core::Result<StagedOutput<'_>> {
        self.before_stage()?;
        let name = native::random_stage(".bundle-tree-output-")?;
        if name == self.destination {
            return Err(E::Output.into());
        }
        self.parent_current()?;
        native::absent(&self.parent, &self.destination)?;
        let (file, stamp) = native::create_output(&self.parent, &name)?;
        let result = StagedOutput {
            owner: self,
            name,
            file,
            original: stamp,
        };
        result.current(0o600)?;
        self.before_stage()?;
        Ok(result)
    }

    /// Complete the explicit authorized destination publication, never
    /// overwrite. The callback must verify the complete assembled Bundle
    /// (including intended manifest/entry and digest/framing) on this exact
    /// held FD without changing it. It reports the actual verified image
    /// region; we independently reverify its index, full data and entry.
    /// No signature/publisher authority is inferred from the callback.
    pub fn publish_output(
        &self,
        stage: StagedOutput<'_>,
        verify: impl FnOnce(&mut File, &tree::Plan, &str) -> bundle_core::Result<ImageSection>,
    ) -> bundle_core::Result<()> {
        // Existing portable application output remains exactly owner-executable.
        self.publish_output_mode(stage, verify, 0o700)
    }

    /// Data-only service artifact. Use the same pinned publication and
    /// re-verification, but do not mark the completed file executable.
    pub fn publish_data_output(
        &self,
        stage: StagedOutput<'_>,
        verify: impl FnOnce(&mut File, &tree::Plan, &str) -> bundle_core::Result<ImageSection>,
    ) -> bundle_core::Result<()> {
        self.publish_output_mode(stage, verify, 0o600)
    }

    fn publish_output_mode(
        &self,
        mut stage: StagedOutput<'_>,
        verify: impl FnOnce(&mut File, &tree::Plan, &str) -> bundle_core::Result<ImageSection>,
        mode: u32,
    ) -> bundle_core::Result<()> {
        if !std::ptr::eq(stage.owner, self) {
            return Err(E::Changed.into());
        }
        self.before_stage()?;
        let assembled = stage.current(0o600)?;
        if assembled.bytes > tree::MAX_PACKAGE_BYTES {
            return Err(E::Bounds.into());
        }
        stage.file.rewind().map_err(|_| E::Verification)?;
        let section =
            verify(&mut stage.file, self.plan(), self.entry()).map_err(|_| E::Verification)?;
        if stage.current(0o600)? != assembled {
            return Err(E::Changed.into());
        }
        tree::check_layout(section.offset, section.size, assembled.bytes)?;
        let image = tree::check_at(&mut stage.file, section.offset, section.size)?;
        if image.plan() != self.plan() {
            return Err(E::Verification.into());
        }
        image.plan().require_entry(self.entry())?;
        if stage.current(0o600)? != assembled {
            return Err(E::Changed.into());
        }

        self.before_stage()?;
        assembled.check_named(self.parent.end(), &stage.name, &stage.file)?;
        // The public wrapper selects the exact final data/application mode.
        stage
            .file
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|_| E::Output)?;
        let ready = stage.current(mode)?;
        if !assembled.after_mode(ready, mode) {
            return Err(E::Changed.into());
        }
        stage.file.sync_all().map_err(|_| E::Output)?;
        if stage.current(mode)? != ready {
            return Err(E::Changed.into());
        }
        let reader = self.prepared.proc.regular_reader(&stage.file, ready)?;
        ready.check_named(self.parent.end(), &stage.name, &reader)?;
        stage.file = reader; // no owned writer remains at cutover
        self.before_stage()?;
        if stage.current(mode)? != ready {
            return Err(E::Changed.into());
        }

        let published = native::publish_noreplace(
            &self.parent,
            &stage.name,
            &self.destination,
            &stage.file,
            ready,
        )?;
        // A namespace attempt already succeeded. Any confirmation/sync
        // failure now has a distinct ambiguity, with no automatic cleanup.
        let confirmed = (|| -> Result<()> {
            self.parent_current()?;
            published.check_named(self.parent.end(), &self.destination, &stage.file)?;
            self.parent_sync
                .sync_all()
                .map_err(|_| E::PublicationUnknown)?;
            published.check_named(self.parent.end(), &self.destination, &stage.file)?;
            native::absent(&self.parent, &stage.name)?;
            self.prepared.source.validate()?;
            self.parent_current()?;
            published.check_named(self.parent.end(), &self.destination, &stage.file)
        })();
        confirmed.map_err(|_| E::PublicationUnknown)?;
        Ok(())
    }
}

/// One exact exclusive temporary name tied to the original author. On a
/// failure we do not install a pathname-based unlink destructor: an
/// incomplete private staging inode may remain, never an authorized result.
pub struct StagedOutput<'a> {
    owner: &'a PreparedAuthor,
    name: CString,
    file: File,
    original: Stamp,
}
impl StagedOutput<'_> {
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    fn current(&self, mode: u32) -> Result<Stamp> {
        self.owner.parent_current()?;
        let now = Stamp::fd(&self.file)?;
        if !self.original.same_regular_authority(now) || now.mode & 0o7777 != mode {
            return Err(E::Changed);
        }
        now.check_named(self.owner.parent.end(), &self.name, &self.file)?;
        self.owner.parent_current()?;
        Ok(now)
    }
}

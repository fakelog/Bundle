//! Persist only a signed, sealed S1 service snapshot. Never extract archive
//! paths, execute content, or accept an independently supplied tree plan.
use super::native::{self, Admin, CHANGED, Stamp};
use bundle_core::Result;
use bundle_format::service::{MAX_PACKAGE_BYTES, VerifiedServiceSnapshot};
use bundle_fs::tree::{self, Plan};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::File,
    io::{self, Write},
};
struct Bounded<'a> {
    file: &'a mut File,
    remaining: u64,
    hash: Sha256,
}
impl<'a> Bounded<'a> {
    fn new(file: &'a mut File, len: u64) -> Self {
        Self {
            file,
            remaining: len,
            hash: Sha256::new(),
        }
    }
    fn finish(self) -> Result<[u8; 32]> {
        if self.remaining != 0 {
            return Err("incomplete service payload copy".into());
        }
        Ok(self.hash.finalize().into())
    }
}
impl Write for Bounded<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() as u64 > self.remaining {
            return Err(io::Error::other("service payload exceeds verified length"));
        }
        let n = self.file.write(b)?;
        self.hash.update(&b[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
struct HashOnly {
    remaining: u64,
    hash: Sha256,
}
impl Write for HashOnly {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() as u64 > self.remaining {
            return Err(io::Error::other("service snapshot exceeded bound"));
        }
        self.hash.update(b);
        self.remaining -= b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(super) fn source_sha(verified: &VerifiedServiceSnapshot) -> Result<[u8; 32]> {
    let mut h = HashOnly {
        remaining: verified.len(),
        hash: Sha256::new(),
    };
    verified.copy_bundle(&mut h)?;
    if h.remaining != 0 {
        return Err(CHANGED.into());
    }
    Ok(h.hash.finalize().into())
}
fn finish_file(
    parent: &File,
    leaf: &std::ffi::CStr,
    file: &File,
    initial: Stamp,
    len: u64,
    sha: &[u8; 32],
    mode: u32,
) -> Result<()> {
    let after = Stamp::fd(file)?;
    if after.id != initial.id
        || after.bytes != len
        || after.uid != 0
        || after.gid != 0
        || after.links != 1
        || after.mode != initial.mode
        || &native::digest_file(file, len)? != sha
    {
        return Err("materialized service file differs from verified bytes".into());
    }
    after.check_named(parent, leaf, file)?;
    let final_stamp = native::set_mode(file, after, mode)?;
    final_stamp.check_named(parent, leaf, file)?;
    file.sync_all()?;
    final_stamp.check_named(parent, leaf, file)?;
    Ok(())
}
struct Dir {
    file: File,
    mark: Stamp,
}
fn parent_name(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}
fn file_mode(range: &tree::FileRange) -> u32 {
    if range.executable() { 0o555 } else { 0o444 }
}
fn populate_root(root: File, root_mark: Stamp, verified: &VerifiedServiceSnapshot) -> Result<()> {
    let plan = verified.package().plan();
    let mut dirs = BTreeMap::new();
    dirs.insert(
        String::new(),
        Dir {
            file: root,
            mark: root_mark,
        },
    );
    for entry in plan.entries() {
        let (parent_path, leaf) = parent_name(entry.path());
        let parent = dirs.get(parent_path).ok_or(CHANGED)?;
        if !parent.mark.dir_authority(Stamp::fd(&parent.file)?) {
            return Err(CHANGED.into());
        }
        let leaf = native::name(leaf)?;
        if let Some(range) = entry.file() {
            let (mut file, mark) = native::create_file(&parent.file, &leaf)?;
            let mut out = Bounded::new(&mut file, range.len());
            verified.copy_file(entry.path(), &mut out)?;
            let sha = out.finish()?;
            if &sha != range.digest() {
                return Err("service payload copy hash mismatch".into());
            }
            finish_file(
                &parent.file,
                &leaf,
                &file,
                mark,
                range.len(),
                range.digest(),
                file_mode(range),
            )?;
        } else {
            let (file, mark) = native::create_dir(&parent.file, &leaf)?;
            if dirs
                .insert(entry.path().to_owned(), Dir { file, mark })
                .is_some()
            {
                return Err(CHANGED.into());
            }
        }
    }
    // Descendants precede parents; each actual named directory and exact
    // retained inode is checked before the final mode and durability barrier.
    for (path, dir) in dirs.iter().rev() {
        let now = Stamp::fd(&dir.file)?;
        if !dir.mark.dir_authority(now) {
            return Err(CHANGED.into());
        }
        if !path.is_empty() {
            let (p, leaf) = parent_name(path);
            let parent = dirs.get(p).ok_or(CHANGED)?;
            let leaf = native::name(leaf)?;
            now.check_named(&parent.file, &leaf, &dir.file)?;
        }
        let final_stamp = native::set_mode(&dir.file, now, 0o555)?;
        dir.file.sync_all()?;
        if Stamp::fd(&dir.file)? != final_stamp {
            return Err(CHANGED.into());
        }
        if !path.is_empty() {
            let (p, leaf) = parent_name(path);
            final_stamp.check_named(
                &dirs.get(p).ok_or(CHANGED)?.file,
                &native::name(leaf)?,
                &dir.file,
            )?;
        }
    }
    Ok(())
}
fn require_names(dir: &File, expected: BTreeSet<String>, max: usize) -> Result<()> {
    if native::names(dir, max)? != expected {
        return Err("materialized service topology differs from the signed tree".into());
    }
    Ok(())
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep each identity, witness and operation input explicit"
)]
fn verify_dir(
    admin: &Admin,
    dir: &File,
    path: &str,
    saved: Stamp,
    root: Stamp,
    plan: &Plan,
    seen: &mut usize,
    durable: bool,
) -> Result<()> {
    if Stamp::fd(dir)? != saved {
        return Err(CHANGED.into());
    }
    saved.dir(0, Some(0), Some(0o555), Some(root.id.mount))?;
    native::no_acl(dir, true)?;
    let children: Vec<_> = plan
        .entries()
        .iter()
        .filter_map(|entry| {
            let (parent, leaf) = parent_name(entry.path());
            (parent == path).then_some((entry, leaf))
        })
        .collect();
    let expected: BTreeSet<_> = children
        .iter()
        .map(|(_, leaf)| (*leaf).to_owned())
        .collect();
    require_names(dir, expected.clone(), tree::MAX_ENTRIES)?;
    for (entry, leaf) in children {
        *seen = seen.checked_add(1).ok_or(CHANGED)?;
        if *seen > tree::MAX_ENTRIES {
            return Err(CHANGED.into());
        }
        let leaf = native::name(leaf)?;
        if let Some(range) = entry.file() {
            let (file, stamp) = native::held_regular(
                admin,
                dir,
                &leaf,
                0,
                Some(0),
                Some(file_mode(range)),
                range.len(),
            )?;
            if stamp.bytes != range.len()
                || stamp.id.mount != root.id.mount
                || &native::digest_file(&file, range.len())? != range.digest()
            {
                return Err("materialized service file hash mismatch".into());
            }
            if durable {
                file.sync_all()?;
            }
            stamp.check_named(dir, &leaf, &file)?;
        } else {
            let (file, stamp) = native::child_dir(dir, &leaf, 0, Some(0), Some(0o555), true)?;
            verify_dir(admin, &file, entry.path(), stamp, root, plan, seen, durable)?;
            stamp.check_named(dir, &leaf, &file)?;
        }
    }
    require_names(dir, expected, tree::MAX_ENTRIES)?;
    if durable {
        dir.sync_all()?;
    }
    if Stamp::fd(dir)? != saved {
        return Err(CHANGED.into());
    }
    Ok(())
}
/// Verify actual stored object against the exact supplied signed snapshot.
/// Never consider a matching digest directory itself to be approval.
pub(super) fn verify_object(
    admin: &Admin,
    parent: &File,
    leaf: &std::ffi::CStr,
    object: &File,
    verified: &VerifiedServiceSnapshot,
) -> Result<Stamp> {
    verify_object_inner(admin, parent, leaf, object, verified, false)
}
/// Explicit idempotent installation may establish a durability barrier on an
/// already authenticated object. Passive plan never synchronizes it.
pub(super) fn sync_object(
    admin: &Admin,
    parent: &File,
    leaf: &std::ffi::CStr,
    object: &File,
    verified: &VerifiedServiceSnapshot,
) -> Result<Stamp> {
    verify_object_inner(admin, parent, leaf, object, verified, true)
}
fn verify_object_inner(
    admin: &Admin,
    parent: &File,
    leaf: &std::ffi::CStr,
    object: &File,
    verified: &VerifiedServiceSnapshot,
    durable: bool,
) -> Result<Stamp> {
    verified.require_signed()?;
    let mark =
        Stamp::fd(object)?.dir(0, Some(0), Some(0o555), Some(Stamp::fd(parent)?.id.mount))?;
    mark.check_named(parent, leaf, object)?;
    native::no_acl(object, true)?;
    let names = ["package.bundle".to_owned(), "root".to_owned()]
        .into_iter()
        .collect();
    require_names(object, names, 2)?;
    let (mut file, stamp) = native::held_regular(
        admin,
        object,
        c"package.bundle",
        0,
        Some(0),
        Some(0o400),
        MAX_PACKAGE_BYTES,
    )?;
    if stamp.bytes != verified.len()
        || native::digest_file(&file, stamp.bytes)? != source_sha(verified)?
    {
        return Err("stored service artifact differs from the exact reviewed package".into());
    }
    let stored = VerifiedServiceSnapshot::load(&mut file)?;
    let p = verified.package();
    let actual = stored.package();
    if actual.digest() != p.digest()
        || actual.publisher() != p.publisher()
        || actual.manifest_bytes() != p.manifest_bytes()
        || actual.plan() != p.plan()
    {
        return Err("stored service package identity differs".into());
    }
    if durable {
        file.sync_all()?;
    }
    stamp.check_named(object, c"package.bundle", &file)?;
    let (root, root_mark) = native::child_dir(object, c"root", 0, Some(0), Some(0o555), true)?;
    let mut seen = 0;
    verify_dir(
        admin,
        &root,
        "",
        root_mark,
        root_mark,
        p.plan(),
        &mut seen,
        durable,
    )?;
    if seen != p.plan().entries().len() {
        return Err(CHANGED.into());
    }
    root_mark.check_named(object, c"root", &root)?;
    require_names(
        object,
        ["package.bundle".to_owned(), "root".to_owned()]
            .into_iter()
            .collect(),
        2,
    )?;
    if durable {
        object.sync_all()?;
        parent.sync_all()?;
    }
    mark.check_named(parent, leaf, object)?;
    Ok(mark)
}
/// Exact signed entrypoint in the same actual held materialized code root.
/// This is a passive component of positive start/payload evidence, not a
/// launch capability. Hold the original object, parent chain and actual
/// native ordinary entry FD; no caller-supplied path or bytes.
struct EntryDirectory {
    leaf: CString,
    file: File,
    stamp: Stamp,
}
pub(super) struct MaterializedEntryPin<'a> {
    admin: &'a Admin,
    stored: &'a StoredObject,
    object_parent: &'a File,
    object_leaf: &'a std::ffi::CStr,
    object: &'a File,
    dirs: Vec<EntryDirectory>,
    entrypoint: String,
    leaf: CString,
    file: File,
    stamp: Stamp,
    sha256: [u8; 32],
}
impl<'a> MaterializedEntryPin<'a> {
    pub(super) fn capture(
        admin: &'a Admin,
        stored: &'a StoredObject,
        object_parent: &'a File,
        object_leaf: &'a std::ffi::CStr,
        object: &'a File,
    ) -> Result<Self> {
        admin.check()?;
        stored.check_custody(object_parent, object_leaf, object)?;
        let snapshot = stored.snapshot();
        snapshot.require_signed()?;
        let package = snapshot.package();
        let entrypoint = package.manifest().entrypoint.clone();
        let range = package
            .plan()
            .require_entry(&entrypoint)?
            .file()
            .ok_or(CHANGED)?;
        if !range.executable() || range.is_empty() {
            return Err(CHANGED.into());
        }
        let components: Vec<_> = entrypoint.split('/').collect();
        let (last, parents) = components.split_last().ok_or(CHANGED)?;
        admin.fd_headroom(parents.len().checked_add(8).ok_or(CHANGED)?)?;
        let mut dirs: Vec<EntryDirectory> = Vec::with_capacity(parents.len());
        for part in parents {
            let parent = dirs.last().map_or(&stored.root, |d| &d.file);
            let leaf = native::name(part)?;
            let (file, stamp) = native::child_dir(parent, &leaf, 0, Some(0), Some(0o555), true)?;
            if stamp.id.mount != stored.root_stamp.id.mount {
                return Err(CHANGED.into());
            }
            dirs.push(EntryDirectory { leaf, file, stamp });
        }
        let parent = dirs.last().map_or(&stored.root, |d| &d.file);
        let leaf = native::name(last)?;
        let (file, stamp) =
            native::held_regular(admin, parent, &leaf, 0, Some(0), Some(0o555), range.len())?;
        let sha256 = *range.digest();
        if stamp.bytes != range.len() || stamp.id.mount != stored.root_stamp.id.mount {
            return Err(CHANGED.into());
        }
        let pin = Self {
            admin,
            stored,
            object_parent,
            object_leaf,
            object,
            dirs,
            entrypoint,
            leaf,
            file,
            stamp,
            sha256,
        };
        pin.current()?;
        Ok(pin)
    }
    pub(super) fn current(&self) -> Result<()> {
        self.current_custody()?;
        if native::digest_file(&self.file, self.stamp.bytes)? != self.sha256 {
            return Err(CHANGED.into());
        }
        self.current_custody()
    }
    pub(super) fn current_custody(&self) -> Result<()> {
        self.admin.check()?;
        self.stored
            .check_custody(self.object_parent, self.object_leaf, self.object)?;
        let root = &self.stored.root;
        let mut parent = root;
        for d in &self.dirs {
            d.stamp.dir(
                0,
                Some(0),
                Some(0o555),
                Some(self.stored.root_stamp.id.mount),
            )?;
            native::native(&d.file)?;
            d.stamp.check_dir_named(parent, &d.leaf, &d.file)?;
            native::no_acl(&d.file, true)?;
            d.stamp.check_dir_named(parent, &d.leaf, &d.file)?;
            parent = &d.file;
        }
        self.stamp.regular(
            0,
            Some(0),
            Some(0o555),
            self.stored.root_stamp.id.mount,
            self.stamp.bytes,
        )?;
        native::native(&self.file)?;
        self.stamp.check_named(parent, &self.leaf, &self.file)?;
        native::no_acl(&self.file, false)?;
        self.stamp.check_named(parent, &self.leaf, &self.file)?;
        for (i, d) in self.dirs.iter().enumerate().rev() {
            let parent = if i == 0 { root } else { &self.dirs[i - 1].file };
            d.stamp.check_dir_named(parent, &d.leaf, &d.file)?;
        }
        self.stored
            .check_custody(self.object_parent, self.object_leaf, self.object)
    }
    /// Exact same retained positive StoredObject, not merely equal
    /// signed entry bytes from another valid installation.
    pub(super) fn belongs_to(&self, stored: &StoredObject) -> bool {
        std::ptr::eq(self.stored, stored)
    }
    pub(super) fn stamp(&self) -> Stamp {
        self.stamp
    }
    pub(super) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub(super) fn entrypoint(&self) -> &str {
        &self.entrypoint
    }
    pub(super) fn admin(&self) -> &Admin {
        self.admin
    }
}

/// Passive custody of the exact installed package and code-root directory.
/// This is not an installation nor authority to activate it. The enclosing
/// InstalledAuthority retains the same store lock and object FD throughout.
pub(super) struct StoredObject {
    object_stamp: Stamp,
    artifact: File,
    artifact_stamp: Stamp,
    root: File,
    root_stamp: Stamp,
    snapshot: VerifiedServiceSnapshot,
    raw_sha: [u8; 32],
}
impl StoredObject {
    fn object_names(object: &File) -> Result<()> {
        require_names(
            object,
            ["package.bundle".to_owned(), "root".to_owned()]
                .into_iter()
                .collect(),
            2,
        )
    }
    pub(super) fn capture(
        admin: &Admin,
        parent: &File,
        leaf: &std::ffi::CStr,
        object: &File,
    ) -> Result<Self> {
        let object_stamp =
            Stamp::fd(object)?.dir(0, Some(0), Some(0o555), Some(Stamp::fd(parent)?.id.mount))?;
        object_stamp.check_named(parent, leaf, object)?;
        native::no_acl(object, true)?;
        Self::object_names(object)?;
        let (mut artifact, artifact_stamp) = native::held_regular(
            admin,
            object,
            c"package.bundle",
            0,
            Some(0),
            Some(0o400),
            MAX_PACKAGE_BYTES,
        )?;
        let snapshot = VerifiedServiceSnapshot::load(&mut artifact)?;
        snapshot.require_signed()?;
        if artifact_stamp.bytes != snapshot.len() {
            return Err(CHANGED.into());
        }
        let raw_sha = source_sha(&snapshot)?;
        artifact_stamp.check_named(object, c"package.bundle", &artifact)?;
        let (root, root_stamp) = native::child_dir(object, c"root", 0, Some(0), Some(0o555), true)?;
        let proof = Self {
            object_stamp,
            artifact,
            artifact_stamp,
            root,
            root_stamp,
            snapshot,
            raw_sha,
        };
        proof.check_custody(parent, leaf, object)?;
        Ok(proof)
    }
    pub(super) fn snapshot(&self) -> &VerifiedServiceSnapshot {
        &self.snapshot
    }
    pub(super) fn raw_sha(&self) -> &[u8; 32] {
        &self.raw_sha
    }
    pub(super) fn stamps(&self) -> [Stamp; 3] {
        [self.object_stamp, self.artifact_stamp, self.root_stamp]
    }
    pub(super) fn check_custody(
        &self,
        parent: &File,
        leaf: &std::ffi::CStr,
        object: &File,
    ) -> Result<()> {
        self.object_stamp.check_named(parent, leaf, object)?;
        native::native(object)?;
        native::no_acl(object, true)?;
        Self::object_names(object)?;
        self.artifact_stamp
            .check_named(object, c"package.bundle", &self.artifact)?;
        native::native(&self.artifact)?;
        native::no_acl(&self.artifact, false)?;
        self.root_stamp.check_named(object, c"root", &self.root)?;
        native::native(&self.root)?;
        native::no_acl(&self.root, true)?;
        self.artifact_stamp
            .check_named(object, c"package.bundle", &self.artifact)?;
        self.root_stamp.check_named(object, c"root", &self.root)?;
        self.object_stamp.check_named(parent, leaf, object)
    }
    /// Compare the actual held original and every materialized file with the
    /// same sealed Plan. No filesystem mutation or durability barrier.
    pub(super) fn current(
        &self,
        admin: &Admin,
        parent: &File,
        leaf: &std::ffi::CStr,
        object: &File,
    ) -> Result<()> {
        self.check_custody(parent, leaf, object)?;
        self.snapshot.require_signed()?;
        if native::digest_file(&self.artifact, self.artifact_stamp.bytes)? != self.raw_sha {
            return Err("stored service artifact differs from the exact signed snapshot".into());
        }
        self.artifact_stamp
            .check_named(object, c"package.bundle", &self.artifact)?;
        let plan = self.snapshot.package().plan();
        let mut seen = 0;
        verify_dir(
            admin,
            &self.root,
            "",
            self.root_stamp,
            self.root_stamp,
            plan,
            &mut seen,
            false,
        )?;
        if seen != plan.entries().len() {
            return Err(CHANGED.into());
        }
        self.check_custody(parent, leaf, object)
    }
}

pub(super) struct Stage {
    pub(super) leaf: CString,
    pub(super) file: File,
    pub(super) mark: Stamp,
    pub(super) attempted: bool,
}
impl Stage {
    pub(super) fn create(parent: &File) -> Result<Self> {
        let leaf = native::random_stage()?;
        let (file, mark) = native::create_dir(parent, &leaf)?;
        Ok(Self {
            leaf,
            file,
            mark,
            attempted: false,
        })
    }
    pub(super) fn populate(
        &mut self,
        admin: &Admin,
        parent: &File,
        verified: &VerifiedServiceSnapshot,
    ) -> Result<()> {
        verified.require_signed()?;
        self.mark.check_dir_named(parent, &self.leaf, &self.file)?;
        let (mut artifact, mark) = native::create_file(&self.file, c"package.bundle")?;
        let mut out = Bounded::new(&mut artifact, verified.len());
        verified.copy_bundle(&mut out)?;
        let sha = out.finish()?;
        finish_file(
            &self.file,
            c"package.bundle",
            &artifact,
            mark,
            verified.len(),
            &sha,
            0o400,
        )?;
        let (root, root_mark) = native::create_dir(&self.file, c"root")?;
        populate_root(root, root_mark, verified)?;
        let before = Stamp::fd(&self.file)?;
        if !self.mark.dir_authority(before) {
            return Err(CHANGED.into());
        }
        before.check_named(parent, &self.leaf, &self.file)?;
        self.mark = native::set_mode(&self.file, before, 0o555)?;
        self.file.sync_all()?;
        self.mark = verify_object(admin, parent, &self.leaf, &self.file, verified)?;
        Ok(())
    }
    pub(super) fn publish(&mut self, parent: &File, final_name: &std::ffi::CStr) -> Result<Stamp> {
        self.mark.check_named(parent, &self.leaf, &self.file)?;
        native::ensure_absent(parent, final_name)?;
        self.attempted = true;
        native::rename_noreplace(parent, &self.leaf, final_name)?;
        let after = Stamp::fd(&self.file)?;
        if !self.mark.dir_authority(after)
            || self.mark.links != after.links
            || self.mark.bytes != after.bytes
            || self.mark.modified != after.modified
        {
            return Err(CHANGED.into());
        }
        after.check_named(parent, final_name, &self.file)?;
        native::ensure_absent(parent, &self.leaf)?;
        parent.sync_all()?;
        after.check_named(parent, final_name, &self.file)?;
        native::ensure_absent(parent, &self.leaf)?;
        Ok(after)
    }
}
// No Drop unlink. An incomplete tree is inert in the administrator-only
// objects directory; leave it explicitly reviewable, especially after a
// rename/sync attempt. Never automatically remove unknown directory trees.

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_no_replace_preserves_held_stage_on_collision() {
        // Unprivileged test-only construction of a staged directory; never
        // bypass the root-owned creation checks in production Stage::create.
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("stage")).unwrap();
        std::fs::create_dir(temp.path().join("final")).unwrap();
        let parent = File::open(temp.path()).unwrap();
        let file = File::open(temp.path().join("stage")).unwrap();
        let mark = Stamp::fd(&file).unwrap();
        let mut stage = Stage {
            leaf: native::name("stage").unwrap(),
            file,
            mark,
            attempted: false,
        };
        assert!(stage.publish(&parent, c"final").is_err());
        assert!(!stage.attempted);
        mark.check_named(&parent, c"stage", &stage.file).unwrap();
        assert!(temp.path().join("final").is_dir());
        let published = stage.publish(&parent, c"other").unwrap();
        assert!(stage.attempted);
        native::ensure_absent(&parent, c"stage").unwrap();
        published
            .check_named(&parent, c"other", &stage.file)
            .unwrap();
        assert!(temp.path().join("final").is_dir());
    }

    #[test]
    fn bounded_copy_and_independent_readback() {
        let mut f = tempfile::tempfile().unwrap();
        let mut out = Bounded::new(&mut f, 3);
        assert!(out.write_all(b"abcd").is_err());
        out.write_all(b"abc").unwrap();
        let expected = out.finish().unwrap();
        assert_eq!(native::digest_file(&f, 3).unwrap(), expected);
        assert!(native::digest_file(&f, 2).is_err());
    }
}

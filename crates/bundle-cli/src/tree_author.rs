//! Explicit manifest-only tree-v1 authoring. The actual sibling loader and
//! destination capability are pinned before any staging write.
use bundle_core::{Manifest, Result};
use bundle_format::Package;
use bundle_fs::tree;
use bundle_fs_tree::{ImageSection, Tree};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{File, Metadata},
    io::{self, Read, Seek},
    os::unix::fs::MetadataExt,
    path::Path,
};

const LOADER: &str = "tree-v1 runtime loader is unavailable or changed";

#[derive(Clone, Copy, PartialEq, Eq)]
struct LoaderStamp {
    dev: u64,
    ino: u64,
    bytes: u64,
    mode: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl LoaderStamp {
    fn read(file: &File) -> Result<Self> {
        let m: Metadata = file.metadata().map_err(|_| LOADER)?;
        if !m.is_file() || m.nlink() == 0 || m.len() < 64 || m.len() > tree::MAX_PREFIX_BYTES {
            return Err(LOADER.into());
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            bytes: m.len(),
            mode: m.mode(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }
}
fn hash_prefix(file: &mut File, bytes: u64) -> Result<[u8; 32]> {
    file.rewind().map_err(|_| LOADER)?;
    let mut hash = Sha256::new();
    if io::copy(&mut (&mut *file).take(bytes), &mut hash).map_err(|_| LOADER)? != bytes {
        return Err(LOADER.into());
    }
    Ok(hash.finalize().into())
}

struct Loader {
    file: File,
    stamp: LoaderStamp,
    digest: [u8; 32],
}
impl Loader {
    fn open() -> Result<Self> {
        let path = env::current_exe()?.with_file_name("bundle-runtime");
        // Existing strict regular-input primitive: no source-path alias,
        // no data open of a special file, actual retained proc-FD authority.
        let mut file =
            bundle_runtime::open_system_policy_candidate_input(&path).map_err(|_| LOADER)?;
        let stamp = LoaderStamp::read(&file)?;
        bundle_fs_tree::check_loader_capability(&mut file)?;
        let digest = hash_prefix(&mut file, stamp.bytes)?;
        if (&mut file)
            .take(1)
            .read(&mut [0u8; 1])
            .map_err(|_| LOADER)?
            != 0
            || LoaderStamp::read(&file)? != stamp
        {
            return Err(LOADER.into());
        }
        file.rewind().map_err(|_| LOADER)?;
        let mut loader = Self {
            file,
            stamp,
            digest,
        };
        loader.current()?;
        Ok(loader)
    }
    fn current(&mut self) -> Result<()> {
        if LoaderStamp::read(&self.file)? != self.stamp {
            return Err(LOADER.into());
        }
        bundle_fs_tree::check_loader_capability(&mut self.file)?;
        if hash_prefix(&mut self.file, self.stamp.bytes)? != self.digest
            || (&mut self.file)
                .take(1)
                .read(&mut [0u8; 1])
                .map_err(|_| LOADER)?
                != 0
            || LoaderStamp::read(&self.file)? != self.stamp
        {
            return Err(LOADER.into());
        }
        self.file.rewind().map_err(|_| LOADER)?;
        Ok(())
    }
    fn verify_assembled_prefix(&mut self, file: &mut File, package: &Package) -> Result<()> {
        self.current()?;
        if package.offset != self.stamp.bytes || hash_prefix(file, package.offset)? != self.digest {
            return Err("assembled tree-v1 runtime prefix differs from the checked loader".into());
        }
        self.current()
    }
}

pub(super) fn pack(root: &Path, manifest: Manifest, dest: &Path) -> Result<()> {
    manifest.validate()?;
    let expected_manifest = serde_json::to_vec(&manifest)?;
    if expected_manifest.len() > bundle_format::MAX_JSON as usize {
        return Err("manifest too large".into());
    }
    // Verify the real capability note in the *same* held standalone loader
    // before creating any destination staging file. The note is a capability
    // marker, not publisher trust or an authenticity substitute.
    let mut loader = Loader::open()?;
    let author = bundle_fs_tree::prepare(root, dest, &manifest.entrypoint)?;
    let image_size = author.plan().image_size();
    let total = loader
        .stamp
        .bytes
        .checked_add(image_size)
        .and_then(|n| n.checked_add(expected_manifest.len() as u64))
        .and_then(|n| n.checked_add(64))
        .ok_or("tree-v1 package layout overflow")?;
    tree::check_layout(loader.stamp.bytes, image_size, total)?;
    loader.current()?;
    let mut image = author.pack_image()?;
    let mut stage = author.prepare_output()?;
    loader.current()?;
    bundle_format::assemble(
        stage.file_mut(),
        &mut loader.file,
        &mut image,
        &manifest,
        &Tree,
    )?;
    author.publish_output(stage, |file, plan, entry| {
        // Full structural verification of the actual held assembled file.
        // An unsigned authoring result is intentional; execution has its own
        // separate signed-and-locally-trusted gate.
        let package = bundle_format::verify_memory_signature(file, &[&Tree])?;
        if package.filesystem != tree::NAME
            || package.publisher.is_some()
            || package.manifest.id != manifest.id
            || package.manifest.entrypoint != entry
            || serde_json::to_vec(&package.manifest)? != expected_manifest
            || package.size != plan.image_size()
            || file.metadata()?.len() != total
        {
            return Err(
                "assembled tree-v1 manifest or geometry differs from the authored package".into(),
            );
        }
        loader.verify_assembled_prefix(file, &package)?;
        let observed = tree::check_at(file, package.offset, package.size)?;
        if observed.plan() != plan {
            return Err("assembled tree-v1 image differs from the authored plan".into());
        }
        observed.plan().require_entry(entry)?;
        Ok(ImageSection {
            offset: package.offset,
            size: package.size,
        })
    })
}

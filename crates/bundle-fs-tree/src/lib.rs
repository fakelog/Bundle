//! Explicit bounded tree-v1 native authoring backend and capability check.
//! The cycle-free codec is shared with the independent sandbox reader.

mod loader;
mod native;
pub use loader::check_loader_capability;
mod pack;

use bundle_core::Result;
use bundle_fs::{FilesystemBackend, tree};
use std::{fmt, fs::File, io::Read, path::Path};

#[derive(Clone, Copy, Debug)]
enum PackError {
    Path,
    Bounds,
    Native,
    Source,
    UnsupportedEntry,
    SecurityMetadata,
    Changed,
    Overlap,
    Output,
    ParentPolicy,
    Verification,
    CleanupUnknown,
    PublicationUnknown,
    Image(tree::TreeError),
}
impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Path => "invalid tree-v1 authoring path",
            Self::Bounds => "tree-v1 source exceeds authoring limits",
            Self::Native => "tree-v1 requires supported native filesystem and descriptor metadata",
            Self::Source => "tree-v1 source cannot be read with required no-atime descriptors",
            Self::UnsupportedEntry => {
                "tree-v1 source contains a symlink, special entry, hard link, privileged mode or nested mount"
            }
            Self::SecurityMetadata => {
                "tree-v1 authoring inode has capabilities or POSIX ACLs, or their absence cannot be established"
            }
            Self::Changed => "tree-v1 source or output authority changed during authoring",
            Self::Overlap => "tree-v1 output must be outside the entire source tree",
            Self::Output => "tree-v1 temporary image creation or write failed",
            Self::ParentPolicy => {
                "tree-v1 destination directory must be root/current-user owned and non-shared-writable or sticky"
            }
            Self::Verification => "tree-v1 assembled package verification failed",
            Self::CleanupUnknown => {
                "tree-v1 private image unlink not confirmed; inspect staging, no publication was attempted"
            }
            Self::PublicationUnknown => {
                "tree-v1 destination publication or durability not confirmed; inspect destination before another attempt"
            }
            Self::Image(error) => return fmt::Display::fmt(error, f),
        };
        f.write_str(message)
    }
}
impl std::error::Error for PackError {}
impl From<tree::TreeError> for PackError {
    fn from(error: tree::TreeError) -> Self {
        Self::Image(error)
    }
}
type PackResult<T> = std::result::Result<T, PackError>;

/// Create one previously nonexistent temporary image outside the payload.
/// No source file is changed, and no image is usable on an error. An
/// exclusively created but incomplete output is left to the caller's
/// private staging directory (no pathname-based cleanup or rollback).
pub fn pack(source: &Path, output: &Path) -> Result<()> {
    drop(pack_open(source, output)?);
    Ok(())
}

/// Return the exact fully verified temporary image as a read-only FD
/// positioned at the beginning, plus its canonical index Plan. The final
/// staging name is 0400 and our writable FD has been closed. This is not
/// an immutable-file or same-UID adversary guarantee: the caller owns the
/// private staging directory and must assemble from the retained FD,
/// verify the complete assembled image, and enforce the manifest entry.
pub fn pack_open(source: &Path, output: &Path) -> Result<(File, tree::Plan)> {
    Ok(pack::author(source, output)?)
}

pub use pack::{ImageSection, PreparedAuthor, StagedOutput};

/// Validate a source and its final destination before any staging write.
pub fn prepare(source: &Path, destination: &Path, entry: &str) -> Result<PreparedAuthor> {
    PreparedAuthor::prepare(source, destination, entry)
}

pub struct Tree;
impl FilesystemBackend for Tree {
    fn id(&self) -> u16 {
        tree::ID
    }
    fn name(&self) -> &'static str {
        tree::NAME
    }
    fn pack(&self, source: &Path, output: &Path) -> Result<()> {
        pack(source, output)
    }
    fn check_image(&self, image: &mut dyn Read, size: u64) -> Result<()> {
        tree::check_image(image, size)?;
        Ok(())
    }
    fn check_entry(&self, image: File, offset: u64, size: u64, entry: &str) -> Result<()> {
        // The checker requires an actual immutable, fully sealed anonymous
        // snapshot. Never interpret an arbitrary authoring file as one.
        bundle_sandbox::check_tree(image, offset, size, entry)
    }
}

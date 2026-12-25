//! Cheap, explicitly untrusted tree-v1 footer classification on the same
//! regular source FD a copy caller already owns. A classification is not
//! verification, an immutable snapshot, or permission to execute anything.
use super::{HEADER, Package, SIGNED, copy_tree_section, section_geometry};
use bundle_core::Result;
use bundle_fs::tree;
use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct SourceStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl SourceStamp {
    fn from_meta(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            links: meta.nlink(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// Untrusted but geometrically bounded footer observation of an actual
/// regular source. The caller must copy from the same FD, enforce the sampled
/// length, recheck the stamp and exact sampled footer of the copied output,
/// and fully verify the immutable copied bytes. No classification/limit is
/// inferred for unknown or legacy formats.
#[doc(hidden)]
pub struct TreeCopyLayout {
    prefix: u64,
    image: u64,
    stamp: SourceStamp,
    footer: [u8; 64],
}
impl TreeCopyLayout {
    pub fn prefix_len(&self) -> u64 {
        self.prefix
    }

    pub fn image_len(&self) -> u64 {
        self.image
    }

    pub fn observed_len(&self) -> u64 {
        self.stamp.len
    }

    pub(super) fn sampled_footer(&self) -> &[u8; 64] {
        &self.footer
    }

    /// Metadata-only comparison of the same held regular source. Do not
    /// include atime, which can legitimately change while reading.
    pub fn check_source(&self, source: &File) -> Result<()> {
        let meta = source
            .metadata()
            .map_err(|_| "tree-v1 copy source cannot be rechecked")?;
        if !meta.is_file() || SourceStamp::from_meta(&meta) != self.stamp {
            return Err("tree-v1 copy source changed".into());
        }
        Ok(())
    }

    /// Snapshot copy implementations already copy exactly the sampled byte
    /// count. Before accepting the result, confirm that the held source is
    /// at the sampled EOF, probe at most one extra byte into a sink (not the
    /// snapshot), and recheck its stamp. No extra staging on growth.
    pub fn check_source_end(&self, source: &mut File) -> Result<()> {
        self.check_source(source)?;
        if source
            .stream_position()
            .map_err(|_| "cannot check tree-v1 copied source offset")?
            != self.observed_len()
            || io::copy(&mut (&mut *source).take(1), &mut io::sink())
                .map_err(|_| "cannot check tree-v1 source EOF")?
                != 0
        {
            return Err("tree-v1 source length changed during copy".into());
        }
        self.check_source(source)
    }

    /// Check the actual original staged output FD before generic package
    /// verification. A hostile source could report a stable stamp but supply
    /// a different valid legacy package during copying. Exact sampled footer
    /// equality (including digest and ID) makes that downgrade fail closed.
    /// This is not a substitute for full verification of the copied bytes.
    pub fn check_copy(&self, copy: &mut File) -> Result<()> {
        let meta = copy
            .metadata()
            .map_err(|_| "tree-v1 copied file cannot be checked")?;
        if !meta.is_file() || meta.len() != self.observed_len() {
            return Err("tree-v1 copied file length or type changed".into());
        }
        let stamp = SourceStamp::from_meta(&meta);
        let original = copy
            .stream_position()
            .map_err(|_| "cannot observe tree-v1 copied file offset")?;
        let base = self
            .observed_len()
            .checked_sub(64)
            .ok_or("invalid tree-v1 copied file length")?;
        let result = (|| -> Result<()> {
            let mut footer = [0; 64];
            if copy.seek(SeekFrom::Start(base)).ok() != Some(base)
                || copy.read_exact(&mut footer).is_err()
                || footer != self.footer
            {
                return Err("tree-v1 copied footer differs from sampled footer".into());
            }
            let current = copy
                .metadata()
                .map_err(|_| "tree-v1 copied file cannot be rechecked")?;
            if !current.is_file() || SourceStamp::from_meta(&current) != stamp {
                return Err("tree-v1 copied file changed while checking footer".into());
            }
            Ok(())
        })();
        let restored = copy
            .seek(SeekFrom::Start(original))
            .map_err(|_| "cannot restore tree-v1 copied file offset")?;
        if restored != original {
            return Err("tree-v1 copied file offset changed".into());
        }
        result
    }

    /// Bind the later full generic verification result to this exact
    /// observed tree layout and digest as well. A valid but different copied
    /// package is not a fallback for the recognized tree source.
    pub fn check_verified(&self, package: &Package) -> Result<()> {
        if package.filesystem != tree::NAME
            || package.offset != self.prefix
            || package.size != self.image
            || package.digest.as_slice() != &self.footer[32..]
            || package.publisher.is_some() != (&self.footer[..12] == SIGNED)
        {
            return Err("verified copy differs from sampled tree-v1 package".into());
        }
        Ok(())
    }

    /// Copy a recognized tree from the same regular source into a new
    /// staging file. The source starts at offset zero; never write beyond
    /// its sampled length, check the one-byte EOF probe and source stamp,
    /// then bind the actual staged output to the exact sampled footer.
    pub fn copy_bounded(&self, source: &mut File, output: &mut File) -> Result<()> {
        self.check_source(source)?;
        if source
            .stream_position()
            .map_err(|_| "cannot check tree-v1 copy source offset")?
            != 0
        {
            return Err("tree-v1 copy source must start at offset zero".into());
        }
        let meta = output
            .metadata()
            .map_err(|_| "cannot check tree-v1 stage")?;
        if !meta.is_file()
            || meta.len() != 0
            || output
                .stream_position()
                .map_err(|_| "cannot check tree-v1 stage offset")?
                != 0
        {
            return Err(
                "tree-v1 package stage must be an empty regular file at offset zero".into(),
            );
        }
        if copy_tree_section(source, output, self.observed_len())? != self.observed_len() {
            return Err("tree-v1 source length changed during copy".into());
        }
        self.check_source(source)?;
        self.check_copy(output)
    }
}

/// From a caller's original metadata sample, inspect at most the 64-byte
/// footer and restore the original offset even on error. Unknown or unreadable
/// footer samples give no tree classification; existing full verification
/// remains mandatory. A recognized BUNDLE01 signed/unsigned footer with ID4
/// must satisfy exact geometry and bounds or fail before package-sized data
/// staging (not necessarily before existing enclosing store/kit directories
/// are initialized). A mutable legacy-looking source could change to tree-v1
/// after this sample: this is not a universal pre-copy cap or a replacement
/// for immutable verification.
#[doc(hidden)]
pub fn preflight_tree_copy(
    source: &mut File,
    observed: &Metadata,
) -> Result<Option<TreeCopyLayout>> {
    if !observed.is_file() || observed.len() < 64 {
        return Ok(None);
    }
    let original = source
        .stream_position()
        .map_err(|_| "cannot observe package copy source offset")?;
    let base = observed.len() - 64;
    let sampled = (|| -> Result<Option<TreeCopyLayout>> {
        let mut footer = [0; 64];
        if source.seek(SeekFrom::Start(base)).ok() != Some(base)
            || source.read_exact(&mut footer).is_err()
        {
            return Ok(None);
        }
        let signed = &footer[..12] == SIGNED;
        let id = u16::from_le_bytes(footer[12..14].try_into()?);
        if (!signed && &footer[..12] != HEADER) || id != tree::ID {
            return Ok(None);
        }
        // Recognized tree: a malformed reserved field or inconsistent
        // section geometry cannot silently fall back to the legacy copier.
        if footer[14..16] != [0; 2] || footer[28..32] != [0; 4] {
            return Err("invalid tree-v1 footer".into());
        }
        let len = u32::from_le_bytes(footer[16..20].try_into()?);
        let size = u64::from_le_bytes(footer[20..28].try_into()?);
        let (_, prefix) = section_geometry(base, signed, len, size)?;
        tree::check_layout(prefix, size, observed.len())?;
        let layout = TreeCopyLayout {
            prefix,
            image: size,
            stamp: SourceStamp::from_meta(observed),
            footer,
        };
        layout.check_source(source)?;
        Ok(Some(layout))
    })();
    let restored = source
        .seek(SeekFrom::Start(original))
        .map_err(|_| "cannot restore package copy source offset")?;
    if restored != original {
        return Err("package copy source offset changed".into());
    }
    sampled
}

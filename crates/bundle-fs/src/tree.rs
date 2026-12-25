//! Canonical, small uncompressed tree-v1 image codec.
//!
//! No filesystem traversal, extraction, syscalls or sandbox authority live
//! here. A Plan authenticates the grammar of an index, not the underlying
//! bytes. A VerifiedImage additionally proves that a stream exactly matched
//! that index's file hashes and lengths; it does not verify the surrounding
//! Bundle's signature, retain an input FD, or authorize its execution. Those
//! obligations belong to the consumer of the actual immutable package.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    io::{self, Read, Seek, SeekFrom},
};

pub const ID: u16 = 4;
pub const NAME: &str = "tree-v1";
pub const MAGIC: &[u8; 8] = b"BNDTR001";
pub const HEADER_LEN: usize = 32;
pub const RECORD_PREFIX_LEN: usize = 44;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_TOTAL_PATH_BYTES: usize = 65_536;
pub const MAX_COMPONENT_BYTES: usize = 255;
pub const MAX_DEPTH: usize = 32;
pub const MAX_INDEX_BYTES: usize = 81_920;
pub const MAX_DATA_BYTES: u64 = 134_217_728;
pub const MAX_IMAGE_BYTES: u64 = HEADER_LEN as u64 + MAX_INDEX_BYTES as u64 + MAX_DATA_BYTES;
pub const MAX_PREFIX_BYTES: u64 = 32 * 1024 * 1024;
// The existing Bundle footer/signature/manifest framing, for the early
// tree-only package bound. The format layer still checks their exact lengths.
pub const MAX_PACKAGE_OVERHEAD: u64 = 65_536 + 108 + 64;
pub const MAX_PACKAGE_BYTES: u64 = MAX_PREFIX_BYTES + MAX_IMAGE_BYTES + MAX_PACKAGE_OVERHEAD;
const MIN_IMAGE_BYTES: u64 = HEADER_LEN as u64 + RECORD_PREFIX_LEN as u64 + 1;
const MAX_INDEX_STREAM_BYTES: usize = HEADER_LEN + MAX_INDEX_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeError {
    Bounds,
    Header,
    Index,
    Path,
    Record,
    Order,
    Parent,
    Entry,
    Digest,
    Unreadable,
    TrailingData,
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Bounds => "tree-v1 image or package exceeds layout bounds",
            Self::Header => "invalid tree-v1 header",
            Self::Index => "tree-v1 index does not match declared geometry",
            Self::Path => "invalid tree-v1 relative path",
            Self::Record => "invalid tree-v1 directory or file record",
            Self::Order => "tree-v1 paths must be strictly sorted and unique",
            Self::Parent => "tree-v1 record lacks an explicit prior directory parent",
            Self::Entry => "tree-v1 entrypoint must be a nonempty executable regular file",
            Self::Digest => "tree-v1 file content hash mismatch",
            Self::Unreadable => "truncated or unreadable tree-v1 image",
            Self::TrailingData => "unexpected trailing tree-v1 data",
        };
        f.write_str(message)
    }
}
impl std::error::Error for TreeError {}

pub type TreeResult<T> = Result<T, TreeError>;

/// Check the tree-only image-size bound before allocating or hashing.
pub fn check_image_size(size: u64) -> TreeResult<()> {
    if !(MIN_IMAGE_BYTES..=MAX_IMAGE_BYTES).contains(&size) {
        return Err(TreeError::Bounds);
    }
    Ok(())
}

/// Cheap early tree-only Bundle framing bounds. The format layer must
/// separately check the exact footer/signature/manifest geometry and hash.
/// This accepts neither authority nor a claimed filesystem ID on its own.
pub fn check_layout(prefix: u64, image: u64, total: u64) -> TreeResult<()> {
    check_image_size(image)?;
    if !(64..=MAX_PREFIX_BYTES).contains(&prefix) || total > MAX_PACKAGE_BYTES {
        return Err(TreeError::Bounds);
    }
    let image_end = prefix.checked_add(image).ok_or(TreeError::Bounds)?;
    let overhead = total.checked_sub(image_end).ok_or(TreeError::Bounds)?;
    if !(64..=MAX_PACKAGE_OVERHEAD).contains(&overhead) {
        return Err(TreeError::Bounds);
    }
    Ok(())
}

/// Strict Linux-relative names encoded as UTF-8. Lengths are byte counts;
/// no normalization, aliases, empty components or case folding.
pub fn validate_path(path: &str) -> TreeResult<()> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return Err(TreeError::Path);
    }
    let mut depth = 0usize;
    for component in path.split('/') {
        depth += 1;
        if matches!(component, "" | "." | "..")
            || component.len() > MAX_COMPONENT_BYTES
            || depth > MAX_DEPTH
        {
            return Err(TreeError::Path);
        }
    }
    Ok(())
}

/// Unvalidated input to the canonical encoder. A directory never carries
/// mode bits, file data or a caller-supplied hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordKind {
    Directory,
    File {
        executable: bool,
        len: u64,
        digest: [u8; 32],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSpec {
    pub path: String,
    pub kind: RecordKind,
}

/// A validated range relative to the first byte of the tree-v1 image.
#[derive(Clone, PartialEq, Eq)]
pub struct FileRange {
    offset: u64,
    len: u64,
    executable: bool,
    digest: [u8; 32],
}
impl FileRange {
    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn executable(&self) -> bool {
        self.executable
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File(FileRange),
}

/// Canonical relative name and validated kind. The normalized modes are
/// suitable for construction in a private staging filesystem; execution
/// must separately establish a read-only, nosuid/nodev mount.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    path: String,
    kind: EntryKind,
}
impl Entry {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn kind(&self) -> &EntryKind {
        &self.kind
    }

    pub fn is_dir(&self) -> bool {
        matches!(&self.kind, EntryKind::Directory)
    }

    pub fn file(&self) -> Option<&FileRange> {
        match &self.kind {
            EntryKind::File(file) => Some(file),
            EntryKind::Directory => None,
        }
    }

    pub fn mode(&self) -> u32 {
        match &self.kind {
            EntryKind::Directory => 0o755,
            EntryKind::File(file) if file.executable => 0o755,
            EntryKind::File(_) => 0o644,
        }
    }
}

/// Immutable canonical metadata. This does not claim that the file bytes
/// exist, are immutable, or match the declared hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    entries: Vec<Entry>,
    header_index: Vec<u8>,
    index_len: usize,
    data_len: u64,
    image_size: u64,
    file_count: usize,
}
impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Useful bounds diagnostics without rendering untrusted path names
        // or the complete serialized index.
        f.debug_struct("Plan")
            .field("entry_count", &self.entries.len())
            .field("file_count", &self.file_count)
            .field("index_len", &self.index_len)
            .field("data_len", &self.data_len)
            .field("image_size", &self.image_size)
            .finish_non_exhaustive()
    }
}
impl Plan {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The exact canonical header and index, excluding all file contents.
    /// A consumer can transmit these same bytes to its bounded verifier
    /// without rereading an unrelated source or regenerating another index.
    pub fn header_index(&self) -> &[u8] {
        &self.header_index
    }

    pub fn index_len(&self) -> usize {
        self.index_len
    }

    pub fn data_len(&self) -> u64 {
        self.data_len
    }

    pub fn image_size(&self) -> u64 {
        self.image_size
    }

    pub fn file_count(&self) -> usize {
        self.file_count
    }

    /// Resolve an exact manifest entry from metadata only. Nothing is
    /// followed or executed; callers still verify the file bytes and mount.
    pub fn require_entry(&self, path: &str) -> TreeResult<&Entry> {
        validate_path(path).map_err(|_| TreeError::Entry)?;
        let index = self
            .entries
            .binary_search_by(|entry| entry.path.as_bytes().cmp(path.as_bytes()))
            .map_err(|_| TreeError::Entry)?;
        let entry = &self.entries[index];
        if entry
            .file()
            .is_none_or(|file| !file.executable() || file.is_empty())
        {
            return Err(TreeError::Entry);
        }
        Ok(entry)
    }
}

/// Full image stream validation: a Plan plus confirmation of every file's
/// exact declared length and digest and of EOF. This still contains no file
/// or cryptographic publisher authority and must not be used to replace
/// verification of the particular immutable Bundle selected for launch.
pub struct VerifiedImage {
    plan: Plan,
}
impl fmt::Debug for VerifiedImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedImage")
            .field("plan", &self.plan)
            .finish()
    }
}
impl VerifiedImage {
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    pub fn into_plan(self) -> Plan {
        self.plan
    }
}

fn empty_digest() -> [u8; 32] {
    Sha256::digest([]).into()
}

fn checked_index_stream_len(index_len: usize) -> TreeResult<usize> {
    HEADER_LEN.checked_add(index_len).ok_or(TreeError::Bounds)
}

fn checked_image_len(index_len: usize, data_len: u64) -> TreeResult<u64> {
    let metadata =
        u64::try_from(checked_index_stream_len(index_len)?).map_err(|_| TreeError::Bounds)?;
    let size = metadata.checked_add(data_len).ok_or(TreeError::Bounds)?;
    check_image_size(size)?;
    Ok(size)
}

struct Header {
    count: usize,
    index_len: usize,
    data_len: u64,
    image_size: u64,
}
impl Header {
    fn read(bytes: &[u8; HEADER_LEN]) -> TreeResult<Self> {
        if &bytes[..8] != MAGIC || bytes[24..32] != [0; 8] {
            return Err(TreeError::Header);
        }
        let count = usize::try_from(u32::from_le_bytes(
            bytes[8..12].try_into().map_err(|_| TreeError::Header)?,
        ))
        .map_err(|_| TreeError::Bounds)?;
        let index_len = usize::try_from(u32::from_le_bytes(
            bytes[12..16].try_into().map_err(|_| TreeError::Header)?,
        ))
        .map_err(|_| TreeError::Bounds)?;
        let data_len = u64::from_le_bytes(bytes[16..24].try_into().map_err(|_| TreeError::Header)?);
        if !(1..=MAX_ENTRIES).contains(&count)
            || index_len > MAX_INDEX_BYTES
            || data_len > MAX_DATA_BYTES
            || index_len
                < count
                    .checked_mul(RECORD_PREFIX_LEN + 1)
                    .ok_or(TreeError::Bounds)?
        {
            return Err(TreeError::Bounds);
        }
        Ok(Self {
            count,
            index_len,
            data_len,
            image_size: checked_image_len(index_len, data_len)?,
        })
    }
}

/// Validate encoder and parser inputs by one implementation. Nothing here
/// silently reorders input: data is concatenated in this exact record order.
fn build_plan(records: &[RecordSpec]) -> TreeResult<Plan> {
    if !(1..=MAX_ENTRIES).contains(&records.len()) {
        return Err(TreeError::Bounds);
    }
    let mut previous: Option<&[u8]> = None;
    let mut directories = BTreeSet::new();
    let mut path_bytes = 0usize;
    let mut data_len = 0u64;
    let mut file_count = 0usize;
    for record in records {
        let path = record.path.as_str();
        validate_path(path)?;
        let raw = path.as_bytes();
        if previous.is_some_and(|previous| previous >= raw) {
            return Err(TreeError::Order);
        }
        previous = Some(raw);
        path_bytes = path_bytes.checked_add(raw.len()).ok_or(TreeError::Bounds)?;
        if path_bytes > MAX_TOTAL_PATH_BYTES {
            return Err(TreeError::Bounds);
        }
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !directories.contains(parent) {
                return Err(TreeError::Parent);
            }
        }
        match &record.kind {
            RecordKind::Directory => {
                directories.insert(path);
            }
            RecordKind::File { len, digest, .. } => {
                if *len > MAX_DATA_BYTES || (*len == 0 && *digest != empty_digest()) {
                    return Err(TreeError::Record);
                }
                data_len = data_len.checked_add(*len).ok_or(TreeError::Bounds)?;
                if data_len > MAX_DATA_BYTES {
                    return Err(TreeError::Bounds);
                }
                file_count = file_count.checked_add(1).ok_or(TreeError::Bounds)?;
            }
        }
    }
    let index_len = records
        .len()
        .checked_mul(RECORD_PREFIX_LEN)
        .and_then(|len| len.checked_add(path_bytes))
        .ok_or(TreeError::Bounds)?;
    if index_len > MAX_INDEX_BYTES {
        return Err(TreeError::Bounds);
    }
    let image_size = checked_image_len(index_len, data_len)?;
    let metadata_len = checked_index_stream_len(index_len)?;
    let mut bytes = Vec::with_capacity(metadata_len);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(
        &u32::try_from(records.len())
            .map_err(|_| TreeError::Bounds)?
            .to_le_bytes(),
    );
    bytes.extend_from_slice(
        &u32::try_from(index_len)
            .map_err(|_| TreeError::Bounds)?
            .to_le_bytes(),
    );
    bytes.extend_from_slice(&data_len.to_le_bytes());
    bytes.extend_from_slice(&[0; 8]);

    let mut entries = Vec::with_capacity(records.len());
    let mut offset = u64::try_from(metadata_len).map_err(|_| TreeError::Bounds)?;
    for record in records {
        let name_len = u16::try_from(record.path.len()).map_err(|_| TreeError::Bounds)?;
        let kind = match &record.kind {
            RecordKind::Directory => {
                bytes.extend_from_slice(&[1, 0]);
                bytes.extend_from_slice(&name_len.to_le_bytes());
                bytes.extend_from_slice(&0u64.to_le_bytes());
                bytes.extend_from_slice(&[0; 32]);
                EntryKind::Directory
            }
            RecordKind::File {
                executable,
                len,
                digest,
            } => {
                bytes.extend_from_slice(&[2, u8::from(*executable)]);
                bytes.extend_from_slice(&name_len.to_le_bytes());
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(digest);
                let file = FileRange {
                    offset,
                    len: *len,
                    executable: *executable,
                    digest: *digest,
                };
                offset = offset.checked_add(*len).ok_or(TreeError::Bounds)?;
                EntryKind::File(file)
            }
        };
        bytes.extend_from_slice(record.path.as_bytes());
        entries.push(Entry {
            path: record.path.clone(),
            kind,
        });
    }
    if bytes.len() != metadata_len || offset != image_size {
        return Err(TreeError::Index);
    }
    Ok(Plan {
        entries,
        header_index: bytes,
        index_len,
        data_len,
        image_size,
        file_count,
    })
}

/// Encode the canonical header and index, not file data. Records must
/// already be strictly sorted by UTF-8 path bytes; append regular contents
/// once, in the returned Plan's order. The returned Plan is not a claim
/// about any source files or output data. Validate the complete image before
/// publishing an authored Bundle.
pub fn encode_index(records: &[RecordSpec]) -> TreeResult<(Plan, Vec<u8>)> {
    let plan = build_plan(records)?;
    let bytes = plan.header_index.clone();
    Ok((plan, bytes))
}

/// Parse ONLY an exact header+index byte slice. This is deliberately usable
/// for a separately sealed metadata handoff to a sandbox verifier, but
/// cannot be confused with complete data validation. The header's geometry,
/// every index record and byte, and all canonical constraints must hold.
pub fn parse_header_index(bytes: &[u8]) -> TreeResult<Plan> {
    if !(HEADER_LEN..=MAX_INDEX_STREAM_BYTES).contains(&bytes.len()) {
        return Err(TreeError::Bounds);
    }
    let header = Header::read(
        bytes
            .get(..HEADER_LEN)
            .ok_or(TreeError::Header)?
            .try_into()
            .map_err(|_| TreeError::Header)?,
    )?;
    if bytes.len() != checked_index_stream_len(header.index_len)? {
        return Err(TreeError::Index);
    }
    let mut cursor = HEADER_LEN;
    let mut records = Vec::with_capacity(header.count);
    for _ in 0..header.count {
        let end = cursor
            .checked_add(RECORD_PREFIX_LEN)
            .ok_or(TreeError::Index)?;
        let fixed = bytes.get(cursor..end).ok_or(TreeError::Index)?;
        let path_len = usize::from(u16::from_le_bytes(
            fixed[2..4].try_into().map_err(|_| TreeError::Index)?,
        ));
        if !(1..=MAX_PATH_BYTES).contains(&path_len) {
            return Err(TreeError::Path);
        }
        let len = u64::from_le_bytes(fixed[4..12].try_into().map_err(|_| TreeError::Index)?);
        let digest: [u8; 32] = fixed[12..44].try_into().map_err(|_| TreeError::Index)?;
        cursor = end.checked_add(path_len).ok_or(TreeError::Index)?;
        let path = std::str::from_utf8(bytes.get(end..cursor).ok_or(TreeError::Index)?)
            .map_err(|_| TreeError::Path)?;
        let kind = match (fixed[0], fixed[1]) {
            (1, 0) if len == 0 && digest == [0; 32] => RecordKind::Directory,
            (2, flag @ (0 | 1)) => RecordKind::File {
                executable: flag == 1,
                len,
                digest,
            },
            _ => return Err(TreeError::Record),
        };
        records.push(RecordSpec {
            path: path.to_owned(),
            kind,
        });
    }
    if cursor != bytes.len() {
        return Err(TreeError::Index);
    }
    let plan = build_plan(&records)?;
    if plan.index_len != header.index_len
        || plan.data_len != header.data_len
        || plan.image_size != header.image_size
        || plan.header_index.as_slice() != bytes
    {
        return Err(TreeError::Index);
    }
    Ok(plan)
}

fn read_exact(input: &mut dyn Read, bytes: &mut [u8]) -> TreeResult<()> {
    // Deliberately don't echo io::Error text from a reader chosen by the
    // caller (it might contain host filenames or untrusted path strings).
    input.read_exact(bytes).map_err(|_| TreeError::Unreadable)
}

fn require_eof(input: &mut dyn Read) -> TreeResult<()> {
    let mut byte = [0; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(TreeError::TrailingData),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(TreeError::Unreadable),
        }
    }
}

/// Consume exactly the concatenated file-data stream described by a
/// canonical Plan. No allocation proportional to raw file length. The
/// caller must provide a reader bounded to that data section: trailing
/// bytes inside it are rejected, including when all files are empty.
pub fn consume_and_verify_data(input: &mut dyn Read, plan: Plan) -> TreeResult<VerifiedImage> {
    let mut buffer = [0; 64 * 1024];
    for entry in &plan.entries {
        let Some(file) = entry.file() else {
            continue;
        };
        let mut remaining = file.len;
        let mut hash = Sha256::new();
        while remaining != 0 {
            let count = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| TreeError::Bounds)?;
            read_exact(input, &mut buffer[..count])?;
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        let actual: [u8; 32] = hash.finalize().into();
        if actual != file.digest {
            return Err(TreeError::Digest);
        }
    }
    require_eof(input)?;
    Ok(VerifiedImage { plan })
}

/// Verify an exact image-section reader, including the complete file hashes
/// and EOF. The caller must limit this reader to the declared section, not
/// pass the following Bundle manifest/signature/footer as part of the image.
pub fn check_image(input: &mut dyn Read, size: u64) -> TreeResult<VerifiedImage> {
    check_image_size(size)?;
    let mut header_bytes = [0; HEADER_LEN];
    read_exact(input, &mut header_bytes)?;
    let header = Header::read(&header_bytes)?;
    if header.image_size != size {
        return Err(TreeError::Index);
    }
    let mut metadata = vec![0; checked_index_stream_len(header.index_len)?];
    metadata[..HEADER_LEN].copy_from_slice(&header_bytes);
    read_exact(input, &mut metadata[HEADER_LEN..])?;
    // Use the one index read from this same input stream to guide all file
    // checks. Do not replace it by a separately sourced metadata plan.
    let plan = parse_header_index(&metadata)?;
    consume_and_verify_data(input, plan)
}

/// Bound the section within the actual seekable input, then verify its
/// header, index and data as one stream. Bytes outside that section are
/// neither read as file data nor required to be absent. A caller about to
/// use these ranges must pass the actual authorized immutable input and
/// keep that authority throughout the subsequent copies and verification.
pub fn check_at<R: Read + Seek + ?Sized>(
    source: &mut R,
    offset: u64,
    size: u64,
) -> TreeResult<VerifiedImage> {
    check_image_size(size)?;
    let end = offset.checked_add(size).ok_or(TreeError::Bounds)?;
    let available = source
        .seek(SeekFrom::End(0))
        .map_err(|_| TreeError::Unreadable)?;
    if end > available {
        return Err(TreeError::Bounds);
    }
    if source
        .seek(SeekFrom::Start(offset))
        .map_err(|_| TreeError::Unreadable)?
        != offset
    {
        return Err(TreeError::Unreadable);
    }
    let mut section = Read::take(source, size);
    let verified = check_image(&mut section, size)?;
    if section.limit() != 0 {
        return Err(TreeError::Unreadable);
    }
    Ok(verified)
}

//! Explicit host repair of an already registered, genuinely missing object.
//! Never changes an active/previous registry pair, grants, or runtime state.
use super::{
    DurableRevision, Entry, Revision, Store,
    durable::{FileStamp, MountStamp, RepairMounts, reopen_repair},
    is_digest,
};
use bundle_core::Result;
use bundle_format::Package;
use std::{
    ffi::{CString, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

const USAGE: &str =
    "bundle app repair ID FILE --slot active|previous --expected-digest DIGEST [--json]";
const INSPECT: &str = "repair publication attempted; exact visible object or durability not confirmed; inspect 'bundle app audit --json' before a deliberate retry";

#[derive(Clone, Copy)]
enum Slot {
    Active,
    Previous,
}
impl Slot {
    fn label(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Previous => "previous",
        }
    }
    fn revision(self, entry: &Entry) -> Result<&Revision> {
        match self {
            Self::Active => Ok(&entry.active),
            Self::Previous => entry
                .previous
                .as_ref()
                .ok_or_else(|| "no previous version".into()),
        }
    }
}

struct Selected<'a> {
    id: &'a str,
    slot: Slot,
    entry: Entry,
    revision: Revision,
}
impl<'a> Selected<'a> {
    fn capture(store: &Store, id: &'a str, slot: Slot, digest: &str) -> Result<Self> {
        let entry = store.get(id)?.clone();
        let revision = slot.revision(&entry)?.clone();
        if revision.digest != digest {
            return Err("selected registered slot differs from expected Bundle digest".into());
        }
        revision.validate()?;
        Ok(Self {
            id,
            slot,
            entry,
            revision,
        })
    }
    fn check(&self, store: &Store) -> Result<()> {
        let current = store.get(self.id)?;
        if current != &self.entry || self.slot.revision(current)? != &self.revision {
            return Err("selected registered slot changed during repair".into());
        }
        Ok(())
    }
    fn verify_package(&self, package: &Package) -> Result<()> {
        if package.manifest.id != self.id || Revision::from_package(package) != self.revision {
            return Err(
                "package does not match registered app ID, Bundle digest and publisher".into(),
            );
        }
        Ok(())
    }
}

// Verify no more bytes than the actual originally observed regular source.
// A concurrent growth does not turn verification into an unbounded stream.
struct Bounded<'a> {
    file: &'a mut File,
    len: u64,
    pos: u64,
}
impl<'a> Bounded<'a> {
    fn new(file: &'a mut File, len: u64) -> io::Result<Self> {
        file.rewind()?;
        Ok(Self { file, len, pos: 0 })
    }
}
impl Read for Bounded<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let limit = usize::try_from(self.len - self.pos)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let count = self.file.read(&mut bytes[..limit])?;
        self.pos += count as u64;
        Ok(count)
    }
}
impl Seek for Bounded<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(offset) => self.len.checked_add_signed(offset),
            SeekFrom::Current(offset) => self.pos.checked_add_signed(offset),
        }
        .filter(|pos| *pos <= self.len)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "repair source seek beyond observed file",
            )
        })?;
        self.pos = self.file.seek(SeekFrom::Start(next))?;
        if self.pos != next {
            return Err(io::Error::other("repair source seek changed"));
        }
        Ok(self.pos)
    }
}

struct Source {
    file: File,
    mark: FileStamp,
    location: MountStamp,
    package: Package,
}
impl Source {
    fn open(path: &Path, selected: &Selected<'_>) -> Result<Self> {
        // O_PATH follows the resolved source snapshot, not its contents.
        // Never data-open a FIFO, device, directory, or other nonregular file.
        let pin = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        let mark = FileStamp::read(&pin)?;
        let location = MountStamp::read(&pin)?;
        let mut file = reopen_repair(&pin, mark, location)?;
        if FileStamp::read(&pin)? != mark
            || FileStamp::read(&file)? != mark
            || MountStamp::read(&pin)? != location
            || MountStamp::read(&file)? != location
        {
            return Err("repair source changed while opening the regular file".into());
        }
        let package = bundle_runtime::verify(&mut Bounded::new(&mut file, mark.len())?)?;
        let value = Self {
            file,
            mark,
            location,
            package,
        };
        value.check(selected)?;
        bundle_runtime::require_trust(&value.package)?;
        value.check(selected)?;
        Ok(value)
    }
    fn check(&self, selected: &Selected<'_>) -> Result<()> {
        if FileStamp::read(&self.file)? != self.mark
            || MountStamp::read(&self.file)? != self.location
        {
            return Err("verified repair source changed".into());
        }
        // The verified checksum and signer are retained with the exact FD
        // and observed stamp, not inferred from a later source pathname.
        selected.verify_package(&self.package)
    }
}

struct Repair<'a> {
    store: &'a Store,
    selected: Selected<'a>,
    mounts: RepairMounts,
    name: CString,
}
impl<'a> Repair<'a> {
    fn capture(store: &'a Store, id: &'a str, slot: Slot, digest: &str) -> Result<Self> {
        // Exact registered identity must match before opening source or staging.
        let selected = Selected::capture(store, id, slot, digest)?;
        let mutation = store.mutation()?;
        if mutation.registry.raw_bytes().is_none() {
            return Err("repair requires an existing registered slot".into());
        }
        let mounts = RepairMounts::capture(&mutation.authority, &store.directory)?;
        let name = CString::new(selected.revision.digest.as_bytes())?;
        let value = Self {
            store,
            selected,
            mounts,
            name,
        };
        value.check_full()?;
        Ok(value)
    }
    // Only held and fd-relative metadata inside publisher custody.
    fn check_held(&self) -> Result<()> {
        let mutation = self.store.mutation()?;
        self.mounts
            .check(&mutation.authority, &self.store.directory)?;
        mutation.registry.check(&self.store.directory)?;
        self.selected.check(self.store)
    }
    fn check_full(&self) -> Result<()> {
        let mutation = self.store.mutation()?;
        mutation.authority.check_full(&self.store.directory)?;
        mutation.registry.full(&self.store.directory)?;
        self.check_held()
    }
    fn barrier(&self) -> Result<()> {
        self.check_full()?;
        let mutation = self.store.mutation()?;
        mutation.registry.sync(&self.store.directory)?;
        mutation.authority.barrier(&self.store.directory)?;
        self.check_full()
    }
    fn objects(&self) -> Result<&File> {
        Ok(&self.store.mutation()?.authority.objects)
    }
    fn absent(&self) -> Result<()> {
        self.mounts.absent(self.objects()?, &self.name)
    }
    fn target(&self, file: &File, mark: FileStamp, location: MountStamp) -> Result<()> {
        self.mounts
            .check_file(self.objects()?, &self.name, file, mark, location)
    }
    fn existing(
        &self,
        source: &Source,
        file: File,
        mark: FileStamp,
        location: MountStamp,
    ) -> Result<()> {
        self.check_full()?;
        source.check(&self.selected)?;
        self.target(&file, mark, location)?;
        // Sync the originally inspected, strictly qualified FD. Reopening the
        // digest here could silently substitute a different inode/mount.
        let target = self.store.durable_revision_opened(
            self.selected.id,
            &self.selected.revision,
            file,
            mark,
        )?;
        self.target(&target.file, mark, location)?;
        self.barrier()
            .map_err(|e| format!("existing object/registry durability not confirmed: {e}"))?;
        source.check(&self.selected)?;
        self.target(&target.file, mark, location)?;
        with_trust_custody(&source.package, || {
            self.check_held()?;
            source.check(&self.selected)?;
            self.target(&target.file, mark, location)?;
            bundle_runtime::require_trust(&source.package)?;
            bundle_runtime::require_trust(target.package())?;
            self.check_held()?;
            source.check(&self.selected)?;
            self.target(&target.file, mark, location)
        })?;
        self.check_full()?;
        source.check(&self.selected)?;
        self.target(&target.file, mark, location)
    }
    fn restore(&self, source: &mut Source) -> Result<()> {
        self.check_full()?;
        self.absent()?;
        source.check(&self.selected)?;
        let (mut stage, package, verified) = self
            .store
            .stage_open_checked(&mut source.file, Some(source.mark))?;
        source.check(&self.selected)?;
        self.selected.verify_package(&package)?;
        stage.check(verified)?;
        stage
            .file()
            .set_permissions(fs::Permissions::from_mode(0o400))?;
        let before = stage.sync().map_err(|e| {
            format!("repair staging durability not confirmed before publication: {e}")
        })?;
        if !verified.same_after_chmod(before, 0o400) {
            return Err("repair staging object changed after verification".into());
        }
        let location = stage.repair_location(&self.mounts, before)?;
        // The already-registered reference is made durable before its missing
        // object is published. All reads, hashing and sync are outside the
        // short publisher guard, including these original registry bytes.
        self.barrier().map_err(|e| {
            format!("registry/store durability not confirmed before repair publication: {e}")
        })?;
        source.check(&self.selected)?;
        stage.repair_check(&self.mounts, before, location)?;
        self.absent()?;
        let cutover = || -> Result<FileStamp> {
            self.check_held()?;
            source.check(&self.selected)?;
            stage.repair_check(&self.mounts, before, location)?;
            self.absent()?;
            bundle_runtime::require_trust(&source.package)?;
            bundle_runtime::require_trust(&package)?;
            self.check_held()?;
            source.check(&self.selected)?;
            stage.repair_check(&self.mounts, before, location)?;
            self.absent()?;
            // This is the actual cutover, not preparation for a future
            // registry rename. No replace, fallback, or second attempt.
            let mark = stage.rename(&self.name, before, false)?;
            self.target(stage.file(), mark, location)?;
            self.check_held()?;
            Ok(mark)
        };
        let result = with_trust_custody(&package, cutover);
        let mark = match result {
            Ok(mark) => mark,
            Err(e) if stage.attempted => {
                self.store.poisoned.set(true);
                return Err(format!("{INSPECT}: {e}").into());
            }
            Err(e) => return Err(e),
        };
        // The object is now potentially visible. Never undo or remove it if
        // a post-publication check or durability barrier cannot be confirmed.
        let confirm = (|| -> Result<()> {
            let file = stage.into_file()?;
            let mut target = DurableRevision {
                revision: self.selected.revision.clone(),
                package,
                file,
                mark,
            };
            self.check_full()?;
            self.target(&target.file, mark, location)?;
            // Reconfirm the actual persisted bytes, not a reopened pathname.
            let verified =
                bundle_runtime::verify(&mut Bounded::new(&mut target.file, mark.len())?)?;
            self.selected.verify_package(&verified)?;
            self.target(&target.file, mark, location)?;
            target.sync(self.objects()?)?;
            self.barrier()?;
            source.check(&self.selected)?;
            self.target(&target.file, mark, location)?;
            self.check_full()
        })();
        confirm.map_err(|e| {
            self.store.poisoned.set(true);
            format!("{INSPECT}: {e}").into()
        })
    }
}

// Signed builds use the existing publisher directory flock under the held
// Store flock, no creation, enrollment or fallback. Unsigned builds retain
// ordinary direct trust semantics: an explicit expected digest isn't trust.
fn with_trust_custody<T>(package: &Package, commit: impl FnOnce() -> Result<T>) -> Result<T> {
    if package.publisher.is_some() {
        bundle_runtime::with_existing_publisher_lock(commit)
    } else {
        commit()
    }
}

pub(in crate::app) fn command(args: &[OsString]) -> Result<()> {
    let [id, source, flags @ ..] = args else {
        return Err(USAGE.into());
    };
    let id = crate::app::id(id)?;
    let mut slot = None;
    let mut digest = None;
    let mut json = false;
    let mut flags = flags.iter();
    // Validate all mandatory, once-only flags before acquiring any Store.
    while let Some(flag) = flags.next() {
        if flag == "--slot" && slot.is_none() {
            slot = Some(match flags.next().and_then(|s| s.to_str()) {
                Some("active") => Slot::Active,
                Some("previous") => Slot::Previous,
                _ => return Err(USAGE.into()),
            });
        } else if flag == "--expected-digest" && digest.is_none() {
            digest = Some(
                flags
                    .next()
                    .and_then(|s| s.to_str())
                    .filter(|s| is_digest(s))
                    .ok_or(USAGE)?,
            );
        } else if flag == "--json" && !json {
            json = true;
        } else {
            return Err(USAGE.into());
        }
    }
    let slot = slot.ok_or(USAGE)?;
    let digest = digest.ok_or(USAGE)?;
    let store = Store::open_existing()?;
    let repair = Repair::capture(&store, id, slot, digest)?;
    let original = repair.mounts.open_target(repair.objects()?, &repair.name)?;
    let mut source = Source::open(Path::new(source), &repair.selected)?;
    let status = if let Some((file, mark, location)) = original {
        repair.existing(&source, file, mark, location)?;
        "already_present"
    } else {
        repair.restore(&mut source)?;
        "restored"
    };
    if json {
        let value = serde_json::json!({
            "schema": 1,
            "status": status,
            "id": id,
            "slot": slot.label(),
            "digest": digest,
            "publisher": repair.selected.revision.publisher,
            "registry_changed": false,
            "durability": "synced",
        });
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, &value)?;
        writeln!(out)?;
        out.flush()?;
    } else {
        println!(
            "{status} {id} {} {digest}; registry unchanged, durability synced",
            slot.label()
        );
    }
    Ok(())
}

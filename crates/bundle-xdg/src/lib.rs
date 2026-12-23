//! Desktop shortcuts run the trusted CLI and pin the verified payload digest.
mod launcher;
mod retarget;
pub use retarget::managed_shortcut_refresh;

use bundle_core::{Manifest, Result, validate_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    fs::{File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

const MIME: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-os-medusa-bundle">
    <comment>Bundle application</comment>
    <glob pattern="*.bundle"/>
    <magic priority="85">
      <match type="string" value="OS-MEDUSA-BNDL01" offset="0:4095"/>
    </magic>
    <generic-icon name="application-x-executable"/>
  </mime-type>
</mime-info>
"#;

fn data_home() -> Result<PathBuf> {
    let dir = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/share"))
        })
        .ok_or("missing XDG data directory")?;
    Ok(dir)
}

fn quote(path: &Path) -> Result<String> {
    let text = path.to_str().ok_or("desktop paths must be UTF-8")?;
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\' | '$' | '\x60' | '%'))
    {
        return Err("unsupported special character in desktop path".into());
    }
    Ok(format!("\"{text}\""))
}

// Receipts are intent records, not a second source of application identity. Never
// accept destination filenames from a receipt. The caller supplies a digest or
// a validated ID, and we derive every XDG filename ourselves.
#[derive(Serialize, Deserialize, Copy, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Installing,
    Ready,
    Removing,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u32,
    phase: Phase,
    // This is the exact text we own. A user-edited file must be left alone.
    entry: String,
    // Keep the original CLI path across upgrades/relocations for cleanup.
    handler: Option<String>,
    // Only legacy registrations are tied to a package path.
    package: Option<String>,
}

enum Identity<'a> {
    Legacy(&'a str),
    Managed(&'a str),
}
impl Identity<'_> {
    fn name(&self) -> Result<String> {
        match self {
            Self::Legacy(key) if key.len() == 64 && key.bytes().all(|c| c.is_ascii_hexdigit()) => {
                Ok(format!("os-medusa-bundle-{}", key.to_ascii_lowercase()))
            }
            Self::Legacy(_) => Err("invalid desktop digest".into()),
            Self::Managed(id) => {
                validate_id(id)?;
                // IDs up to 255 bytes are permitted; prefix/suffix must still fit NAME_MAX.
                Ok(format!("os-medusa-app-{:x}", Sha256::digest(id.as_bytes())))
            }
        }
    }
    fn legacy(&self) -> bool {
        matches!(self, Self::Legacy(_))
    }
}

struct Desktop {
    root: PathBuf,
    exe: PathBuf,
    sync_cache: fn(&Path, bool) -> Result<()>,
}

fn refresh(root: &Path, legacy: bool) -> Result<()> {
    for (tool, dir) in [
        ("update-mime-database", "mime"),
        ("update-desktop-database", "applications"),
    ] {
        if !legacy && dir == "mime" {
            continue;
        }
        if !root.join(dir).is_dir() {
            continue;
        }
        let status = Command::new(tool)
            .arg(root.join(dir))
            .status()
            .map_err(|e| {
                format!("cannot run {tool}: {e}; retry the desktop operation after fixing the tool")
            })?;
        if !status.success() {
            return Err(format!("{tool} failed ({status}); retry the desktop operation").into());
        }
    }
    Ok(())
}

const MAX_TEXT: usize = 128 * 1024;

fn read_text(path: &Path) -> Result<Option<Vec<u8>>> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_PATH)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!("could not read {}: {err}; left in place", path.display()).into());
        }
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_TEXT as u64 {
        return Err(format!("unexpected desktop file {}; left in place", path.display()).into());
    }
    let mut data = Vec::new();
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?
        .take((MAX_TEXT + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX_TEXT {
        return Err("desktop file too large".into());
    }
    Ok(Some(data))
}

fn ensure(path: &Path, text: &str) -> Result<()> {
    match read_text(path)? {
        Some(data) if data == text.as_bytes() => return Ok(()),
        Some(_) => return Err(format!("modified file left in place: {}", path.display()).into()),
        None => {}
    }
    let dir = path.parent().ok_or("invalid desktop path")?;
    fs::create_dir_all(dir)?;
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(text.as_bytes())?;
    f.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    f.as_file().sync_all()?;
    f.persist_noclobber(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn migration_backup(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or("invalid desktop path")?;
    Ok(path.with_file_name(format!(".{}.migration-v1-backup", name.to_string_lossy())))
}

fn replace_owned(path: &Path, original: &str, text: &str) -> Result<()> {
    if read_text(path)?.as_deref() == Some(text.as_bytes()) {
        return Ok(());
    }
    let backup = migration_backup(path)?;
    match retarget::move_noclobber(path, &backup) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return ensure(path, text),
        Err(err) => {
            return Err(format!(
                "cannot preserve old desktop handler {}; left in place: {err}",
                path.display()
            )
            .into());
        }
    }
    let parent = path.parent().ok_or("invalid desktop path")?;
    File::open(parent)?.sync_all()?;
    if read_text(&backup)?.as_deref() != Some(original.as_bytes()) {
        return match retarget::move_noclobber(&backup, path) {
            Ok(()) => {
                File::open(parent)?.sync_all()?;
                Err(format!(
                    "desktop handler changed during migration; left in place: {}",
                    path.display()
                )
                .into())
            }
            Err(err) => Err(format!(
                "desktop handler changed during migration; displaced file retained at {}: {err}",
                backup.display()
            )
            .into()),
        };
    }
    match ensure(path, text) {
        Ok(()) => {
            fs::remove_file(&backup)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        }
        Err(err) => {
            if read_text(path)?.is_none() {
                retarget::move_noclobber(&backup, path).map_err(|restore| {
                    format!(
                        "{err}; original desktop handler retained at {}; cannot restore: {restore}",
                        backup.display()
                    )
                })?;
                File::open(parent)?.sync_all()?;
                Err(err)
            } else {
                Err(format!(
                    "{err}; original desktop handler retained at {}",
                    backup.display()
                )
                .into())
            }
        }
    }
}

fn remove_owned(path: &Path, original: &str) -> Result<()> {
    remove_owned_any(path, original, None)
}

fn remove_owned_any(path: &Path, original: &str, alternate: Option<&str>) -> Result<()> {
    match read_text(path)? {
        Some(data)
            if data == original.as_bytes()
                || alternate.is_some_and(|alt| data == alt.as_bytes()) =>
        {
            fs::remove_file(path)?;
            File::open(path.parent().ok_or("invalid desktop path")?)?.sync_all()?;
            Ok(())
        }
        None => Ok(()),
        _ => Err(format!("modified file left in place: {}", path.display()).into()),
    }
}

const HANDLER_PREFIX: &str = "[Desktop Entry]\nType=Application\nName=Bundle\nExec=";
const HANDLER_SUFFIX: &str =
    "\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/x-os-medusa-bundle;\n";

fn handler_entry(cli: &str, command: &str) -> String {
    format!("{HANDLER_PREFIX}{cli} {command} %f{HANDLER_SUFFIX}")
}

fn alternate_generated_handler(handler: &str) -> Option<String> {
    let exec = handler
        .strip_prefix(HANDLER_PREFIX)?
        .strip_suffix(HANDLER_SUFFIX)?;
    let (cli, command) = exec
        .strip_suffix(" desktop-open %f")
        .map(|cli| (cli, "run"))
        .or_else(|| {
            exec.strip_suffix(" run %f")
                .map(|cli| (cli, "desktop-open"))
        })?;
    let path = Path::new(cli.strip_prefix('"')?.strip_suffix('"')?);
    if !path.is_absolute() || quote(path).ok().as_deref() != Some(cli) {
        return None;
    }
    Some(handler_entry(cli, command))
}

impl Desktop {
    fn current() -> Result<Self> {
        Ok(Self {
            root: data_home()?,
            exe: env::current_exe()?,
            sync_cache: refresh,
        })
    }
    fn ledger(&self) -> PathBuf {
        self.root.join("bundle-desktop/receipts-v1")
    }
    fn entry(&self, name: &str) -> PathBuf {
        self.root
            .join("applications")
            .join(format!("{name}.desktop"))
    }
    fn receipt_path(&self, name: &str) -> PathBuf {
        self.ledger().join(format!("{name}.json"))
    }

    fn lock(&self) -> Result<File> {
        let dir = self.ledger();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(".lock"))?;
        // SAFETY: f remains open; flock releases the advisory lock on close.
        loop {
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e.into());
            }
        }
        Ok(f)
    }
    fn get(&self, name: &str, legacy: bool) -> Result<Option<Receipt>> {
        let Some(bytes) = read_text(&self.receipt_path(name))? else {
            return Ok(None);
        };
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err("expected a named v1 desktop receipt; left in place".into());
        }
        let rec: Receipt = serde_json::from_slice(&bytes)?;
        if rec.version != 1 || rec.package.is_some() != legacy || rec.handler.is_some() != legacy {
            return Err("unsupported or invalid desktop receipt; left in place".into());
        }
        Ok(Some(rec))
    }
    fn save(&self, name: &str, rec: &Receipt) -> Result<()> {
        let dir = self.ledger();
        let mut f = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer(&mut f, rec)?;
        f.flush()?;
        f.as_file().sync_all()?;
        f.persist(self.receipt_path(name))?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    fn legacy(&self, path: &Path, m: &Manifest, key: &str) -> Result<Receipt> {
        m.validate()?;
        let cli = quote(&self.exe)?;
        let full = path.canonicalize()?;
        let path = quote(&full)?;
        let label = m.desktop.as_ref().map_or(&m.id, |d| &d.name);
        let comment = m
            .desktop
            .as_ref()
            .and_then(|d| d.comment.as_ref())
            .map(|text| format!("Comment={text}\n"))
            .unwrap_or_default();
        Ok(Receipt {
            version: 1,
            phase: Phase::Installing,
            entry: format!(
                "[Desktop Entry]\nType=Application\nName={label} (Bundle)\n{comment}Exec={cli} run-pinned {key} {path}\nIcon=os-medusa-bundle\nTerminal=false\nCategories=Utility;\n"
            ),
            handler: Some(handler_entry(&cli, "desktop-open")),
            package: Some(full.to_str().ok_or("desktop paths must be UTF-8")?.into()),
        })
    }
    fn managed(&self, id: &str) -> Result<Receipt> {
        Ok(Receipt {
            version: 1,
            phase: Phase::Installing,
            handler: None,
            package: None,
            entry: retarget::managed_entry(id, &self.exe)?,
        })
    }
    fn shared<'a>(&self, handler: &'a str) -> [(PathBuf, &'a str); 3] {
        [
            (self.root.join("mime/packages/os-medusa-bundle.xml"), MIME),
            (
                self.root
                    .join("icons/hicolor/scalable/apps/os-medusa-bundle.svg"),
                include_str!("icon.svg"),
            ),
            (self.entry("os-medusa-bundle"), handler),
        ]
    }
    fn any_legacy_entry(&self) -> Result<bool> {
        let entries = match fs::read_dir(self.root.join("applications")) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        for e in entries {
            let e = e?;
            let s = e.file_name();
            if s.to_str().is_some_and(|s| {
                s.strip_prefix("os-medusa-bundle-")
                    .and_then(|s| s.strip_suffix(".desktop"))
                    .is_some_and(|k| k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()))
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn owned_receipt(&self, name: &str, ident: &Identity<'_>) -> Result<Option<Receipt>> {
        let receipt = self.get(name, ident.legacy())?;
        if let Identity::Managed(id) = ident {
            self.reject_pending_retarget(name)?;
            if let Some(r) = &receipt {
                retarget::managed_path(&r.entry, id)?;
            }
        }
        Ok(receipt)
    }
    fn install(&self, ident: Identity<'_>, mut wanted: Receipt) -> Result<()> {
        let name = ident.name()?;
        let _lock = self.lock()?;
        let rec = self.owned_receipt(&name, &ident)?;
        if let Some(old) = &rec {
            if old.phase == Phase::Removing {
                return Err("desktop removal is pending; repeat uninstall first".into());
            }
            if old.entry != wanted.entry {
                return Err("shortcut already registered for different content or path; uninstall the registered shortcut first".into());
            }
        }
        // First reject conflicts, so an unrelated file never becomes our receipt.
        let shared = wanted.handler.as_ref().map(|h| self.shared(h));
        let entry_path = self.entry(&name);
        let handler_path = self.entry("os-medusa-bundle");
        let previous_handler = wanted
            .handler
            .as_deref()
            .and_then(alternate_generated_handler);
        let files = shared
            .as_ref()
            .into_iter()
            .flatten()
            .map(|(p, s)| (p.as_path(), *s))
            .chain(std::iter::once((
                entry_path.as_path(),
                wanted.entry.as_str(),
            )));
        for (path, text) in files {
            if let Some(data) = read_text(path)?
                && data != text.as_bytes()
                && !(path == handler_path.as_path()
                    && previous_handler
                        .as_deref()
                        .is_some_and(|old| data == old.as_bytes()))
            {
                return Err(format!("modified file left in place: {}", path.display()).into());
            }
        }
        self.save(&name, &wanted)?;
        if let Some(files) = shared {
            for (path, text) in files {
                if path == handler_path
                    && let Some(old) = previous_handler.as_deref()
                {
                    replace_owned(&path, old, text)?;
                } else {
                    ensure(&path, text)?;
                }
            }
        }
        ensure(&entry_path, &wanted.entry)?;
        (self.sync_cache)(&self.root, ident.legacy())?;
        wanted.phase = Phase::Ready;
        self.save(&name, &wanted)
    }
    fn uninstall(&self, ident: Identity<'_>, fallback: Option<Receipt>) -> Result<()> {
        let name = ident.name()?;
        let entry = self.entry(&name);
        // Do not create XDG desktop directories or require helpers for a
        // headless application that never created a managed shortcut.
        if !self.ledger().try_exists()? && !entry.try_exists()? {
            return Ok(());
        }
        let _lock = self.lock()?;
        let mut rec = match self.owned_receipt(&name, &ident)? {
            Some(rec) => rec,
            None => match (read_text(&entry)?, fallback) {
                (None, _) => return Ok(()),
                (Some(bytes), Some(r)) if bytes == r.entry.as_bytes() => r,
                _ => return Err(format!(
                    "no matching receipt for {}; use the original package path for pre-upgrade shortcuts or inspect the entry manually", entry.display()
                ).into()),
            },
        };
        if let Some(data) = read_text(&entry)?
            && data != rec.entry.as_bytes()
        {
            return Err(format!("modified file left in place: {}", entry.display()).into());
        }
        rec.phase = Phase::Removing;
        self.save(&name, &rec)?;
        remove_owned(&entry, &rec.entry)?;
        if let Some(handler) = &rec.handler
            && !self.any_legacy_entry()?
        {
            let alternate = alternate_generated_handler(handler);
            let handler_path = self.entry("os-medusa-bundle");
            for (path, text) in self.shared(handler).into_iter().rev() {
                if path == handler_path {
                    remove_owned_any(&path, text, alternate.as_deref())?;
                } else {
                    remove_owned(&path, text)?;
                }
            }
        }
        (self.sync_cache)(&self.root, ident.legacy())?;
        fs::remove_file(self.receipt_path(&name))?;
        File::open(self.ledger())?.sync_all()?;
        Ok(())
    }
    fn status(&self, key: &str, package: &Path) -> Result<&'static str> {
        let name = Identity::Legacy(key).name()?;
        let entry_path = self.entry(&name);
        // A non-regular/oversized replacement is not ours, but must not
        // prevent the GUI from displaying the application's other controls.
        if let Ok(m) = entry_path.symlink_metadata()
            && (!m.is_file() || m.len() > MAX_TEXT as u64)
        {
            return Ok("modified");
        }
        let entry = read_text(&entry_path)?;
        let Some(rec) = self.get(&name, true)? else {
            return Ok(if entry.is_some() {
                "legacy_untracked"
            } else {
                "none"
            });
        };
        if let Some(data) = &entry
            && data != rec.entry.as_bytes()
        {
            return Ok("modified");
        }
        Ok(match rec.phase {
            Phase::Installing => "pending_install",
            Phase::Removing => "pending_remove",
            Phase::Ready if entry.is_none() => "entry_missing",
            Phase::Ready
                if Some(package.canonicalize()?.as_os_str())
                    == rec.package.as_deref().map(std::ffi::OsStr::new) =>
            {
                "this_path"
            }
            Phase::Ready => "other_path",
        })
    }
}

/// Legacy portable registration. A pre-receipt entry is removed only if its
/// bytes match the entry reconstructed for the *same* package and CLI paths.
pub fn integrate(path: &Path, manifest: &Manifest, key: &str, install: bool) -> Result<()> {
    let desktop = Desktop::current()?;
    let id = Identity::Legacy(key);
    if !install && desktop.get(&id.name()?, true)?.is_some() {
        // Do not need the current package/CLI path to reproduce the old entry.
        return desktop.uninstall(id, None);
    }
    let receipt = desktop.legacy(path, manifest, key)?;
    if install {
        desktop.install(id, receipt)
    } else {
        desktop.uninstall(id, Some(receipt))
    }
}

pub fn uninstall_registered(key: &str) -> Result<()> {
    Desktop::current()?.uninstall(Identity::Legacy(key), None)
}

pub fn desktop_status(key: &str, path: &Path) -> Result<&'static str> {
    Desktop::current()?.status(key, path)
}

/// Stable, opt-in managed shortcut. No MIME registration: the store package
/// is opened through the trusted CLI and resolved from the active revision.
pub fn managed_shortcut(id: &str, install: bool) -> Result<()> {
    let desktop = Desktop::current()?;
    let ident = Identity::Managed(id);
    if install {
        desktop.install(ident, desktop.managed(id)?)
    } else {
        desktop.uninstall(ident, None)
    }
}

pub fn installed(key: &str) -> Result<bool> {
    let name = Identity::Legacy(key).name()?;
    match Desktop::current()?.entry(&name).symlink_metadata() {
        Ok(m) => Ok(m.is_file()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests;

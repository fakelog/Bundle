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

// Keep the exact previous XML for safe migration and cleanup of owned files.
const LEGACY_MIME: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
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

// Exact template from the short-lived transition; never registered by this version.
const TRANSITIONAL_MIME: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/vnd.bundle.package">
    <alias type="application/x-os-medusa-bundle"/>
    <comment>Bundle application package</comment>
    <glob pattern="*.bundle"/>
    <magic priority="85">
      <match type="string" value="OS-MEDUSA-BNDL01" offset="0:4095"/>
    </magic>
    <generic-icon name="application-x-executable"/>
  </mime-type>
</mime-info>
"#;

const MIME: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/vnd.bundle.package">
    <comment>Bundle application package</comment>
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
    let backup = migration_backup(path)?;
    let current = read_text(path)?;
    let saved = read_text(&backup)?;
    let dir = path.parent().ok_or("invalid desktop path")?;
    if current.as_deref() == Some(text.as_bytes()) {
        if let Some(bytes) = saved {
            if bytes != original.as_bytes() {
                return Err("unexpected migration backup left in place".into());
            }
            remove_owned(&backup, original)?;
        }
        return Ok(());
    }
    if let Some(bytes) = saved {
        if bytes != original.as_bytes() || current.is_some() {
            return Err("ambiguous migration backup left in place".into());
        }
        ensure(path, text)?;
        remove_owned(&backup, original)?;
        File::open(dir)?.sync_all()?;
        return Ok(());
    }
    if current.as_deref() != Some(original.as_bytes()) {
        return Err("original desktop entry missing or changed; migration stopped".into());
    }
    retarget::move_noclobber(path, &backup)?;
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
    remove_owned_any(path, &[original])
}

fn remove_owned_any(path: &Path, originals: &[&str]) -> Result<()> {
    match read_text(path)? {
        Some(data) if originals.iter().any(|original| data == original.as_bytes()) => {
            fs::remove_file(path)?;
            File::open(path.parent().ok_or("invalid desktop path")?)?.sync_all()?;
            Ok(())
        }
        None => Ok(()),
        _ => Err(format!("modified file left in place: {}", path.display()).into()),
    }
}

const HANDLER_PREFIX: &str = "[Desktop Entry]\nType=Application\nName=Bundle\nExec=";
const LEGACY_HANDLER_SUFFIX: &str =
    "\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/x-os-medusa-bundle;\n";
const HANDLER_SUFFIX: &str =
    "\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/vnd.bundle.package;\n";

fn handler_entry(cli: &str, command: &str) -> String {
    format!("{HANDLER_PREFIX}{cli} {command} %f{HANDLER_SUFFIX}")
}

// Accept only exact generated versions tied to the same trusted CLI, including
// receipts written before the independent MIME name was introduced.
fn handler_cli(handler: &str) -> Option<&Path> {
    let entry = handler.strip_prefix(HANDLER_PREFIX)?;
    let cli = if let Some(exec) = entry.strip_suffix(HANDLER_SUFFIX) {
        exec.strip_suffix(" --internal-open-v1 %f")?
    } else {
        let exec = entry.strip_suffix(LEGACY_HANDLER_SUFFIX)?;
        [" --internal-open-v1 %f", " desktop-open %f", " run %f"]
            .into_iter()
            .find_map(|suffix| exec.strip_suffix(suffix))?
    };
    let path = Path::new(cli.strip_prefix('"')?.strip_suffix('"')?);
    (path.is_absolute() && quote(path).ok().as_deref() == Some(cli)).then_some(path)
}

fn same_generated_handler(bytes: &[u8], current: &str) -> bool {
    let Some(cli) = handler_cli(current) else {
        return false;
    };
    std::str::from_utf8(bytes).ok().and_then(handler_cli) == Some(cli)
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
        let wrapper = launcher::pinned(&self.root, &self.exe, &m.id, key, &full)?;
        let app = quote(&wrapper.path)?;
        let id = &m.id;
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
                "[Desktop Entry]\nType=Application\nName={label} (Bundle)\n{comment}Exec={app}\nX-Bundle-Application-ID={id}\nIcon=os-medusa-bundle\nTerminal=false\nCategories=Utility;\n"
            ),
            handler: Some(handler_entry(&cli, "--internal-open-v1")),
            package: Some(full.to_str().ok_or("desktop paths must be UTF-8")?.into()),
        })
    }
    fn managed(&self, id: &str) -> Result<Receipt> {
        Ok(Receipt {
            version: 1,
            phase: Phase::Installing,
            handler: None,
            package: None,
            entry: retarget::managed_entry(id, &self.exe, &self.root)?,
        })
    }
    // Keep the installed desktop ID and asset paths stable so existing receipt
    // paths and user-selected MIME associations are not invalidated by renaming.
    fn mime_path(&self) -> PathBuf {
        self.root.join("mime/packages/os-medusa-bundle.xml")
    }
    fn shared<'a>(&self, handler: &'a str) -> [(PathBuf, &'a str); 3] {
        [
            (self.mime_path(), MIME),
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
                retarget::managed_path(&r.entry, id, &self.root)?;
            }
        }
        Ok(receipt)
    }
    fn executable(
        &self,
        ident: &Identity<'_>,
        rec: &Receipt,
    ) -> Result<Option<launcher::AppEntry>> {
        match ident {
            Identity::Managed(id) => {
                let cli = retarget::managed_path(&rec.entry, id, &self.root)?;
                if retarget::is_managed_direct(&rec.entry) {
                    Ok(Some(launcher::managed(&self.root, cli, id)?))
                } else {
                    Ok(None)
                }
            }
            Identity::Legacy(key) => {
                let Some(id) = rec
                    .entry
                    .lines()
                    .find_map(|s| s.strip_prefix("X-Bundle-Application-ID="))
                else {
                    return Ok(None);
                };
                let cli = rec
                    .handler
                    .as_deref()
                    .and_then(handler_cli)
                    .ok_or("invalid portable handler receipt")?;
                let file = Path::new(rec.package.as_deref().ok_or("missing package path")?);
                let app = launcher::pinned(&self.root, cli, id, key, file)?;
                let target = format!("Exec={}", quote(&app.path)?);
                if !rec.entry.lines().any(|l| l == target) {
                    return Err("invalid pinned launcher receipt".into());
                }
                Ok(Some(app))
            }
        }
    }

    fn matches_legacy_pinned(&self, key: &str, old: &Receipt, wanted: &Receipt) -> Result<bool> {
        if old.package != wanted.package
            || old.handler.as_deref().and_then(handler_cli) != Some(&self.exe)
        {
            return Ok(false);
        }
        Ok(old.entry == self.legacy_pinned_text(key, wanted)?)
    }
    fn legacy_pinned_text(&self, key: &str, wanted: &Receipt) -> Result<String> {
        let source = Path::new(wanted.package.as_deref().ok_or("missing package path")?);
        let expected = format!(
            "Exec={} run-pinned {key} {}",
            quote(&self.exe)?,
            quote(source)?
        );
        let mut lines = Vec::new();
        for line in wanted.entry.lines() {
            if line.starts_with("X-Bundle-Application-ID=") {
                continue;
            }
            lines.push(if line.starts_with("Exec=") {
                expected.as_str()
            } else {
                line
            });
        }
        Ok(format!("{}\n", lines.join("\n")))
    }

    fn install(&self, ident: Identity<'_>, mut wanted: Receipt) -> Result<()> {
        let name = ident.name()?;
        let _lock = self.lock()?;
        let rec = self.owned_receipt(&name, &ident)?;
        let mut upgrade = None;
        if let Some(old) = &rec {
            if old.phase == Phase::Removing {
                return Err("desktop removal is pending; repeat uninstall first".into());
            }
            if old.entry != wanted.entry || old.package != wanted.package {
                if let Identity::Legacy(key) = &ident
                    && self.matches_legacy_pinned(key, old, &wanted)?
                    && old.phase == Phase::Ready
                {
                    upgrade = Some(old.entry.as_str());
                } else {
                    return Err("shortcut already registered for different content or path; refresh or uninstall the registered shortcut first".into());
                }
            }
        }
        let path = self.entry(&name);
        let actual = read_text(&path)?;
        if rec.is_none() && actual.is_some() {
            return Err("untracked shortcut left in place; inspect before installing".into());
        }
        if let Some(data) = &actual
            && data != wanted.entry.as_bytes()
            && !upgrade.is_some_and(|old| data == old.as_bytes())
        {
            return Err(format!("modified file left in place: {}", path.display()).into());
        }
        if upgrade.is_some() && actual.is_none() && !migration_backup(&path)?.try_exists()? {
            return Err("previous desktop shortcut is missing; verify before migration".into());
        }
        let shared = wanted.handler.as_ref().map(|h| self.shared(h));
        let handler_path = self.entry("os-medusa-bundle");
        let mime_path = self.mime_path();
        let mut previous_shared = Vec::new();
        if let Some(files) = &shared {
            // A second portable registration can migrate the shared assets
            // installed by a first one; the old receipts still remain valid.
            let may_migrate = rec.is_some() || self.any_legacy_entry()?;
            for (p, text) in files {
                let known_previous = |data: &[u8]| {
                    (*p == mime_path
                        && [LEGACY_MIME, TRANSITIONAL_MIME]
                            .iter()
                            .any(|xml| data == xml.as_bytes()))
                        || (*p == handler_path && same_generated_handler(data, text))
                };
                let existing = read_text(p)?;
                let backup = if *p == handler_path || *p == mime_path {
                    read_text(&migration_backup(p)?)?
                } else {
                    None
                };
                if let Some(backup) = backup {
                    // A crashed migration may already have created the new file.
                    // Never replace either copy when the backup is unexpected.
                    if !may_migrate
                        || !known_previous(&backup)
                        || existing
                            .as_deref()
                            .is_some_and(|data| data != text.as_bytes())
                    {
                        return Err(format!(
                            "untracked or modified migration backup; left in place: {}",
                            p.display()
                        )
                        .into());
                    }
                    previous_shared.push((p.clone(), String::from_utf8(backup)?));
                } else if let Some(data) = existing
                    && data != text.as_bytes()
                {
                    if may_migrate && known_previous(&data) {
                        previous_shared.push((p.clone(), String::from_utf8(data)?));
                    } else {
                        return Err(format!("modified file left in place: {}", p.display()).into());
                    }
                }
            }
        }
        let app = self
            .executable(&ident, &wanted)?
            .ok_or("missing direct executable information")?;
        let exists = app.present()?;
        if rec.is_none() && exists {
            return Err("untracked executable left in place".into());
        }
        // Keep an old receipt until its known shortcut has actually been migrated.
        if upgrade.is_none() {
            self.save(&name, &wanted)?;
        }
        app.ensure()?;
        if let Some(files) = shared {
            for (p, text) in files {
                if let Some((_, old)) = previous_shared.iter().find(|(path, _)| *path == p) {
                    replace_owned(&p, old, text)?;
                } else {
                    ensure(&p, text)?;
                }
            }
        }
        if let Some(old) = upgrade {
            replace_owned(&path, old, &wanted.entry)?;
        } else {
            ensure(&path, &wanted.entry)?;
        }
        self.save(&name, &wanted)?;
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
                (Some(bytes), Some(r)) if matches!(ident,Identity::Legacy(_)) && !r.entry.contains("\nX-Bundle-Application-ID=") && bytes == r.entry.as_bytes() => r,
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
        let app = self.executable(&ident, &rec)?;
        if let Some(app) = &app {
            app.check()?;
        }
        rec.phase = Phase::Removing;
        self.save(&name, &rec)?;
        remove_owned(&entry, &rec.entry)?;
        if let Some(app) = app {
            app.remove()?;
        }
        if let Some(handler) = &rec.handler
            && !self.any_legacy_entry()?
        {
            let handler_path = self.entry("os-medusa-bundle");
            for (path, text) in self.shared(handler).into_iter().rev() {
                if path == handler_path {
                    if let Some(bytes) = read_text(&path)? {
                        if !same_generated_handler(&bytes, text) {
                            return Err(
                                format!("modified file left in place: {}", path.display()).into()
                            );
                        }
                        remove_owned(&path, std::str::from_utf8(&bytes)?)?;
                    }
                    let backup = migration_backup(&path)?;
                    if let Some(bytes) = read_text(&backup)? {
                        if !same_generated_handler(&bytes, text) {
                            return Err(format!(
                                "modified migration backup left in place: {}",
                                backup.display()
                            )
                            .into());
                        }
                        remove_owned(&backup, std::str::from_utf8(&bytes)?)?;
                    }
                } else if path == self.mime_path() {
                    remove_owned_any(&path, &[text, LEGACY_MIME, TRANSITIONAL_MIME])?;
                    remove_owned_any(&migration_backup(&path)?, &[LEGACY_MIME, TRANSITIONAL_MIME])?;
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
        if rec.phase == Phase::Ready
            && let Some(app) = self.executable(&Identity::Legacy(key), &rec)?
        {
            match app.present() {
                Err(_) => return Ok("modified"),
                Ok(false) => return Ok("entry_missing"),
                Ok(true) => {}
            }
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
    let mut receipt = desktop.legacy(path, manifest, key)?;
    if install {
        desktop.install(id, receipt)
    } else {
        // Before receipts existed, pin and source were encoded in the entry itself.
        // New entries cannot be adopted or removed on that historical exception.
        receipt.entry = desktop.legacy_pinned_text(key, &receipt)?;
        desktop.uninstall(id, Some(receipt))
    }
}

pub fn uninstall_registered(key: &str) -> Result<()> {
    Desktop::current()?.uninstall(Identity::Legacy(key), None)
}

pub fn desktop_status(key: &str, path: &Path) -> Result<&'static str> {
    Desktop::current()?.status(key, path)
}

/// Discover an installed, ready, unmodified executable without creating any XDG state.
pub fn managed_executable(id: &str) -> Result<PathBuf> {
    let desktop = Desktop::current()?;
    let name = Identity::Managed(id).name()?;
    let receipt = desktop
        .owned_receipt(&name, &Identity::Managed(id))?
        .ok_or("no application launcher; use 'bundle app shortcut ID' first")?;
    if receipt.phase != Phase::Ready || !retarget::is_managed_direct(&receipt.entry) {
        return Err(
            "launcher is not ready; finish registration or run 'bundle app shortcut-refresh ID'"
                .into(),
        );
    }
    let cli = retarget::managed_path(&receipt.entry, id, &desktop.root)?;
    let app = launcher::managed(&desktop.root, cli, id)?;
    if read_text(&desktop.entry(&name))?.as_deref() != Some(receipt.entry.as_bytes()) {
        return Err("application shortcut missing or modified".into());
    }
    if !app.present()? {
        return Err("application launcher missing; run 'bundle app shortcut ID'".into());
    }
    Ok(app.path)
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

//! Single managed-launcher update, with a recoverable no-clobber transaction.
//! Only the project's generated templates are recognized. The v1 receipt
//! format is unchanged; an auxiliary durable journal protects the interruption
//! window and never supplies filenames or executable commands.
use super::{Desktop, Identity, Phase, ensure, quote, read_text, remove_owned};
use bundle_core::{Result, validate_id};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, ErrorKind, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    id: String,
    old_entry: String,
    new_entry: String,
}

// Old .desktop entries remain readable only as exact migration receipts.
fn legacy_entry(id: &str, executable: &Path) -> Result<String> {
    validate_id(id)?;
    let cli = quote(executable)?;
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName={id} (Bundle)\nExec={cli} app run {id}\nIcon=application-x-executable\nTerminal=false\nCategories=Utility;\n"
    ))
}

const ORIGIN: &str = "X-Bundle-Managed-CLI=";
pub(super) fn is_managed_direct(entry: &str) -> bool {
    entry.lines().any(|line| line.starts_with(ORIGIN))
}
pub(super) fn managed_entry(id: &str, executable: &Path, root: &Path) -> Result<String> {
    let app = super::launcher::managed(root, executable, id)?;
    let exec = quote(&app.path)?;
    let cli = quote(executable)?;
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName={id} (Bundle)\nExec={exec}\n{ORIGIN}{cli}\nIcon=application-x-executable\nTerminal=false\nCategories=Utility;\n"
    ))
}

pub(super) fn managed_path<'a>(entry: &'a str, id: &str, root: &Path) -> Result<&'a Path> {
    let invalid = "unrecognized managed shortcut receipt; all files left in place";
    let direct = is_managed_direct(entry);
    let key = if direct { ORIGIN } else { "Exec=" };
    let tail = entry
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|value| value.strip_prefix('"'))
        .ok_or(invalid)?;
    let (path, _) = tail.split_once('"').ok_or(invalid)?;
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err(invalid.into());
    }
    let expected = if direct {
        managed_entry(id, path, root)?
    } else {
        legacy_entry(id, path)?
    };
    if expected.as_bytes() != entry.as_bytes() {
        return Err(invalid.into());
    }
    Ok(path)
}

fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn owned_dir(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    // SAFETY: geteuid takes no arguments.
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        return Err("shortcut refresh requires user-owned, non-symlink XDG directories without shared writes".into());
    }
    Ok(())
}

pub(super) fn move_noclobber(from: &Path, to: &Path) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both names are live, NUL-terminated absolute paths for the syscall.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Desktop {
    fn journal_path(&self, name: &str) -> PathBuf {
        self.ledger().join(format!("{name}.retarget-v1.json"))
    }

    fn backup_path(&self, name: &str) -> PathBuf {
        self.root
            .join("applications")
            .join(format!(".{name}.retarget-v1-backup"))
    }

    pub(super) fn reject_pending_retarget(&self, name: &str) -> Result<()> {
        if exists(&self.journal_path(name))? || exists(&self.backup_path(name))? {
            return Err("managed shortcut refresh is pending; retry shortcut-refresh with the same new CLI first".into());
        }
        Ok(())
    }

    fn create_journal(&self, name: &str, journal: &Journal) -> Result<()> {
        let dir = self.ledger();
        let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer(temp.as_file_mut(), journal)?;
        temp.as_file_mut().flush()?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(self.journal_path(name))?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }

    fn refresh_ready(&self, name: &str, id: &str) -> Result<super::Receipt> {
        let receipt = self
            .get(name, false)?
            .ok_or("managed shortcut has no owned receipt; no file was changed")?;
        if receipt.phase != Phase::Ready {
            return Err(
                "managed shortcut install/remove must finish before shortcut-refresh".into(),
            );
        }
        managed_path(&receipt.entry, id, &self.root)?;
        Ok(receipt)
    }

    pub(super) fn refresh_managed(&self, id: &str) -> Result<bool> {
        let name = Identity::Managed(id).name()?;
        let entry = self.entry(&name);
        let backup = self.backup_path(&name);
        let journal_path = self.journal_path(&name);
        if !exists(&self.receipt_path(&name))? {
            return Err("managed shortcut has no owned receipt; no file was changed".into());
        }
        for d in [
            &self.root,
            &self.root.join("applications"),
            &self.root.join("bundle-desktop"),
            &self.ledger(),
        ] {
            owned_dir(d)?;
        }
        let _lock = self.lock()?;
        let wanted = self.managed(id)?.entry;
        let app = super::launcher::managed(&self.root, &self.exe, id)?;
        app.check()?;
        let receipt = self.refresh_ready(&name, id)?;
        let journal = if let Some(raw) = read_text(&journal_path)? {
            if raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                return Err("expected a named shortcut refresh journal; left in place".into());
            }
            let record: Journal = serde_json::from_slice(&raw)?;
            managed_path(&record.old_entry, id, &self.root)?;
            managed_path(&record.new_entry, id, &self.root)?;
            if record.version != 1
                || record.id != id
                || record.old_entry == record.new_entry
                || record.new_entry != wanted
                || (receipt.entry != record.old_entry && receipt.entry != record.new_entry)
            {
                return Err("shortcut refresh journal is inconsistent or belongs to another CLI; preserved for inspection".into());
            }
            record
        } else {
            if exists(&backup)? || read_text(&entry)?.as_deref() != Some(receipt.entry.as_bytes()) {
                return Err("managed desktop file is missing, modified or has an ambiguous backup; left in place".into());
            }
            if receipt.entry == wanted {
                app.ensure()?;
                return Ok(false);
            }
            if is_managed_direct(&receipt.entry) {
                let old_cli = managed_path(&receipt.entry, id, &self.root)?;
                super::launcher::managed(&self.root, old_cli, id)?.check()?;
            }
            let journal = Journal {
                version: 1,
                id: id.to_owned(),
                old_entry: receipt.entry.clone(),
                new_entry: wanted,
            };
            self.create_journal(&name, &journal)?;
            journal
        };
        let old_app = if is_managed_direct(&journal.old_entry) {
            let cli = managed_path(&journal.old_entry, id, &self.root)?;
            Some(super::launcher::managed(&self.root, cli, id)?)
        } else {
            None
        };
        if let Some(old) = &old_app {
            old.check()?;
        }
        app.ensure()?;
        let mut current = read_text(&entry)?;
        let mut saved = read_text(&backup)?;
        let old = journal.old_entry.as_bytes();
        let new = journal.new_entry.as_bytes();
        let parent = entry.parent().ok_or("missing launcher directory")?;

        if current.as_deref() == Some(old) && saved.is_none() && receipt.entry == journal.old_entry
        {
            // Preserve the original name's object first. If a user editor raced
            // the observation, the displaced bytes are never silently lost.
            move_noclobber(&entry, &backup).map_err(|e| {
                format!("shortcut refresh pending; cannot claim original without replacement: {e}")
            })?;
            File::open(parent)?.sync_all()?;
            current = read_text(&entry)?;
            saved = read_text(&backup)?;
            if saved.as_deref() != Some(old) {
                if current.is_none() {
                    move_noclobber(&backup,&entry).map_err(|e|format!(
                        "shortcut changed during refresh; original retained at the backup name, manual inspection required: {e}"
                    ))?;
                    File::open(parent)?.sync_all()?;
                }
                return Err("shortcut changed during refresh; original preserved, manual inspection required".into());
            }
        }
        if saved.as_deref().is_some_and(|data| data != old) {
            return Err(
                "shortcut refresh backup is modified; all remaining files preserved".into(),
            );
        }
        if current.is_none() && saved.as_deref() == Some(old) && receipt.entry == journal.old_entry
        {
            ensure(&entry, &journal.new_entry).map_err(|e| {
                format!(
                    "shortcut refresh pending; original retained, new launcher not confirmed: {e}"
                )
            })?;
            current = read_text(&entry)?;
        }
        if current.as_deref() != Some(new)
            || (saved.is_none() && receipt.entry != journal.new_entry)
        {
            return Err("shortcut refresh found a conflicting or missing launcher; original records preserved, no replacement".into());
        }

        // Keep the old receipt and the backup until the desktop cache helper
        // succeeds, so that a refusal isn't mistaken for an unapplied change.
        (self.sync_cache)(&self.root,false).map_err(|e|format!(
            "new shortcut entry is in place; desktop cache refresh pending; retry shortcut-refresh with this CLI: {e}"
        ))?;
        if read_text(&entry)?.as_deref() != Some(new) || read_text(&backup)? != saved {
            return Err("shortcut files changed during cache refresh; journal retained, manual inspection required".into());
        }
        let mut refreshed = self.refresh_ready(&name, id)?;
        if refreshed.entry != receipt.entry {
            return Err("shortcut receipt changed during cache refresh; journal retained".into());
        }
        if refreshed.entry != journal.new_entry {
            refreshed.entry = journal.new_entry.clone();
            self.save(&name,&refreshed).map_err(|e| format!(
                "new shortcut entry is in place; final receipt persistence uncertain; retry shortcut-refresh with this CLI: {e}"
            ))?;
        }
        if let Some(old) = old_app
            && old.path != app.path
        {
            old.remove()?;
        }
        remove_owned(&backup, &journal.old_entry)?;
        fs::remove_file(journal_path)?;
        File::open(self.ledger())?.sync_all().map_err(|e|format!(
            "new shortcut entry and receipt are in place; journal cleanup durability uncertain: {e}"
        ))?;
        Ok(true)
    }
}

/// Retarget only an existing, unmodified, owned shortcut for this installed ID.
/// The executable referenced is the selected, running Bundle CLI; no caller
/// supplies an Exec command or an output path.
pub fn managed_shortcut_refresh(id: &str) -> Result<bool> {
    let desktop = Desktop::current()?;
    let installed = desktop.exe.symlink_metadata()?;
    let process = fs::metadata("/proc/self/exe")?;
    if !installed.is_file() || installed.dev() != process.dev() || installed.ino() != process.ino()
    {
        return Err("selected Bundle CLI is missing or changed; no shortcut was changed".into());
    }
    desktop.refresh_managed(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_template_is_exact_and_not_arbitrary_exec() {
        let id = "org.example.App";
        let path = Path::new("/opt/Bundle Old/bundle");
        let root = Path::new("/tmp/xdg-test-data");
        let generated = managed_entry(id, path, root).unwrap();
        assert_eq!(
            managed_path(&legacy_entry(id, path).unwrap(), id, root).unwrap(),
            path
        );
        assert_eq!(managed_path(&generated, id, root).unwrap(), path);
        assert!(managed_path(&generated, "org.example.Other", root).is_err());
        for edited in [
            generated.replace("X-Bundle-Managed-CLI=", "X-Other="),
            generated.replace("Terminal=false", "Terminal=true"),
            format!("{generated}# user edit\n"),
            generated.replace("/opt/Bundle Old/bundle", "relative-bundle"),
        ] {
            assert!(managed_path(&edited, id, root).is_err());
        }
    }

    #[test]
    fn claiming_never_replaces_an_existing_backup() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old");
        let held = dir.path().join("held");
        fs::write(&old, "owned").unwrap();
        fs::write(&held, "unrelated").unwrap();
        assert!(move_noclobber(&old, &held).is_err());
        assert_eq!(fs::read(&old).unwrap(), b"owned");
        assert_eq!(fs::read(&held).unwrap(), b"unrelated");
    }
}

//! Desktop shortcuts run the trusted CLI and pin the verified payload digest.
use bundle_core::Result;
use std::{
    env, fs,
    io::{ErrorKind, Write},
    os::unix::fs::PermissionsExt,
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

fn put(path: &Path, contents: &str) -> Result<bool> {
    let dir = path.parent().ok_or("invalid desktop path")?;
    fs::create_dir_all(dir)?;
    if path.try_exists()? {
        if path.symlink_metadata()?.is_file() && fs::read(path)? == contents.as_bytes() {
            return Ok(false);
        }
        return Err(format!("refusing to replace {}", path.display()).into());
    }
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(contents.as_bytes())?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    file.persist_noclobber(path)?;
    Ok(true)
}

fn refresh(root: &Path) -> Result<()> {
    for (tool, dir) in [
        ("update-mime-database", "mime"),
        ("update-desktop-database", "applications"),
    ] {
        if !Command::new(tool).arg(root.join(dir)).status()?.success() {
            return Err(format!("{tool} failed").into());
        }
    }
    Ok(())
}

pub fn integrate(
    path: &Path,
    manifest: &bundle_core::Manifest,
    key: &str,
    install: bool,
) -> Result<()> {
    manifest.validate()?;
    let id = &manifest.id;
    if key.len() != 64
        || !key.bytes().all(|b| b.is_ascii_hexdigit())
        || id.chars().any(char::is_control)
    {
        return Err("invalid desktop identity".into());
    }
    let root = data_home()?;
    let cli = quote(&env::current_exe()?)?;
    let package = quote(&path.canonicalize()?)?;
    let name = format!("os-medusa-bundle-{key}");
    let icon = "os-medusa-bundle";
    let label = manifest.desktop.as_ref().map_or(id, |d| &d.name);
    let comment = manifest
        .desktop
        .as_ref()
        .and_then(|d| d.comment.as_ref())
        .map(|text| format!("Comment={text}\n"))
        .unwrap_or_default();
    let entry = format!(
        "[Desktop Entry]\nType=Application\nName={label} (Bundle)\n{comment}Exec={cli} run-pinned {key} {package}\nIcon={icon}\nTerminal=false\nCategories=Utility;\n"
    );
    let handler = format!(
        "[Desktop Entry]\nType=Application\nName=Bundle\nExec={cli} run %f\nIcon={icon}\nNoDisplay=true\nMimeType=application/x-os-medusa-bundle;\n"
    );
    let files = [
        (root.join("mime/packages/os-medusa-bundle.xml"), MIME),
        (
            root.join("icons/hicolor/scalable/apps/os-medusa-bundle.svg"),
            include_str!("icon.svg"),
        ),
        (
            root.join("applications/os-medusa-bundle.desktop"),
            handler.as_str(),
        ),
        (
            root.join(format!("applications/{name}.desktop")),
            entry.as_str(),
        ),
    ];
    if install {
        let mut created = Vec::new();
        let outcome = (|| -> Result<()> {
            for (path, text) in &files {
                if put(path, text)? {
                    created.push(path);
                }
            }
            refresh(&root)
        })();
        if outcome.is_err() {
            for path in created {
                let _ = fs::remove_file(path);
            }
        }
        outcome?;
    } else {
        for (i, (path, text)) in files.iter().enumerate().rev() {
            if i == 2 {
                let mut entries = fs::read_dir(root.join("applications"))?;
                if entries.any(|entry| {
                    entry.is_ok_and(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("os-medusa-bundle-")
                    })
                }) {
                    break;
                }
            }
            match fs::read(path) {
                Ok(data) if data == text.as_bytes() => fs::remove_file(path)?,
                Ok(_) => {
                    return Err(format!("modified file left in place: {}", path.display()).into());
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        refresh(&root)?;
    }
    Ok(())
}

pub fn installed(key: &str) -> Result<bool> {
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid desktop identity".into());
    }
    let path = data_home()?.join(format!("applications/os-medusa-bundle-{key}.desktop"));
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

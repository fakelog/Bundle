//! AppDir is a build-time convention. Never source, run or expand AppRun.
use bundle_core::{Desktop, Manifest, Permission, Result};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::Path,
};

fn simple_launcher(script: &str) -> Option<&str> {
    let (shell, body) = script
        .strip_suffix('\n')
        .unwrap_or(script)
        .split_once('\n')?;
    if !matches!(shell, "#!/bin/sh" | "#!/bin/bash" | "#!/usr/bin/env bash") {
        return None;
    }
    let command = body.strip_prefix("exec ")?.strip_suffix(" \"$@\"")?;
    let path = command
        .strip_prefix("\"$APPDIR/")
        .or_else(|| command.strip_prefix("\"${APPDIR}/"))
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| command.strip_prefix("\"$APPDIR\"/"))
        .or_else(|| command.strip_prefix("./"))?;
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
        .then_some(path)
}

pub fn import(root: &Path, id: &str, permissions: Vec<Permission>) -> Result<Manifest> {
    let root = root.canonicalize()?;
    let launcher = root.join("AppRun");
    if launcher.is_symlink() && fs::read_link(&launcher)?.is_absolute() {
        return Err("absolute AppRun link".into());
    }
    let path = launcher.canonicalize()?;
    if !path.starts_with(&root) {
        return Err("AppRun escapes AppDir".into());
    }
    let meta = path.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("expected executable AppRun".into());
    }
    let mut entry = path
        .strip_prefix(&root)?
        .to_str()
        .ok_or("non-UTF8 AppRun")?;
    let mut bytes = Vec::new();
    if meta.len() <= 4096 {
        File::open(&path)?.take(4097).read_to_end(&mut bytes)?;
        if let Ok(script) = std::str::from_utf8(&bytes)
            && let Some(target) = simple_launcher(script)
        {
            entry = target;
        }
    }
    Ok(Manifest::new(id.into(), entry.into(), permissions))
}

/// Stricter than the local AppDir adapter: never preserve an opaque AppRun
/// as the entry point of a converted AppImage.
pub fn import_appimage(root: &Path, id: &str) -> Result<Manifest> {
    let mut manifest = import(root, id, Vec::new())?;
    require_appimage_elf(root, &mut manifest)?;
    let root = root.canonicalize()?;
    let mut desktop_files = fs::read_dir(&root)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    desktop_files.retain(|path| path.extension().is_some_and(|ext| ext == "desktop"));
    if let [path] = desktop_files.as_slice() {
        let mut input = Vec::new();
        File::open(path)?.take(65_537).read_to_end(&mut input)?;
        if input.len() <= 65_536
            && let Ok(text) = std::str::from_utf8(&input)
        {
            manifest.desktop = desktop_metadata(text);
        }
    }
    manifest.validate()?;
    Ok(manifest)
}

/// The selected entry point must be a Native Bundle executable, not AppRun
/// code that needs to be interpreted to discover how to start the program.
pub fn require_appimage_elf(root: &Path, manifest: &mut Manifest) -> Result<()> {
    manifest.validate()?;
    let root = root.canonicalize()?;
    let target = root.join(&manifest.entrypoint).canonicalize()?;
    let meta = target.metadata()?;
    if !target.starts_with(&root) || !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("AppImage entry point is not an executable inside AppDir".into());
    }
    let mut elf = [0; 20];
    if File::open(&target)?.read_exact(&mut elf).is_err()
        || &elf[..7] != b"\x7fELF\x02\x01\x01"
        || u16::from_le_bytes([elf[18], elf[19]]) != 62
    {
        return Err("unsupported AppRun: manual adaptation is required for non-ELF launchers other than the known simple exec form".into());
    }

    manifest.entrypoint = target
        .strip_prefix(&root)?
        .to_str()
        .ok_or("non-UTF-8 AppImage entrypoint")?
        .into();
    Ok(())
}

fn desktop_metadata(text: &str) -> Option<Desktop> {
    let mut section = false;
    let mut name = None;
    let mut comment = None;
    for line in text.lines() {
        if line.starts_with('[') {
            section = line == "[Desktop Entry]";
        } else if section {
            let (key, value) = match line.split_once('=') {
                Some((key, value))
                    if !value.is_empty()
                        && value.len() <= 255
                        && value.trim() == value
                        && !value.contains('\\')
                        && !value.chars().any(char::is_control) =>
                {
                    (key, value)
                }
                _ => continue,
            };
            if key == "Name" && name.is_none() {
                name = Some(value.to_owned());
            }
            if key == "Comment" && comment.is_none() {
                comment = Some(value.to_owned());
            }
        }
    }
    Some(Desktop {
        name: name?,
        comment,
    })
}

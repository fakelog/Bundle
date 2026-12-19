//! AppDir is a build-time convention. Never source, run or expand AppRun.
use bundle_core::{Manifest, Permission, Result};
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

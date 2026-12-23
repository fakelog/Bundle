//! Source migration only: file identity and AppDir metadata, never a loader.
use crate::sdk::{PathName, tree::Root};
use bundle_core::{Desktop, Result, validate_id};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

const USAGE: &str = "bundle sdk migrate appimage inspect FILE [--expected-sha256 SHA] --json\n\
bundle sdk migrate appimage plan --appdir DIR --id ID --json";
const ELF_HEADER_LIMIT: u64 = 64;
const FILE_HASH_LIMIT: u64 = 4 << 30;
const ELFMAG: &[u8] = b"\x7fELF";

#[derive(Serialize)]
struct Inspection {
    schema: u8,
    scope: &'static str,
    status: &'static str,
    classification: &'static str,
    marker_type: Option<u8>,
    size_bytes: u64,
    header_bytes_read: usize,
    whole_file_sha256: Option<String>,
    pin: &'static str,
    image_filesystem: &'static str,
    payload_abi: &'static str,
    update_and_signature: &'static str,
    source_execution: &'static str,
}

// AppImageSpec draft: the mandatory Type 2 and recommended legacy Type 1
// markers place AI+type in e_ident at byte 8. Markerless Type 1 is out of scope.
// This checks only a full fixed ELF header and that marker. No claimed
// offsets, embedded payloads, program tables, or metadata are followed.
fn classify(bytes: &[u8]) -> (&'static str, Option<u8>) {
    if bytes.len() < ELFMAG.len() && ELFMAG.starts_with(bytes) {
        return ("short_header", None);
    }
    if !bytes.starts_with(ELFMAG) {
        return ("non_elf", None);
    }
    if bytes.len() < 16 {
        return ("short_elf_header", None);
    }
    let minimum = match (bytes[4], bytes[5], bytes[6]) {
        (1, 1 | 2, 1) => 52,
        (2, 1 | 2, 1) => 64,
        _ => return ("unrecognized_elf_identification", None),
    };
    if bytes.len() < minimum {
        return ("short_elf_header", None);
    }
    match &bytes[8..11] {
        b"AI\x02" => ("type2_elf_marker", Some(2)),
        b"AI\x01" => ("legacy_type1_elf_marker", Some(1)),
        [b'A', b'I', version] => ("other_appimage_marker", Some(*version)),
        _ => ("elf_without_appimage_marker", None),
    }
}

fn inspect(path: &Path, expected: Option<String>) -> Result<Inspection> {
    // O_PATH cannot trigger device or FIFO I/O. Reopen only the exact checked
    // descriptor. A final symlink is never an acceptable artifact input.
    let descriptor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let before = descriptor.metadata()?;
    if !before.is_file() {
        return Err("AppImage inspection requires an ordinary local file, not a symlink".into());
    }
    let size = before.len();
    if expected.is_some() && size > FILE_HASH_LIMIT {
        return Err("AppImage exceeds the 4 GiB full-file SHA-256 limit".into());
    }
    let mut file = File::open(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))?;
    let mut header = Vec::new();
    (&mut file)
        .take(ELF_HEADER_LIMIT)
        .read_to_end(&mut header)?;
    if header.len() as u64 != size.min(ELF_HEADER_LIMIT) {
        return Err("AppImage changed while reading its header".into());
    }
    let whole_file_sha256 = if let Some(expected) = expected {
        // Hash the already-read prefix and the remainder of this same opened
        // file, with at most one byte beyond its initial measured extent.
        let mut digest = Sha256::new_with_prefix(&header);
        let mut tail = file.by_ref().take(size - header.len() as u64 + 1);
        let mut received = header.len() as u64;
        let mut chunk = vec![0; 64 << 10];
        loop {
            let count = tail.read(&mut chunk)?;
            if count == 0 {
                break;
            }
            received += count as u64;
            digest.update(&chunk[..count]);
        }
        if received != size {
            return Err("AppImage changed while hashing".into());
        }
        let actual = format!("{:x}", digest.finalize());
        if actual != expected {
            return Err("AppImage whole-file SHA-256 mismatch".into());
        }
        Some(actual)
    } else {
        None
    };
    let after = descriptor.metadata()?;
    if (
        after.len(),
        after.mtime(),
        after.mtime_nsec(),
        after.ctime(),
        after.ctime_nsec(),
    ) != (
        size,
        before.mtime(),
        before.mtime_nsec(),
        before.ctime(),
        before.ctime_nsec(),
    ) {
        return Err("AppImage changed while inspecting".into());
    }
    let (classification, marker_type) = classify(&header);
    let status = if matches!(marker_type, Some(1 | 2)) {
        "MARKER_ONLY"
    } else {
        "NOT_RECOGNIZED"
    };
    Ok(Inspection {
        schema: 1,
        scope: "local_appimage_header_only",
        status,
        classification,
        marker_type,
        size_bytes: size,
        header_bytes_read: header.len(),
        pin: if whole_file_sha256.is_some() {
            "MATCH"
        } else {
            "NOT_REQUESTED"
        },
        whole_file_sha256,
        image_filesystem: "NOT_RUN",
        payload_abi: "NOT_RUN",
        update_and_signature: "NOT_RUN",
        source_execution: "NOT_RUN",
    })
}

#[derive(Serialize)]
struct Entrypoint {
    declared: String,
    resolved: PathName,
    kind: &'static str,
}

#[derive(Serialize)]
struct Plan<'a> {
    schema: u8,
    scope: &'static str,
    status: &'static str,
    app_id: &'a str,
    entrypoint: Option<Entrypoint>,
    launcher: &'static str,
    desktop: Option<Desktop>,
    requested_permissions: [(); 0],
    review: Vec<&'static str>,
    remaining: [&'static str; 4],
    sdk_abi: &'static str,
    source_execution: &'static str,
    output_written: bool,
}
impl<'a> Plan<'a> {
    fn new(id: &'a str) -> Self {
        Self {
            schema: 1,
            scope: "prepared_appdir_source_plan_only",
            status: "NEEDS_AUTHOR_REVIEW",
            app_id: id,
            entrypoint: None,
            launcher: "unresolved",
            desktop: None,
            requested_permissions: [],
            review: Vec::new(),
            remaining: [
                "review_sdk_abi",
                "review_desktop_and_appstream",
                "review_needed_permissions",
                "pack_and_verify_explicitly",
            ],
            sdk_abi: "NOT_RUN",
            source_execution: "NOT_RUN",
            output_written: false,
        }
    }
}

fn plan<'a>(appdir: &Path, id: &'a str) -> Result<Plan<'a>> {
    validate_id(id)?;
    let root = Root::open(appdir)?;
    let mut report = Plan::new(id);
    let Ok(original) = root.checked_entrypoint("AppRun") else {
        report
            .review
            .push("missing_unsafe_or_non_executable_apprun");
        return Ok(report);
    };
    let Ok(manifest) = root.auto_manifest(id) else {
        report
            .review
            .push("apprun_or_desktop_import_needs_explicit_author_selection");
        return Ok(report);
    };
    if manifest.validate().is_err() {
        report.review.push("invalid_bundle_manifest_fields");
        return Ok(report);
    }
    let Ok(resolved) = root.checked_entrypoint(&manifest.entrypoint) else {
        report
            .review
            .push("mapped_entrypoint_missing_unsafe_or_non_executable");
        return Ok(report);
    };
    let prefix = |p: &Path| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        root.regular(p)?
            .take(ELF_HEADER_LIMIT)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let head = prefix(&resolved)?;
    let initial = if original == resolved {
        head.clone()
    } else {
        prefix(&original)?
    };
    let (elf_header, marker) = classify(&head);
    let kind = if marker.is_some() {
        report
            .review
            .push("nested_appimage_marker_not_a_source_entrypoint");
        "nested_appimage_marker"
    } else if head.starts_with(ELFMAG) {
        if matches!(
            elf_header,
            "short_elf_header" | "unrecognized_elf_identification"
        ) {
            "unrecognized_elf_header"
        } else {
            "elf"
        }
    } else if head.starts_with(b"#!") {
        "script"
    } else {
        "other"
    };
    report.launcher = match (
        initial.starts_with(b"#!"),
        kind,
        original == resolved,
        original == Path::new("AppRun"),
    ) {
        (true, "elf", false, _) => "literal_apprun_mapping",
        (true, _, _, _) => "script_apprun_needs_review",
        (false, "elf", true, false) => "relative_apprun_link",
        (false, "elf", true, true) => "direct_elf_apprun",
        _ => "unrecognized_apprun_mapping",
    };
    if !matches!(
        report.launcher,
        "literal_apprun_mapping" | "relative_apprun_link" | "direct_elf_apprun"
    ) {
        report
            .review
            .push("wrapper_or_entrypoint_requires_author_review");
    }
    if manifest.desktop.is_none() {
        report.review.push("desktop_metadata_not_selected");
    }
    report.entrypoint = Some(Entrypoint {
        declared: manifest.entrypoint,
        resolved: PathName::from(resolved.as_path()),
        kind,
    });
    report.desktop = manifest.desktop;
    if report.review.is_empty() {
        report.status = "READY_FOR_EXPLICIT_PACK";
    }
    Ok(report)
}

fn print_json(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [help] if help == "--help" || help == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, file, options @ ..] if cmd == "inspect" => {
            let mut flags = options.iter();
            let (mut expected, mut json) = (None, false);
            while let Some(flag) = flags.next() {
                if flag == "--expected-sha256" && expected.is_none() {
                    expected = Some(crate::expected_digest(crate::text(
                        flags.next().ok_or(USAGE)?,
                    )?)?);
                } else if flag == "--json" && !json {
                    json = true;
                } else {
                    return Err(USAGE.into());
                }
            }
            if !json {
                return Err(USAGE.into());
            }
            print_json(&inspect(Path::new(file), expected)?)
        }
        [cmd, options @ ..] if cmd == "plan" => {
            let mut flags = options.iter();
            let (mut appdir, mut id, mut json) = (None, None, false);
            while let Some(flag) = flags.next() {
                if flag == "--appdir" && appdir.is_none() {
                    appdir = Some(Path::new(flags.next().ok_or(USAGE)?));
                } else if flag == "--id" && id.is_none() {
                    id = Some(crate::text(flags.next().ok_or(USAGE)?)?);
                } else if flag == "--json" && !json {
                    json = true;
                } else {
                    return Err(USAGE.into());
                }
            }
            if !json {
                return Err(USAGE.into());
            }
            print_json(&plan(appdir.ok_or(USAGE)?, id.ok_or(USAGE)?)?)
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    fn header(class: u8, endian: u8, marker: &[u8; 3]) -> Vec<u8> {
        let mut hdr = vec![0; if class == 1 { 52 } else { 64 }];
        hdr[..4].copy_from_slice(ELFMAG);
        hdr[4..7].copy_from_slice(&[class, endian, 1]);
        hdr[8..11].copy_from_slice(marker);
        hdr
    }

    #[test]
    fn classifies_only_complete_recognized_elf_identification() {
        for class in [1, 2] {
            for endian in [1, 2] {
                for (marker, result) in [
                    (b"AI\x02", ("type2_elf_marker", Some(2))),
                    (b"AI\x01", ("legacy_type1_elf_marker", Some(1))),
                    (b"AI\x07", ("other_appimage_marker", Some(7))),
                    (b"\0\0\0", ("elf_without_appimage_marker", None)),
                ] {
                    let hdr = header(class, endian, marker);
                    assert_eq!(classify(&hdr), result);
                    assert_eq!(classify(&hdr[..hdr.len() - 1]), ("short_elf_header", None));
                }
            }
        }
        assert_eq!(
            classify(&header(0, 1, b"AI\x02")),
            ("unrecognized_elf_identification", None)
        );
        assert_eq!(
            classify(&header(2, 0, b"AI\x02")),
            ("unrecognized_elf_identification", None)
        );
        assert_eq!(classify(b"\x7fE"), ("short_header", None));
        assert_eq!(classify(b"nonelfAI\x02"), ("non_elf", None));
    }

    #[test]
    fn inspects_bounded_header_and_pins_whole_open_file_only_on_request() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("unrelated suffix.data");
        let mut bytes = header(2, 1, b"AI\x02");
        bytes.extend_from_slice(b"tail read only on request");
        fs::write(&path, &bytes)?;
        let report = inspect(&path, None)?;
        assert_eq!(
            (report.status, report.header_bytes_read, report.pin),
            ("MARKER_ONLY", 64, "NOT_REQUESTED")
        );
        assert!(report.whole_file_sha256.is_none());
        assert_eq!(
            (
                report.image_filesystem,
                report.payload_abi,
                report.update_and_signature,
                report.source_execution
            ),
            ("NOT_RUN", "NOT_RUN", "NOT_RUN", "NOT_RUN")
        );
        let pin = format!("{:x}", Sha256::digest(&bytes));
        let pinned = inspect(&path, Some(pin.clone()))?;
        assert_eq!(
            (pinned.pin, pinned.whole_file_sha256),
            ("MATCH", Some(pin.clone()))
        );
        bytes[64] ^= 1;
        fs::write(&path, &bytes)?;
        assert!(inspect(&path, Some(pin)).is_err());
        Ok(())
    }

    #[test]
    fn refuses_final_symlinks_and_nonregular_inputs() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("input");
        fs::write(&path, header(2, 1, b"AI\x02"))?;
        let link = temporary.path().join("link");
        symlink(&path, &link)?;
        assert!(inspect(&link, None).is_err());
        assert!(inspect(temporary.path(), None).is_err());
        Ok(())
    }

    #[test]
    fn plans_repository_style_links_and_literal_wrappers_without_running_them() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let appdir = temporary.path();
        let app = appdir.join("bin/example");
        fs::create_dir(appdir.join("bin"))?;
        fs::write(&app, header(2, 1, b"\0\0\0"))?;
        fs::set_permissions(&app, fs::Permissions::from_mode(0o755))?;
        fs::write(
            appdir.join("org.example.Test.desktop"),
            "[Desktop Entry]\nType=Application\nName=Example Test\n",
        )?;
        let apprun = appdir.join("AppRun");
        symlink("bin/example", &apprun)?;
        let report = plan(appdir, "org.example.Test")?;
        assert_eq!(report.status, "READY_FOR_EXPLICIT_PACK");
        assert_eq!(report.launcher, "relative_apprun_link");
        assert_eq!(report.entrypoint.unwrap().resolved.display, "bin/example");
        assert_eq!(report.source_execution, "NOT_RUN");
        assert!(!report.output_written);
        fs::remove_file(&apprun)?;
        fs::write(&apprun, "#!/bin/sh\nexec \"$APPDIR/bin/example\" \"$@\"\n")?;
        fs::set_permissions(&apprun, fs::Permissions::from_mode(0o755))?;
        let report = plan(appdir, "org.example.Test")?;
        assert_eq!(report.status, "READY_FOR_EXPLICIT_PACK");
        assert_eq!(report.launcher, "literal_apprun_mapping");
        fs::write(&apprun, "#!/bin/sh\nprintf test > local-sentinel\n")?;
        let report = plan(appdir, "org.example.Test")?;
        assert_eq!(report.status, "NEEDS_AUTHOR_REVIEW");
        assert!(!appdir.join("local-sentinel").exists());
        fs::remove_file(&apprun)?;
        symlink(&app, &apprun)?;
        assert_eq!(
            plan(appdir, "org.example.Test")?.status,
            "NEEDS_AUTHOR_REVIEW"
        );
        assert!(plan(appdir, "bad/id").is_err());
        Ok(())
    }
}

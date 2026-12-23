//! Statically compare named metadata files. Nothing becomes a launch command.
mod launch_review;
mod validators;

use launch_review::LaunchReview;

use super::tree;
use bundle_core::{Manifest, Result, validate_id};
use roxmltree::{Document, Node, ParsingOptions};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

const USAGE: &str = "bundle sdk metadata check APPDIR (--manifest FILE | --id ID) --metainfo FILE --desktop FILE [--appstream-root DIR] [--launch-review] [--json]";
const MAX_XML: u64 = 256 << 10;
const MAX_DESKTOP: u64 = 64 << 10;
const MAX_NODES: u32 = 4096;
const MAX_FIELD: usize = 1024;
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
type TextMap = BTreeMap<String, String>;
type Problem = &'static str;
type Checked<T> = std::result::Result<T, Problem>;

#[derive(Serialize)]
struct Report {
    schema: u32,
    scope: &'static str,
    status: &'static str,
    app_id: Option<String>,
    expected_desktop: Option<String>,
    metainfo_sha256: Option<String>,
    desktop_sha256: Option<String>,
    compared_locales: Vec<String>,
    localization_gaps: Vec<String>,
    problems: Vec<Problem>,
    desktop_file_validate: validators::Gate,
    appstreamcli: validators::Gate,
    #[serde(skip_serializing_if = "Option::is_none")]
    launch_review: Option<LaunchReview>,
}
impl Default for Report {
    fn default() -> Self {
        Self {
            schema: 1,
            scope: "local_metadata_only",
            status: "FAIL",
            app_id: None,
            expected_desktop: None,
            metainfo_sha256: None,
            desktop_sha256: None,
            compared_locales: Vec::new(),
            localization_gaps: Vec::new(),
            problems: Vec::new(),
            desktop_file_validate: validators::Gate::not_run("local_check_not_completed"),
            appstreamcli: validators::Gate::not_run("local_check_not_completed"),
            launch_review: None,
        }
    }
}

struct Options<'a> {
    root: &'a Path,
    manifest: Option<&'a Path>,
    id: Option<&'a str>,
    metainfo: &'a Path,
    desktop: &'a Path,
    appstream_root: Option<&'a Path>,
    json: bool,
    launch_review: bool,
}
fn options(args: &[OsString]) -> Result<Options<'_>> {
    let [cmd, root, flags @ ..] = args else {
        return Err(USAGE.into());
    };
    if cmd != "check" {
        return Err(USAGE.into());
    }
    let (mut manifest, mut id, mut metainfo, mut desktop, mut validator, mut json) =
        (None, None, None, None, None, false);
    let mut launch_review = false;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        if flag == "--manifest" && manifest.is_none() && id.is_none() {
            manifest = Some(Path::new(flags.next().ok_or(USAGE)?));
        } else if flag == "--id" && id.is_none() && manifest.is_none() {
            id = Some(crate::text(flags.next().ok_or(USAGE)?)?);
        } else if flag == "--metainfo" && metainfo.is_none() {
            metainfo = Some(Path::new(flags.next().ok_or(USAGE)?));
        } else if flag == "--desktop" && desktop.is_none() {
            desktop = Some(Path::new(flags.next().ok_or(USAGE)?));
        } else if flag == "--appstream-root" && validator.is_none() {
            validator = Some(Path::new(flags.next().ok_or(USAGE)?));
        } else if flag == "--launch-review" && !launch_review {
            launch_review = true;
        } else if flag == "--json" && !json {
            json = true;
        } else {
            return Err(USAGE.into());
        }
    }
    if manifest.is_none() && id.is_none() {
        return Err(USAGE.into());
    }
    Ok(Options {
        root: Path::new(root),
        manifest,
        id,
        metainfo: metainfo.ok_or(USAGE)?,
        desktop: desktop.ok_or(USAGE)?,
        appstream_root: validator,
        json,
        launch_review,
    })
}

/// Read only a regular final file, deduced from a named OS path, with byte limits.
fn local_bytes(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let m = fd.metadata()?;
    if !m.is_file() || m.len() > max {
        return Err(io::Error::other(
            "not a regular local file within the limit",
        ));
    }
    let mut bytes = Vec::new();
    File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() || bytes.len() as u64 > max {
        return Err(io::Error::other("metadata changed during read"));
    }
    Ok(bytes)
}
fn localized(tag: &str, desktop: bool) -> Checked<String> {
    if tag.contains('@') {
        return Err("unsupported_locale");
    }
    let tag = if desktop {
        tag.split_once('.').map_or(tag, |(name, _)| name)
    } else {
        tag
    };
    if !(1..=64).contains(&tag.len())
        || tag
            .split(['-', '_'])
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err("unsupported_locale");
    }
    Ok(tag.to_ascii_lowercase().replace('_', "-"))
}
fn add(map: &mut TextMap, loc: String, value: String) -> Checked<()> {
    if value.is_empty() || value.len() > MAX_FIELD || value.chars().any(char::is_control) {
        return Err("invalid_display_text");
    }
    if map.insert(loc, value).is_some() {
        return Err("duplicate_localized_field");
    }
    Ok(())
}

struct MetaInfo {
    id: String,
    launchable: String,
    names: TextMap,
    summaries: TextMap,
}
fn text_element(node: Node<'_, '_>) -> Checked<String> {
    if node.children().any(|n| n.is_element() || n.is_pi()) {
        return Err("non_plain_text_field");
    }
    Ok(node
        .children()
        .filter_map(|n| if n.is_text() { n.text() } else { None })
        .collect::<String>()
        .trim()
        .into())
}
fn metainfo(text: &str) -> Checked<MetaInfo> {
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            entity_resolver: None,
        },
    )
    .map_err(|_| "invalid_or_unsupported_metainfo_xml")?;
    if doc.descendants().any(|n| n.is_pi()) {
        return Err("metainfo_processing_instruction_not_allowed");
    }
    let root = doc.root_element();
    if root.tag_name().name() != "component"
        || root.tag_name().namespace().is_some()
        || root.attribute("type") != Some("desktop-application")
    {
        return Err("not_desktop_application_metainfo");
    }
    let (mut id, mut launchable, mut names, mut summaries) =
        (None, None, TextMap::new(), TextMap::new());
    for child in root.children().filter(Node::is_element) {
        let tag = child.tag_name();
        if tag.namespace().is_some() {
            continue;
        }
        match tag.name() {
            "id" if id.is_none() && child.attribute((XML_NS, "lang")).is_none() => {
                id = Some(text_element(child)?)
            }
            "id" => return Err("duplicate_or_localized_component_id"),
            "launchable" if child.attribute("type") == Some("desktop-id") => {
                if launchable.is_some() || child.attribute((XML_NS, "lang")).is_some() {
                    return Err("duplicate_or_localized_desktop_launchable");
                }
                launchable = Some(text_element(child)?);
            }
            "name" | "summary" => {
                let loc = child
                    .attribute((XML_NS, "lang"))
                    .map(|v| localized(v, false))
                    .transpose()?
                    .unwrap_or_default();
                let into = if tag.name() == "name" {
                    &mut names
                } else {
                    &mut summaries
                };
                add(into, loc, text_element(child)?)?;
            }
            _ => (),
        }
    }
    if !names.contains_key("") || !summaries.contains_key("") {
        return Err("missing_default_metainfo_name_or_summary");
    }
    let id = id.ok_or("missing_component_id")?;
    validate_id(&id).map_err(|_| "invalid_component_id")?;
    Ok(MetaInfo {
        id,
        launchable: launchable.ok_or("missing_desktop_launchable")?,
        names,
        summaries,
    })
}

#[derive(Default)]
struct Desktop {
    names: TextMap,
    comments: TextMap,
    terminal: Option<bool>,
}
fn display(value: &str) -> Checked<String> {
    let mut out = String::new();
    let mut input = value.chars();
    while let Some(c) = input.next() {
        if c != '\\' {
            out.push(c);
        } else {
            match input.next() {
                Some('s') => out.push(' '),
                Some('\\') => out.push('\\'),
                // Desktop labels are limited to one printable line by this
                // publisher profile, even if a broader desktop syntax permits.
                _ => return Err("invalid_desktop_display_escape"),
            }
        }
    }
    Ok(out)
}
fn desktop(text: &str, launch_review: bool) -> Checked<Desktop> {
    let mut out = Desktop::default();
    let (mut seen, mut in_group, mut kind) = (false, false, None);
    for line in text.lines() {
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err("invalid_desktop_group");
            }
            in_group = line == "[Desktop Entry]";
            if in_group && std::mem::replace(&mut seen, true) {
                return Err("duplicate_desktop_entry_group");
            }
        } else if in_group {
            let (key, value) = line.split_once('=').ok_or("invalid_desktop_entry_line")?;
            let key = key.trim_matches([' ', '\t']);
            let value = value.trim_matches([' ', '\t']);
            if key == "Type" && kind.replace(value).is_some() {
                return Err("duplicate_desktop_type");
            }
            if launch_review {
                if key == "Terminal" {
                    if out.terminal.is_some() {
                        return Err("duplicate_desktop_terminal");
                    }
                    out.terminal = Some(match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err("invalid_desktop_terminal_boolean"),
                    });
                } else if key.starts_with("Terminal[") {
                    return Err("localized_desktop_terminal");
                }
            }
            for (base, map) in [("Name", &mut out.names), ("Comment", &mut out.comments)] {
                if key == base {
                    add(map, String::new(), display(value)?)?;
                } else if let Some(loc) = key.strip_prefix(base).and_then(|s| s.strip_prefix('[')) {
                    let loc = localized(
                        loc.strip_suffix(']')
                            .ok_or("invalid_localized_desktop_key")?,
                        true,
                    )?;
                    add(map, loc, display(value)?)?;
                }
            }
            // Exec, TryExec, Actions, Icon and unrelated groups are not interpreted.
        }
    }
    if kind != Some("Application") {
        return Err("not_desktop_application_entry");
    }
    if !out.names.contains_key("") {
        return Err("missing_default_desktop_name");
    }
    Ok(out)
}

fn compare(label: &str, a: &TextMap, b: &TextMap, report: &mut Report) -> bool {
    let mut match_all = true;
    for loc in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let locale = if loc.is_empty() { "default" } else { loc };
        match (a.get(loc), b.get(loc)) {
            (Some(a), Some(b)) => {
                report.compared_locales.push(format!("{label}:{locale}"));
                match_all &= a == b;
            }
            (Some(_), None) if !loc.is_empty() => report
                .localization_gaps
                .push(format!("{label}:{locale}:desktop_missing")),
            (None, Some(_)) if !loc.is_empty() => report
                .localization_gaps
                .push(format!("{label}:{locale}:metainfo_missing")),
            _ => (),
        }
    }
    match_all
}

fn manifest(opts: &Options<'_>) -> Checked<Manifest> {
    let root = tree::Root::open(opts.root).map_err(|_| "invalid_appdir")?;
    let m = if let Some(path) = opts.manifest {
        tree::read_explicit_manifest(path).map_err(|_| "invalid_bundle_manifest")?
    } else {
        root.auto_manifest(opts.id.ok_or("missing_application_id")?)
            .map_err(|_| "invalid_appdir_manifest")?
    };
    m.validate().map_err(|_| "invalid_bundle_manifest")?;
    root.checked_entrypoint(&m.entrypoint)
        .map_err(|_| "invalid_appdir_entrypoint")?;
    Ok(m)
}

fn evaluate(opts: &Options<'_>, report: &mut Report) -> Checked<()> {
    let manifest = manifest(opts)?;
    let name = format!("{}.desktop", manifest.id);
    let metainfo_name = format!("{}.metainfo.xml", manifest.id);
    report.app_id = Some(manifest.id.clone());
    report.expected_desktop = Some(name.clone());
    if opts.desktop.file_name().and_then(|n| n.to_str()) != Some(name.as_str()) {
        return Err("desktop_basename_mismatch");
    }
    if opts.metainfo.file_name().and_then(|n| n.to_str()) != Some(metainfo_name.as_str()) {
        return Err("metainfo_basename_mismatch");
    }
    let xml = local_bytes(opts.metainfo, MAX_XML).map_err(|_| "invalid_metainfo_file")?;
    let desktop_bytes =
        local_bytes(opts.desktop, MAX_DESKTOP).map_err(|_| "invalid_desktop_file")?;
    report.metainfo_sha256 = Some(format!("{:x}", Sha256::digest(&xml)));
    report.desktop_sha256 = Some(format!("{:x}", Sha256::digest(&desktop_bytes)));
    let info = metainfo(std::str::from_utf8(&xml).map_err(|_| "non_utf8_metainfo")?)?;
    let entry = desktop(
        std::str::from_utf8(&desktop_bytes).map_err(|_| "non_utf8_desktop")?,
        opts.launch_review,
    )?;
    if info.id != manifest.id {
        report.problems.push("component_id_mismatch");
    }
    if info.launchable != name {
        report.problems.push("desktop_launchable_mismatch");
    }
    if !compare("name", &info.names, &entry.names, report) {
        report.problems.push("desktop_name_mismatch");
    }
    if !compare("summary", &info.summaries, &entry.comments, report) {
        report.problems.push("desktop_comment_mismatch");
    }
    if let Some(d) = manifest.desktop {
        if info.names[""] != d.name {
            report.problems.push("manifest_desktop_name_mismatch");
        }
        if d.comment
            .as_ref()
            .is_some_and(|comment| &info.summaries[""] != comment)
        {
            report.problems.push("manifest_desktop_comment_mismatch");
        }
    }
    if !report.problems.is_empty() {
        return Ok(());
    }
    if opts.launch_review {
        report.launch_review = Some(LaunchReview::from_terminal(entry.terminal));
    }
    let (desktop, appstream) = validators::run(
        &name,
        &desktop_bytes,
        &metainfo_name,
        &xml,
        opts.appstream_root,
    )
    .map_err(|_| "cannot_stage_metadata_validation")?;
    report.desktop_file_validate = desktop;
    report.appstreamcli = appstream;
    report.status = if [
        report.desktop_file_validate.status,
        report.appstreamcli.status,
    ]
    .contains(&"FAIL")
    {
        "FAIL"
    } else if [
        report.desktop_file_validate.status,
        report.appstreamcli.status,
    ]
    .contains(&"NOT_RUN")
    {
        "PARTIAL"
    } else {
        "PASS"
    };
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if args.is_empty() || matches!(args, [flag] if flag=="--help"||flag=="-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let opts = options(args)?;
    let mut report = Report {
        launch_review: opts.launch_review.then(LaunchReview::not_evaluated),
        ..Report::default()
    };
    if let Err(problem) = evaluate(&opts, &mut report) {
        report.problems.push(problem);
    }
    let mut out = io::stdout().lock();
    if opts.json {
        serde_json::to_writer(&mut out, &report)?;
        writeln!(out)?;
    } else {
        writeln!(out, "{}: local metadata checks", report.status)?;
        for problem in &report.problems {
            writeln!(out, "  {problem}")?;
        }
        writeln!(
            out,
            "  desktop-file-validate: {} ({})",
            report.desktop_file_validate.status, report.desktop_file_validate.reason
        )?;
        writeln!(
            out,
            "  appstreamcli: {} ({})",
            report.appstreamcli.status, report.appstreamcli.reason
        )?;
        if let Some(review) = &report.launch_review {
            writeln!(out, "  launch review: {}", review.summary())?;
        }
    }
    out.flush()?;
    match report.status {
        "PASS" => Ok(()),
        "PARTIAL" => std::process::exit(2),
        _ => std::process::exit(1),
    }
}

//! Inventory a bounded local Flatpak Builder JSON recipe; never run or fetch it.
use crate::sdk::{PathName, tree::Root};
use bundle_core::{Result, validate_id};
use serde::{
    Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

const USAGE: &str = "bundle sdk migrate flatpak plan MANIFEST.json [--appdir DIR --bundle-manifest BUNDLE.toml] --json";
const MAX_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 16_384;
const MAX_STRING: usize = 8192;
const MAX_MODULES: usize = 512;
const MAX_SOURCES: usize = 2048;

struct Node<'a> {
    remaining: &'a mut usize,
    depth: usize,
}
impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> std::result::Result<Value, D::Error> {
        if self.depth > MAX_DEPTH || *self.remaining == 0 {
            return Err(de::Error::custom("JSON structural limit exceeded"));
        }
        *self.remaining -= 1;
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("strict bounded JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
        if v.len() > MAX_STRING {
            return Err(E::custom("JSON string limit exceeded"));
        }
        Ok(Value::String(v.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = a.next_element_seed(Node {
            remaining: self.remaining,
            depth: self.depth + 1,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some(key) = a.next_key::<String>()? {
            if key.len() > MAX_STRING || fields.contains_key(&key) {
                return Err(de::Error::custom("oversize or duplicate JSON key"));
            }
            let item = a.next_value_seed(Node {
                remaining: self.remaining,
                depth: self.depth + 1,
            })?;
            fields.insert(key, item);
        }
        Ok(Value::Object(fields))
    }
}

fn parse(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_BYTES {
        return Err("Flatpak JSON exceeds 256 KiB".into());
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let mut remaining = MAX_NODES;
    let value = Node {
        remaining: &mut remaining,
        depth: 0,
    }
    .deserialize(&mut de)
    .map_err(|_| "invalid Flatpak JSON: malformed, duplicate key, or structural limit exceeded")?;
    de.end().map_err(|_| "trailing data after Flatpak JSON")?;
    Ok(value)
}

// O_PATH checks type without opening a FIFO/device for input. Reopen only the
// exact regular file descriptor; reject final symlinks for explicit manifests.
fn regular(p: &Path) -> Result<File> {
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(p)?;
    if !fd.metadata()?.is_file() {
        return Err("expected ordinary local manifest file (not a symlink)".into());
    }
    Ok(File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))?)
}

type Object = Map<String, Value>;
type Counter = BTreeMap<&'static str, usize>;
type Review = BTreeSet<&'static str>;
fn object(v: &Value) -> Result<&Object> {
    v.as_object()
        .ok_or_else(|| "expected a Flatpak JSON object".into())
}
fn optional_text<'a>(m: &'a Object, k: &str) -> Result<Option<&'a str>> {
    m.get(k)
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "expected a nonempty string field".into())
        })
        .transpose()
}
fn items<'a>(m: &'a Object, k: &str) -> Result<&'a [Value]> {
    m.get(k)
        .map(|v| {
            v.as_array()
                .map(Vec::as_slice)
                .ok_or("expected an array field")
        })
        .transpose()
        .map(|v| v.unwrap_or_default())
        .map_err(Into::into)
}
// Expose identifiers/branches, not paths, URIs, free-form strings or shell text.
fn label<'a>(value: Option<&'a str>, r: &mut Review, missing: &'static str) -> Option<&'a str> {
    let label = value.filter(|s| {
        s.len() <= 255
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    });
    if label.is_none() {
        r.insert(missing);
    }
    label
}
fn inc(counts: &mut Counter, key: &'static str) {
    *counts.entry(key).or_default() += 1;
}

#[derive(Default, Serialize)]
struct Modules {
    inline_modules: usize,
    module_references: usize,
    inline_sources: usize,
    source_references: usize,
    source_kinds: Counter,
}
impl Modules {
    fn inventory(&mut self, entries: &[Value], r: &mut Review) -> Result<()> {
        for module in entries {
            if self.inline_modules + self.module_references >= MAX_MODULES {
                return Err("Flatpak module limit exceeded".into());
            }
            if module.is_string() {
                self.module_references += 1;
                r.insert("external_module_references_not_read");
                continue;
            }
            let obj = object(module)?;
            self.inline_modules += 1;
            if optional_text(obj, "name")?.is_none() {
                r.insert("module_name_missing");
            }
            if obj
                .keys()
                .any(|k| !matches!(k.as_str(), "name" | "sources" | "modules"))
            {
                r.insert("module_build_or_other_fields_not_translated");
            }
            for source in items(obj, "sources")? {
                if self.inline_sources + self.source_references >= MAX_SOURCES {
                    return Err("Flatpak source limit exceeded".into());
                }
                if source.is_string() {
                    self.source_references += 1;
                    r.insert("external_source_references_not_read");
                    continue;
                }
                let src = object(source)?;
                self.inline_sources += 1;
                let kind = match optional_text(src, "type")? {
                    Some("archive") => "archive",
                    Some("bzr") => "bzr",
                    Some("dir") => "dir",
                    Some("file") => "file",
                    Some("git") => "git",
                    Some("inline") => "inline",
                    Some("patch") => "patch",
                    Some("script") => "script",
                    Some("shell") => "shell",
                    Some("svn") => "svn",
                    Some("extra-data") => "extra-data",
                    _ => {
                        r.insert("unrecognized_or_missing_source_type");
                        "unknown"
                    }
                };
                inc(&mut self.source_kinds, kind);
                r.insert("source_definitions_inventory_only");
            }
            self.inventory(items(obj, "modules")?, r)?;
        }
        Ok(())
    }
}

fn finish_category(arg: &str) -> &'static str {
    let (flag, value) = arg.split_once('=').unwrap_or((arg, ""));
    match flag {
        "--filesystem" | "--nofilesystem" | "--persist" => "filesystem",
        "--share" | "--unshare" if value == "network" => "network",
        "--socket" | "--nosocket" if matches!(value, "session-bus" | "system-bus") => "bus",
        "--socket" | "--nosocket" => "socket",
        "--talk-name"
        | "--own-name"
        | "--no-talk-name"
        | "--system-talk-name"
        | "--system-own-name"
        | "--system-no-talk-name" => "bus",
        "--device" | "--nodevice" => "device",
        _ => "other",
    }
}

#[derive(Serialize)]
struct Prepared {
    declared_entrypoint: String,
    resolved: PathName,
    scope: &'static str,
}
#[derive(Serialize)]
struct Plan<'a> {
    schema: u8,
    scope: &'static str,
    status: &'static str,
    app_id: &'a str,
    id_field: &'static str,
    runtime: Option<&'a str>,
    runtime_version: Option<&'a str>,
    sdk: Option<&'a str>,
    command_declared: bool,
    modules: Modules,
    finish_arg_categories: Counter,
    requested_permissions: [(); 0],
    prepared: Option<Prepared>,
    review: Review,
    source_execution: &'static str,
    output_written: bool,
}
fn plan<'a>(recipe: &'a Value, selected: Option<(&Path, &Path)>) -> Result<Plan<'a>> {
    let m = object(recipe)?;
    let mut review = Review::new();
    let (id_field, id) = match (optional_text(m, "id")?, optional_text(m, "app-id")?) {
        (Some(v), None) => ("id", v),
        (None, Some(v)) => {
            review.insert("deprecated_app_id_spelling");
            ("app-id", v)
        }
        _ => return Err("Flatpak JSON needs exactly one of id or app-id".into()),
    };
    validate_id(id)?;
    let runtime = label(
        optional_text(m, "runtime")?,
        &mut review,
        "runtime_missing_or_unrecognized",
    );
    let runtime_version = label(
        optional_text(m, "runtime-version")?,
        &mut review,
        "runtime_version_missing_or_unrecognized",
    );
    let sdk = label(
        optional_text(m, "sdk")?,
        &mut review,
        "sdk_missing_or_unrecognized",
    );
    let command_declared = optional_text(m, "command")?.is_some();
    review.insert("runtime_sdk_and_host_abi_not_resolved");
    review.insert(if command_declared {
        "command_not_used_as_entrypoint"
    } else {
        "command_missing"
    });
    for key in m.keys() {
        match key.as_str() {
            "id" | "app-id" | "command" | "runtime" | "runtime-version" | "sdk" | "modules"
            | "finish-args" => {}
            "base" | "base-version" | "base-extensions" => {
                review.insert("base_and_extensions_not_provided");
            }
            "sdk-extensions"
            | "add-extensions"
            | "add-build-extensions"
            | "inherit-extensions"
            | "inherit-sdk-extensions"
            | "build-extension"
            | "separate-locales" => {
                review.insert("extension_semantics_not_translated");
            }
            _ => {
                review.insert("other_manifest_fields_not_translated");
            }
        }
    }
    let mut modules = Modules::default();
    modules.inventory(items(m, "modules")?, &mut review)?;
    if modules.inline_modules == 0 {
        review.insert("no_inline_modules");
    }
    let mut finish_arg_categories = Counter::new();
    for arg in items(m, "finish-args")? {
        let value = arg.as_str().ok_or("expected a string in finish-args")?;
        inc(&mut finish_arg_categories, finish_category(value));
        review.insert("finish_args_not_transferred");
    }
    let prepared = if let Some((dir, path)) = selected {
        if !path.extension().is_some_and(|ext| ext == "toml") {
            return Err("prepared Bundle manifest must be an explicit TOML file".into());
        }
        let manifest = crate::read_manifest_from(path, regular(path)?)?;
        if manifest.id != id {
            return Err("Flatpak and Bundle app IDs differ".into());
        }
        let root = Root::open(dir)?;
        let entry = root.checked_entrypoint(&manifest.entrypoint)?;
        Some(Prepared {
            declared_entrypoint: manifest.entrypoint,
            resolved: PathName::from(entry.as_path()),
            scope: "explicit_id_manifest_and_executable_entrypoint_only",
        })
    } else {
        None
    };
    Ok(Plan {
        schema: 1,
        scope: "flatpak_builder_source_plan_only",
        status: if prepared.is_some() {
            "PREPARED_APPDIR_VALIDATED"
        } else {
            "PLAN_ONLY"
        },
        app_id: id,
        id_field,
        runtime,
        runtime_version,
        sdk,
        command_declared,
        modules,
        finish_arg_categories,
        requested_permissions: [],
        prepared,
        review,
        source_execution: "NOT_RUN",
        output_written: false,
    })
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if matches!(args,[opt] if opt == "--help" || opt == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let [cmd, manifest, flags @ ..] = args else {
        return Err(USAGE.into());
    };
    if cmd != "plan" {
        return Err(USAGE.into());
    }
    let mut flags = flags.iter();
    let (mut appdir, mut bundle_manifest, mut json) = (None, None, false);
    while let Some(flag) = flags.next() {
        if flag == "--appdir" && appdir.is_none() {
            appdir = Some(Path::new(flags.next().ok_or(USAGE)?));
        } else if flag == "--bundle-manifest" && bundle_manifest.is_none() {
            bundle_manifest = Some(Path::new(flags.next().ok_or(USAGE)?));
        } else if flag == "--json" && !json {
            json = true;
        } else {
            return Err(USAGE.into());
        }
    }
    if !json || appdir.is_some() != bundle_manifest.is_some() {
        return Err(USAGE.into());
    }
    let path = Path::new(manifest);
    if !path.extension().is_some_and(|ext| ext == "json") {
        return Err("only local Flatpak Builder .json recipes are supported; YAML and packaged Flatpaks require author review".into());
    }
    let file = regular(path)?;
    if file.metadata()?.len() > MAX_BYTES as u64 {
        return Err("Flatpak JSON exceeds 256 KiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    let recipe = parse(&bytes)?;
    let report = plan(&recipe, appdir.zip(bundle_manifest))?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

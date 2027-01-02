//! Publisher-side metadata inventory. This is not a loader emulator.
mod elf;
mod metadata;
mod migrate;
mod tree;

use bundle_core::Result;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::{Path, PathBuf},
};

const USAGE: &str = "bundle sdk inspect APPDIR [--id ID | --manifest FILE] [--json]\nbundle sdk metadata --help\nbundle sdk migrate --help";

#[derive(Serialize, Eq, Ord, PartialEq, PartialOrd)]
struct PathName {
    display: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    unix_hex: Option<String>,
}
impl From<&Path> for PathName {
    fn from(path: &Path) -> Self {
        Self {
            display: if path.as_os_str().is_empty() {
                ".".into()
            } else {
                path.to_string_lossy().into_owned()
            },
            unix_hex: path.to_str().is_none().then(|| {
                path.as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            }),
        }
    }
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if let [cmd, options @ ..] = args
        && cmd == "migrate"
    {
        return migrate::command(options);
    }
    if let [cmd, options @ ..] = args
        && cmd == "metadata"
    {
        return metadata::command(options);
    }
    let [cmd, root, opts @ ..] = args else {
        if matches!(args, [opt] if opt == "--help" || opt == "-h") {
            println!("{USAGE}");
            return Ok(());
        }
        return Err(USAGE.into());
    };
    if cmd != "inspect" {
        return Err(USAGE.into());
    }
    let mut id = None;
    let mut manifest_path = None;
    let mut json_output = false;
    let mut opts = opts.iter();
    while let Some(opt) = opts.next() {
        if opt == "--json" && !json_output {
            json_output = true;
        } else if opt == "--id" && id.is_none() && manifest_path.is_none() {
            id = Some(crate::text(opts.next().ok_or(USAGE)?)?);
        } else if opt == "--manifest" && manifest_path.is_none() && id.is_none() {
            manifest_path = Some(Path::new(opts.next().ok_or(USAGE)?));
        } else {
            return Err(USAGE.into());
        }
    }
    let root = tree::Root::open(Path::new(root))?;
    let (manifest, id_source, temporary_id) = if let Some(p) = manifest_path {
        (tree::read_explicit_manifest(p)?, "manifest", false)
    } else {
        (
            root.auto_manifest(id.unwrap_or("org.example.Preview"))?,
            if id.is_some() { "explicit" } else { "preview" },
            id.is_none(),
        )
    };
    manifest.validate()?;
    let entry = root.checked_entrypoint(&manifest.entrypoint)?;
    elf::probe()?;
    let s = root.scan(&entry)?;
    let names = bundled_names(&s);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report(
                &s,
                &manifest,
                &entry,
                id_source,
                temporary_id,
                &names
            ))?
        );
    } else {
        println!(
            "{}{}: {} ({})",
            manifest.id,
            if temporary_id { " [preview ID]" } else { "" },
            manifest.entrypoint,
            s.entrypoint_kind
        );
        if let Some(bundle_core::HomeLayout::XdgV1) = manifest.home_layout {
            println!("  home_layout: xdg-v1 (declared; runtime not checked)");
        }
        if let Some(bundle_core::LocalProfile::NativeV1) = manifest.local_profile {
            println!("  local_profile: native-v1 (declared; runtime not checked)");
        }
        if let Some(bundle_core::DocumentRecipientMode::ProfileV2) = manifest.document_recipient {
            println!("  document_recipient: profile-v2 (declared; runtime not checked)");
        }
        if let Some(bundle_core::ManagedLaunchActions::PermissionV1) =
            manifest.managed_launch_actions
        {
            println!("  managed_launch_actions: permission-v1 (declared; runtime not checked)");
        }
        if let Some(bundle_core::ManagedLaunchActions::PermissionDocumentsV1) =
            manifest.managed_launch_actions
        {
            println!(
                "  managed_launch_actions: permission-documents-v1 (declared; runtime not checked)"
            );
        }
        if let Some(bundle_core::ManagedLaunchActions::PermissionDocumentsFoldersV1) =
            manifest.managed_launch_actions
        {
            println!(
                "  managed_launch_actions: permission-documents-folders-v1 (declared; runtime not checked)"
            );
        }
        if let Some(bundle_core::ManagedLaunchActions::PermissionDocumentsFoldersWriteV1) =
            manifest.managed_launch_actions
        {
            println!(
                "  managed_launch_actions: permission-documents-folders-write-v1 (declared; runtime not checked)"
            );
        }
        if let Some(bundle_core::ManagedLaunchActions::PermissionDocumentsFoldersWriteCopyV1) =
            manifest.managed_launch_actions
        {
            println!(
                "  managed_launch_actions: permission-documents-folders-write-copy-v1 (declared; runtime not checked)"
            );
        }
        if let Some(bundle_core::ManagedLaunchActions::PermissionWorkspaceV1) =
            manifest.managed_launch_actions
        {
            println!(
                "  managed_launch_actions: permission-workspace-v1 (declared; runtime not checked)"
            );
        }
        if let Some(mode) = manifest.live_file_chooser {
            let mode = match mode {
                bundle_core::LiveFileChooser::DirectoryWriteV1 => "directory-write-v1",
                bundle_core::LiveFileChooser::DirectoryWriteSharedNetworkV1 => {
                    "directory-write-shared-network-v1"
                }
                bundle_core::LiveFileChooser::FilesV1 => "files-v1",
            };
            println!("  live_file_chooser: {mode} (declared; runtime not checked)");
        }
        if manifest.portal_notifications() {
            println!(
                "  portal-notifications: optional private Notification interface (declared; runtime not checked)"
            );
        }
        if manifest.open_uri_https() {
            println!(
                "  open-uri-https: optional HTTPS handoff via managed portal (declared; runtime not checked)"
            );
        }
        for (path, obj) in &s.objects {
            println!("  {:?}: {} {}", path, obj.class, obj.machine);
            for dep in dependencies(&s, path, obj, &names) {
                println!("    {}: {} ({})", dep["name"], dep["status"], dep["reason"]);
            }
        }
        println!(
            "{} ELF object(s); inventory {}. Use --json for ABI details.",
            s.objects.len(),
            if s.partial {
                "partial"
            } else {
                "complete within static scope"
            }
        );
        for notice in &s.notices {
            println!("  {}: {:?}", notice.code, notice.path.display);
        }
    }
    Ok(())
}

fn report(
    s: &tree::Scan,
    m: &bundle_core::Manifest,
    entry: &Path,
    id_source: &str,
    temporary_id: bool,
    names: &BTreeSet<&str>,
) -> Value {
    let objects:Vec<_>=s.objects.iter().map(|(path,info)| {
        let choices=|segments: &Option<Vec<String>>| segments.as_ref().map(|v|v.iter().map(|x| {
            let (status,_)=search_directory(path,x);
            json!({"value":disclose(x),"kind":status})
        }).collect::<Vec<_>>());
        let versions:Vec<_>=info.versions.iter().map(|v|json!({"library":disclose(&v.library),"name":v.name})).collect();
        json!({"path":PathName::from(path.as_path()),"kind":"elf","class":info.class,"architecture":info.machine,"byte_order":info.byte_order,"elf_type":info.elf_type,
            "interpreter":info.interpreter.as_deref().map(disclose),"soname":info.soname.as_deref().map(disclose),
            "needed":info.needed.iter().map(|n|disclose(n)).collect::<Vec<_>>(),"runpath":choices(&info.runpath),"rpath":choices(&info.rpath),
            "version_requirements":versions,"version_requirements_complete":info.version_requirements_complete,
            "dependencies":dependencies(s,path,info,names)})
    }).collect();
    let mut result = json!({
        "schema":1,
        "scope":"static_inventory_not_loader_resolution",
        "app_id":m.id, "app_id_source":id_source, "temporary_id":temporary_id, "desktop":m.desktop,
        "entrypoint":{"declared":m.entrypoint,"resolved":PathName::from(entry),"kind":s.entrypoint_kind,"shebang_interpreter":s.script_interpreter.as_deref().map(disclose)},
        "partial":s.partial,"notices":s.notices,"objects":objects,
        "limits":{"depth":tree::MAX_DEPTH,"entries":tree::MAX_ENTRIES,"elf_count":tree::MAX_ELFS,"elf_bytes":tree::MAX_ELF_SIZE,"total_elf_bytes":tree::MAX_TOTAL_ELF_SIZE}
    });
    if let Some(layout) = m.home_layout {
        result["home_layout"] = json!(layout);
    }
    if let Some(profile) = m.local_profile {
        result["local_profile"] = json!(profile);
    }
    if let Some(recipient) = m.document_recipient {
        result["document_recipient"] = json!(recipient);
    }
    if let Some(actions) = m.managed_launch_actions {
        result["managed_launch_actions"] = json!(actions);
    }
    if m.portal_notifications() {
        result["portal_notifications_declared"] = json!(true);
    }
    if m.open_uri_https() {
        result["open_uri_https_declared"] = json!(true);
    }
    if let Some(mode) = m.live_file_chooser {
        result["live_file_chooser"] = json!(mode);
    }
    result
}

fn disclose(value: &str) -> &str {
    // Standard system interpreters are meaningful ABI evidence; do not repeat
    // absolute build paths (including home dirs) from embedded metadata.
    if value.starts_with('/')
        && ![
            "/bin/",
            "/lib/",
            "/lib32/",
            "/lib64/",
            "/usr/bin/",
            "/usr/lib/",
            "/usr/lib32/",
            "/usr/lib64/",
        ]
        .iter()
        .any(|prefix| {
            value.starts_with(prefix)
                && value
                    .split('/')
                    .skip(1)
                    .all(|c| !matches!(c, "." | ".." | ""))
        })
    {
        "[absolute path redacted]"
    } else {
        value
    }
}

fn search_directory(object: &Path, segment: &str) -> (&'static str, Option<PathBuf>) {
    if segment.is_empty() {
        return ("empty", None);
    }
    if segment.starts_with('/') {
        return ("absolute", None);
    }
    let suffix = if matches!(segment, "$ORIGIN" | "${ORIGIN}") {
        ""
    } else if let Some(s) = segment
        .strip_prefix("$ORIGIN/")
        .or_else(|| segment.strip_prefix("${ORIGIN}/"))
    {
        s
    } else {
        return ("unsupported", None);
    };
    if suffix.contains(['$', '\\']) || suffix.starts_with('/') {
        return ("unsupported", None);
    }
    match tree::normalize(
        &object
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(suffix),
    ) {
        Some(dir) => ("origin_relative", Some(dir)),
        None => ("outside_appdir", None),
    }
}

fn bundled_names(scan: &tree::Scan) -> BTreeSet<&str> {
    scan.objects
        .keys()
        .chain(scan.symlinks.keys())
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
        .chain(
            scan.objects
                .values()
                .filter_map(|item| item.soname.as_deref()),
        )
        .collect()
}

fn dependencies(s: &tree::Scan, path: &Path, obj: &elf::Elf, names: &BTreeSet<&str>) -> Vec<Value> {
    let dirs: Vec<_> = obj
        .runpath
        .as_ref()
        .or(obj.rpath.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|segment| search_directory(path, segment).1)
        .collect();
    obj.needed.iter().map(|name| {
        let safe_name=!name.is_empty() && !name.contains('/') && !matches!(name.as_str(),"."|"..") && !name.contains(['$','\\']);
        let mut matches=BTreeSet::new();
        let mut incompatible=false;
        if safe_name {
            // Within the modeled subset the ELF loader requires the exact
            // name (or that exact alias) in a reachable directory. SONAME alone
            // is never a search index and a conflicting one is not a candidate.
            for dir in &dirs {
                if let Some(actual)=s.alias(&dir.join(name)) {
                    let candidate=&s.objects[actual];
                    if candidate.class==obj.class && candidate.machine==obj.machine && candidate.byte_order==obj.byte_order
                        && candidate.elf_type=="DYN" && candidate.soname.as_ref().is_none_or(|v| v==name) {
                        matches.insert(actual);
                    } else {
                        incompatible=true;
                    }
                }
            }
        }
        let (status,reason)=if !safe_name {("unknown","not_a_literal_library_name")}
        else if matches.len()>1 {("unknown","ambiguous_reachable_candidates")}
        else if incompatible {("unknown","reachable_elf_or_soname_conflict")}
        else if s.partial {("unknown","incomplete_inventory")}
        else if matches.len()==1 {("bundled_candidate","matching_elf_reachable_by_object_search_path")}
        else if names.contains(name.as_str()) {
            ("unknown","not_reachable_in_supported_search_paths")
        } else if is_host_abi(name) {("host_candidate","common_linux_abi_name_not_checked_on_host")}
        else {("unknown","no_bundled_candidate_found")};
        json!({"name":disclose(name),"status":status,"reason":reason,"candidate_count":matches.len(),"candidates":matches.into_iter().take(8).map(PathName::from).collect::<Vec<_>>()})
    }).collect()
}

fn is_host_abi(name: &str) -> bool {
    matches!(
        name,
        "libc.so.6"
            | "libm.so.6"
            | "libpthread.so.0"
            | "libdl.so.2"
            | "librt.so.1"
            | "libresolv.so.2"
            | "libutil.so.1"
            | "libgcc_s.so.1"
            | "libstdc++.so.6"
            | "ld-linux-x86-64.so.2"
            | "ld-musl-x86_64.so.1"
    )
}

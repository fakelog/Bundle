//! Checks are split by task. Finding host tools is not a successful sandbox run.
use bundle_core::Result;
use serde_json::json;
use std::{
    env,
    ffi::OsString,
    fs::File,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq)]
enum Profile {
    All,
    Run,
    Pack,
    Desktop,
}
impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Run => "run",
            Self::Pack => "pack",
            Self::Desktop => "desktop",
        }
    }
    fn includes(self, component: Self) -> bool {
        self == Self::All || self == component
    }
}

fn options(args: &[OsString]) -> Result<(Profile, bool, bool)> {
    let mut profile = None;
    let mut json = false;
    let mut tree = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" && !json {
            json = true;
        } else if arg == "--for" && profile.is_none() {
            profile = Some(match args.next().and_then(|x| x.to_str()) {
                Some("run") => Profile::Run,
                Some("pack") => Profile::Pack,
                Some("desktop") => Profile::Desktop,
                _ => return Err("expected --for run|pack|desktop".into()),
            });
        } else if arg == "--filesystem" && !tree {
            if args.next().and_then(|x| x.to_str()) != Some("tree-v1") {
                return Err("expected --filesystem tree-v1".into());
            }
            tree = true;
        } else {
            return Err("usage: bundle doctor [--for run|pack|desktop] [--json]".into());
        }
    }
    let profile = profile.unwrap_or(Profile::All);
    if tree && !matches!(profile, Profile::Run | Profile::Pack) {
        return Err("tree-v1 doctor requires explicit --for run or --for pack".into());
    }
    Ok((profile, json, tree))
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Ok,
    Missing,
    Unsupported,
    Unknown,
}
impl Status {
    fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}
struct Check {
    id: &'static str,
    status: Status,
    required: bool,
    detail: String,
    next: &'static str,
    path_is_utf8: Option<bool>,
}
impl Check {
    fn new(
        id: &'static str,
        status: Status,
        required: bool,
        detail: impl Into<String>,
        next: &'static str,
    ) -> Self {
        Self {
            id,
            status,
            required,
            detail: detail.into(),
            next,
            path_is_utf8: None,
        }
    }
    fn blocks(&self) -> bool {
        self.required && self.status != Status::Ok
    }
    fn json(&self) -> serde_json::Value {
        let mut value = json!({"id":self.id, "status":self.status.name(), "required":self.required, "detail":self.detail, "next":self.next});
        if let Some(utf8) = self.path_is_utf8 {
            value["path_is_utf8"] = utf8.into();
        }
        value
    }
}
fn located(id: &'static str, r: Result<PathBuf>, required: bool, next: &'static str) -> Check {
    match r {
        Ok(path) => {
            let mut check = Check::new(id, Status::Ok, required, path.display().to_string(), next);
            check.path_is_utf8 = Some(path.to_str().is_some());
            check
        }
        Err(error) => Check::new(id, Status::Missing, required, error.to_string(), next),
    }
}
fn in_path(name: &str) -> Result<PathBuf> {
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join(name))
        .find(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| format!("{name} not found in absolute PATH directories").into())
}
fn bwrap() -> Check {
    match bundle_runtime::CheckedBwrap::qualify() {
        Ok(tool) => Check::new(
            "bwrap",
            Status::Ok,
            true,
            format!(
                "{}: version {}; required options advertised",
                bundle_runtime::BWRAP,
                tool.version()
            ),
            "Binary qualified; namespace creation and mounting were not exercised.",
        ),
        Err(error) => Check::new(
            "bwrap",
            match error.kind() {
                "missing" => Status::Missing,
                "unsupported" => Status::Unsupported,
                _ => Status::Unknown,
            },
            true,
            error.to_string(),
            "Check the system package at /usr/bin/bwrap: Bundle requires stable Bubblewrap >= 0.12.0 without set-ID bits or file capabilities.",
        ),
    }
}
fn bwrap_tree() -> Check {
    match bundle_runtime::CheckedBwrap::qualify_tree() {
        Ok(tool) => Check::new(
            "bwrap",
            Status::Ok,
            true,
            format!(
                "{}: version {}; tree-v1 and ordinary required options advertised",
                bundle_runtime::BWRAP,
                tool.version()
            ),
            "Binary qualified; user namespaces, tmpfs, remount and held-root bind were not exercised.",
        ),
        Err(error) => Check::new(
            "bwrap",
            match error.kind() {
                "missing" => Status::Missing,
                "unsupported" => Status::Unsupported,
                _ => Status::Unknown,
            },
            true,
            error.to_string(),
            "Check /usr/bin/bwrap: stable Bubblewrap >= 0.12.0 without set-ID bits/file capabilities, including --size, --file and --remount-ro.",
        ),
    }
}
fn abi_layout() -> Check {
    let (status, detail) = bundle_runtime::host_abi_layout_status();
    Check::new(
        "abi-layout",
        match status {
            "ok" => Status::Ok,
            "missing" => Status::Missing,
            "unsupported" => Status::Unsupported,
            _ => Status::Unknown,
        },
        true,
        detail,
        "Fixed merged-/usr paths and known aliases only; no ELF interpreter, application ABI, namespace, FUSE or launch readiness checked. Check the system package layout if unsupported.",
    )
}
fn fuse_driver(
    id: &'static str,
    kind: bundle_runtime::FuseKind,
    required: bool,
    next: &'static str,
) -> Check {
    match bundle_runtime::passive_driver_path(kind) {
        Ok(path) => {
            // Preserve the historical erofsfuse: PATH line and the same
            // JSON path/detail shape; this is a qualified diagnostic path.
            let mut check = Check::new(id, Status::Ok, required, path.display().to_string(), next);
            check.path_is_utf8 = Some(path.to_str().is_some());
            check
        }
        Err(error) => Check::new(
            id,
            match error.kind() {
                "missing" => Status::Missing,
                "unsupported" => Status::Unsupported,
                _ => Status::Unknown,
            },
            required,
            error.to_string(),
            next,
        ),
    }
}
fn proxy_check() -> Check {
    match bundle_runtime::proxy_version() {
        Ok(version) => Check::new(
            "xdg-dbus-proxy",
            Status::Ok,
            false,
            format!("{} {version}", bundle_runtime::PROXY_PATH),
            "Version check only; no session bus or desktop service was contacted. This does not prove proxy readiness or message confinement.",
        ),
        Err(e) => Check::new(
            "xdg-dbus-proxy",
            if matches!(
                Path::new(bundle_runtime::PROXY_PATH).try_exists(),
                Ok(false)
            ) {
                Status::Missing
            } else {
                Status::Unsupported
            },
            false,
            e.to_string(),
            "Install xdg-dbus-proxy >= 0.1.9 at the system path for notifications or desktop-settings.",
        ),
    }
}
fn tree_loader() -> Check {
    const NEXT: &str = "Use the trusted matching release's bundle-runtime alongside bundle; the exact ELF PT_NOTE indicates capability only, not authenticity or ABI readiness.";
    let path = match env::current_exe() {
        Ok(cli) => cli.with_file_name("bundle-runtime"),
        Err(error) => {
            return Check::new(
                "bundle-runtime",
                Status::Unknown,
                true,
                error.to_string(),
                NEXT,
            );
        }
    };
    // Use the same exact no-alias regular O_PATH classification and
    // authenticated procfd reopen as tree authoring. Never data-open a
    // sibling symlink, FIFO, device or other special file.
    let mut loader = match bundle_runtime::open_system_policy_candidate_input(&path) {
        Ok(loader) => loader,
        Err(error) => {
            let status = match error.downcast_ref::<std::io::Error>() {
                Some(io) if io.kind() == std::io::ErrorKind::NotFound => Status::Missing,
                Some(io)
                    if matches!(
                        io.raw_os_error(),
                        Some(
                            libc::ELOOP | libc::ENOTDIR | libc::ENOSYS | libc::EINVAL | libc::EXDEV
                        )
                    ) =>
                {
                    Status::Unsupported
                }
                Some(_) => Status::Unknown,
                None => Status::Unsupported,
            };
            return Check::new("bundle-runtime", status, true, error.to_string(), NEXT);
        }
    };
    match bundle_fs_tree::check_loader_capability(&mut loader) {
        Ok(()) => {
            let mut check = Check::new(
                "bundle-runtime",
                Status::Ok,
                true,
                format!(
                    "{}: exact tree-v1 capability; bounded ELF prefix",
                    path.display()
                ),
                NEXT,
            );
            check.path_is_utf8 = Some(path.to_str().is_some());
            check
        }
        Err(error) => Check::new(
            "bundle-runtime",
            if error.downcast_ref::<std::io::Error>().is_some() {
                Status::Unknown
            } else {
                Status::Unsupported
            },
            true,
            error.to_string(),
            NEXT,
        ),
    }
}
fn tree_checks(profile: Profile) -> Vec<Check> {
    match profile {
        Profile::Run => vec![
            bwrap_tree(),
            abi_layout(),
            Check::new(
                "sandbox-run",
                Status::Unknown,
                false,
                "tree-v1 does not require payload FUSE; namespaces, read-only tmpfs, actual application ABI and GUI launch were not exercised",
                "Use bundle check FILE on a signed tree-v1 package with an already trusted local publisher; then run a trusted application in the target session.",
            ),
            proxy_check(),
        ],
        Profile::Pack => vec![
            tree_loader(),
            Check::new(
                "tree-authoring",
                Status::Unknown,
                false,
                "native bounded regular-file/directory encoder; no external mkfs or payload FUSE; source, destination and actual packing were not checked",
                "Use bundle pack --filesystem tree-v1 with an eligible native source and matching loader; sign before execution.",
            ),
        ],
        _ => unreachable!("tree doctor requires explicit run or pack profile"),
    }
}
fn checks(p: Profile) -> Vec<Check> {
    let mut rows = vec![];
    if p.includes(Profile::Run) {
        rows.push(bwrap());
        rows.push(abi_layout());
        for (id, kind, help) in [
            (
                "squashfuse_ll",
                bundle_runtime::FuseKind::Squashfs,
                "Optional: install the system SquashFS FUSE driver. Fixed path and ELF metadata only; not executed.",
            ),
            (
                "dwarfs",
                bundle_runtime::FuseKind::Dwarfs,
                "Optional: install the system DwarFS FUSE driver. Fixed path and ELF metadata only; not executed.",
            ),
        ] {
            rows.push(fuse_driver(id, kind, false, help));
        }
        rows.push(fuse_driver(
            "erofsfuse",
            bundle_runtime::FuseKind::Erofs,
            true,
            "Install a compatible system EROFS FUSE driver with --offset. Fixed path and ELF metadata only; not executed.",
        ));
        rows.push(
            match File::options().read(true).write(true).open("/dev/fuse") {
                Ok(_) => Check::new(
                    "fuse",
                    Status::Ok,
                    true,
                    "opened /dev/fuse",
                    "Mounting is checked separately.",
                ),
                Err(e) => Check::new(
                    "fuse",
                    if e.kind() == std::io::ErrorKind::NotFound {
                        Status::Missing
                    } else {
                        Status::Unsupported
                    },
                    true,
                    e.to_string(),
                    "Make /dev/fuse available to this user.",
                ),
            },
        );
        rows.push(Check::new(
            "sandbox-run",
            Status::Unknown,
            false,
            "host-tool checks do not mount EROFS, create namespaces, test host ABI, or run a payload",
            "Use bundle check FILE; then run a known test application in the target VM.",
        ));
        rows.push(proxy_check());
    }
    if p.includes(Profile::Pack) {
        rows.push(located(
            "mkfs.erofs",
            bundle_fs_erofs::pack_tool(),
            true,
            "Install erofs-utils to create images.",
        ));
        rows.push(located(
            "bundle-runtime",
            env::current_exe().map_err(Into::into).and_then(|cli| {
                let path = cli.with_file_name("bundle-runtime");
                if !path.is_file() || File::open(&path)?.metadata()?.len() == 0 {
                    return Err("missing or empty sibling bundle-runtime".into());
                }
                Ok(path)
            }),
            true,
            "Place the matching release's bundle-runtime alongside bundle.",
        ));
    }
    if p.includes(Profile::Desktop) {
        for name in ["update-desktop-database", "update-mime-database"] {
            rows.push(located(
                name,
                in_path(name),
                p == Profile::Desktop,
                "Install shared-mime-info and desktop-file-utils.",
            ));
        }
        rows.push(Check::new(
            "desktop-session",
            Status::Unknown,
            false,
            "menu/cache helpers only; no graphical session was tested",
            "Test menu visibility in the target desktop session.",
        ));
    }
    rows
}
pub(super) fn run(args: &[OsString]) -> Result<()> {
    let (profile, json, tree) = options(args)?;
    let rows = if tree {
        tree_checks(profile)
    } else {
        checks(profile)
    };
    let ok = !rows.iter().any(Check::blocks);
    if json {
        let mut result = json!({"schema":1,"profile":profile.name(),"prerequisites_ok":ok,"checks":rows.iter().map(Check::json).collect::<Vec<_>>()});
        if tree {
            result["filesystem"] = "tree-v1".into();
        }
        println!("{}", result);
    } else {
        if tree {
            println!("filesystem: tree-v1");
        }
        for row in rows {
            if row.id == "erofsfuse" && row.status == Status::Ok {
                // historical script interface
                println!("erofsfuse: {}", row.detail);
            } else {
                println!(
                    "{}: {} ({}){}; {}",
                    row.id,
                    row.status.name(),
                    row.detail,
                    if row.required { "" } else { " [advisory]" },
                    row.next
                );
            }
        }
    }
    if !ok {
        return Err(format!("unsatisfied Bundle {} prerequisites", profile.name()).into());
    }
    Ok(())
}

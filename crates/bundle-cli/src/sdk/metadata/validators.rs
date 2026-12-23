//! Standalone tooling gates. Never run a project file or consult a project PATH.
use super::local_bytes;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Permissions},
    io::{self, Read, Seek},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const DESKTOP: &str = "/usr/bin/desktop-file-validate";
const APPSTREAM: &str = "/usr/bin/appstreamcli";
// Debian 13/trixie amd64 appstream 1.0.5-1, from the signed Debian archive.
const APPSTREAM_SHA: &str = "21ec4b7eb4792b4d970897273df43d1ab61b21acb97fbe27c8881e821244b0ce";
const LIBS: &[(&str, &str)] = &[
    (
        "libappstream.so.5",
        "cd24ef739f75af450298852604c5f9301867f7ef1f8d877062900e188f074f8f",
    ),
    (
        "libstemmer.so.0d",
        "bdcc406ce34dc0ad617cde72c14b6993d3caf95460ed0bef34460bb0feeaaa6d",
    ),
    (
        "libxmlb.so.2",
        "27024875321e635d4b6e0f3f952b4ca6f6102638119c3ff61cf07ec89339c896",
    ),
];
const LOG_LIMIT: u64 = 64 << 10;
const TOOL_LIMIT: u64 = 16 << 20;

#[derive(Serialize)]
pub(super) struct Gate {
    pub status: &'static str,
    pub reason: &'static str,
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}
impl Gate {
    pub fn not_run(why: &'static str) -> Self {
        Self {
            status: "NOT_RUN",
            reason: why,
            version: None,
            diagnostic: None,
        }
    }
}

fn invoke(
    tool: &Path,
    args: &[&str],
    stage: &Path,
    libs: Option<&Path>,
) -> io::Result<(ExitStatus, String)> {
    let (mut out, mut err) = (tempfile::tempfile()?, tempfile::tempfile()?);
    let mut command = Command::new(tool);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("HOME", stage)
        .env("XDG_CACHE_HOME", stage)
        .current_dir(stage)
        .args(args)
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(err.try_clone()?);
    if let Some(libs) = libs {
        command.env("LD_LIBRARY_PATH", libs);
    }
    // SAFETY: only async-signal-safe setrlimit calls, with stack-local arguments.
    unsafe {
        command.pre_exec(|| {
            for (resource, value) in [
                (libc::RLIMIT_FSIZE, LOG_LIMIT),
                (libc::RLIMIT_CPU, 3),
                (libc::RLIMIT_AS, 512 << 20),
                (libc::RLIMIT_CORE, 0),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: value,
                    rlim_max: value,
                };
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let clock = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if clock.elapsed() >= Duration::from_secs(5) {
            let _ = child.kill();
            child.wait()?;
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        thread::sleep(Duration::from_millis(10));
    };
    let mut bytes = Vec::new();
    for stream in [&mut out, &mut err] {
        if stream.metadata()?.len() >= LOG_LIMIT {
            return Err(io::Error::other("validator output limit"));
        }
        stream.rewind()?;
        stream.take(LOG_LIMIT).read_to_end(&mut bytes)?;
    }
    let message = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    Ok((status, message))
}

fn run_gate(
    tool: &Path,
    args: &[&str],
    stage: &Path,
    libs: Option<&Path>,
    version: Option<&str>,
) -> Gate {
    let Ok((status, version_output)) = invoke(tool, &["--version"], stage, libs) else {
        return Gate::not_run("validator_unavailable_or_resource_limit");
    };
    let ver = version_output.lines().next().unwrap_or("").trim();
    if !status.success() || ver.is_empty() || ver.len() > 128 || version.is_some_and(|v| v != ver) {
        return Gate::not_run("validator_version_unavailable");
    }
    let Ok((status, result)) = invoke(tool, args, stage, libs) else {
        return Gate::not_run("validator_unavailable_or_resource_limit");
    };
    if status.code().is_none() || status.code() == Some(127) {
        return Gate::not_run("validator_did_not_complete");
    }
    Gate {
        status: if status.success() { "PASS" } else { "FAIL" },
        reason: if status.success() {
            "validator_pass"
        } else {
            "validator_rejected"
        },
        version: Some(ver.into()),
        diagnostic: (!status.success()).then(|| result.chars().take(4096).collect()),
    }
}

fn pin(source: &Path, expected: &str) -> io::Result<Vec<u8>> {
    let bytes = local_bytes(source, TOOL_LIMIT)?;
    if format!("{:x}", Sha256::digest(&bytes)) != expected {
        return Err(io::Error::other(
            "official validator content differs from pin",
        ));
    }
    Ok(bytes)
}

fn stage_appstream(stage: &Path, root: Option<&Path>) -> io::Result<(PathBuf, Option<PathBuf>)> {
    let binary = stage.join("appstreamcli");
    let source = root.map_or_else(|| PathBuf::from(APPSTREAM), |r| r.join("appstreamcli"));
    fs::write(&binary, pin(&source, APPSTREAM_SHA)?)?;
    fs::set_permissions(&binary, Permissions::from_mode(0o700))?;
    let libs = if let Some(root) = root {
        let libs = stage.join("trusted-libs");
        fs::create_dir(&libs)?;
        for &(name, expected) in LIBS {
            // Populate a new private lookup directory from *only* exact pinned
            // ELF bytes. Never load arbitrary libraries from the supplied path.
            fs::write(libs.join(name), pin(&root.join(name), expected)?)?;
        }
        Some(libs)
    } else {
        None
    };
    Ok((binary, libs))
}

pub(super) fn run(
    desktop_name: &str,
    desktop: &[u8],
    meta_name: &str,
    meta: &[u8],
    root: Option<&Path>,
) -> io::Result<(Gate, Gate)> {
    let stage = tempfile::tempdir()?;
    fs::write(stage.path().join(desktop_name), desktop)?;
    fs::write(stage.path().join(meta_name), meta)?;
    let desktop = run_gate(
        Path::new(DESKTOP),
        &[desktop_name],
        stage.path(),
        None,
        None,
    );
    let appstream = match stage_appstream(stage.path(), root) {
        Ok((binary, libs)) => run_gate(
            &binary,
            &["validate", "--no-net", meta_name],
            stage.path(),
            libs.as_deref(),
            Some("AppStream version: 1.0.5"),
        ),
        Err(_) => Gate::not_run("pinned_appstreamcli_or_libraries_not_found"),
    };
    Ok((desktop, appstream))
}

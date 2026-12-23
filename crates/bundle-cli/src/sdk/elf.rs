//! A bounded, non-executing adapter for the system GNU binutils reader.
use bundle_core::Result;
use serde::Serialize;
use std::{
    fs::File,
    io::{Read, Seek},
    os::unix::process::CommandExt,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const READER: &str = "/usr/bin/readelf";
const OUTPUT_LIMIT: u64 = 1024 * 1024;
const MAX_ITEMS: usize = 256;
const MAX_VALUE: usize = 4096;
const TIME_LIMIT: Duration = Duration::from_secs(3);

#[derive(Default, Debug)]
pub(super) struct Elf {
    pub class: String,
    pub machine: String,
    pub byte_order: String,
    pub elf_type: String,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub runpath: Option<Vec<String>>,
    pub rpath: Option<Vec<String>>,
    pub versions: Vec<Version>,
    pub version_requirements_complete: bool,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(super) struct Version {
    pub library: String,
    pub name: String,
}

fn wait(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if started.elapsed() >= TIME_LIMIT {
            let _ = child.kill();
            child.wait()?;
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn readelf(args: &[&str], input: Option<File>) -> Result<(String, bool)> {
    let mut stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    let mut command = Command::new(READER);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .args(args)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    if let Some(file) = input {
        command.stdin(file);
    } else {
        command.stdin(std::process::Stdio::null());
    }
    // SAFETY: pre-exec runs only async-signal-safe setrlimit calls; values are
    // bounded, local lifetime scalars. A failure prevents exec of the reader.
    unsafe {
        command.pre_exec(|| {
            for (resource, value) in [
                (libc::RLIMIT_FSIZE, OUTPUT_LIMIT),
                (libc::RLIMIT_AS, 256 * 1024 * 1024),
                (libc::RLIMIT_CPU, 2),
                (libc::RLIMIT_CORE, 0),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: value,
                    rlim_max: value,
                };
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("SDK needs GNU binutils readelf at {READER}: {e}"))?;
    let Some(status) = wait(&mut child)? else {
        return Err("readelf_timeout".into());
    };
    if stdout.metadata()?.len() >= OUTPUT_LIMIT || stderr.metadata()?.len() >= OUTPUT_LIMIT {
        return Err("readelf_output_limit".into());
    }
    if !status.success() {
        return Err("readelf_invalid_or_resource_limit".into());
    }
    stdout.rewind()?;
    let mut text = String::new();
    stdout
        .take(OUTPUT_LIMIT)
        .read_to_string(&mut text)
        .map_err(|_| "readelf_unreadable_output")?;
    Ok((text, stderr.metadata()?.len() != 0))
}

pub(super) fn probe() -> Result<()> {
    let (out, warned) = readelf(&["--version"], None)?;
    if warned || !out.starts_with("GNU readelf ") {
        return Err("SDK requires GNU binutils readelf at /usr/bin/readelf".into());
    }
    Ok(())
}

pub(super) fn inspect(file: File) -> Result<(Elf, bool)> {
    let (out, warned) = readelf(&["-WhldV", "--", "/proc/self/fd/0"], Some(file))?;
    Ok((parse(&out)?, warned))
}

fn label<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.strip_prefix(name).map(str::trim)
}

fn set(slot: &mut Option<String>, value: &str) -> Result<()> {
    if slot.replace(value.to_owned()).is_some() {
        return Err("duplicate_elf_metadata".into());
    }
    Ok(())
}

fn parse(out: &str) -> Result<Elf> {
    let mut elf = Elf::default();
    let (mut runpath, mut rpath) = (None, None);
    let (mut in_headers, mut in_dynamic, mut in_needs) = (false, false, false);
    let (mut version_needed, mut saw_versions) = (false, false);
    let mut version_library = None;
    let mut found_interpreters = 0;
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("ELF Header:") {
            in_headers = true;
        } else if in_headers {
            if line == "Program Headers:" || line.starts_with("There are no program headers") {
                in_headers = false;
            } else if let Some(value) = label(line, "Class:") {
                elf.class = value.into();
            } else if let Some(value) = label(line, "Machine:") {
                elf.machine = value.into();
            } else if let Some(value) = label(line, "Data:") {
                elf.byte_order = value.rsplit(", ").next().unwrap_or(value).into();
            } else if let Some(value) = label(line, "Type:") {
                elf.elf_type = value.split_ascii_whitespace().next().unwrap_or("").into();
            }
        }
        if line.starts_with("INTERP ") {
            found_interpreters += 1;
        }
        if let Some(value) = line
            .strip_prefix("[Requesting program interpreter: ")
            .and_then(|s| s.strip_suffix(']'))
        {
            set(&mut elf.interpreter, value)?;
        }
        if line.starts_with("Dynamic section at ") {
            in_dynamic = true;
        }
        if line.starts_with("Version ") || line.starts_with("No version information found") {
            in_dynamic = false;
            in_needs = line.starts_with("Version needs section ");
            if in_needs {
                version_library = None;
                saw_versions = true;
            }
        }
        if in_dynamic
            && line.starts_with("0x")
            && let Some(tag) = line.split_ascii_whitespace().nth(1)
        {
            if matches!(tag, "(VERNEED)" | "(VERNEEDNUM)") {
                version_needed = true;
            }
            if matches!(tag, "(NEEDED)" | "(SONAME)" | "(RUNPATH)" | "(RPATH)") {
                let value = line
                    .split_once(": [")
                    .and_then(|(_, s)| s.strip_suffix(']'))
                    .ok_or("invalid_elf_dynamic_string")?;
                if value.len() > MAX_VALUE || value.chars().any(char::is_control) {
                    return Err("invalid_elf_dynamic_string".into());
                }
                match tag {
                    "(NEEDED)" if elf.needed.len() >= MAX_ITEMS => {
                        return Err("elf_dependency_count_limit".into());
                    }
                    "(NEEDED)" => elf.needed.push(value.into()),
                    "(SONAME)" => set(&mut elf.soname, value)?,
                    "(RUNPATH)" => set(&mut runpath, value)?,
                    "(RPATH)" => set(&mut rpath, value)?,
                    _ => unreachable!(),
                }
            }
        }
        if in_needs {
            if let Some((_, suffix)) = line.split_once(" File: ") {
                version_library = suffix.rsplit_once("  Cnt: ").map(|(file, _)| file.trim());
            } else if let Some((_, suffix)) = line.split_once(" Name: ")
                && let Some(name) = suffix.split_ascii_whitespace().next()
                && ["GLIBC_", "GLIBCXX_", "CXXABI_"]
                    .iter()
                    .any(|p| name.starts_with(p))
            {
                let library = version_library.ok_or("invalid_elf_version_requirement")?;
                if elf.versions.len() >= MAX_ITEMS
                    || name.len() > MAX_VALUE
                    || library.len() > MAX_VALUE
                {
                    return Err("elf_version_count_or_size_limit".into());
                }
                elf.versions.push(Version {
                    library: library.to_owned(),
                    name: name.to_owned(),
                });
            }
        }
    }
    if !matches!(elf.class.as_str(), "ELF32" | "ELF64")
        || elf.machine.is_empty()
        || elf.elf_type.is_empty()
        || !matches!(elf.byte_order.as_str(), "little endian" | "big endian")
        || found_interpreters != usize::from(elf.interpreter.is_some())
    {
        return Err("unsupported_or_incomplete_elf_headers".into());
    }
    elf.version_requirements_complete = !version_needed || saw_versions;
    if [&runpath, &rpath]
        .into_iter()
        .flatten()
        .any(|v| v.split(':').count() > MAX_ITEMS)
    {
        return Err("elf_search_segment_limit".into());
    }
    elf.runpath = runpath.map(|v| v.split(':').map(str::to_owned).collect());
    elf.rpath = rpath.map(|v| v.split(':').map(str::to_owned).collect());
    elf.needed.sort_unstable();
    elf.needed.dedup();
    elf.versions.sort_unstable();
    elf.versions.dedup();
    Ok(elf)
}

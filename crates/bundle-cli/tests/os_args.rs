// Exercise the installed CLI's argument boundary, not just a String parser.
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bundle"))
}

#[test]
fn non_utf8_file_reaches_the_reader() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join(OsString::from_vec(b"-report \xff.bundle".to_vec()));
    fs::write(&path, b"ordinary non-package").unwrap();
    let with_input = cli().arg("inspect").arg(&path).output().unwrap();
    fs::remove_file(&path).unwrap();
    let missing = cli().arg("inspect").arg(&path).output().unwrap();
    assert_eq!(with_input.status.code(), Some(1));
    assert_eq!(missing.status.code(), Some(1));
    assert_ne!(with_input.stderr, missing.stderr);
}

#[test]
fn invalid_text_id_is_an_error_not_a_panic() {
    let output = cli()
        .arg("untrust")
        .arg(OsString::from_vec(vec![255]))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr).unwrap().contains("UTF-8"));
}

#[test]
fn run_accepts_a_delimiter_and_opaque_argv() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("-demo.bundle"), b"not a package").unwrap();
    let output = |delim: bool| {
        let mut c = cli();
        c.current_dir(dir.path()).arg("run");
        if delim {
            c.arg("--");
        }
        c.args(["-demo.bundle", "--", "-v", "a b"])
            .arg(OsString::from_vec(vec![239]))
            .output()
            .unwrap()
    };
    let a = output(false);
    let b = output(true);
    assert_eq!(a.status.code(), Some(1));
    assert_eq!(a.stderr, b.stderr);
}

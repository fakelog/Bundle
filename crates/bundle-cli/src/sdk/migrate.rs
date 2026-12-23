mod appimage;
mod flatpak;

use bundle_core::Result;
use std::ffi::OsString;

fn help() -> Result<()> {
    let args = ["--help".into()];
    appimage::command(&args)?;
    flatpak::command(&args)
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [kind, rest @ ..] if kind == "appimage" => appimage::command(rest),
        [kind, rest @ ..] if kind == "flatpak" => flatpak::command(rest),
        [] => help(),
        [opt] if opt == "--help" || opt == "-h" => help(),
        _ => Err("bundle sdk migrate --help".into()),
    }
}

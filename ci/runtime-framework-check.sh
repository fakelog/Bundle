#!/usr/bin/env bash
# Native Linux gate. The apps, host portal implementations, manager and test
# clients may use GUI toolkits. The embedded runtime itself must not need one.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
runtime=${1:-${CARGO_TARGET_DIR:-target}/debug/bundle-runtime}
[[ -x $runtime ]] || { echo "Missing built runtime: $runtime" >&2; exit 1; }
# Watch for toolkit bindings even if dead-code elimination or a static build
# happens to keep the backend out of this one executable's dynamic section.
graph=$(cargo tree --locked --color never -p bundle-runtime -e normal,build --prefix none -f '{p}')
awk '
  $1 ~ /^(gtk[34]?|gdk[34]?|glib|gio|gobject|adw|libadwaita|relm4|qt|qmetaobject|qmetatype|qttypes|cxx-qt|electron|tao|wry|tauri|eframe|egui|iced|slint|fltk)([-_]|$)/ {
    print "GUI dependency in runtime Cargo graph: " $1 > "/dev/stderr"; bad=1
  }
  END { exit bad }
' <<<"$graph"
# Only the standard native Linux toolchain libraries are expected as direct
# ELF dependencies here. A new non-system SONAME requires intentional review.
# Inspect bytes with readelf; never run the runtime to discover dependencies.
dynamic=$(readelf -Wd -- "$runtime")
awk '
  /\(NEEDED\)/ {
    if ($0 !~ /Shared library: \[(libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|libpthread\.so\.0|librt\.so\.1|libdl\.so\.2|ld-linux-x86-64\.so\.2)\]$/) {
      print "Unexpected runtime ELF dependency: " $0 > "/dev/stderr"; bad=1
    }
  }
  END { exit bad }
' <<<"$dynamic"
echo "PASS: runtime Cargo graph has no checked GUI bindings; direct ELF dependencies are system libraries only."

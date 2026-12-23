#!/usr/bin/env bash
# Build ONCE; distribute the unchanged fixture kit and CLI/runtime bytes.
set -euo pipefail
usage() {
    echo "Usage (unprivileged Linux x86_64):" >&2
    echo "  $0 build /absolute/bundle NEW_FIXTURE_DIR" >&2
    echo "  $0 check /absolute/bundle FIXTURE_DIR [--headless|--desktop] [--evidence NEW_JSON] [--manifest-sha256 SHA]" >&2
}
[[ $# -ge 3 && $(id -u) != 0 && $(uname -sm) == "Linux x86_64" ]] || { usage; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
mode=$1; cli=$(realpath -- "$2"); bin=$(dirname "$cli"); out=$(realpath -m -- "$3")
shift 3
[[ $(basename "$cli") == bundle && -x $cli && -x $bin/bundle-runtime ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
# Keep compiler discovery valid when rustc is a rustup shim.
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export HOME="$d/home" XDG_RUNTIME_DIR="$d/runtime" XDG_STATE_HOME="$d/state"
export XDG_DATA_HOME="$d/data" XDG_CONFIG_HOME="$d/config" XDG_CACHE_HOME="$d/cache"
mkdir -m700 "$HOME" "$XDG_RUNTIME_DIR"
unset WAYLAND_DISPLAY DISPLAY DBUS_SESSION_BUS_ADDRESS QT_QPA_PLATFORM
export LC_ALL=C.UTF-8 LANGUAGE=en
collector="$repo/ci/portability_evidence.py"
case "$mode" in
    build)
        [[ $# == 0 ]] || { usage; exit 2; }
        [[ -z $(git -C "$repo" status --porcelain) ]] ||
            { echo 'Use a clean fixture-source checkout' >&2; exit 2; }
        # Publish a complete kit, never replace an existing directory.
        [[ ! -e $out && ! -L $out ]] || { echo 'Fixture directory already exists' >&2; exit 2; }
        stage=$(mktemp -d -- "$(dirname "$out")/.bundle-fixtures.XXXXXXXX")
        trap 'rm -rf -- "$d" "$stage"' EXIT
        mkdir -p "$d/static" "$d/qt" "$d/bundled"/{bin,lib}
        printf '%s\n' 'fn main() { println!("bundle-portability-static-ok"); }' > "$d/static.rs"
        rustc --edition=2024 --target x86_64-unknown-linux-musl "$d/static.rs" -o "$d/static/AppRun"
        bash "$repo/tests/static-elf.sh" "$d/static/AppRun"
        # Deliberately use the HOST Qt ABI (with an optional desktop window probe).
        PYTHONDONTWRITEBYTECODE=1 python3 "$repo/ci/build_path_privacy.py" compile-qt \
            --checkout "$repo" --stage "$d" --output "$d/qt/AppRun" --record-compiler -- "$repo/ci/portability/host-qt.cpp" > "$d/qt-compile-report.json"
        readelf -Wd "$d/qt/AppRun" > "$stage/dynamic-needed.txt"
        grep -q 'NEEDED.*libQt6Widgets' "$stage/dynamic-needed.txt"
        # No LD_LIBRARY_PATH in the application; the dynamic linker must find the
        # bundled library relative to the real executable (bin/app, not AppRun).
        cc -fPIC -shared -Wl,-soname,libbundle-portability-fixture.so.1 \
            "$repo/ci/portability/message.c" -o "$d/bundled/lib/libbundle-portability-fixture.so.1"
        cc "$repo/ci/portability/bundled.c" -o "$d/bundled/bin/app" \
            -L"$d/bundled/lib" -l:libbundle-portability-fixture.so.1 \
            -Wl,--enable-new-dtags -Wl,-rpath,'$ORIGIN/../lib'
        readelf -Wd "$d/bundled/bin/app" > "$stage/bundled-needed.txt"
        readelf -Wd "$d/bundled/lib/libbundle-portability-fixture.so.1" > "$stage/bundled-library.txt"
        grep -Fq '(SONAME)' "$stage/bundled-library.txt"
        grep -Fq '[libbundle-portability-fixture.so.1]' "$stage/bundled-library.txt"
        grep -E 'NEEDED.*\[libbundle-portability-fixture\.so\.1\]' "$stage/bundled-needed.txt"
        grep -F '(RUNPATH)' "$stage/bundled-needed.txt" | grep -F '[$ORIGIN/../lib]'
        [[ $(env -u LD_LIBRARY_PATH "$d/bundled/bin/app") == bundle-portability-shared-library-ok ]]
        "$cli" pack "$d/static" -o "$stage/org.example.PortabilityStatic.bundle"
        "$cli" pack "$d/qt" -o "$stage/org.example.PortabilityQt.bundle" wayland
        # Validate actual decompressed AppRun bytes before this new kit can publish.
        PYTHONDONTWRITEBYTECODE=1 python3 "$repo/ci/portability_qt_privacy.py" "$cli" "$stage" "$d" "$repo"
        "$cli" pack "$d/bundled" org.example.PortabilityBundled bin/app "$stage/org.example.PortabilityBundled.bundle"
        {
            uname -smr
            rustc -V
            python3 -B -c 'import json,sys; print("qt_cxx="+json.dumps(json.load(open(sys.argv[1]))["compiler"], sort_keys=True))' "$d/qt-compile-report.json"
            pkg-config --modversion Qt6Widgets
        } > "$stage/builder.txt"
        (cd "$bin"; sha256sum bundle bundle-runtime) > "$stage/tool-hashes.txt"
        python3 "$collector" manifest "$stage" "$cli" "$repo"
        (cd "$stage"; sha256sum ./*.bundle ./*.txt fixture-manifest.json > SHA256SUMS)
        mv -T --no-clobber -- "$stage" "$out"
        [[ ! -d $stage ]] || { echo 'Refusing to replace an existing fixture directory' >&2; exit 2; }
        printf 'fixture manifest (record SHA separately): '
        sha256sum -- "$out/fixture-manifest.json"
        ;;
    check)
        profile=runtime; report=$d/evidence.json; pin=
        while (($#)); do
            case "$1" in
                --headless) [[ $profile == runtime ]] || { usage; exit 2; }; profile=headless; shift ;;
                --desktop) [[ $profile == runtime ]] || { usage; exit 2; }; profile=desktop; shift ;;
                --evidence) [[ $# -ge 2 ]] || { usage; exit 2; }; report=$(realpath -m -- "$2"); shift 2 ;;
                --manifest-sha256) [[ $# -ge 2 ]] || { usage; exit 2; }; pin=$2; shift 2 ;;
                *) usage; exit 2 ;;
            esac
        done
        flags=(--mode "$profile")
        [[ -z $pin ]] || flags+=(--manifest-sha256 "$pin")
        python3 "$collector" check "$out" "$cli" "$repo" "$report" "${flags[@]}"
        ;;
    *) usage; exit 2 ;;
esac

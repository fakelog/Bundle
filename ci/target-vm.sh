#!/usr/bin/env bash
# Run only on a disposable target VM as a regular desktop user.
set -euo pipefail
usage(){ echo "Usage: BUNDLE_DISPOSABLE_VM=1 $0 NEW_RESULTS_DIRECTORY [--gpu] [--large]" >&2; }
[[ $# -ge 1 ]] || { usage; exit 2; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 ]] || { usage; exit 2; }
result=$(realpath -m -- "$1"); shift
gpu=0; large=0
for arg do
    case "$arg" in --gpu) gpu=1;; --large) large=1;; *) usage; exit 2;; esac
done
# Existing portal UI assertions refer to the English Open/Cancel labels.
export LC_ALL=C.UTF-8 LANGUAGE=en
repo=$(cd "$(dirname "$0")/.." && pwd)
[[ $result != "$repo" && $result != "$repo/"* ]] || { echo 'Keep evidence outside the checkout' >&2; exit 2; }
umask 077
mkdir -- "$result"    # never replace previous evidence
cd "$repo"
gates=(preflight suite release cli-archive desktop-archive portability-fixtures gpu large)
for gate in "${gates[@]}"; do printf 'NOT_RUN\n' > "$result/$gate.status"; done
summarize(){
    echo -e 'gate\tstatus'
    for gate in "${gates[@]}"; do printf '%s\t%s\n' "$gate" "$(cat "$result/$gate.status")"; done
}
trap 'summarize > "$result/summary.tsv"; cat "$result/summary.tsv"' EXIT
run(){
    local name=$1 rc
    shift
    # Run in a child bash with errexit enabled, not a function evaluated inside
    # "if", where Bash would silently disable errexit in its entire body.
    set +e
    (set -e; "$@") > "$result/$name.log" 2>&1
    rc=$?
    set -e
    if ((rc)); then
        printf 'FAIL (%s)\n' "$rc" > "$result/$name.status"
        tail -n 35 "$result/$name.log" >&2
        return "$rc"
    fi
    printf 'PASS\n' > "$result/$name.status"
}
preflight(){
    [[ $(id -u) != 0 && $(uname -m) == x86_64 ]]
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ $ID == cachyos ]] || { echo 'This acceptance profile requires CachyOS.'; return 1; }
    git diff --quiet HEAD --
    [[ -z $(git ls-files -o --exclude-standard) ]]
    [[ ! -e dist ]] || { echo 'Expected a fresh checkout without dist/.'; return 1; }
    [[ -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]]
    git rev-parse HEAD HEAD^{tree}
    uname -srmo
    rustc -vV; cargo -V; cargo clippy -V
    [[ $(rustc -V | cut -d' ' -f2) == 1.100.1 ]]
    rustup target list --installed | grep -Fx x86_64-unknown-linux-musl
    for helper in bwrap mkfs.erofs erofsfuse fusermount3 readelf dbus-run-session \
        kwin_wayland wayland-info kbuildsycoca6 kstart kmimetypefinder gio \
        desktop-file-validate update-desktop-database update-mime-database \
        cc c++ make pkg-config pw-loopback pipewire-pulse wireplumber pactl; do
        command -v "$helper"
    done
    pkg-config --modversion Qt6Widgets Qt6Test
    # Capture exact distro package versions for comparison without dumping env.
    pacman -Q > "$result/packages.txt"
}
archive(){
    local flavor=$1 name stage version cli
    version=$(target/x86_64-unknown-linux-musl/release/bundle --version | awk '{print $2}')
    name="$flavor-$version-linux-x86_64"
    (cd dist; sha256sum -c "$name.tar.gz.sha256")
    stage=$(mktemp -d)
    trap 'rm -rf -- "$stage"' EXIT
    tar -xzf "dist/$name.tar.gz" -C "$stage"
    cli="$stage/$name/bundle"
    bash tests/static-elf.sh "$cli" "$stage/$name/bundle-runtime"
    "$cli" --version
    if [[ $flavor == bundle-desktop ]]; then
        QT_QPA_PLATFORM=offscreen "$stage/$name/bundle-manager" --help
    else
        [[ ! -e $stage/$name/bundle-manager ]]
    fi
    export XDG_STATE_HOME="$stage/state" XDG_DATA_HOME="$stage/data"
    export XDG_CONFIG_HOME="$stage/config" XDG_CACHE_HOME="$stage/cache"
    mkdir "$stage/app"
    install -m755 /usr/bin/true "$stage/app/AppRun"
    "$cli" pack "$stage/app" -o "$stage/org.example.Rc.bundle"
    "$cli" verify "$stage/org.example.Rc.bundle"
    "$cli" check "$stage/org.example.Rc.bundle"
    "$cli" --internal-open-v1 "$stage/org.example.Rc.bundle"
    "$stage/org.example.Rc.bundle"
    # Run functional smoke against the DELIVERY binaries, not target/debug.
    bash tests/argv.sh "$cli"
    bash tests/managed-vm.sh "$cli"
    rm -rf -- "$stage"
    trap - EXIT
}
portability(){
    local cli="$PWD/target/x86_64-unknown-linux-musl/release/bundle"
    bash ci/portability.sh build "$cli" "$result/portability"
    local pin
    pin=$(sha256sum "$result/portability/fixture-manifest.json" | cut -d ' ' -f1)
    bash ci/portability.sh check "$cli" "$result/portability" --desktop \
        --manifest-sha256 "$pin" --evidence "$result/portability-cachyos.json"
}
unset PROFILE CARGO_TARGET_DIR BENCH GPU_TEST GPU_MISSING WITH_MANAGER
run preflight preflight
run suite bash tests/suite.sh
run release env WITH_MANAGER=1 bash tests/release.sh
run cli-archive archive bundle
run desktop-archive archive bundle-desktop
run portability-fixtures portability
if ((gpu)); then
    run gpu bash tests/gpu.sh
fi
if ((large)); then
    free=$(df -B1 --output=avail "$repo" | tail -1)
    if ((free < 34*1024*1024*1024)); then
        echo 'FAIL (needs 34 GiB free)' > "$result/large.status"; exit 1
    fi
    run large bash tests/large.sh
fi

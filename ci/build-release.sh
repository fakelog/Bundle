#!/usr/bin/env bash
# Build distributions without FUSE, Bubblewrap, EROFS, or launching an app.
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC
usage(){ echo "Usage: $0 --output NEW_OUTPUT_DIRECTORY [--desktop] [--offline]" >&2; }
[[ $(id -u) != 0 && $(uname -sm) == "Linux x86_64" ]] || { usage; exit 2; }
output=; desktop=0; offline=0
while (($#)); do
    case "$1" in
        --output) [[ $# -ge 2 && -z $output ]] || { usage; exit 2; }; output=$2; shift 2 ;;
        --desktop) [[ $desktop == 0 ]] || { usage; exit 2; }; desktop=1; shift ;;
        --offline) [[ $offline == 0 ]] || { usage; exit 2; }; offline=1; shift ;;
        *) usage; exit 2 ;;
    esac
done
[[ -n $output ]] || { usage; exit 2; }
output=$(realpath -m -- "$output")
[[ ! -e $output && ! -L $output && -d $(dirname "$output") ]] ||
    { echo "Expected a new output directory with an existing parent" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
[[ -z $(git status --porcelain) ]] || { echo 'Build requires an exact clean Git tree' >&2; exit 2; }
work=$(mktemp -d -- "$(dirname "$output")/.bundle-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
target=x86_64-unknown-linux-musl
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || { echo 'Invalid SOURCE_DATE_EPOCH' >&2; exit 2; }
resolve_rust_tool(){
    local tool=$1 where resolved
    where=$(command -v "$tool")
    # User installations often have a rustup shim; build evidence will hash
    # the actual selected compiler, not the shim used to dispatch it.
    if command -v rustup >/dev/null && resolved=$(rustup which "$tool" 2>/dev/null); then
        where=$resolved
    fi
    realpath -- "$where"
}
export RUSTC=${RUSTC:-$(resolve_rust_tool rustc)}
export BUNDLE_BUILD_CARGO=${BUNDLE_BUILD_CARGO:-$(resolve_rust_tool cargo)}
export BUNDLE_BUILD_CC=${BUNDLE_BUILD_CC:-$(realpath -- "$(command -v cc)")}
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$BUNDLE_BUILD_CC"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$BUNDLE_BUILD_CC"
export CARGO_INCREMENTAL=0
cargo_args=(build --release --workspace --locked --target "$target")
if ((offline)); then
    cargo_args+=(--offline)
fi
"$BUNDLE_BUILD_CARGO" "${cargo_args[@]}"
bin=$(realpath -- "${CARGO_TARGET_DIR:-target}/$target/release")
bash tests/static-elf.sh "$bin/bundle" "$bin/bundle-runtime"
version=$("$bin/bundle" --version | sed -n 's/^bundle \([0-9][A-Za-z0-9.+-]*\)$/\1/p')
[[ -n $version ]] || { echo "Unexpected Bundle version" >&2; exit 1; }

build_profile(){
    local name="$1"
    local variant=$2 dst
    dst="$work/staged/$name"
    mkdir -p "$dst/docs" "$work/artifacts"
    install -m755 "$bin/"{bundle,bundle-runtime} "$dst"
    install -m644 README.md LICENSE "$dst"
    install -m644 docs/*.md "$dst/docs"
    if [[ $variant == desktop ]]; then
        # The desktop artifact carries the exact inert identity; extraction
        # alone never installs it into the trusted system lookup directory.
        make -C packaging/bundle-portal DESTDIR="$dst" install-notification-identity
        # Keep optional Qt linkage outside the static portable-CLI claim.
        PYTHONDONTWRITEBYTECODE=1 python3 ci/build_path_privacy.py desktop-archive \
            --checkout "$repo" --stage "$work" --name "$name" --epoch "$SOURCE_DATE_EPOCH"
    else
        bash ci/archive-tree.sh "$dst" "$work/artifacts/$name.tar.gz" "$SOURCE_DATE_EPOCH"
    fi
    (cd "$work/artifacts"; sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
}

build_profile "bundle-$version-linux-x86_64" cli
extra=()
if ((desktop)); then
    build_profile "bundle-desktop-$version-linux-x86_64" desktop
    extra+=(--desktop)
fi
python3 ci/release_build_evidence.py "$repo" "$work" "$version" "${extra[@]}"
mv -T --no-clobber -- "$work" "$output"
[[ ! -d $work ]] || { echo "Refusing to overwrite build output" >&2; exit 2; }
printf 'Rootless build/archive/static ELF gate PASS. No package payload ran. Profiles: cli'
if ((desktop)); then printf ', desktop'; fi
printf '\n'

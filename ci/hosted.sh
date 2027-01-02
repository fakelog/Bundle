#!/usr/bin/env bash
# Local entry point for the same gates as the hosted workflow. No sudo here.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(id -u) != 0 ]] || { echo 'Run checks as a regular user' >&2; exit 2; }
headless_build() {
    cargo build --workspace --locked
    # The GUI Makefile expects its CLI sibling under the repository target/.
    [[ $(realpath -m "${CARGO_TARGET_DIR:-target}") == "$PWD/target" ]] ||
        { echo 'headless gate requires the default target directory' >&2; exit 2; }
}
case "${1:-}" in
    native)
        cargo fmt --all -- --check
        cargo build --workspace --locked
        bash ci/runtime-framework-check.sh
        cargo test --workspace --locked --no-fail-fast
        cargo clippy --workspace --all-targets --locked -- -D warnings
        python3 -m unittest discover -s ci -p 'test_*.py'
        ;;
    musl)
        temp=$(mktemp -d)
        trap 'rm -rf -- "$temp"' EXIT
        bash ci/build-release.sh --output "$temp/build"
        cat "$temp/build/build.json"
        ;;
    headless)
        headless_build
        make -C gui -j2 all manager-test workspace-manager-test live-filechooser-manager-test live-grants-manager-test
        make -C gui -j1 check-workspace-manager check-live-filechooser-manager check-live-grants-manager
        # QSaveFile on synthetic local files, not graphical portal/FUSE acceptance.
        python3 tests/live-atomic-save-component.py
        bash ci/headless.sh "$PWD/target/debug"
        bash tests/bundle-portal-headless.sh "$PWD/target/debug"
        bash tests/adaptation-headless.sh "$PWD/target/debug/bundle"
        bash tests/direct-entry.sh "$PWD/target/debug/bundle"
        python3 tests/migration-interoperability-headless.py "$PWD/target/debug/bundle"
        bash tests/desktop-registration.sh
        bash tests/manager.sh "$PWD/target/debug/bundle" --offscreen
        bash tests/managed-profile.sh "$PWD/target/debug/bundle"
        bash tests/managed-backup.sh "$PWD/target/debug/bundle"
        ;;
    headless-operations)
        headless_build
        make -C gui -j2 all operations-test
        bash tests/manager-operations.sh "$PWD/target/debug/bundle"
        bash ci/kit-smoke.sh "$PWD/target/debug/bundle"
        evidence=$(mktemp -d)
        trap 'rm -rf -- "$evidence"' EXIT
        set +e
        bash ci/enterprise-smoke.sh ops "$PWD/target/debug/bundle" "$evidence/ops.json"
        status=$?
        set -e
        [[ ! -f $evidence/ops.json ]] || cat "$evidence/ops.json"
        ((status == 0))
        ;;
    portability-headless)
        cargo build --workspace --locked
        work=$(mktemp -d)
        trap 'rm -rf -- "$work"' EXIT
        cli=$(realpath -- "${CARGO_TARGET_DIR:-target}/debug/bundle")
        bash ci/portability.sh build "$cli" "$work/kit"
        sha=$(sha256sum "$work/kit/fixture-manifest.json" | cut -d ' ' -f1)
        bash ci/portability.sh check "$cli" "$work/kit" --headless \
            --manifest-sha256 "$sha" --evidence "$work/headless.json"
        # Keep the status distinction visible in hosted logs.
        cat "$work/headless.json"
        ;;
    *) echo "Usage: $0 native|musl|headless|headless-operations|portability-headless" >&2; exit 2 ;;
esac

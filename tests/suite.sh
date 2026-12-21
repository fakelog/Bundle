#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
cargo build --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
for test in probe pack check erofs no-shell native appimage signatures run hardening fail-closed lifecycle bus audio gui; do
    echo "== $test =="
    bash "tests/$test.sh"
done
if command -v squashfuse_ll >/dev/null && command -v mksquashfs >/dev/null; then
    bash tests/squashfs.sh
fi
if command -v dwarfs >/dev/null && command -v mkdwarfs >/dev/null; then
    bash tests/dwarfs.sh
fi
if [[ ${DEVICE_TEST:-0} == 1 ]]; then bash tests/devices.sh; fi
if [[ ${GPU_TEST:-0} == 1 ]]; then bash tests/gpu.sh; fi
python3 tests/shared.py

#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
cargo build --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
for test in probe pack check erofs no-shell native run hardening fail-closed lifecycle bus gui; do
    echo "== $test =="
    bash "tests/$test.sh"
done
python3 tests/shared.py

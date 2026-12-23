#!/usr/bin/env bash
set -euo pipefail
ci=$(cd -- "$(dirname -- "$0")" && pwd)
exec python3 -B "$ci/host_package.py" "$@"

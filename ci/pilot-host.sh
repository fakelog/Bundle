#!/usr/bin/env bash
# Local only. No installs, privileges, network preparation or host repairs.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONDONTWRITEBYTECODE=1
exec python3 "$repo/ci/pilot_host.py" "$@"

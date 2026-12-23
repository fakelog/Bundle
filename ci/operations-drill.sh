#!/usr/bin/env bash
# Runs only locally built, explicitly selected Bundle CLIs on Linux x86_64.
set -euo pipefail
if [[ ${1:-} == --adoption ]]; then
    shift
    umask 077
    ci=$(cd "$(dirname "$0")" && pwd)
    exec python3 -B "$ci/operations_adoption.py" "$@"
fi
if [[ $# != 5 || $(id -u) == 0 || $(uname -sm) != "Linux x86_64" ]]; then
    echo 'Usage (ordinary Linux x86_64 user): ci/operations-drill.sh OLD_CLI OLD_SOURCE NEW_CLI NEW_SOURCE NEW_REPORT.json' >&2
    exit 2
fi
umask 077
ci=$(cd "$(dirname "$0")" && pwd)
exec python3 -B "$ci/operations_drill.py" "$@"

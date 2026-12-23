#!/usr/bin/env bash
# Rootless qualification entry point. Never fetch fixtures or install host deps.
set -euo pipefail
[[ $(id -u) != 0 && $(uname -sm) == "Linux x86_64" ]] ||
    { echo 'Run as an ordinary Linux x86_64 user on a disposable test host' >&2; exit 2; }
ci=$(cd "$(dirname "$0")" && pwd)
usage() {
    cat >&2 <<'USAGE'
Usage:
  ci/enterprise-smoke.sh ops /path/to/bundle NEW_REPORT.json
  ci/enterprise-smoke.sh measure APPROVED_LOCAL_SPEC.json NEW_REPORT.json
  ci/enterprise-smoke.sh summarize REPORT.json [REPORT.json ...]
Only use test fixtures built by the operator from reviewed source.
USAGE
}
case "${1:-}" in
    ops) shift; [[ $# == 2 ]] || { usage; exit 2; }; exec python3 "$ci/enterprise_ops_smoke.py" "$@" ;;
    measure|summarize) exec python3 "$ci/enterprise_benchmark.py" "$@" ;;
    *) usage; exit 2 ;;
esac

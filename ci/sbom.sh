#!/usr/bin/env bash
# Generates source-scoped CycloneDX documents offline. Fetch pinned inputs separately.
set -euo pipefail
exec python3 "$(dirname "${BASH_SOURCE[0]}")/sbom.py" "$@"

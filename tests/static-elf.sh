#!/usr/bin/env bash
# Inspect artifacts without loading them. Static PIE may have a dynamic section.
set -euo pipefail
export LC_ALL=C
for file in "${@:?expected ELF paths}"; do
    header=$(readelf -Wh "$file")
    program=$(readelf -Wl "$file")
    dynamic=$(readelf -Wd "$file")
    versions=$(readelf -WV "$file")
    if ! grep -Eq 'Class: +ELF64' <<<"$header" ||
       ! grep -Eq 'Machine: +Advanced Micro Devices X86-64' <<<"$header" ||
       ! grep -Eq 'Type: +(DYN|EXEC) ' <<<"$header" ||
       grep -Eq '^ +INTERP ' <<<"$program" ||
       grep -Fq '(NEEDED)' <<<"$dynamic" ||
       grep -Fq 'GLIBC_' <<<"$versions"; then
        echo "expected static x86_64 ELF: $file" >&2
        exit 1
    fi
    echo "static ELF64 x86_64: $file (no INTERP, NEEDED or GLIBC versions)"
done

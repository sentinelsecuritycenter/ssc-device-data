#!/usr/bin/env bash
# Refuses a binary that carries the fuzzing seam's mark (keys::FUZZ_MARKER: only in a build with --cfg fuzzing).
# Usage: check-no-fuzz-trust.sh <binary>...
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: $0 <binary>..." >&2; exit 2; }
for f in "$@"; do
  [ -f "$f" ] || { echo "$f: no such file" >&2; exit 2; }
  n=$(LC_ALL=C grep -a -c -F "ssc-device-data fuzz trust" "$f" || true)
  if [ "${n:-0}" != 0 ]; then
    echo "$f: built with the fuzzing seam – refused" >&2
    exit 1
  fi
  echo "$f: no fuzzing seam"
done

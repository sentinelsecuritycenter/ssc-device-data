#!/bin/bash
# The data set published last (v1/current.json from the public host) into $1. With FIRST=--first a 404 – nothing
# published yet – leaves no file; any other answer than 200 stops the run, so that a host that cannot be reached never
# looks like "nothing published".
set -euo pipefail
out="$1"
mkdir -p "$(dirname "$out")"
code="$(curl -sS -o "$out" -w '%{http_code}' --max-time 60 --retry 2 "$HOST/v1/current.json" || echo 000)"
if [ "$code" = 404 ] && [ "${FIRST:-}" = --first ]; then
  rm -f "$out"
  echo "nothing published yet (--first)"
  exit 0
fi
[ "$code" = 200 ] || { echo "::error::$HOST/v1/current.json answered $code"; exit 1; }

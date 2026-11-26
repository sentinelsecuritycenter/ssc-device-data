#!/bin/bash
# Signs out/manifest.json with the mirror key (secrets MIRROR_SIGNING_KEY / _PASSWORD of the environment mirror-sign,
# made by scripts/make-mirror-key.sh) into out/manifest.json.minisig, with the trusted comment `mirror comment` names.
# The key goes into a file only this user can read, removed at once.
set -euo pipefail
[ -n "${KEY:-}" ] && [ -n "${PASSWORD:-}" ] || { echo "::error::MIRROR_SIGNING_KEY / _PASSWORD are not set – the owner runs scripts/make-mirror-key.sh"; exit 1; }
command -v minisign >/dev/null ||
  sudo apt-get install -y --no-install-recommends minisign >/dev/null 2>&1 ||
  { sudo apt-get update -qq && sudo apt-get install -y --no-install-recommends minisign >/dev/null; }
comment="$(target/release/mirror comment)"
umask 077
k="$(mktemp)"
trap 'rm -f "$k"' EXIT
printf '%s\n' "$KEY" >"$k"
printf '%s\n' "$PASSWORD" | minisign -S -s "$k" -m out/manifest.json -x out/manifest.json.minisig -t "$comment" >/dev/null

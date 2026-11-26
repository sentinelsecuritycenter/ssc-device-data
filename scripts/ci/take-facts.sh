#!/bin/bash
# The fetch job's hand-over ($1) into the checkout: only data/{synology,qnap,ubuntu-status}/*.json, the Ubuntu tables'
# notices data/ubuntu-status/{NOTICE,MANIFEST_NOTICE}, reports/*.md and out/sources.json, as plain files. Anything else
# – another path, a link, a folder in the wrong place – stops the run.
# `mirror build` then reads every file with the same checks a reader applies.
set -euo pipefail
src="$1"
bad="$(cd "$src" && find . -mindepth 1 \( -type l \
  -o \( -type f ! \( -path './data/synology/*.json' -o -path './data/qnap/*.json' -o -path './data/ubuntu-status/*.json' \
    -o -path ./data/ubuntu-status/NOTICE -o -path ./data/ubuntu-status/MANIFEST_NOTICE -o -path './reports/*.md' -o -path ./out/sources.json \) \) \
  -o \( -type d ! \( -path ./data -o -path ./data/synology -o -path ./data/qnap -o -path ./data/ubuntu-status -o -path ./reports -o -path ./out \) \) \) \
  -print | head -5)"
[ -z "$bad" ] || { echo "::error::unexpected files from the fetch job: $bad"; exit 1; }
n="$(find "$src/data" -type f | wc -l | tr -d ' ')"
[ "$n" -le 5000 ] || { echo "::error::$n data files – more than expected"; exit 1; }
rm -rf data reports out
mkdir -p out
cp -R "$src/data" "$src/reports" .
cp "$src/out/sources.json" out/

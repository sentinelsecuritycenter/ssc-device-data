#!/bin/bash
# The freshness watch's first question (SECURITY, 4 Dec 2026: no public line before a first list exists): has any Mirror
# run of this repository succeeded – a list published? Prints "first_list=yes" or "first_list=no" for $GITHUB_OUTPUT;
# when GitHub cannot say, nothing, exit 1 – the watch stops there, red, and writes no public line.
#   bash first-list.sh        (GITHUB_REPOSITORY and GH_TOKEN with actions: read from the environment)
set -uo pipefail
n="$(gh api "repos/${GITHUB_REPOSITORY:?}/actions/workflows/mirror.yml/runs?status=success&per_page=1" --jq '.total_count' 2>/dev/null)" || n=""
[[ "$n" =~ ^[0-9]+$ ]] || { echo "::error::GitHub did not say whether a Mirror run has succeeded" >&2; exit 1; }
if [ "$n" -gt 0 ]; then echo "first_list=yes"; else echo "first_list=no"; fi

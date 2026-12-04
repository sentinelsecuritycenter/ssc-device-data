#!/bin/bash
# The freshness watch's one decision (the rules' "Device-data freshness watch", 4 Dec 2026): from the time now, the live
# set's generated_at (unix seconds, empty when it could not be read) and the guard's answer on it, the one line for the
# issue – or nothing when the set is fresh and passes. Only what failed and since when; nothing else.
#   bash freshness-line.sh <now> <generated_at or ""> <guard exit> <the guard's first error line, or "">
set -euo pipefail
now="$1"; made="$2"; rc="$3"; why="$4"
utc() { date -u -d "@$1" '+%Y-%m-%d %H:%M UTC' 2>/dev/null || date -u -r "$1" '+%Y-%m-%d %H:%M UTC'; }
at="$(utc "$now")"
if [ "$rc" != 0 ]; then
  # the first line only, at most 200 characters, no control characters
  why="$(printf '%s' "$why" | head -n 1 | tr -d '\000-\037' | cut -c1-200)"
  printf '%s – the live set does not pass: %s\n' "$at" "${why:-no reason given}"
  exit 0
fi
[[ "$made" =~ ^[0-9]+$ ]] || { printf '%s – the live set gives no time it was made\n' "$at"; exit 0; }
age_h=$(( (now - made) / 3600 ))
if [ "$age_h" -ge 48 ]; then
  printf '%s – OLDER THAN 48 HOURS: the live set is %s h old (made %s); readers refuse it at 72 h\n' "$at" "$age_h" "$(utc "$made")"
elif [ "$age_h" -ge 24 ]; then
  printf '%s – the live set is %s h old (made %s)\n' "$at" "$age_h" "$(utc "$made")"
fi

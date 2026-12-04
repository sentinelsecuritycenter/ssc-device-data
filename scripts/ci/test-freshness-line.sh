#!/bin/bash
# freshness-line.sh with stand-in answers: a stale set gives a line, a staler one a louder line, a fresh one none, a
# set the guard refuses its first error line – never a value beyond those.
#   bash scripts/ci/test-freshness-line.sh      (exit 0 when every case holds)
set -euo pipefail
line="$(cd "$(dirname "$0")" && pwd)/freshness-line.sh"
fail() { echo "FAIL: $*"; exit 1; }
now=1796385600   # 2026-12-04 12:00 UTC
fresh="$(bash "$line" "$now" "$((now - 2 * 3600))" 0 "")"
[ -z "$fresh" ] || fail "a fresh set gave a line: $fresh"
echo "ok: a fresh set (2 h) gives no line"
stale="$(bash "$line" "$now" "$((now - 30 * 3600))" 0 "")"
[ "$stale" = "2026-12-04 12:00 UTC – the live set is 30 h old (made 2026-12-03 06:00 UTC)" ] || fail "a stale set (30 h): '$stale'"
echo "ok: a stale set (30 h) gives one line"
staler="$(bash "$line" "$now" "$((now - 50 * 3600))" 0 "")"
[[ "$staler" == *"OLDER THAN 48 HOURS: the live set is 50 h old"* ]] || fail "a set of 50 h: '$staler'"
echo "ok: a set of 50 h gives the louder line"
refused="$(bash "$line" "$now" "" 1 "the device data is not signed with a device data key
second line")"
[ "$refused" = "2026-12-04 12:00 UTC – the live set does not pass: the device data is not signed with a device data key" ] || fail "a refused set: '$refused'"
echo "ok: a set the guard refuses gives its first error line"
nomade="$(bash "$line" "$now" "" 0 "")"
[ "$nomade" = "2026-12-04 12:00 UTC – the live set gives no time it was made" ] || fail "no time: '$nomade'"
echo "ok: no time it was made gives a line"

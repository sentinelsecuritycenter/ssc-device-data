#!/bin/bash
# take-facts.sh with a hand-over laid out as the fetch job's artifact (made-up files): the checkout's data/eos is kept
# as it is beside the facts taken over; a hand-over that carries data/eos, or a checkout without data/eos, stops.
#   bash scripts/ci/test-take-facts.sh      (from the repository's root; exit 0 when every case holds)
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/take-facts.sh"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
checkout() { # $1: folder
  mkdir -p "$1/data/eos" "$1/data/synology"
  printf '{"made":"up","rows":[]}\n' >"$1/data/eos/qnap.json"
  printf '{"old":"facts"}\n' >"$1/data/synology/Old.json"
}
handover() { # $1: folder
  mkdir -p "$1/data/synology" "$1/data/qnap" "$1/data/ubuntu-status" "$1/reports" "$1/out"
  printf '{"new":"facts"}\n' >"$1/data/synology/New.json"
  printf '{"new":"facts"}\n' >"$1/data/qnap/New.json"
  printf 'notice\n' >"$1/data/ubuntu-status/NOTICE"
  printf '# report\n' >"$1/reports/r.md"
  printf '[]\n' >"$1/out/sources.json"
}
# 1 the artifact as the fetch job hands it over: the facts taken, the checkout's tables kept, byte for byte
checkout "$t/c1"; handover "$t/a1"
before="$(shasum -a 256 "$t/c1/data/eos/qnap.json" | cut -d' ' -f1)"
(cd "$t/c1" && bash "$script" "$t/a1" >/dev/null) || fail "a hand-over as the fetch job's was refused"
[ -f "$t/c1/data/synology/New.json" ] && [ ! -e "$t/c1/data/synology/Old.json" ] || fail "the facts were not taken over"
[ "$(shasum -a 256 "$t/c1/data/eos/qnap.json" 2>/dev/null | cut -d' ' -f1)" = "$before" ] || fail "the checkout's data/eos was not kept"
echo "ok: the facts taken over, data/eos kept"
# 2 a hand-over that carries data/eos: refused, the checkout untouched
checkout "$t/c2"; handover "$t/a2"; mkdir -p "$t/a2/data/eos"; printf '{"from":"the fetch job"}\n' >"$t/a2/data/eos/qnap.json"
before2="$(shasum -a 256 "$t/c2/data/eos/qnap.json" | cut -d' ' -f1)"
if (cd "$t/c2" && bash "$script" "$t/a2" >/dev/null 2>&1); then fail "a hand-over with data/eos was taken"; fi
[ -f "$t/c2/data/synology/Old.json" ] || fail "a refused hand-over changed the checkout"
# the checkout's own tables after the refusal: byte for byte (REVIEWER B)
[ "$(shasum -a 256 "$t/c2/data/eos/qnap.json" 2>/dev/null | cut -d' ' -f1)" = "$before2" ] || fail "a refused hand-over changed the checkout's data/eos"
echo "ok: a hand-over with data/eos refused"
# 3 a checkout without data/eos: refused
checkout "$t/c3"; rm -r "$t/c3/data/eos"; handover "$t/a3"
if (cd "$t/c3" && bash "$script" "$t/a3" >/dev/null 2>&1); then fail "a checkout without data/eos went on"; fi
echo "ok: a checkout without data/eos refused"

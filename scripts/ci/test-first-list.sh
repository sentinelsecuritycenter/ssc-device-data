#!/bin/bash
# first-list.sh with a stand-in `gh` (made-up answers): no green Mirror run yet → "no" (the watch stays silent); one
# or more → "yes"; GitHub not answering → exit 1 and no line at all.
#   bash scripts/ci/test-first-list.sh      (exit 0 when every case holds)
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/first-list.sh"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
stub() { # the total_count gh gives, or "error"
  if [ "$1" = error ]; then printf '#!/bin/bash\necho "HTTP 503" >&2\nexit 1\n' >"$t/gh"; else printf '#!/bin/bash\necho %s\n' "$1" >"$t/gh"; fi
  chmod 755 "$t/gh"
}
run() { PATH="$t:$PATH" GITHUB_REPOSITORY=example/repo GH_TOKEN=made-up bash "$script" 2>/dev/null; }
stub 0; [ "$(run)" = "first_list=no" ] || fail "no green Mirror run yet: '$(run)'"
echo "ok: no green Mirror run yet → silent"
stub 3; [ "$(run)" = "first_list=yes" ] || fail "three green runs: '$(run)'"
echo "ok: a green Mirror run → the watch speaks"
stub error; if out="$(run)"; then fail "GitHub not answering went on: '$out'"; fi
[ -z "$out" ] || fail "GitHub not answering printed: '$out'"
echo "ok: GitHub not answering → exit 1, no line"

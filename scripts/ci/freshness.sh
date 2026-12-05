#!/bin/bash
# The freshness watch (the rules' "Device-data freshness watch", 4 Dec 2026): the LIVE set as the 1.7 app fetches it
# (its devdata/fetch.rs: HTTPS only, never through a redirect, HTTP/1.1, exactly four headers – host, user-agent
# SSC/<version>, accept */*, accept-encoding identity), then the guard on it (tools/released-check, as before every
# upload), its age, and the one line for the issue in $2 – empty when the set is fresh and passes.
# It runs only once a first list stands (first-list.sh, the workflow's first step): every failure here is a line.
#   bash freshness.sh <folder for the live set> <file for the line>      (HOST and APP_UA from the environment)
set -uo pipefail
dir="$1"; out="$2"
: "${HOST:?}" "${APP_UA:?}"
rm -rf "$dir"; mkdir -p "$dir/v1/shards"; : >"$out"
get() { # url file max-bytes
  curl -sS --http1.1 --proto '=https' --max-redirs 0 --fail --max-time 60 --max-filesize "$3" \
    -H "User-Agent: $APP_UA" -H 'Accept: */*' -H 'Accept-Encoding: identity' -o "$2" "$1" 2>/dev/null
}
# curl's exit code in fixed words (REVIEWER B): the issue line never carries curl's own text, which can name addresses
words() {
  case "$1" in
    6) printf 'the host name does not resolve';;
    7) printf 'no connection to the host';;
    22) printf 'the server answered an HTTP error';;
    28) printf 'no answer within 60 s';;
    35|60) printf 'the TLS connection failed';;
    47) printf 'the server answered a redirect';;
    52|56) printf 'the connection broke off';;
    63) printf 'larger than a reader takes';;
    *) printf 'curl exit %s' "$1";;
  esac
}
rc=0; why=""; made=""
get "$HOST/v1/current.json" "$dir/v1/current.json" 1048576; c=$?
if [ "$c" != 0 ]; then
  rc=1; why="v1/current.json: $(words "$c")"
else
  made="$(jq -r '.manifest | fromjson | .generated_at' "$dir/v1/current.json" 2>/dev/null)" || made=""
  [[ "$made" =~ ^[0-9]+$ ]] || made=""
  paths="$(jq -r '.manifest | fromjson | .shards[].path' "$dir/v1/current.json" 2>/dev/null)" || paths=""
  [ -n "$paths" ] || { rc=1; why="v1/current.json: not a readable set"; }
  while [ "$rc" = 0 ] && IFS= read -r p; do
    [[ "$p" =~ ^v1/shards/[a-z0-9-]+\.json\.zst$ ]] || { rc=1; why="the manifest names an unexpected path"; break; }
    get "$HOST/$p" "$dir/$p" 8388608; c=$?
    [ "$c" = 0 ] || { rc=1; why="$p: $(words "$c")"; break; }
  done <<<"$paths"
fi
if [ "$rc" = 0 ]; then
  why="$(tools/released-check/target/release/ssc-released-check "$dir" 2>&1 >/dev/null)"; rc=$?
  why="${why#::error::}"
fi
bash "$(dirname "$0")/freshness-line.sh" "$(date -u +%s)" "$made" "$rc" "$why" >"$out"
echo "guard exit $rc; made ${made:-?}; line: $(cat "$out")"

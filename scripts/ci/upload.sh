#!/bin/bash
# Uploads out/site/v1/ to the R2 bucket: the shards and manifest copies first (immutable, cached for a year), then
# v1/current.json (cached briefly) – so that a reader never sees a manifest whose shard is not there yet. Then reads
# v1/current.json back from the bucket and checks it as a reader would, with the new sequence number.
set -euo pipefail
[ -n "${AWS_ACCESS_KEY_ID:-}" ] && [ -n "${AWS_SECRET_ACCESS_KEY:-}" ] || { echo "::error::R2_ACCESS_KEY_ID / R2_SECRET_ACCESS_KEY are not set – the owner runs scripts/set-r2-token.sh"; exit 1; }
[ -n "${SEQ:-}" ] || { echo "::error::no sequence number from the build"; exit 1; }
export AWS_DEFAULT_REGION=auto AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
s3() { aws s3 --endpoint-url "$R2_ENDPOINT" --only-show-errors "$@"; }
year='public, max-age=31536000, immutable'
s3 cp out/site/v1/shards/ "s3://$BUCKET/v1/shards/" --recursive --cache-control "$year" --content-type application/zstd
s3 cp out/site/v1/manifests/ "s3://$BUCKET/v1/manifests/" --recursive --exclude '*' --include '*.json' --cache-control "$year" --content-type application/json
s3 cp out/site/v1/manifests/ "s3://$BUCKET/v1/manifests/" --recursive --exclude '*' --include '*.minisig' --cache-control "$year" --content-type text/plain
s3 cp out/site/v1/current.json "s3://$BUCKET/v1/current.json" --cache-control 'public, max-age=60' --content-type application/json
s3 cp "s3://$BUCKET/v1/current.json" out/live.json
target/release/mirror check out/live.json --min-seq "$SEQ"
echo "published data set $SEQ" >>"$GITHUB_STEP_SUMMARY"

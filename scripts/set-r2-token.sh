#!/bin/bash
# Puts the R2 upload token into the GitHub environment "mirror-sign" (README.md, "Publishing"): the token that may
# write the bucket ssc-device-data and nothing else, created in Cloudflare's dashboard (R2 → Manage API tokens →
# "Object Read & Write", this bucket only).
#
#   bash scripts/set-r2-token.sh      # as yourself, after scripts/make-mirror-key.sh, with the token page open
#
# Run by the owner in his own terminal. gh asks for each value with hidden input ("Paste your secret"): paste the
# token's Access Key ID, then its Secret Access Key. Nothing is shown or written anywhere else. bash 3.2.
set -euo pipefail
REPO=sentinelsecuritycenter/ssc-device-data
ENVIRONMENT=mirror-sign
die() { echo "✗ $*" >&2; exit 1; }

command -v gh >/dev/null || die "gh not found (brew install gh)"
gh auth status -h github.com >/dev/null 2>&1 || die "gh is not signed in (gh auth login)"
gh api "repos/$REPO/environments/$ENVIRONMENT" >/dev/null 2>&1 || die "the environment $ENVIRONMENT does not exist – run scripts/make-mirror-key.sh first"
[ -t 0 ] || die "run it in a terminal: gh asks for the values"

echo "▶ R2_ACCESS_KEY_ID – paste the token's Access Key ID"
gh secret set R2_ACCESS_KEY_ID -R "$REPO" --env "$ENVIRONMENT"
echo "▶ R2_SECRET_ACCESS_KEY – paste the token's Secret Access Key"
gh secret set R2_SECRET_ACCESS_KEY -R "$REPO" --env "$ENVIRONMENT"
n="$(gh secret list -R "$REPO" --env "$ENVIRONMENT" | grep -cE '^R2_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)[[:space:]]' || true)"
[ "$n" = 2 ] || die "the two secrets are not both listed in $ENVIRONMENT"
echo "✓ R2 token set in $ENVIRONMENT"

#!/bin/bash
# Makes the device data signing keys: the minisign keys that sign the mirror's manifest (README.md, "Signing").
#
#   bash scripts/make-mirror-key.sh      # as yourself (not sudo), in a checkout of this repository, on the Mac
#
# Run by the owner in his own terminal.
# Nothing secret is shown on screen:
# - two key pairs in ~/.ssc-device-data-keys/ (secret keys 600, folder 700): "current", which CI signs with, and
#   "next", the reserve that stays offline so that the key can change without an app update – back the folder up
#   encrypted like the other keys;
# - a random password for each, straight into your keychain (service ssc-device-data-signing, accounts current/next);
# - the GitHub environment "mirror-sign" of sentinelsecuritycenter/ssc-device-data, which only the main branch may use, and in it
#   the secrets MIRROR_SIGNING_KEY (the current secret key file) and MIRROR_SIGNING_PASSWORD (from the keychain), set
#   with `gh secret set` from a file and from stdin;
# - the two PUBLIC keys copied to keys/mirror-current.pub and keys/mirror-next.pub in this checkout, to be committed.
# It refuses to run while the key folder or a keychain item exists, signs a probe with each new key and checks it.
# Ends with the two key ids and ✓. bash 3.2.
set -euo pipefail
REPO=sentinelsecuritycenter/ssc-device-data
ENVIRONMENT=mirror-sign
SERVICE=ssc-device-data-signing
D="$HOME/.ssc-device-data-keys"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
die() { echo "✗ $*" >&2; exit 1; }

[ "$(id -u)" != 0 ] || die "run it as yourself, not with sudo"
for c in minisign gh python3 security; do command -v "$c" >/dev/null || die "$c not found (brew install minisign gh)"; done
gh auth status -h github.com >/dev/null 2>&1 || die "gh is not signed in (gh auth login)"
[ -f "$SRC/crates/data/src/keys.rs" ] || die "run it from a checkout of $REPO"
gh repo view "$REPO" >/dev/null 2>&1 || die "$REPO is not reachable with your gh login"
[ ! -e "$D" ] || die "$D exists – the keys are made already; remove it first only if you want new ones"
for who in current next; do
  if security find-generic-password -s "$SERVICE" -a "$who" >/dev/null 2>&1; then
    die "the keychain item $SERVICE / $who exists – remove it first only if you want new keys"
  fi
done

pass() { security find-generic-password -s "$SERVICE" -a "$1" -w; }
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
(umask 077 && mkdir -p "$D")

for who in current next; do
  echo "▶ the $who key: a random password into your keychain, the key pair into $D"
  # generated and handed to the keychain on stdin (security -i): never on screen, never on a command line
  python3 -c 'import secrets, string, sys; a = string.ascii_letters + string.digits
print("add-generic-password -s ssc-device-data-signing -a " + sys.argv[1] + " -l \"SSC device data signing key (" + sys.argv[1] + ")\" -w " + "".join(secrets.choice(a) for _ in range(40)))' "$who" |
    security -i >/dev/null
  pass "$who" >/dev/null 2>&1 || die "the $who password did not reach the keychain"
  { pass "$who"; pass "$who"; } | minisign -G -p "$D/mirror-$who.pub" -s "$D/mirror-$who.key" -c "SSC device data key ($who)" >/dev/null 2>&1 ||
    die "minisign could not make the $who key"
  chmod 600 "$D/mirror-$who.key"; chmod 644 "$D/mirror-$who.pub"
  echo "ssc device data key self-test" >"$T/probe"
  pass "$who" | minisign -S -s "$D/mirror-$who.key" -m "$T/probe" -x "$T/probe.minisig" >/dev/null 2>&1 || die "the $who key does not sign"
  minisign -V -p "$D/mirror-$who.pub" -m "$T/probe" -x "$T/probe.minisig" -q || die "the $who probe does not verify"
done
[ "$(sed -n 2p "$D/mirror-current.pub")" != "$(sed -n 2p "$D/mirror-next.pub")" ] || die "the two keys are the same – impossible, stop"

echo "▶ the environment $ENVIRONMENT (main only)"
echo '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' |
  gh api -X PUT "repos/$REPO/environments/$ENVIRONMENT" --input - >/dev/null
if [ "$(gh api "repos/$REPO/environments/$ENVIRONMENT/deployment-branch-policies" -q '.branch_policies[].name' | grep -cx main || true)" = 0 ]; then
  gh api -X POST "repos/$REPO/environments/$ENVIRONMENT/deployment-branch-policies" -f name=main -f type=branch >/dev/null
fi

echo "▶ the environment's secrets (nothing is printed)"
gh secret set MIRROR_SIGNING_KEY -R "$REPO" --env "$ENVIRONMENT" <"$D/mirror-current.key" >/dev/null
pass current | tr -d '\n' | gh secret set MIRROR_SIGNING_PASSWORD -R "$REPO" --env "$ENVIRONMENT" >/dev/null
n="$(gh secret list -R "$REPO" --env "$ENVIRONMENT" | grep -cE '^MIRROR_SIGNING_(KEY|PASSWORD)[[:space:]]' || true)"
[ "$n" = 2 ] || die "the two secrets are not both listed in $ENVIRONMENT"

echo "▶ the public keys into the checkout"
cp "$D/mirror-current.pub" "$SRC/keys/mirror-current.pub"
cp "$D/mirror-next.pub" "$SRC/keys/mirror-next.pub"
chmod 644 "$SRC/keys/mirror-current.pub" "$SRC/keys/mirror-next.pub"

id_of() { sed -n 1p "$1" | awk '{print $NF}'; }
echo "✓ device data keys made: current $(id_of "$D/mirror-current.pub"), next $(id_of "$D/mirror-next.pub")"
echo "  secrets MIRROR_SIGNING_KEY + _PASSWORD set in $ENVIRONMENT; public keys in keys/ – commit them"
echo "  back up $D encrypted, like the other keys"

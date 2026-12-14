#!/bin/sh
# OPTIONAL "mode B": the VM fetches the service's secrets from Google Secret Manager and writes
# /etc/wp-audit/api.env. Mode A (the owner pushes that file over the IAP tunnel, server/gcp.md
# step 6) is the default and needs none of this.
#
# Mode B weakens the metadata block. It needs the VM to reach the metadata server
# (169.254.169.254 tcp 80) to get an access token, which host/firewall.nft drops. Enable the
# commented root-only exception in that file ONLY for the minutes this script runs, then
# comment it out again and reload the firewall. It also needs the VM's dedicated service
# account to hold roles/secretmanager.secretAccessor on each secret listed below (per secret,
# never project-wide) and an access scope that allows it. See server/gcp.md.
#
# Run as root:  GCP_PROJECT=<project> /opt/wp-audit/server/host/load-secrets.sh
# Secret names are fixed below (the variable they fill is on the left). Non-secret variables are
# appended from /etc/wp-audit/api.nonsecret.env, which you keep root-only and outside the repo.
# Values are never printed, never put on a command line, and never written anywhere but the
# private temporary file that replaces /etc/wp-audit/api.env.
set -eu
umask 077

: "${GCP_PROJECT:?GCP_PROJECT is not set: refusing to run}"
OUT="${OUT:-/etc/wp-audit/api.env}"
NONSECRET="${NONSECRET:-/etc/wp-audit/api.nonsecret.env}"

SECRETS="HASH_SECRET:wp-audit-hash-secret
WORDFENCE_API_KEY:wp-audit-wordfence-key
PAGESPEED_API_KEY:wp-audit-pagespeed-key
TURNSTILE_SECRET:wp-audit-turnstile-secret
RESEND_API_KEY:wp-audit-resend-key
LEAD_WEBHOOK_TOKEN:wp-audit-lead-webhook-token"

[ "$(id -u)" -eq 0 ] || { echo "load-secrets: run as root" >&2; exit 1; }

dir="$(dirname "$OUT")"
tmp="$(mktemp "$dir/.api.env.XXXXXX")"
trap 'rm -f "${tmp:?}"' EXIT INT TERM
chmod 0600 "$tmp"

# Access token from the metadata server. Parsed with sed: the host has no jq.
token="$(curl -fsS -m 10 -H 'Metadata-Flavor: Google' \
  'http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token' \
  | sed -n 's/.*"access_token" *: *"\([^"]*\)".*/\1/p')"
[ -n "$token" ] || { echo "load-secrets: could not get an access token" >&2; exit 1; }

for pair in $SECRETS; do
  var="${pair%%:*}"
  name="${pair#*:}"
  # The token goes to curl on stdin (-K -), not on the command line, so it is not in `ps`.
  data="$(printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl -fsS -m 20 -K - \
      "https://secretmanager.googleapis.com/v1/projects/$GCP_PROJECT/secrets/$name/versions/latest:access" \
    | sed -n 's/.*"data" *: *"\([^"]*\)".*/\1/p')" \
    || { echo "load-secrets: could not read secret $name" >&2; exit 1; }
  [ -n "$data" ] || { echo "load-secrets: secret $name is empty or unreadable" >&2; exit 1; }
  value="$(printf '%s' "$data" | tr '_-' '/+' | base64 -d)"
  printf '%s=%s\n' "$var" "$value" >> "$tmp"
done

if [ -f "$NONSECRET" ]; then
  cat "$NONSECRET" >> "$tmp"
fi

chown root:root "$tmp"
chmod 0600 "$tmp"
mv -f "$tmp" "$OUT"
trap - EXIT INT TERM
echo "load-secrets: wrote $OUT"

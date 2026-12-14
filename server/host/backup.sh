#!/bin/sh
# Copies the newest backup the service made to off-box storage.
#
# The service writes <DATA_DIR>/backups/YYYY-MM-DD.sqlite itself and keeps 7. This script
# only ships the newest one elsewhere, so a lost disk or server does not lose the data.
#
# Environment
#   BACKUP_BUCKET         required. Destination URL, e.g. gs://example-wp-audit-backups
#   DATA_DIR              default /var/lib/docker/volumes/wp-audit_wp-audit-data/_data
#   BACKUP_AGE_RECIPIENT  optional. An `age` PUBLIC key (age1...). When set, the copy is
#                         encrypted with it before upload; only the holder of the matching
#                         private key (kept off this server) can read it.
#   BACKUP_COPY_CMD       optional. Replaces the upload command. It is run as
#                         `$BACKUP_COPY_CMD <local-file> <bucket-url>/`. Default: gcloud storage cp
#
# Encryption at rest: the bucket must use default encryption (Google-managed keys at least;
# a customer-managed key if you want one) and should not be public. BACKUP_AGE_RECIPIENT adds
# encryption that does not depend on the bucket's settings or on who can read it.
#
# Daily cron entry (root, after the service's own backup has run; see RUNBOOK.md):
#   30 4 * * * . /etc/wp-audit/backup.env && /opt/wp-audit/server/host/backup.sh
# where /etc/wp-audit/backup.env (root, mode 0600) exports BACKUP_BUCKET and optionally
# BACKUP_AGE_RECIPIENT. Neither is a secret, but keep them out of the repo.
#
# This script never prints environment values and never enables shell tracing.
set -eu
umask 077

: "${BACKUP_BUCKET:?BACKUP_BUCKET is not set: refusing to run}"
DATA_DIR="${DATA_DIR:-/var/lib/docker/volumes/wp-audit_wp-audit-data/_data}"
BACKUP_COPY_CMD="${BACKUP_COPY_CMD:-gcloud storage cp}"

dir="$DATA_DIR/backups"
[ -d "$dir" ] || { echo "backup: no backups directory" >&2; exit 1; }

# Newest by name: the file names are dates, so the last in sort order is the newest.
newest=""
for f in "$dir"/*.sqlite; do
  [ -f "$f" ] && newest="$f"
done
[ -n "$newest" ] || { echo "backup: no backup file found" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT INT TERM
name="$(basename "$newest")"

# Private copy (mode 0600 through the umask above); the original is left alone.
cp "$newest" "$work/$name"
chmod 0600 "$work/$name"

upload="$work/$name"
if [ -n "${BACKUP_AGE_RECIPIENT:-}" ]; then
  command -v age >/dev/null 2>&1 || { echo "backup: age is not installed" >&2; exit 1; }
  age -r "$BACKUP_AGE_RECIPIENT" -o "$work/$name.age" "$work/$name"
  # The plain copy is removed with the work directory on exit; only the .age file is uploaded.
  upload="$work/$name.age"
fi

# Word splitting of BACKUP_COPY_CMD is intended: it is a command plus its fixed arguments.
# shellcheck disable=SC2086
$BACKUP_COPY_CMD "$upload" "${BACKUP_BUCKET%/}/" >/dev/null
echo "backup: uploaded $(basename "$upload")"

#!/bin/sh
# Copies the newest backup the service made to off-box storage with rclone.
#
# The service writes <DATA_DIR>/backups/YYYY-MM-DD.sqlite itself and keeps 7. This script
# only ships the newest one elsewhere, so a lost disk or server does not lose the data.
# The host has no usable cloud identity (no access scopes, metadata server blocked), so rclone
# is configured ENTIRELY from environment variables, with a key file kept root-only on disk.
#
# Environment (put it in /etc/wp-audit/backup.env, root, mode 0600; see server/gcp.md)
#   BACKUP_REMOTE         required. rclone destination, "<remote>:<bucket>/<path>", for the
#                         remote named "backup" below: backup:your-bucket/wp-audit
#   RCLONE_CONFIG_BACKUP_TYPE                   "google cloud storage"   (or: s3). QUOTE IT: this file is
#                                               sourced by sh, and an unquoted space breaks the assignment.
#   RCLONE_CONFIG_BACKUP_SERVICE_ACCOUNT_FILE   /etc/wp-audit/backup-sa.json  (GCS key file, root 0600)
#   RCLONE_CONFIG_BACKUP_BUCKET_POLICY_ONLY     true
#   For an S3-compatible remote instead: RCLONE_CONFIG_BACKUP_TYPE=s3, ..._PROVIDER, ..._ACCESS_KEY_ID,
#   ..._SECRET_ACCESS_KEY, ..._ENDPOINT (the last two are secrets: root-only file, never in the repo).
#   DATA_DIR              default /var/lib/docker/volumes/wp-audit_wp-audit-data/_data
#   BACKUP_AGE_RECIPIENT  optional. An `age` PUBLIC key (age1...). When set, the copy is
#                         encrypted with it before upload; only the holder of the matching
#                         private key (kept off this server) can read it.
#
# The destination identity is meant to be write-only (create objects, nothing else). So the
# script does not list, read or check the bucket: --no-check-dest and the no-check-bucket
# settings below stop rclone from trying.
#
# Encryption at rest: the bucket must use default encryption (Google-managed keys at least;
# a customer-managed key if you want one) and should not be public. BACKUP_AGE_RECIPIENT adds
# encryption that does not depend on the bucket's settings or on who can read it.
#
# Daily cron entry (root, after the service's own backup has run; see RUNBOOK.md):
#   30 4 * * * set -a; . /etc/wp-audit/backup.env; set +a; /opt/wp-audit/server/host/backup.sh
#
# This script never prints environment values and never enables shell tracing.
set -eu
umask 077

: "${BACKUP_REMOTE:?BACKUP_REMOTE is not set: refusing to run}"
DATA_DIR="${DATA_DIR:-/var/lib/docker/volumes/wp-audit_wp-audit-data/_data}"

dir="$DATA_DIR/backups"
[ -d "$dir" ] || { echo "backup: no backups directory" >&2; exit 1; }
command -v rclone >/dev/null 2>&1 || { echo "backup: rclone is not installed" >&2; exit 1; }

# Newest by name: the file names are dates, so the last in sort order is the newest.
newest=""
for f in "$dir"/*.sqlite; do
  [ -f "$f" ] && newest="$f"
done
[ -n "$newest" ] || { echo "backup: no backup file found" >&2; exit 1; }
# Never ship (or pretend to ship) a stale file: the service writes one every day, so a newest
# file older than 36 hours (2160 minutes) means its backup job is failing. Fail loudly instead.
if [ -n "$(find "$newest" -mmin +2160)" ]; then
  echo "backup: the newest backup is older than 36 hours; the service is not writing backups, refusing to upload a stale file" >&2
  exit 1
fi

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

# Write-only identities cannot stat the bucket or the destination object.
RCLONE_GCS_NO_CHECK_BUCKET=true
RCLONE_S3_NO_CHECK_BUCKET=true
RCLONE_NO_CHECK_DEST=true
export RCLONE_GCS_NO_CHECK_BUCKET RCLONE_S3_NO_CHECK_BUCKET RCLONE_NO_CHECK_DEST

rclone copyto "$upload" "${BACKUP_REMOTE%/}/$(basename "$upload")" >/dev/null
echo "backup: uploaded $(basename "$upload")"

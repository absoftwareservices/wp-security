# Deploying on the owner's Google Cloud VM

Everything here is an instruction for the owner. Nothing in this repository runs any of it.
Commands are shown so you can review them first; run them yourself.

The VM already exists:

| Item | Value |
| --- | --- |
| Instance | `wp-audit-api` |
| Project | `ab-hq-517115` |
| Zone | `us-central1-c` |
| External IP | ephemeral today (changes on stop/start) |
| Service account | the default Compute Engine one (to be replaced, step 3) |

Set these once in your shell (they are used below):

```sh
PROJECT=ab-hq-517115
ZONE=us-central1-c
VM=wp-audit-api
```

## 0. Owner decision: which project

`ab-hq-517115` looks like the company HQ project. The design says this service runs alone on
its own server and holds no credentials for other company systems. A VM inside the HQ project
sits next to other company resources: the same project-level IAM, the same billing, and any
project-wide metadata, firewall rules or service accounts. The recommendation is a separate
project (for example `wp-audit-prod`) with its own billing link and nothing else in it. The files in this
directory work either way; the steps below call out what to tighten if you stay in the HQ project.

If you stay in `ab-hq-517115`: nobody else's service account may be attached to the VM, the VPC
firewall rules below must be targeted at this VM only, and you should check that project-wide
SSH keys and project-wide metadata are blocked on the instance (step 5).

## 1. Reserve a static external IP (before DNS)

The current address is ephemeral; DNS must not point at it. Reserve one and attach it:

```sh
gcloud compute addresses create wp-audit-api-ip --project=$PROJECT --region=us-central1
gcloud compute addresses describe wp-audit-api-ip --project=$PROJECT --region=us-central1 --format='value(address)'

# Replace the ephemeral address with the reserved one (the VM keeps running; there is a short gap):
gcloud compute instances delete-access-config $VM --project=$PROJECT --zone=$ZONE \
  --access-config-name="External NAT"
gcloud compute instances add-access-config $VM --project=$PROJECT --zone=$ZONE \
  --access-config-name="External NAT" --address=<the address printed above>
```

Only then create the DNS `A` record for the API hostname. The hostname is undecided: files use the
placeholder `audit-api.example.com`. Change it in ONE place, `API_HOSTNAME` in
`/etc/wp-audit/compose.env` (Caddy reads it); also set `PUBLIC_BASE_URL` in `api.env` to match.
(The example hostname is a placeholder; it is not a real name.)

## 2. Network: only 80 and 443 are open; SSH is not public

Only ports 80 and 443 are open to this VM from the internet. SSH is NOT exposed publicly.

```sh
# Tag the VM, then allow 80/443 to that tag only.
gcloud compute instances add-tags $VM --project=$PROJECT --zone=$ZONE --tags=wp-audit-web
gcloud compute firewall-rules create wp-audit-allow-web --project=$PROJECT --network=default \
  --direction=INGRESS --action=ALLOW --rules=tcp:80,tcp:443,udp:443 \
  --target-tags=wp-audit-web --source-ranges=0.0.0.0/0
```

Check that no other ingress rule (for example the default `default-allow-ssh` or
`default-allow-rdp`) applies to this VM: list with
`gcloud compute firewall-rules list --project=$PROJECT --format='table(name,direction,sourceRanges.list(),allowed[].map().firewall_rule().list(),targetTags.list())'`
and delete or retarget what matches.

### SSH through IAP (owner decision)

Operators reach the VM with Identity-Aware Proxy TCP forwarding, so port 22 is never open to the
internet. This needs ONE firewall rule, for Google's IAP range, and is an owner decision:

```sh
gcloud compute firewall-rules create wp-audit-allow-iap-ssh --project=$PROJECT --network=default \
  --direction=INGRESS --action=ALLOW --rules=tcp:22 \
  --target-tags=wp-audit-web --source-ranges=35.235.240.0/20

gcloud compute ssh $VM --project=$PROJECT --zone=$ZONE --tunnel-through-iap
```

The caller needs the `roles/iap.tunnelResourceAccessor` role on the VM. The host firewall
(`host/firewall.nft`) repeats the same restriction: port 22 from `35.235.240.0/20` only.

Because the host firewall blocks the metadata server (step 4), `gcloud compute ssh` cannot rely on
OS Login or the guest agent on the VM. Put your public key in `~/.ssh/authorized_keys` of the
deploy user once (the first connection, before the nft file is loaded) and use key-only SSH.
Without metadata access, `gcloud compute ssh` still works as a plain SSH client through the tunnel
when keys are already in place.

## 3. A dedicated service account

The VM runs as the default Compute Engine service account, which carries broad project access
(historically the Editor role). Replace it with a dedicated one that can do almost nothing.

```sh
gcloud iam service-accounts create wp-audit-api-vm --project=$PROJECT \
  --display-name="wp-audit-api VM (no project roles)"

# The VM must be STOPPED to change its service account.
gcloud compute instances stop $VM --project=$PROJECT --zone=$ZONE
gcloud compute instances set-service-account $VM --project=$PROJECT --zone=$ZONE \
  --service-account=wp-audit-api-vm@$PROJECT.iam.gserviceaccount.com --no-scopes
gcloud compute instances start $VM --project=$PROJECT --zone=$ZONE
```

`--no-scopes` removes all access scopes (the flag exists in `gcloud compute instances set-service-account --help`, checked against the local gcloud help text; the command itself has not been run). Rules for this account:

- No project-level roles. Not Editor, not Viewer, nothing.
- In the default deployment (mode A, step 6) it has NO secret role and no role at all. Only if you
  choose the optional mode B does it get read access to this service's own secrets. Then grant it
  per secret, never on the project:

  ```sh
  gcloud secrets add-iam-policy-binding wp-audit-hash-secret --project=$PROJECT \
    --member=serviceAccount:wp-audit-api-vm@$PROJECT.iam.gserviceaccount.com \
    --role=roles/secretmanager.secretAccessor
  ```

  Repeat for each secret that belongs to this service, and for no other secret.
- No access to any other company system. Do not give it a key file; do not add it to a group
  that other things use.

## 4. Metadata server and private ranges

Any process on a VM can ask the metadata server (`169.254.169.254`) for the VM service account's
token. If an attacker made the scanner (or anything in the container) fetch that address, the
token would leak. Three layers cover this:

1. The scanner code already refuses private and link-local addresses (defence in depth; not the
   only layer).
2. `host/firewall.nft` drops traffic to `169.254.169.254`, private ranges, CGNAT and the IPv6
   local ranges, for the host (`output` hook) and for containers (`forward` hook).
3. The VM has no access scopes and an account with no project roles (step 3), so a token that
   did leak would open nothing.

Consequences of blocking the metadata server (all handled in the files): the host uses public DNS
resolvers and public NTP servers (`host/harden.md`); the containers get `dns:` in `compose.yaml`;
OS Login and the guest agent cannot be used on the host (step 2).

## 5. Instance settings worth checking

```sh
gcloud compute instances describe $VM --project=$PROJECT --zone=$ZONE \
  --format='yaml(metadata.items,serviceAccounts,shieldedInstanceConfig,canIpForward)'
```

- `block-project-ssh-keys=TRUE` in instance metadata (stops project-wide SSH keys applying).
- `canIpForward` false.
- Shielded VM options on (secure boot, vTPM, integrity monitoring), if the image supports them.
- No serial-port access enabled.

## 6. How secrets reach the container

Secrets are never baked into the image, never in `compose.yaml`, never in the repository. They live
in Secret Manager, and arrive as a root-owned file `/etc/wp-audit/api.env` (mode 0600) that compose
reads with `env_file`.

**Mode A (the DEFAULT, matches the firewall file): the owner pushes the file over the IAP tunnel.**
It runs on your workstation, with your own identity. The VM never talks to Secret Manager, so the
VM service account has NO secret role (and no role at all). Rewrite the file this way at first
deploy and at every rotation:

```sh
{
  printf 'HASH_SECRET=%s\n'          "$(gcloud secrets versions access latest --secret=wp-audit-hash-secret --project=$PROJECT)"
  printf 'WORDFENCE_API_KEY=%s\n'    "$(gcloud secrets versions access latest --secret=wp-audit-wordfence-key --project=$PROJECT)"
  printf 'PAGESPEED_API_KEY=%s\n'    "$(gcloud secrets versions access latest --secret=wp-audit-pagespeed-key --project=$PROJECT)"
  printf 'TURNSTILE_SECRET=%s\n'     "$(gcloud secrets versions access latest --secret=wp-audit-turnstile-secret --project=$PROJECT)"
  printf 'RESEND_API_KEY=%s\n'       "$(gcloud secrets versions access latest --secret=wp-audit-resend-key --project=$PROJECT)"
  printf 'LEAD_WEBHOOK_TOKEN=%s\n'   "$(gcloud secrets versions access latest --secret=wp-audit-lead-webhook-token --project=$PROJECT)"
  cat ./api.nonsecret.env   # your copy of the non-secret variables from .env.example, kept outside the repo
} | gcloud compute ssh $VM --project=$PROJECT --zone=$ZONE --tunnel-through-iap -- \
    'sudo sh -c "umask 077; cat > /etc/wp-audit/api.env"'
```

In production the service refuses to start without `LEAD_WEBHOOK_TOKEN` and `LEAD_WEBHOOK_URL` (section 7): a lead that cannot be forwarded would otherwise wait unseen. These six are every secret the
service holds; the runbook's rotation steps cover exactly these variables.

**Mode B (optional; weakens the metadata block): the VM pulls.** `host/load-secrets.sh` reads a fixed list of
secrets from the Secret Manager REST API with an access token and writes `api.env` atomically
(temporary file, root-owned, mode 0600, then `mv`). It never prints a value. It needs the metadata
server to get that token, which `host/firewall.nft` drops, so it needs a documented narrow
exception: the commented-out root-only rule for `169.254.169.254` tcp 80 in that file, enabled
only while the script runs. It also needs the service account to hold
`roles/secretmanager.secretAccessor` on each secret (step 3) and an access scope that allows the
call (`--no-scopes` blocks it; use `--scopes=https://www.googleapis.com/auth/cloud-platform` while
doing this, and weigh that against step 4). Choose mode B only if workstation pushes are not workable. The default
design assumes mode A.

Either way, the Wordfence key, bot-check secret and mail key exist only in Secret Manager and in that
file; none of them is in the image, in compose files or in logs.

## 6b. Backups: a separate write-only identity

`host/backup.sh` uses `rclone` to copy the newest backup to a bucket. The host has no usable Google identity
(no scopes, metadata blocked), so the upload uses a key file for a SEPARATE service account:

```sh
gcloud iam service-accounts create wp-audit-backup-writer --project=$PROJECT --display-name="wp-audit backup (write only)"
gcloud storage buckets create gs://<your-backup-bucket> --project=$PROJECT --location=us-central1 \
  --uniform-bucket-level-access --public-access-prevention
gcloud storage buckets add-iam-policy-binding gs://<your-backup-bucket> \
  --member=serviceAccount:wp-audit-backup-writer@$PROJECT.iam.gserviceaccount.com \
  --role=roles/storage.objectCreator
gcloud iam service-accounts keys create backup-sa.json \
  --iam-account=wp-audit-backup-writer@$PROJECT.iam.gserviceaccount.com
```

- That account holds ONLY `roles/storage.objectCreator` on this one bucket: it can create objects, not read, list
  or delete them. Nothing else, no project role.
- Its key file is a credential that sits on the host. Copy it to `/etc/wp-audit/backup-sa.json` (root, mode 0600),
  delete your local copy, and note it as an accepted owner exception to "the server holds no other credentials":
  the worst it can do is add objects to the backup bucket. Rotate it by creating a new key and deleting the old one.
- The bucket needs object versioning or a retention policy, so an overwritten or replaced object can be recovered, and a lifecycle
  rule that deletes old versions after a fixed period (for example 35 days). That period bounds how long deleted
  data can survive in a backup (`RUNBOOK.md`, "Delete on request").
- Restores are done from the OWNER'S WORKSTATION with a different identity that can read the bucket
  (`roles/storage.objectViewer`, held by a person, never by the VM).
- `/etc/wp-audit/backup.env` (root, mode 0600):

  ```
  BACKUP_REMOTE=backup:<your-backup-bucket>/wp-audit
  RCLONE_CONFIG_BACKUP_TYPE="google cloud storage"
  RCLONE_CONFIG_BACKUP_SERVICE_ACCOUNT_FILE=/etc/wp-audit/backup-sa.json
  RCLONE_CONFIG_BACKUP_BUCKET_POLICY_ONLY=true
  # optional, encrypts before upload: BACKUP_AGE_RECIPIENT=age1...
  ```

  An S3-compatible provider works the same way with `RCLONE_CONFIG_BACKUP_TYPE=s3` and the provider's variables
  (see `host/backup.sh`); the same write-only principle applies.
- Install rclone on the host as a pinned release binary with the checksum verified (the Debian package lags). On your
  chosen version (look up the current release at rclone.org, write it down, do not use "latest"):

  ```sh
  V=<vX.Y.Z>
  cd "$(mktemp -d)"
  curl -fsSLO https://downloads.rclone.org/$V/rclone-$V-linux-amd64.zip
  curl -fsSLO https://downloads.rclone.org/$V/SHA256SUMS
  grep " rclone-$V-linux-amd64.zip\$" SHA256SUMS | sha256sum -c -      # must print: OK
  unzip rclone-$V-linux-amd64.zip
  sudo install -m 0755 rclone-$V-linux-amd64/rclone /usr/local/bin/rclone
  rclone version
  ```

  `SHA256SUMS` is itself signed by the rclone release key; verify that signature on your workstation (`gpg --verify`)
  if you want the checksum to be more than a download-integrity check. Egress to `downloads.rclone.org` and the storage
  endpoint is over 443, which the firewall allows. The rclone settings `--no-check-dest` and no-check-bucket in
  `backup.sh` are set for the write-only role; they have not been tried against a real bucket.

## 6c. DNS at Cloudflare

If the zone is on Cloudflare: create the `A` record for the API hostname pointing at the reserved static address (step 1) and set
it to **DNS only** (grey cloud) for the first deploy. Caddy's automatic certificate (ACME HTTP and TLS challenges) works with
DNS only. If you later switch to **proxied** (orange cloud): every client IP the server sees becomes a Cloudflare address, which
breaks the per-IP limits (all visitors look like a few IPs) unless you also (1) add Cloudflare's published IP ranges to
`TRUSTED_PROXY_CIDRS` (change it in `server/compose.yaml`: it is fixed there and takes precedence over the service's env file) and to Caddy's `trusted_proxies` with the real-client-IP header (`CF-Connecting-IP`), which this repository does not
do, and (2) allow only Cloudflare's ranges on 80/443 in the VPC firewall. Do not switch without making those changes and re-running the
live-host checks. Use the `cf` CLI for record changes (the owner's own account).

## 7. Lead delivery to the HQ endpoint

Leads are POSTed to HQ's inbound lead endpoint, `POST /api/inbound/lead`, with the header
`X-Inbound-Token`. The JSON body is `{name, email, company, phone, website, message, page, hp}`; the
scanner builds it in `toHqBody` (`packages/api/src/leads/sink.ts`) and always sends `website` empty
(the scanned URL is a labelled line in `message`). Three variables, all in `api.env`:

- `LEAD_WEBHOOK_FORMAT=hq`: selects HQ's body format (the default `generic` is not HQ's).
- `LEAD_WEBHOOK_URL=https://hq.absoftwareservices.com/api/inbound/lead`
- `LEAD_WEBHOOK_TOKEN`: HQ's separate `HQ_INBOUND_LEAD_TOKEN`, sent as `X-Inbound-Token`.

Be clear about what this is: that token is a credential for ANOTHER company system. It is an
exception to the rule that the service holds no other company credentials, accepted only if the
owner chooses it. It is HQ's own separate lead token (`HQ_INBOUND_LEAD_TOKEN`), which permits creating
leads and nothing else. Store it in Secret Manager like the others, and rotate it in HQ if the VM is
ever suspected. Without it, leave the variables empty and leads are stored in the service's own
database only.

Failure handling: only HTTP 400, 404, 410, 413 and 422 (HQ rejected this specific lead or the route)
are permanent: the lead is kept in the database, marked failed, never retried, and one alert is
raised for it (fixed text, no lead data). Every other status is retried every 15 minutes: all other
4xx (including 401, 403 and 407, a wrong or rotated token or a proxy problem), all 5xx and network
errors. Fix the token or config and the stuck leads deliver; meanwhile the "lead forwarding is failing"
alert fires once a lead is over an hour old. `POST /lead` also refuses any address HQ would reject.

## 8. Unchecked: Google Cloud acceptable use

Scans make normal HTTP requests to third-party public websites. Google Cloud's acceptable use policy
and its rules on outbound probing have NOT been checked for this. The owner must read them (and
the terms for the project) before launch. A suspension is covered in `RUNBOOK.md`.

## 9. Next

Follow `RUNBOOK.md`, "First deploy". The checks in this repository are static only (they read these files);
the firewall, the container build and the Docker interaction are verified on the live host with
the checklist at the end of the runbook.

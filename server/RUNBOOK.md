# Runbook: the wp-audit API server

Operator instructions for the files in `server/`. Read `gcp.md` first for the Google Cloud VM
(static IP, dedicated service account, network rules, how secrets arrive).

## What has been verified, and what has not

Verified: static checks only. `packages/api/test/server-files.test.ts` reads these files and asserts
the controls are written down (non-root image user, no published ports on the app, read-only root,
dropped capabilities, firewall default-drop with the blocked ranges placed before the allow rules,
a forward hook, no body or report-token logging, the backup script's guards, the runbook headings). It
does not build the image, start a container, load the firewall or reach a network.

Also done once by the implementer on a developer machine (Docker Desktop), not on the target host: the
image built from `server/Dockerfile`, booted with a read-only root filesystem, all capabilities dropped and
a test environment, answered `/healthz`, ran as uid 10001 and contained no compilers. `compose.yaml` passed
`docker compose config`. Caddy, the firewall and the real environment were not exercised.

NOT verified until you do it on the live host: the build on that host, the boot, the Caddy certificate,
the firewall syntax (`nft -c`) and its interaction with Docker, outbound reachability of the services
the app needs, the backups and the restore. Use the checklist in "Verify on the live host" below and tick
every line before pointing the website at the API.

Layout used below: the repo is checked out at `/opt/wp-audit`; operator files are in `/etc/wp-audit/`
(root-owned, outside the repo): `compose.env` (non-secret deployment values), `api.env` (the
service variables, secrets included, mode 0600), `backup.env`.

## First deploy

1. Create the VM, static IP, service account, network rules and DNS as in `gcp.md` (steps 0 to 5).
   The DNS `A` record for the API hostname must exist before Caddy starts, or it cannot get a certificate.
2. Harden the host with `host/harden.md` (deploy user, key-only SSH, updates, chrony, resolvers).
3. Install Docker Engine and the compose plugin, and `nftables`. Install `rclone` as a pinned, checksum-verified release binary (`gcp.md`, section 6b). Optional: `age` (encrypted backups).
4. Get the code: `sudo git clone <repo> /opt/wp-audit` (or copy a release). No secrets live in it.
5. Create the config directory and files:

   ```sh
   sudo install -d -m 0755 -o root -g root /etc/wp-audit
   printf 'API_HOSTNAME=audit-api.example.com\n' | sudo tee /etc/wp-audit/compose.env   # your hostname
   ```

   Then create `/etc/wp-audit/backup.env` (root, mode 0600) with `BACKUP_REMOTE` and the `RCLONE_CONFIG_BACKUP_*`
   variables from `gcp.md`, section 6b, and copy the write-only backup key to `/etc/wp-audit/backup-sa.json` (root, 0600).

   The hostname is set only here (`API_HOSTNAME`). Put `PUBLIC_BASE_URL` (matching it), `WEBSITE_ORIGIN`,
   `MAIL_FROM` and the rest of the variables from `server/.env.example` into `api.env`; the secrets
   are written from Secret Manager (`gcp.md`, step 6). Then:
   `sudo chown root:root /etc/wp-audit/api.env && sudo chmod 0600 /etc/wp-audit/api.env`.
   Do not put `$` characters in values (compose treats them as interpolation).
6. Validate the firewall file, then load it:

   ```sh
   sudo nft -c -f /opt/wp-audit/server/host/firewall.nft && echo syntax ok
   sudo install -m 0644 /opt/wp-audit/server/host/firewall.nft /etc/nftables.d/wp-audit.nft
   ```

   WARNING: Debian's default `/etc/nftables.conf` starts with `flush ruleset`. Any later `systemctl restart nftables` or
   reload then also removes Docker's own iptables-nft rules (NAT and forwarding), and published ports and container egress
   stop working. After ANY firewall load or reload, run `sudo systemctl restart docker` and re-check `docker compose ps`.
   Remove that line from `nftables.conf` if you can (this file already flushes only its own table).

   Make sure `/etc/nftables.conf` includes `/etc/nftables.d/*.nft`, and keep your SSH session open while
   you run `sudo systemctl restart nftables`. If you are locked out, reset the VM from the console
   (the ruleset reloads from disk on boot, so fix the file first). Start Docker AFTER loading it, so
   the `wpaudit0` bridge appears under the rules (`sudo systemctl restart docker` if it was already running).
7. Build and start:

   ```sh
   cd /opt/wp-audit/server
   sudo docker compose --env-file /etc/wp-audit/compose.env build
   sudo docker compose --env-file /etc/wp-audit/compose.env up -d
   ```

8. Run the whole checklist in "Verify on the live host".
9. Schedule backups (see "Restore a backup"): a root cron entry as documented in `host/backup.sh`.

## Update

```sh
cd /opt/wp-audit && sudo git pull --ff-only
cd server
sudo docker compose --env-file /etc/wp-audit/compose.env build --pull
sudo docker compose --env-file /etc/wp-audit/compose.env up -d
```

Before each release: pin the base images by digest (the notes at the top of `Dockerfile` and in `compose.yaml`).
Run the repo's `pnpm typecheck && pnpm test && pnpm build` before deploying. A change to the scan code
changes what is sent to third-party sites: review it for the request budget (80 per scan) first.
After the update, check `docker compose ps` shows `healthy` and `GET /healthz` answers.
Roll back with `git checkout <previous tag>` and the same build/up commands. The data volume is not
touched by an update; the database migrates forward on start, so take a backup first
(`sudo /opt/wp-audit/server/host/backup.sh`).

## Rotate the Wordfence key

1. Create a new key in the company Wordfence Intelligence account.
2. Add it as a new version of the secret (`gcloud secrets versions add wp-audit-wordfence-key --data-file=-`).
3. Rewrite `/etc/wp-audit/api.env` as in `gcp.md`, step 6 (mode A, the default: pushed from your workstation), then
   `sudo docker compose --env-file /etc/wp-audit/compose.env up -d --force-recreate api`.
4. Check the next sync succeeded: `sudo docker compose logs --since 10m api` (no key text appears in logs) and
   `GET /healthz` reports `vulnData.updatedAt` as today.
5. Revoke the old key at Wordfence. Never share the key outside the server.

## Rotate other secrets

Same steps for every other secret the service holds: `PAGESPEED_API_KEY`, `TURNSTILE_SECRET`, `RESEND_API_KEY`,
`LEAD_WEBHOOK_TOKEN` and the backup key file (`gcp.md`, 6b): new version
in Secret Manager, rewrite `api.env` (mode A pushes all of them again), recreate the `api` container, revoke the old one at the provider. Do
NOT rotate `HASH_SECRET` as a routine: the stored email hashes depend on it, so after a change old
addresses can no longer be found for delete-on-request and the rate-limit history resets. If it must
change (suspected leak), record the date, and delete-on-request for older records then needs a different path:
write that down in your notes at that time.

## Read the logs

```sh
sudo docker compose --env-file /etc/wp-audit/compose.env logs --since 1h api     # the service
sudo docker compose --env-file /etc/wp-audit/compose.env logs --since 1h caddy   # access and TLS
```

Logs rotate (10 MB, 5 files per service). The service logs fixed event names, never secrets, request
bodies, page content or report tokens. Caddy is configured so that BOTH its default logger (Caddy's own and
reverse_proxy error entries) and its access log record the request uri cut to its first path segment (`/report`,
`/scan`, not `/report/<token>` and no query string), delete `Authorization`, `Cookie`, `Referer` and
`X-Inbound-Token` header values, and the access log skips every `/report/` request entirely. Report tokens are in that path
(a token in a log would be a working link). That is what the files say; it has not been exercised on a live Caddy (see the
checklist). Do not enable Caddy's `debug` global option on this server: debug logs have other fields. Do not turn on
request-body logging anywhere.

## Health check and stale data

`GET /healthz` returns `{ ok, version, vulnData }`. `ok: true` means the service is up. It becomes
`503 { ok: false }` when a Wordfence key is configured and the vulnerability snapshot is more than
3 days old (or missing). Meaning: the daily sync has been failing; scans still run on the last good snapshot and
reports show "vulnerability data last updated <date>", but the data ages. The service also raises an
alert (to `ALERT_WEBHOOK_URL` if set, always to the log) once a day while stale.
The same alert channel also reports, each at most once a day with fixed text: `backup failed` (the backup job failed, or the
newest file in `<data>/backups` is over 36 hours old), `lead forwarding is failing: N pending` (a lead has waited over an hour;
it may add the last HTTP status, for example 401 for a wrong token) and a failed vulnerability download. A failed or
rate-limited download is retried after 1 to 12 hours.

Caddy has no active health check, so a stale snapshot does not take the API offline. Docker's own
healthcheck will show `unhealthy`; the restart policy does not restart on that.

What to do: read the `api` log for the sync failure kind (key rejected, rate limit, network, feed shape
changed); fix the cause (rotate the key, check that outbound 443 reaches the feed, check the firewall counters);
the next daily run or a restart recovers it.

## Restore a backup

The service writes `<data>/backups/YYYY-MM-DD.sqlite` itself every day (and at start, when today's file is missing) and keeps 7. `host/backup.sh` copies the newest one off the
server with `rclone copyto` (to `BACKUP_REMOTE`, encrypted with `age` first when `BACKUP_AGE_RECIPIENT` is set, and the bucket's
default encryption either way). The VM's identity for this is write-only (create objects only), so it cannot read back or delete. Cron (root):
`30 4 * * * set -a; . /etc/wp-audit/backup.env; set +a; /opt/wp-audit/server/host/backup.sh`.
The script also exits 1 with a message on stderr when the newest file is older than 36 hours, so a stale copy is never shipped quietly. Check that the script exits non-zero and says why when `BACKUP_REMOTE` is unset, and, from your workstation, that `gcloud storage ls` shows today's file.

Restore (replaces all current data; you lose anything newer than the backup):

1. On the OWNER'S WORKSTATION, with an identity that can read the bucket (not the VM's write-only one), get the file:
   `gcloud storage cp gs://your-backup-bucket/wp-audit/2026-12-13.sqlite.age .` and decrypt with your off-box
   private key: `age -d -i key.txt -o 2026-12-13.sqlite 2026-12-13.sqlite.age` (skip for an unencrypted copy). Copy the result to the VM over the IAP tunnel (`gcloud compute scp --tunnel-through-iap`) into `/tmp/restore/`.
2. Stop the service: `sudo docker compose --env-file /etc/wp-audit/compose.env stop api`.
3. Put the file in the volume, as the service's user (uid 10001), mode 0600, and remove the old database and its journal files:

   ```sh
   sudo docker run --rm --user 10001:10001 --entrypoint sh \
     -v wp-audit_wp-audit-data:/data -v /tmp/restore:/restore:ro wp-audit-api:local \
     -c 'rm -f /data/wp-audit.db /data/wp-audit.db-wal /data/wp-audit.db-shm && cp /restore/2026-12-13.sqlite /data/wp-audit.db && chmod 0600 /data/wp-audit.db'
   ```

4. Start: `sudo docker compose --env-file /etc/wp-audit/compose.env up -d api`.
5. Restore test (do this once at first deploy and again after any change to the backup path, using a scratch copy or
   the real thing): the integrity check and a count must succeed, then `GET /healthz` answers.

   ```sh
   sudo docker compose --env-file /etc/wp-audit/compose.env exec -w /app/packages/api api \
     node -e "const D=require('better-sqlite3');const d=new D('/data/wp-audit.db',{readonly:true});console.log(d.pragma('integrity_check'),d.prepare('select count(*) c from sqlite_master').get())"
   ```

6. Remove the plaintext restore copy: delete `/tmp/restore`. Backups older than the retention period hold old
   scan data: restoring one brings back records that had been expired, and records someone asked to delete.
   After a restore, run the "Delete on request" step again for every request received since that backup, and let the next expiry run clear the rest.

Backup retention in the bucket: turn on versioning or a retention policy and set a lifecycle rule (for example delete after 35 days) so deleted data does not
live on there forever. State that rule in your records: it bounds how long a deleted address can survive in a backup.

## Abuse complaint or opt-out

When a site owner objects to scans of their domain, or you decide to stop scanning one:

1. Add the domain to `DENY_DOMAINS` in `/etc/wp-audit/api.env` (comma-separated, lower case, no scheme).
2. Recreate the container: `sudo docker compose --env-file /etc/wp-audit/compose.env up -d --force-recreate api`.
   The scan request parser refuses that domain with the normal "that address can't be scanned" answer.
3. Check it: submit a scan for the domain through the web form or the API and confirm the refusal.
4. Reply to the sender from the contact address you publish. The scanner's User-Agent and the page that explains it
   are in the product's About text; `SCANNER_IPS` lists the server's address for their logs.
5. If they ask for their past results to be removed, the stored scan rows for that domain are deleted after 30 days anyway; to
   remove them sooner, delete the rows by domain with the same care as under "Delete on request" and keep a note.
6. Keep a dated record of the complaint and the action.

## Delete on request

A person asks for their email address and lead details to be deleted:

```sh
sudo docker compose --env-file /etc/wp-audit/compose.env exec api \
  node packages/api/dist/delete-email.js person@example.org
```

It prints only counts (`deleted: scans: N, email requests: N, leads: N`), never the address, and uses the same
`HASH_SECRET`. Raw addresses are kept only until the mail provider accepts the report email; after that, only a keyed
hash exists, and the script removes by that hash. In one transaction it deletes the scans that address asked a report for
(their report links and email requests go with them, so the report link stops working) and the address's leads. It can be
run again: a second run prints zeros. A cached scan that two people both asked for is deleted for both of them; that is
acceptable, they can run a new scan. Then:

- Tell the person it is done and what could not be removed (see the next point).
- Backups made before the deletion still hold the data until they expire (7 daily copies on the box, plus the
  bucket's lifecycle period). Say so honestly. After a restore, repeat the deletion.
- The mail provider (Resend) and the lead destination keep their own copies: the person must be told, and you
  must ask them to delete theirs.

## If the provider suspends the server

1. Do not try to evade it. Read the notice and reply to the provider; the likely cause is the scanning (outbound HTTP to
   third-party sites) or a complaint. `gcp.md`, step 8: the acceptable use policy has not been checked.
2. Take the website's form offline or show a "temporarily unavailable" message, so visitors do not wait.
3. Get the data out if the provider allows access: the newest off-box backup in the bucket already exists. Restore it on a
   new host with this same runbook; the config is in your own `/etc/wp-audit/` files and Secret Manager.
4. Rotate every secret the old server held (Wordfence key, Resend, Turnstile, PageSpeed, the lead token), since you may not be able to
   confirm what happened to the disk.
5. Re-point DNS to the new host's static address, and note the new scanner IP in `SCANNER_IPS` and the About text.
6. Choose a host whose acceptable use policy allows this analysis (`host/harden.md`).

## Verify on the live host

Compose commands below run from `/opt/wp-audit/server`.
Tick every line after the first deploy and after any change to the firewall, compose file or Docker version.
Static checks cannot cover these.

Build and boot

- [ ] `sudo docker compose --env-file /etc/wp-audit/compose.env build` completes; the image has no compilers (`docker run --rm --entrypoint sh wp-audit-api:local -c 'command -v gcc make python3'` prints nothing).
- [ ] `sudo docker compose --env-file /etc/wp-audit/compose.env ps` shows `api` healthy and `caddy` running; `sudo docker compose --env-file /etc/wp-audit/compose.env exec api id` shows uid 10001, not root.
- [ ] The root filesystem is read-only: `sudo docker compose --env-file /etc/wp-audit/compose.env exec api sh -c 'touch /x'` fails; `touch /tmp/x` works; the service writes to `/data`.
- [ ] `https://<API_HOSTNAME>/healthz` answers over a valid certificate; `http://` redirects to https.
- [ ] Only 80 and 443 are open from outside (scan from another machine), and `sudo docker compose --env-file /etc/wp-audit/compose.env ps` shows no port for `api`.
- [ ] A scan of a site you own works end to end from the website (see `docs/RELEASE-CHECKLIST.md`).

Firewall (`nft -c` was not run in this repository; the interaction with Docker is the unvalidated part)

- [ ] `sudo nft -c -f /opt/wp-audit/server/host/firewall.nft` prints nothing.
- [ ] `sudo nft list ruleset` shows table `inet wp_audit_fw` with input, output and forward chains, AND Docker's own chains (`ip filter` `DOCKER-USER`, `FORWARD`) still present.
- [ ] Our forward chain is at priority -10, Docker's at 0: `sudo nft list chains | grep -i forward`. If Docker uses iptables-legacy instead of nft, our table still runs but check the order with `sudo iptables -L FORWARD -v -n`; if the rules do not interact as the comments describe, move the container-egress rules into `DOCKER-USER`.
- [ ] Container egress to the metadata server is blocked: `sudo docker compose --env-file /etc/wp-audit/compose.env exec api node -e "fetch('http://169.254.169.254/',{signal:AbortSignal.timeout(5000)}).then(()=>console.log('REACHED'),e=>console.log('blocked',e.name))"` prints `blocked`. The `blocked_v4` counters rise: `sudo nft list chain inet wp_audit_fw forward`.
- [ ] Container egress to a private address (for example the VM's own internal IP, or `10.0.0.1`) is blocked the same way.
- [ ] The host cannot reach the metadata server: `curl -m 5 -H 'Metadata-Flavor: Google' http://169.254.169.254/` fails.
- [ ] Containers still reach what the app needs over 443: Wordfence feed host, Resend, Cloudflare Turnstile, PageSpeed API, the HQ lead endpoint, and a public site. Test each from the container (for example `fetch` of the https root of each).
- [ ] DNS works for host and containers with the metadata server blocked (`resolvectl query example.com`; the same name from inside the container), and `chronyc tracking` is synchronised.
- [ ] DHCP lease renewal does not break networking: wait past a lease renewal (or run `sudo dhclient -r && sudo dhclient`) with a console session open.
- [ ] SSH works through IAP from your machine, and not from the public internet.
- [ ] Caddy to api works on the bridge (a scan request returns), so the same-bridge rule in the forward chain is doing its job.

Application and data

- [ ] A report link's path does not appear in `sudo docker compose --env-file /etc/wp-audit/compose.env logs caddy` after you open one; a request with a query string is logged without it.
- [ ] Caddy ERROR logs redact too: request a nonexistent upstream (stop the api container, then request `/report/<a-test-token>?x=1`), then grep the Caddy logs (`sudo docker compose --env-file /etc/wp-audit/compose.env logs caddy | grep -c '<a-test-token>'`) and expect 0, and confirm the logged uri is just `/report`. Do the same with the access log after the api is back.
- [ ] `sudo docker compose --env-file /etc/wp-audit/compose.env exec api env | grep -c SECRET` shows secrets exist only in the container's environment; `docker history wp-audit-api:local` and the image contain none of them.
- [ ] `/etc/wp-audit/api.env` is `root:root` mode 0600.
- [ ] `rclone` is the pinned version with a verified checksum; `host/backup.sh` runs from cron with the write-only key, the object appears in the bucket (check from your workstation), the VM's key cannot list or read the bucket, and one restore test (above) succeeded.
- [ ] The daily sync ran: `/healthz` shows today's `vulnData.updatedAt`.
- [ ] The `delete-email` command works on a test address.
- [ ] Google Cloud's acceptable use policy for outbound scanning has been read (owner item, `gcp.md`, step 8).

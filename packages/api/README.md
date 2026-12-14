# @absoftware/wp-audit-api

> **Vulnerability data by Wordfence.** Known-vulnerability checks use the [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) database, provided free by Defiant, Inc., the makers of [Wordfence](https://www.wordfence.com/). Copyright Defiant, Inc. This service is not made, endorsed or supported by Wordfence or Defiant. See [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) at the repository root. Reports keep Wordfence's notices and links as the audit engine produces them.

A small Node service (Fastify, SQLite) that runs the audit engine (`@absoftware/wp-audit-core`) for the web page. A visitor submits a site address, the service scans it with the same requests and the same limits as the command line, and returns a short summary at once. The visitor can ask for the full report by email, and can ask to be contacted about one finding. Private to this repository for now (`"private": true`).

It makes no request to the audited site except the ones the engine makes (its User-Agent, at most 80 requests per scan). It runs alone on its own server and holds no credentials for any other system. How to deploy it is in [server/RUNBOOK.md](../../server/RUNBOOK.md).

## Endpoints

Bodies are JSON. Errors have fixed messages: text from a scanned site only ever appears inside a stored report, which the engine has already cleaned. Cross-origin access is limited to `WEBSITE_ORIGIN`.

| Method | Path | Purpose | Notable statuses |
|---|---|---|---|
| POST | `/scan` | Start a scan. Body `{ "url": string, "consent": true, "botToken": string }`. Returns `{ "id" }`; a scan of the same URL inside the cache window returns `{ "id", "cached": true }` | 202 started, 200 cached, 400 bad address or no consent (a private, loopback or otherwise internal address gets the same "That address can't be scanned"), 403 bot check failed, 429 limit (with `Retry-After` and body `retryAfterSeconds`, the same number), 503 busy (same two) |
| GET | `/scan/:id` | Scan status: `queued` (with position), `running` (stage, checks done), `done` (summary: score, counts, top 3 findings with all their fields, notes, data freshness, `outsideLimits`: the engine's note on what an outside scan cannot see, and, only when `score` is null, `notScored: { reason, checkId }`: why nothing was scored, in the engine's own words, for example `access.blocked`, `access.unreachable`, `detect.wordpress`, `scan.time`) or `failed` | 200, 404 unknown id |
| POST | `/scan/:id/email` | Ask for the full report by email. Body `{ "email": string }`. The answer is the same whether or not the address asked before | 202, 400 bad address, 404 unknown or unfinished scan, 429 limit |
| GET | `/report/:token` | The full report as JSON, from the private link in the email | 200, 404 for a guessed, expired, deleted or foreign token (always the same answer) |
| GET | `/report/:token.html` | The same report as a plain HTML page (core's renderer) | 200, 404 as above |
| DELETE | `/report/:token` | Delete the scan, its report and its links on request | 204, 404 |
| POST | `/lead` | "Fix this for me": body `{ "scanId", "findingId", "name", "email", "note"? }`. The finding must belong to that finished scan; the payload sent to the lead webhook is rebuilt from the stored report, never from request input | 201, 400 invalid, 429 limit |
| POST | `/event` | Analytics event `{ "name": "fix_clicked", "scanId"? }`. Other events (scan started, scan finished, email captured) are emitted by the service itself | 204, 400, 429 |
| GET | `/healthz` | Liveness and vulnerability-data freshness | 200, 503 when a Wordfence key is configured and the snapshot is older than 3 days |
| GET | `/vuln-index.json` | The slim vulnerability index, **off by default** (`PUBLIC_VULN_INDEX=false`) | 200 when enabled, 404 otherwise |

Report responses, and the answers for unknown or oversized paths, carry `Cache-Control: no-store`, `X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`. The HTML report also sets a Content-Security-Policy with `frame-ancestors 'none'`. Cross-origin calls from `WEBSITE_ORIGIN` may use GET, HEAD, POST and DELETE, and may read the `Retry-After` response header (exposed through `Access-Control-Expose-Headers`).

**The emailed report link returns JSON unless `REPORT_PAGE_URL` is set.** Without it the link in the email is `PUBLIC_BASE_URL/report/<token>`, which answers with the report as JSON; only the `.html` form returns the HTML page. Set `REPORT_PAGE_URL` to the website's report page (`https://absoftwareservices.com/wordpress-check/report`) so the link becomes `REPORT_PAGE_URL#<token>`: see the API section of [docs/RELEASE-CHECKLIST.md](../../docs/RELEASE-CHECKLIST.md).

## Abuse limits

The limits are fixed in code. The values below are the defaults and the bot check, queue and cache values can be changed with the variables further down.

| Limit | Value |
|---|---|
| Bot check (Cloudflare Turnstile) | on every new scan (a cached result needs none) |
| Scans per client address | 5 per hour, 20 per day |
| Scans per target host (all clients together; `www.` ignored) | 3 per hour; one running scan per host at a time |
| Cached result | one scan per URL per hour (`CACHE_MINUTES`) |
| Concurrent scans / waiting queue | 2 / 20 (`CONCURRENCY`, `MAX_QUEUE`); a full queue answers 503 with a retry hint, stores nothing and does not count against the per-client or per-host limits (the bot check is still used) |
| Report emails | 3 per client address per hour; 3 per email address per day |
| Lead submissions | 5 per client address per hour |
| Analytics events | 60 per client address per hour |
| Request body | 16 KB |

Targets are refused when they point at the server's own network: private, loopback, link-local and cloud-metadata addresses, names that resolve to them, redirects to them, and ports other than 80 and 443. The scan's network client is built without any allowlist; an allowlist for local test servers exists only as an argument that test code passes in.

## Data kept

- Per scan: the scanned URL, time, tool version and the finished report. No page bodies are stored. Deleted **30 days** after the scan (`RETENTION_DAYS`); the report links and email requests go with it.
- Report links: only a hash of the link token is stored.
- Email addresses: the raw address is kept only until the email provider accepts the report email. Afterwards only a keyed hash is kept (used for limits and for delete-on-request). Client addresses are kept only as keyed hashes.
- Leads ("Fix this for me"): kept as submitted (name, email, note, the scan URL, score and finding title and severity), and forwarded to `LEAD_WEBHOOK_URL`. The 30-day expiry does not remove leads; they are removed on request.
- Deletion on request: a report link holder can `DELETE /report/:token`. For an email address, the operator runs the delete-email script. It removes the scans that address asked a report for (their report links and email requests go with them) and that address's leads, in one transaction, so the report stops being reachable. A cached scan that two people both asked for is deleted for both; they can run a new scan:

```sh
pnpm --filter @absoftware/wp-audit-api build
HASH_SECRET=... DATA_DIR=... (the other required variables) \
  node packages/api/dist/delete-email.js someone@example.org
```

  It reads the same variables as the service and prints counts only (`deleted: scans: N, email requests: N, leads: N`), never the address. It can be run again safely; a second run reports zeros. There is no script yet to delete by site domain; see the release checklist.
- Secrets come only from the environment (or a secrets file mounted outside the repository). They are not logged, returned or stored in the database.
- Backups are a copy of the database (see the runbook), so they hold the same data until they are pruned.

## Environment variables

Read once at start. A missing or invalid value stops the start and the message names only the variable, never its value. Variables marked secret must never be committed, logged or put in an image.

| Variable | Required | Default | Secret | Meaning |
|---|---|---|---|---|
| `NODE_ENV` | no | none | no | `production` makes `TURNSTILE_SECRET`, `RESEND_API_KEY`, `LEAD_WEBHOOK_URL` and `LEAD_WEBHOOK_TOKEN` mandatory. Outside production, without a Turnstile secret every bot check fails, and without an email key no email is sent |
| `PORT` | no | `8080` | no | Listen port |
| `HOST` | no | `0.0.0.0` | no | Listen address |
| `PUBLIC_BASE_URL` | yes | none | no | Public address of this service; used in report links in emails. `https`, or `http` only for `localhost`, `127.0.0.1` or `[::1]` |
| `REPORT_PAGE_URL` | no | none | no | The website page that renders the report. When set, the emailed link is `REPORT_PAGE_URL#<token>` (the token in the fragment, never sent to a server). Same rule as `PUBLIC_BASE_URL`: `https`, or `http` only for local hosts; a trailing slash is dropped. Unset: the link is `PUBLIC_BASE_URL/report/<token>` |
| `WEBSITE_ORIGIN` | yes | none | no | The one origin allowed cross-origin access (`https://...`, or `http://localhost` for local work) |
| `DATA_DIR` | yes | none | no | Directory for the database, the vulnerability snapshot and backups (mode 0700) |
| `MAIL_FROM` | yes | none | no | From address for report emails (the domain must be verified at the email provider) |
| `HASH_SECRET` | yes | none | yes | At least 32 characters; key for the hashes of addresses and tokens. Changing it breaks delete-on-request for earlier addresses |
| `TRUSTED_PROXY_CIDRS` | no | empty | no | Comma-separated proxy networks whose `X-Forwarded-For` is trusted for the client address |
| `CONCURRENCY` | no | `2` | no | Scans running at once (1 to 64) |
| `MAX_QUEUE` | no | `20` | no | Scans waiting (0 to 10000) |
| `CACHE_MINUTES` | no | `60` | no | Result cache window; 0 turns it off |
| `RETENTION_DAYS` | no | `30` | no | Days a scan, its report and links are kept |
| `SCANNER_IPS` | no | empty | no | Comma-separated outgoing addresses of the scanner, for the explainer page |
| `DENY_DOMAINS` | no | empty | no | Comma-separated domains (and their subdomains) that can never be scanned, for opt-outs. Entries are normalised like scan targets (lower case, `www.` and trailing dot removed, internationalised names as punycode: `bücher.de` matches `xn--bcher-kva.de`); an invalid entry stops the start |
| `PUBLIC_VULN_INDEX` | no | `false` | no | Serve `/vuln-index.json`. Keep `false` until Wordfence has confirmed in writing |
| `LEAD_WEBHOOK_URL` | production | none | no | Where leads are posted as JSON (`https`, or local `http` for a test receiver). Without it leads wait in the database |
| `LEAD_WEBHOOK_FORMAT` | no | `generic` | no | Body sent to `LEAD_WEBHOOK_URL`: `generic` (`{ text, lead }`) or `hq` (HQ's inbound lead fields: name, email, company, phone, website, message, page, hp) |
| `ALERT_WEBHOOK_URL` | no | none | no | Where operational alerts are posted: vulnerability sync failures, stale vulnerability data, a failed or missing backup, and lead forwarding that has been failing for over an hour (each at most once a day, with fixed text). Without it they are only logged |
| `WORDFENCE_API_KEY` | no | none | yes | Wordfence Intelligence key for the daily feed download. Without it there is no vulnerability data and reports say so |
| `PAGESPEED_API_KEY` | no | none | yes | Google PageSpeed Insights key. Without it the shared quota is used |
| `TURNSTILE_SECRET` | production | none | yes | Cloudflare Turnstile secret key for the bot check |
| `RESEND_API_KEY` | production | none | yes | Resend API key for report emails |
| `LEAD_WEBHOOK_TOKEN` | production | none | yes | Token sent to `LEAD_WEBHOOK_URL` in the `X-Inbound-Token` header; use a token that can only create leads |

The deployment files (`server/.env.example`) add a few host-only variables for Caddy and backups; they are described in the runbook.

## Background jobs

Run in the same process: vulnerability feed download (daily, keeps the last good snapshot on any failure and shows its date in reports), expiry (hourly), failed email and lead retries (every 15 minutes), backup (daily and at start when today's file is missing, last 7 kept; a failed backup, or a newest backup over 36 hours old, raises the `backup failed` alert), and a stale-snapshot alert (once a day when the snapshot is over 3 days old). A failed or rate-limited vulnerability download is tried again after 1 to 12 hours instead of waiting a day. When a lead has been waiting over an hour, a `lead forwarding is failing` alert says how many are pending and, when known, the last HTTP status (never the body or any lead data). Scans left running by a crash are marked failed at start-up.

## Run locally

Needs Node 22 or newer and pnpm. Build, then start with placeholder values (these are not real keys):

```sh
pnpm install
pnpm --filter @absoftware/wp-audit-api build && node packages/api/dist/main.js
```

with an environment such as:

```sh
export PUBLIC_BASE_URL=http://localhost:8080
export WEBSITE_ORIGIN=http://localhost:3000
export DATA_DIR=/tmp/wp-audit-data
export MAIL_FROM=reports@example.com
export HASH_SECRET=replace-with-at-least-32-random-characters
```

Without `NODE_ENV=production` the Turnstile and Resend secrets are optional, but then every bot check fails and no email goes out, so `POST /scan` is refused. The service refuses addresses on the local network, so it cannot scan a site on `localhost`. To exercise the whole flow offline, read `test/e2e.test.ts`: it starts a loopback WordPress stand-in and fakes for the bot check, email, leads and the vulnerability feed.

## Tests and build

From the repository root (core is built first, as the root scripts do for you):

```sh
pnpm typecheck && pnpm test && pnpm build
pnpm --filter @absoftware/wp-audit-api test e2e     # one file, by name fragment
```

The tests never use the network. A real scan of a live site is an owner step in [docs/RELEASE-CHECKLIST.md](../../docs/RELEASE-CHECKLIST.md).

## Deploying

[server/RUNBOOK.md](../../server/RUNBOOK.md) covers the container, reverse proxy, firewall, secrets, backups and restore, and the checks that have to be done on the live host.

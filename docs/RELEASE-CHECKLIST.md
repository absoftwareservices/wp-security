# Before releasing

Internal. This lists what has NOT been checked against the real world yet. The automated tests use stubs and loopback servers only, never the network. The implementer made ONE manual smoke run against a public site (example.com); the items below still rest on documentation and memory, not on live runs of the real services.

## Not yet confirmed against the real services

- [ ] `PHP_BRANCHES` dates (`packages/core/src/data/php-support.ts`) were written from memory. Compare every row with php.net: the 8.5 row, any newer 8.6 or 9.0 branch, 8.2 security end (2026-12-31) and 8.4 active end (2026-12-31).
- [ ] `packages/core/test/fixtures/psi-sample.json` is hand-written from the documented PageSpeed Insights v5 shape. Capture a real response and compare field names and units, then run `packages/core/test/live/pagespeed.live.test.ts`.
- [ ] The Wordfence feed field names and the fixture `wordfence-feed.sample.json` were not verified against the real Production feed. Run a real download with your own key (`WP_AUDIT_LIVE=1 pnpm --filter @absoftware/wp-audit-core test:live`), then check: the feed size against `MAX_FEED_BYTES`, that few records are skipped (the 1% / 500 record drift thresholds are untested on real data), how core version bounds look (a range starting at `6.4.0` versus a site on `6.4`), and the 10 minute download limit on a slow link.
- [ ] Live tests are written but have never been run: `packages/core/test/live/{wporg,pagespeed,wordfence,tls}.live.test.ts` and the live case in `packages/cli/test/e2e.test.ts`. Including the closed-plugin mapping (`WP_AUDIT_LIVE_CLOSED_SLUG`).
- [x] Smoke run (done by the implementer, once): `node packages/cli/dist/main.js https://example.com` against the public site example.com.
- [ ] The owner's own-WordPress-site smoke test (plan Task 17, step 5) is NOT done: run it against a WordPress site you own, with a PageSpeed key. Look for false alarms, a scan time around 40 seconds or less, and that no secret contents appear. Fix any false positive with a test first.
- [ ] The consent notice, exit codes and the "outside scan" wording have not been reviewed by a lawyer.

## Placeholders to replace

- `CTA_URL` and `SCORE_DOC_URL` in `packages/core/src/constants.ts` (currently example.com or an assumed GitHub address). `EXPLAINER_URL` is now `https://absoftwareservices.com/wordpress-check`: that page now carries a "For site owners" block and must be live before launch (the report email and the scanner User-Agent link to it); the package scope `@absoftware/` and the tool name.
- Publishing to npm or GitHub is a separate step the owner approves. `packages/core` and `packages/cli` are marked `"private": true` so nothing can be published by accident: removing that line from both package.json files is a release step.

## Known limits to keep in mind (from review)

- A check that times out may keep running after the report is built, but it can no longer make requests (the fetcher is closed when the report is built).
- Plugin detection reads versions only from what the page shows; optimiser plugins hide most of them.

## Before each release

- [ ] `pnpm install && pnpm build && pnpm typecheck && pnpm test`
- [ ] `pnpm docs` leaves no diff
- [ ] Refresh `PHP_BRANCHES` (every November)
- [ ] Check the Wordfence Intelligence terms in THIRD-PARTY-NOTICES.md and the README are still current (<https://www.wordfence.com/threat-intel/> and <https://www.wordfence.com/terms-of-service/>). The terms say Defiant may change them; if they did, update the text. The README links were checked against the terms text we were given; Wordfence's site blocked automated checks, so open the links in a browser once.
- [ ] Wordfence licence: any published package or hosted file that contains Wordfence data or a vulnerability index built from it must ship Defiant's copyright notice and the full terms (THIRD-PARTY-NOTICES.md) with it. The npm packages currently ship only `dist`, so add THIRD-PARTY-NOTICES.md to each package's `files` (copy it in at build time) before publishing, and to any published vulnerability index.
- [ ] Never commit or ship a Wordfence API key. The web service holds its own key on the server; it must not be shared, sold or passed to users.

## API and server (owner decisions and live-host checks)

Internal. `packages/api` and `server/` are tested offline (loopback fake site, fakes for every outside service) and the server files are checked statically. Nothing below has been done against a real host or real service yet. See `packages/api/README.md`, `server/RUNBOOK.md` and `server/gcp.md`.

### Launch gate

- [ ] Set `REPORT_PAGE_URL=https://absoftwareservices.com/wordpress-check/report` in `api.env`, then check the link in a real email: it must be `REPORT_PAGE_URL#<token>` and open the report page with the report showing. Without the variable the link is `PUBLIC_BASE_URL/report/<token>`, which returns JSON (only `/report/<token>.html` shows a page); do not launch in that state.

### Decisions and accounts

- [ ] Reserve the static external IP before DNS, and publish it as `SCANNER_IPS` together with the explainer page and its opt-out instructions, before the first public scan.
- [ ] Decide the API hostname and DNS (the runbook uses `audit-api.example.com` as a placeholder; set `API_HOSTNAME`, `PUBLIC_BASE_URL` and `WEBSITE_ORIGIN`).
- [ ] Create a dedicated service account for the VM (no project roles; no secret role in secrets mode A).
- [ ] Decide the HQ-project isolation conflict: the service must run alone and hold no credentials for other company systems, which clashes with hosting it inside the HQ Google Cloud project. Either use a separate project or record the exception.
- [ ] Read the Google Cloud acceptable-use policy (and any other host's) for outbound scanning of third-party sites, and record the answer.
- [ ] Create the Turnstile (or chosen bot-check) site key and secret key (`TURNSTILE_SECRET`).
- [ ] Create the Resend account, verify the sending domain (SPF and DKIM) and set `MAIL_FROM`; send a test report email and check it arrives and the link opens.
- [ ] Create the company Wordfence Intelligence account and API key (`WORDFENCE_API_KEY`); never share or reuse a personal key.
- [ ] Email wfi-support@wordfence.com about serving the slim vulnerability index publicly. Keep `PUBLIC_VULN_INDEX=false` until their confirmation is in writing, and keep that confirmation.
- [ ] Agree the JSON contract of the HQ lead endpoint (`LEAD_WEBHOOK_URL`) with whoever owns it, and issue a dedicated token that can only create leads (`LEAD_WEBHOOK_TOKEN`). This is the one credential the service holds for a company system: record it as a flagged exception.
- [ ] Create the backup bucket and a write-only backup service account (object creation only), choose whether to encrypt backups (`BACKUP_AGE_RECIPIENT`), and set bucket versioning or lifecycle.
- [ ] Make sure `.superpowers/` (plans, reviews, reports) is not published: it is git-ignored and excluded from the image (`.dockerignore`), but check the published repository and any package contents before release.

### Live-host verification

- [ ] `nft -c -f server/host/firewall.nft` passes on the real host (it has never been run through `nft -c`), the rules load, and they still work after a Docker restart and a reboot (Docker's own rules and `flush ruleset` interaction).
- [ ] From inside the container and from the host, `curl http://169.254.169.254/` and a private-range address are blocked; outbound DNS, NTP and DHCP still work.
- [ ] `docker compose build`, boot on the host with the real env files (outside the repository, root-only), and `/healthz` answers through Caddy over https.
- [ ] Caddy log redaction check with a real report token: request `/report/<token>`, then confirm the token appears nowhere in the access log, the error log or `docker logs`.
- [ ] The first real scan, against a site the owner controls: false alarms, scan time, request count in the site's own log (at most 80, with the tool's User-Agent), and that no secret contents appear in the report or the logs.
- [ ] The daily vulnerability download works with the real key (feed size, skipped records, backoff on 429), `/healthz` shows a fresh snapshot, and the stale-snapshot alert reaches `ALERT_WEBHOOK_URL` when the snapshot is made old on purpose.
- [ ] A lead submitted from a real report reaches the HQ endpoint with the token, as JSON, and a wrong token leaves the lead pending (watch the logs).
- [ ] Take a backup, restore it on a different machine from the write-only setup (restore drill), and open the restored database.
- [ ] Add uptime monitoring on `/healthz` and an alert for the stale-snapshot message.
- [ ] Delete on request, both forms: `DELETE /report/<token>` (from the website's origin too: the browser preflight must allow DELETE) and the delete-email script against the live database; after the script, the emailed link answers 404.
- [ ] Backups: after a restart on the same day the service does not write a second file; with the job made to fail, a `backup failed` alert arrives; `backup.sh` refuses a newest file older than 36 hours.

### Open gaps

- [ ] Write a delete-by-domain procedure (or script) for abuse complaints from a site owner. None exists yet: `DENY_DOMAINS` blocks future scans of a domain, but stored scans of it have to be removed by hand until then.
- [ ] Decide whether leads should also expire. Today the 30-day expiry removes scans, report links and email requests, and leaves leads in place until they are deleted on request.

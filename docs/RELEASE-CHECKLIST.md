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

- `EXPLAINER_URL`, `CTA_URL` and `SCORE_DOC_URL` in `packages/core/src/constants.ts` (currently example.com or an assumed GitHub address); the package scope `@absoftware/` and the tool name.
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

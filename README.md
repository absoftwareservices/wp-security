# wp-audit

Audit a WordPress site from the outside and get a scored, plain-language report: security, speed, search visibility and upkeep, with the evidence for every finding and what to do about it.

> **Vulnerability data by Wordfence.** Known-vulnerability checks use the [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) database, provided free by Defiant, Inc., the makers of [Wordfence](https://www.wordfence.com/). See [Vulnerability data: attribution and licence](#vulnerability-data-attribution-and-licence) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

It looks at what any visitor or polite crawler could request: the homepage, a short fixed list of public paths, and public APIs. It never logs in, never submits a form, never sends a payload.

## Quick start

Needs Node 22 or newer and pnpm.

```sh
pnpm install
pnpm build            # builds core first, then the command line
node packages/cli/dist/main.js https://example.com
```

Once the package is published this will be `npx @absoftware/wp-audit https://example.com`.

Only scan sites you own or have permission to test (see [Legal notice](#legal-notice)).

### Build order

The command line imports the core package from its build output (`packages/core/dist`), so core must be built before the command line is built or type-checked. The root scripts do this for you:

| Command | What it does |
|---|---|
| `pnpm build` | `pnpm -r build`: builds `core`, then `cli` (the workspace dependency orders them) |
| `pnpm typecheck` | builds core, then type-checks both packages |
| `pnpm test` | builds core, then runs both test suites (the command line test builds `cli` and runs it end to end against a local fixture server) |
| `pnpm docs` | regenerates `docs/checks.md` and `docs/probes.md` from the code |

## Usage

```
wp-audit <url> [options]
```

An address without a scheme (`example.com`) is treated as `https://`. The report goes to standard output. The consent notice and progress lines go to standard error.

| Option | Meaning |
|---|---|
| `--json <file>` | also write the report as JSON. `-` means standard output and turns the terminal report off |
| `--md <file>` | also write the report as Markdown (`-` for standard output) |
| `--html <file>` | also write the report as one HTML file (`-` for standard output) |
| `--no-color` | no colour (colour is also off when `NO_COLOR` is set or output is not a terminal) |
| `--no-speed` | skip the PageSpeed checks; nothing is sent to Google |
| `--psi-key <key>` | your PageSpeed Insights key. Prefer the `PAGESPEED_API_KEY` variable: command line arguments can be seen by other users of the same machine. The flag wins over the variable |
| `--vuln-index <file or https address>` | vulnerability index to use (see below) |
| `--force` | run the WordPress checks even if the address does not look like WordPress (the report is then not scored, and the exit code is still 0 because the checks completed) |
| `-h`, `--help` / `--version` | help / version |

At most one of `--json`, `--md` and `--html` can be `-`. Report files are written to a temporary file and then renamed into place; a symbolic link at the target path is replaced, not followed.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | the audit completed |
| 1 | unexpected internal error (a fixed message on standard error, no stack trace) |
| 2 | usage or input error: bad flag, bad address, an address that points to a private or internal host, a bad `--vuln-index`, or a report file that could not be written |
| 3 | not auditable or not scored: not WordPress, blocked by a firewall, unreachable, redirected to a different site, or the scan ran out of time or requests before all checks finished, so it has no score. The report is still printed and says why |

### Vulnerability data

1. `--vuln-index <file or https address>`: a vulnerability index built by this project (the published copy arrives with a later release). An https address must stay on https through redirects, and both forms have a size limit.
2. Otherwise, if `WORDFENCE_API_KEY` is set, the command line downloads the Wordfence Intelligence Production feed with your own key, builds the index and caches it at `$XDG_CACHE_HOME/wp-audit/vuln-index.json` (default `~/.cache/wp-audit/vuln-index.json`) for 24 hours. The cache is written atomically as a file with mode 0600 in a folder set to 0700 (the folder is tightened to 0700 when this tool creates it or when you own it; a cache folder that is a symbolic link is never used). A cache file or folder that other users can write to is ignored. A damaged, outdated or oversized cache is ignored and rebuilt. If Wordfence answers 429 (rate limit) or the feed cannot be used, a note is printed and the audit continues without vulnerability data; the report then says "couldn't tell" for that check. It never reports "no vulnerabilities" without data.
3. Otherwise there is no vulnerability data and the report says so.

Your key is sent only to the Wordfence address, as an authorization header. It is never printed, logged, written to the cache or the report, or sent to the audited site or to a `--vuln-index` address.

### PageSpeed

The speed checks use the Google PageSpeed Insights API (mobile). With `--psi-key` or `PAGESPEED_API_KEY` your key is used; without one the command line says "no PageSpeed key" and uses Google's shared quota, which may be busy, in which case the speed checks report "couldn't tell". `--no-speed` skips them.

## How the score works

`score = max(0, 100 - 8 x critical - 3 x warning)`

Each open finding counts by severity: critical 8 points, warning 3, info 0. Items under "Couldn't tell" do not count either way: they were not checked, and they are not a pass. Three critical findings and six warnings give 100 - 24 - 18 = 58. A page that does not look like WordPress is not scored, even when `--force` runs the checks on it: the report then says "Not scored" and why. When some checks could not run (for example with `--no-speed`, or when the request budget ran out), the score carries a note about the checks that were not run.

If the scan is cut short by the overall time limit (180 seconds) or by the request budget, and any check that was meant to run did not finish, the report says "Not scored" and why, keeps the counts of what was found, and the command line exits 3: a score would hide the checks that never ran. (A check that reports "couldn't tell" after such a cut counts as not finished.) Groups you switch off on purpose (`--no-speed`) do not trigger this; the score is given, with a separate line such as "11 checks were not run (speed checks excluded)". A single check that fails or times out on its own, without a scan-wide cut, is named in the note ("N of M checks could not be run and are not counted in this score") and the score stays.

The score is a rough summary to help you decide what to look at first. It is not a statement that a site is in good shape or in bad shape, and 100 does not mean nothing is wrong: it means none of the checks that could run found anything.

## What it checks

[docs/checks.md](docs/checks.md) lists all 36 checks (generated from the code), and [docs/probes.md](docs/probes.md) lists the 13 leftover-file paths that are requested. Every finding shows its evidence, why it matters, how to fix it and a rough effort.

## What an outside scan cannot see

It cannot see backups, database health, who has admin access, whether two-factor sign-in is on, or whether files have been changed. Nothing in the report covers those.

It also cannot tell a version for sure: WordPress, plugin and theme versions are inferred from what the site shows and labelled that way. Plugins that are hidden, combined by an optimiser, or without a readable version are counted as "not checked", never as fine. Speed figures come from one Google lab run (plus public field data when Google has it) and vary from run to run.

### Certificates

Page fetches do NOT check the audited site's TLS certificate (they accept whatever certificate is presented), so a site whose certificate is expired, self-signed or for the wrong name can still be audited. The certificate is inspected separately and read-only by the `security.certificate` check (it connects, reads the certificate and disconnects; nothing is sent), which reports whether it is valid and when it expires. The consequence: content read over a connection whose certificate was not checked could in principle be altered by an attacker on the network between the scanner and the site, so run the scan from a network you trust.

### "Couldn't tell"

When a check cannot reach what it needs (a firewall challenge, a timeout, a hidden version, missing data) it says "couldn't tell" and why. That is never a pass. A report with many "couldn't tell" lines has simply not looked at much.

### What it does not do

No login attempts, no password guessing, no form submissions, no injected payloads, no fuzzing, no reading of anyone's data, no scanning of anything but the one site you name (plus the public services below). Leftover-file probes only ask whether a file exists and look at the first few kilobytes in memory; the contents are never printed, stored or logged. Usernames are counted, never listed.

It is polite: a clear User-Agent that names the tool and its explainer page, at most 80 requests per scan (redirect hops included), 8 second timeouts, 1 MB body limit, at most 4 redirects, 100 ms between requests. It only connects to http (port 80) and https (port 443), refuses private, loopback, link-local and cloud-metadata addresses (every redirect is checked again), and never forwards credentials or cookies.

## Privacy

- Nothing is stored by the tool except the optional vulnerability index cache described above and the report files you ask for. Page bodies are not kept.
- Data leaves your machine only to: the audited site; the wordpress.org API (plugin, theme and core version information: slugs of what the site shows); Google PageSpeed Insights, unless `--no-speed` (the address you audit, and your key if you gave one); and Wordfence, only if you set `WORDFENCE_API_KEY` (your key, to download the feed).
- There is no telemetry and no account.

## Legal notice

Run this only against sites you own or have permission to test. The command line prints "I own this site or have permission to test it" before it scans, and continuing means you are confirming that. You are responsible for what you scan.

## Vulnerability data: attribution and licence

Vulnerability information comes from [Wordfence Intelligence](https://www.wordfence.com/threat-intel/), a vulnerability database provided at no fee by Defiant, Inc., the makers of [Wordfence](https://www.wordfence.com/). Copyright Defiant, Inc. This project is not made, endorsed or supported by Wordfence or Defiant.

- The data is used under the Wordfence Intelligence Terms and Conditions, which form part of the [Wordfence Terms of Service](https://www.wordfence.com/terms-of-service/). The full text we received them under is reproduced in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). If the online terms differ, the online terms apply.
- Every vulnerability in a report links to its Wordfence record and carries the notices the feed requires.
- Any copy of the data or of a vulnerability index built from it, which this project or you distribute, must keep Defiant's copyright notice and the licence text in THIRD-PARTY-NOTICES.md with it.
- To download the feed yourself you need a free account at wordfence.com and your own API key. Keep the key private: do not share, sell or transfer it, and do not commit it. This project never ships a key, and the command line sends yours only to Wordfence.
- Wordfence may rate-limit or revoke access. The report then says "couldn't tell" for the vulnerability check; it never says "no vulnerabilities" without data.

Records that carry a CVE identifier also include the MITRE notice: CVE is a registered trademark of The MITRE Corporation, and CVE records are provided under the CVE Terms of Use: <https://www.cve.org/Legal/TermsOfUse>.

This project's own code does not contain WPScan code or data.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Before a release, see [docs/RELEASE-CHECKLIST.md](docs/RELEASE-CHECKLIST.md).

## License

MIT, see [LICENSE](LICENSE). The MIT licence covers this project's code only. Wordfence Intelligence data is not covered by it and stays under the Wordfence terms above.

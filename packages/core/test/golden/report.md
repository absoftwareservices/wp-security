# WordPress audit report

- **Target:** [https:\/\/example.test/](<https://example.test/>)
- **Final address:** [https:\/\/www\.example.test/](<https://www.example.test/>)
- **Scanned:** 2026-12-12T09:30:00.000Z
- **Tool:** wp-audit 0.1.0

## Score

**58/100** (1 critical, 2 warning, 0 info)

2 items could not be checked and are not counted in this score.

- Made 23 requests to the site.

## Security (2)

### Critical: A WordPress component has a known security hole

**Evidence**

- `plugin example-forms 2.1 (version read from an asset URL; inferred)`
- `Wordfence record: Example Forms <= 2.1 - Cross-Site Scripting; fixed in 2.2`

**Why it matters:** Wordfence has published a security problem that affects the version this site appears to run.

**How to fix**

1. Take a full backup.
2. Update the plugin to the fixed version.

**Effort:** about 1 hour

- Reference: [Wordfence: Example Forms \<= 2.1 - Cross-Site Scripting](<https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-0000-0000-000000000000>)

### Warning: XML-RPC is switched on

**Evidence**

- `/xmlrpc.php answers: XML-RPC server accepts POST requests only`

**Why it matters:** The old remote-publishing door is open, and attackers try it for password guessing.

**How to fix**

1. Disable XML-RPC unless an app needs it.

**Effort:** about 15 minutes

## Search visibility (1)

### Warning: No sitemap found

**Evidence**

- `none of /wp-sitemap.xml, /sitemap.xml, /sitemap_index.xml answered`

**Why it matters:** Search engines find pages faster with a sitemap.

**How to fix**

1. Turn on the built-in sitemap or an SEO plugin sitemap.
2. Add a Sitemap: line to robots.txt.

**Effort:** about 30 minutes

- Reference: [Wordfence: Example Forms \<= 2.1 - Cross-Site Scripting](<https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-0000-0000-000000000000>)

## Couldn't tell (not checked; this is not a pass)

- `security.php-version` (Security): the PHP version is not visible from outside \(no PHP version in the response headers\)
- `speed.*` (Speed): PageSpeed did not answer, so speed was not measured

## What an outside scan cannot see

An outside scan cannot see backups, database health, who has admin access, whether two-factor sign-in is on, or whether files have been changed. Nothing in this report covers those.

Vulnerability data last updated 2026-12-11T00:00:00Z

## Data licences

- Copyright 2012-2026 Defiant Inc.
- License: Wordfence Intelligence Vulnerability Data is free to use under the terms of the licence below.
- [https:\/\/www\.wordfence.com/wordfence-intelligence-terms-and-conditions/](<https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/>)
- Copyright 1999-2026 The MITRE Corporation. CVE is a registered trademark of the MITRE Corporation.
- [https:\/\/www\.cve.org/Legal/TermsOfUse](<https://www.cve.org/Legal/TermsOfUse>)
- [Wordfence: Example Forms \<= 2.1 - Cross-Site Scripting](<https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-0000-0000-000000000000>)

[How the score works](<https://github.com/absoftwareservices/wp-security#how-the-score-works>)

[Want these fixed for you?](<https://example.com/wp-audit>)

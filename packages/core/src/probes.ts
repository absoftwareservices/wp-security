import type { Severity } from './types.js';

/** A fixed, public leftover-file probe. `matches` classifies a body in memory; callers must never store or print the body. */
export interface Probe {
  id: string;
  path: string;
  label: string;
  severity: Severity;
  matches(body: string, headers: Record<string, string>): boolean;
}

/** HTML by content type, or a body that opens like an HTML document. Judged in memory; nothing is kept. */
export function looksHtml(body: string, headers: Record<string, string>): boolean {
  const type = (headers['content-type'] ?? '').toLowerCase();
  if (type.includes('html')) return true;
  return /^[\s\uFEFF]*<(!doctype\s+html|html|head|body)\b/i.test(body.slice(0, 512));
}

/** A plain-file probe: never matches an HTML response, so a catch-all page that mentions the signature text cannot match. */
const plain = (test: (body: string) => boolean) => (body: string, headers: Record<string, string>): boolean =>
  !looksHtml(body, headers) && test(body);

const phpSource = (body: string): boolean => /^[\s\uFEFF]*<\?php/.test(body) && /DB_(NAME|USER|PASSWORD|HOST)/.test(body);
const sqlDump = (body: string): boolean =>
  /^(-- (MySQL|MariaDB|Adminer|phpMyAdmin SQL Dump)|\/\*!4\d{4}|DROP TABLE|CREATE TABLE|INSERT INTO)/m.test(body);

/** Two or more assignment lines, or one whose key looks like a secret. Allows `export ` and mixed-case keys. */
const envFile = (body: string): boolean => {
  const keys = [...body.matchAll(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=/gm)].map((m) => m[1]!);
  return keys.length >= 2 || keys.some((k) => /PASSWORD|SECRET|KEY|TOKEN/i.test(k));
};

/** A directory-listing page for wp-content/uploads: Apache "Index of" or a Caddy-style path title, plus listing structure. */
const uploadsListing = (body: string): boolean =>
  /<title>[^<]*\/wp-content\/uploads\b[^<]*<\/title>/i.test(body) &&
  (/Parent Directory|href="\.\.\/?"/i.test(body) || /<th[^>]*>\s*(?:<a[^>]*>)?\s*Name\b[\s\S]*?\b(?:Size|Modified|Last modified)\b/i.test(body));


const config = (id: string, path: string, label: string): Probe => ({
  id,
  path,
  label,
  severity: 'critical',
  matches: plain(phpSource),
});

/** 13 probes in fixed order, published in docs/probes.md. Each is fetched with maxBytes 4096. */
export const LEFTOVER_PROBES: Probe[] = [
  config('wp-config-bak', 'wp-config.php.bak', 'WordPress configuration backup'),
  config('wp-config-tilde', 'wp-config.php~', 'WordPress configuration backup'),
  config('wp-config-old', 'wp-config.old', 'WordPress configuration backup'),
  config('wp-config-txt', 'wp-config.txt', 'WordPress configuration copy'),
  {
    id: 'env-file',
    path: '.env',
    label: 'environment settings file',
    severity: 'critical',
    matches: plain(envFile),
  },
  { id: 'git-head', path: '.git/HEAD', label: 'Git repository data', severity: 'critical', matches: plain((body) => /^(ref: refs\/|[0-9a-f]{40}\s*$)/.test(body)) },
  {
    id: 'debug-log',
    path: 'wp-content/debug.log',
    label: 'WordPress debug log',
    severity: 'warning',
    matches: plain((body) => /^\[\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2} [A-Za-z0-9_\/+-]+\] (?:PHP |WordPress database error|Fatal error|Warning:|Notice:|Deprecated:|Uncaught )/m.test(body)),
  },
  { id: 'backup-zip', path: 'backup.zip', label: 'site backup archive', severity: 'critical', matches: plain((body) => body.startsWith('PK\u0003\u0004')) },
  {
    id: 'backup-sql',
    path: 'backup.sql',
    label: 'database dump',
    severity: 'critical',
    matches: plain(sqlDump),
  },
  { id: 'db-sql', path: 'db.sql', label: 'database dump', severity: 'critical', matches: plain(sqlDump) },
  { id: 'phpinfo', path: 'phpinfo.php', label: 'PHP information page', severity: 'warning', matches: (body) => /<h1[^>]*>\s*PHP Version \d[\w.+~-]*\s*<\/h1>/i.test(body) && /Loaded Configuration File|Configuration File \(php\.ini\) Path/.test(body) },
  { id: 'info-php', path: 'info.php', label: 'PHP information page', severity: 'warning', matches: (body) => /<h1[^>]*>\s*PHP Version \d[\w.+~-]*\s*<\/h1>/i.test(body) && /Loaded Configuration File|Configuration File \(php\.ini\) Path/.test(body) },
  {
    id: 'uploads-listing',
    path: 'wp-content/uploads/',
    label: 'open uploads folder listing',
    severity: 'warning',
    matches: uploadsListing,
  },
];

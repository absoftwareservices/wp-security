import type { Severity } from './types.js';

/** A fixed, public leftover-file probe. `matches` classifies a body in memory; callers must never store or print the body. */
export interface Probe {
  id: string;
  path: string;
  label: string;
  severity: Severity;
  matches(body: string, headers: Record<string, string>): boolean;
}

const CONFIG = /DB_PASSWORD|DB_NAME/;
const looksHtml = (body: string, headers: Record<string, string>): boolean =>
  (headers['content-type'] ?? '').toLowerCase().includes('html') || /^\s*<(!doctype|html|head|body)/i.test(body);

const config = (id: string, path: string, label: string): Probe => ({
  id,
  path,
  label,
  severity: 'critical',
  matches: (body) => CONFIG.test(body),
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
    matches: (body, headers) => !looksHtml(body, headers) && /^[A-Z][A-Z0-9_]*=/m.test(body),
  },
  { id: 'git-head', path: '.git/HEAD', label: 'Git repository data', severity: 'critical', matches: (body) => /^ref: refs\//.test(body) },
  {
    id: 'debug-log',
    path: 'wp-content/debug.log',
    label: 'WordPress debug log',
    severity: 'warning',
    matches: (body) => /^\[\d{2}-[A-Z][a-z]{2}-\d{4} /m.test(body),
  },
  { id: 'backup-zip', path: 'backup.zip', label: 'site backup archive', severity: 'critical', matches: (body) => body.startsWith('PK\u0003\u0004') },
  {
    id: 'backup-sql',
    path: 'backup.sql',
    label: 'database dump',
    severity: 'critical',
    matches: (body) => /-- (MySQL|MariaDB) dump|CREATE TABLE/.test(body),
  },
  { id: 'db-sql', path: 'db.sql', label: 'database dump', severity: 'critical', matches: (body) => /-- (MySQL|MariaDB) dump|CREATE TABLE/.test(body) },
  { id: 'phpinfo', path: 'phpinfo.php', label: 'PHP information page', severity: 'warning', matches: (body) => /PHP Version \d/.test(body) },
  { id: 'info-php', path: 'info.php', label: 'PHP information page', severity: 'warning', matches: (body) => /PHP Version \d/.test(body) },
  {
    id: 'uploads-listing',
    path: 'wp-content/uploads/',
    label: 'open uploads folder listing',
    severity: 'warning',
    matches: (body) => /<title>Index of [^<]*\/wp-content\/uploads/i.test(body),
  },
];

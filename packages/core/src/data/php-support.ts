/**
 * PHP supported-versions table. HAND-MAINTAINED: the one dataset in this repo
 * that is copied by hand. Source: https://www.php.net/supported-versions.php
 *
 * Release checklist: the dates must be checked against
 * https://www.php.net/supported-versions.php before each release. The author
 * has NOT verified these dates against php.net; PHP_TABLE_REVIEWED records the
 * date the table was last touched, not a verification. A PHP branch newer than
 * the table yields status 'unknown' (couldn't tell), never eol or supported.
 *
 * Staleness check: test/php-support.test.ts has an opt-in age check that runs
 * only with WP_AUDIT_CHECK_PHP_TABLE_AGE=1 (schedule it, e.g. a monthly CI cron).
 */
export const PHP_TABLE_REVIEWED = '2026-12-12';
export const PHP_TABLE_MAX_AGE_DAYS = 365;

export interface PhpBranch {
  branch: string;
  activeUntil: string;
  securityUntil: string;
}
export type PhpStatus = {
  branch: string;
  status: 'active' | 'security-only' | 'eol' | 'unknown';
  eolDate?: string;
};

export const PHP_BRANCHES: PhpBranch[] = [
  { branch: '8.5', activeUntil: '2027-12-31', securityUntil: '2029-12-31' },
  { branch: '8.4', activeUntil: '2026-12-31', securityUntil: '2028-12-31' },
  { branch: '8.3', activeUntil: '2025-12-31', securityUntil: '2027-12-31' },
  { branch: '8.2', activeUntil: '2024-12-31', securityUntil: '2026-12-31' },
  { branch: '8.1', activeUntil: '2023-11-25', securityUntil: '2025-12-31' },
  { branch: '8.0', activeUntil: '2022-11-26', securityUntil: '2023-11-26' },
  { branch: '7.4', activeUntil: '2021-11-28', securityUntil: '2022-11-28' },
  { branch: '7.3', activeUntil: '2020-12-06', securityUntil: '2021-12-06' },
  { branch: '7.2', activeUntil: '2019-11-30', securityUntil: '2020-11-30' },
  { branch: '7.1', activeUntil: '2018-12-01', securityUntil: '2019-12-01' },
  { branch: '7.0', activeUntil: '2017-12-03', securityUntil: '2018-12-03' },
  { branch: '5.6', activeUntil: '2017-01-19', securityUntil: '2018-12-31' },
];

function parseBranch(v: string): [number, number] | undefined {
  const m = /^\s*(?:PHP\/)?(\d{1,3})\.(\d{1,3})(?:\.|$|[^\d.])/.exec(v) ?? /^\s*(?:PHP\/)?(\d{1,3})\.(\d{1,3})\s*$/.exec(v);
  return m ? [Number(m[1]), Number(m[2])] : undefined;
}
const cmp = (a: [number, number], b: [number, number]) => a[0] - b[0] || a[1] - b[1];

/** Support status of a PHP version at `now`. Versions outside or between table rows are 'unknown' (except older than the table: eol). */
export function phpSupport(version: string, now: Date, table: PhpBranch[] = PHP_BRANCHES): PhpStatus {
  if (Number.isNaN(now.getTime())) return { branch: String(version).slice(0, 20), status: 'unknown' };
  const parsed = parseBranch(version);
  if (!parsed || table.length === 0) return { branch: version.slice(0, 20), status: 'unknown' };
  const branch = `${parsed[0]}.${parsed[1]}`;
  const rows = table.map((r) => ({ r, k: parseBranch(r.branch) })).filter((x): x is { r: PhpBranch; k: [number, number] } => !!x.k);
  if (rows.length === 0) return { branch, status: 'unknown' };
  const row = rows.find((x) => cmp(x.k, parsed) === 0);
  if (!row) {
    const oldest = rows.reduce((a, b) => (cmp(a.k, b.k) <= 0 ? a : b));
    // Older than the table: long past end of life. Newer or in a gap: we can't tell.
    return { branch, status: cmp(parsed, oldest.k) < 0 ? 'eol' : 'unknown' };
  }
  const today = now.toISOString().slice(0, 10);
  if (today <= row.r.activeUntil) return { branch, status: 'active' };
  if (today <= row.r.securityUntil) return { branch, status: 'security-only' };
  return { branch, status: 'eol', eolDate: row.r.securityUntil };
}

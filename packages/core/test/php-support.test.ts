import { PHP_BRANCHES, PHP_TABLE_REVIEWED, PHP_TABLE_MAX_AGE_DAYS, phpSupport, type PhpBranch } from '../src/data/php-support.js';

const table: PhpBranch[] = [
  { branch: '8.4', activeUntil: '2026-12-31', securityUntil: '2028-12-31' },
  { branch: '8.1', activeUntil: '2023-11-25', securityUntil: '2025-12-31' },
];
const d = (s: string) => new Date(s + 'T00:00:00Z');

describe('phpSupport', () => {
  it('active', () => expect(phpSupport('8.4.1', d('2026-12-12'), table)).toMatchObject({ branch: '8.4', status: 'active' }));
  it('security-only', () => expect(phpSupport('8.4.1', d('2027-06-01'), table).status).toBe('security-only'));
  it('eol with date', () =>
    expect(phpSupport('8.1.27', d('2026-12-12'), table)).toEqual({ branch: '8.1', status: 'eol', eolDate: '2025-12-31' }));
  it('newer than table is unknown', () => expect(phpSupport('9.0.1', d('2026-12-12'), table).status).toBe('unknown'));
  it('older than table is eol, no date', () => {
    const r = phpSupport('5.6.40', d('2026-12-12'), table);
    expect(r.status).toBe('eol');
    expect(r.eolDate).toBeUndefined();
  });
  it('gap inside the table and garbage are unknown', () => {
    expect(phpSupport('8.2.1', d('2026-12-12'), table).status).toBe('unknown');
    expect(phpSupport('banana', d('2026-12-12'), table).status).toBe('unknown');
    expect(phpSupport('', d('2026-12-12'), table).status).toBe('unknown');
  });
  it('uses the shipped table by default', () => {
    expect(phpSupport('5.6.40', d('2026-12-12')).status).toBe('eol');
  });
});

describe('phpSupport input tolerance', () => {
  it('accepts PHP/ prefix and whitespace', () => {
    expect(phpSupport('PHP/8.4.1', d('2026-12-12'), table).status).toBe('active');
    expect(phpSupport('  8.4.1 \n', d('2026-12-12'), table).status).toBe('active');
  });
  it('invalid date or garbage never throws', () => {
    expect(phpSupport('8.4.1', new Date('nope'), table).status).toBe('unknown');
    expect(phpSupport('PHP/', d('2026-12-12'), table).status).toBe('unknown');
    expect(phpSupport('\u0000\u202e', d('2026-12-12'), table).status).toBe('unknown');
  });
});

describe('PHP table structure', () => {
  it('is well formed and sorted newest first', () => {
    const keys = PHP_BRANCHES.map((b) => b.branch.split('.').map(Number) as [number, number]);
    for (const b of PHP_BRANCHES) {
      expect(b.branch).toMatch(/^\d+\.\d+$/);
      expect(b.activeUntil <= b.securityUntil).toBe(true);
    }
    for (let i = 1; i < keys.length; i++) {
      const [pa, pb] = [keys[i - 1]!, keys[i]!];
      expect(pa[0] > pb[0] || (pa[0] === pb[0] && pa[1] > pb[1])).toBe(true);
    }
  });
});

// Opt-in (schedule e.g. monthly in CI): WP_AUDIT_CHECK_PHP_TABLE_AGE=1 pnpm --filter @absoftware/wp-audit-core test php-support
describe.skipIf(!process.env.WP_AUDIT_CHECK_PHP_TABLE_AGE)('PHP table freshness (opt-in)', () => {
  it('was touched recently enough; re-check php.net/supported-versions.php and bump PHP_TABLE_REVIEWED', () => {
    const ageDays = (Date.now() - Date.parse(PHP_TABLE_REVIEWED + 'T00:00:00Z')) / 86_400_000;
    expect(ageDays, `PHP support table last reviewed ${PHP_TABLE_REVIEWED}`).toBeLessThanOrEqual(PHP_TABLE_MAX_AGE_DAYS);
  });
});

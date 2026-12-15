import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { ReportSchema, type Report } from '@absoftware/wp-audit-core';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { openStore, type Store } from '../src/db/store.js';
import { MIGRATIONS } from '../src/db/schema.js';
import { hashToken, randomToken } from '../src/security/hash.js';

const DAY = 86_400_000;
let clock = new Date('2026-12-13T10:00:00.000Z');
const now = () => clock;
const iso = (d: Date) => d.toISOString();
const dir = mkdtempSync(join(tmpdir(), 'store-test-'));
afterEach(() => {
  clock = new Date('2026-12-13T10:00:00.000Z');
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const report: Report = ReportSchema.parse({
  schemaVersion: 1,
  tool: { name: 'wp-audit', version: '0.1.0' },
  target: { url: 'https://example.test/', finalUrl: 'https://example.test/' },
  scannedAt: '2026-12-13T10:00:00.000Z',
  wordpress: { detected: true, signals: ['generator'] },
  score: { value: 58, counts: { critical: 1, warning: 0, info: 0 } },
  findings: [],
  couldntTell: [],
  detected: [],
  caching: [],
  notes: [],
  dataFreshness: {},
});

function fresh(): Store {
  return openStore(':memory:', now);
}
let n = 0;
/** A file-backed store plus a second read connection, for asserting on stored columns. */
function withRaw(): { s: Store; raw: Database.Database } {
  const file = join(dir, `raw-${n++}.db`);
  return { s: openStore(file, now), raw: new Database(file, { readonly: true }) };
}
function scan(s: Store, id: string, url = 'https://example.test/', hostKey = 'h1') {
  s.createScan({ id, url, hostKey, ipHash: 'ip1', toolVersion: '0.1.0', status: 'queued' });
}

describe('scans', () => {
  it('round-trips queued, running, done with a report that parses', () => {
    const s = fresh();
    scan(s, 'a');
    expect(s.getScan('a')).toMatchObject({ id: 'a', status: 'queued', url: 'https://example.test/', hostKey: 'h1' });
    expect(s.queueDepth()).toBe(1);
    s.setScanRunning('a');
    expect(s.getScan('a')?.status).toBe('running');
    expect(s.getScan('a')?.startedAt).toBeDefined();
    s.setScanProgress('a', { stage: 'checks', checksDone: 7 });
    expect(s.getScan('a')).toMatchObject({ stage: 'checks', checksDone: 7 });
    s.finishScan('a', report);
    const row = s.getScan('a');
    expect(row?.status).toBe('done');
    expect(row?.finishedAt).toBeDefined();
    expect(ReportSchema.safeParse(row?.report).success).toBe(true);
    expect(s.queueDepth()).toBe(0);
    expect(s.getScan('nope')).toBeUndefined();
  });

  it('failScan records the code', () => {
    const s = fresh();
    scan(s, 'a');
    s.failScan('a', 'not_auditable');
    expect(s.getScan('a')).toMatchObject({ status: 'failed', errorCode: 'not_auditable' });
  });

  it('findCachedScan returns the newest done or in-flight scan in the window and ignores failed', () => {
    const s = fresh();
    scan(s, 'old');
    s.finishScan('old', report);
    clock = new Date(clock.getTime() + 10 * 60_000);
    scan(s, 'failed');
    s.failScan('failed', 'scan_failed');
    expect(s.findCachedScan('https://example.test/', iso(new Date(clock.getTime() - 3600_000)))?.id).toBe('old');
    clock = new Date(clock.getTime() + 60_000);
    scan(s, 'live');
    expect(s.findCachedScan('https://example.test/', iso(new Date(clock.getTime() - 3600_000)))?.id).toBe('live');
    expect(s.findCachedScan('https://other.test/', '2000-01-01T00:00:00.000Z')).toBeUndefined();
    expect(s.findCachedScan('https://example.test/', iso(new Date(clock.getTime() + 1000)))).toBeUndefined();
  });

  it('failStaleRunning fails running and queued rows as restarted', () => {
    const s = fresh();
    scan(s, 'q');
    scan(s, 'r');
    s.setScanRunning('r');
    scan(s, 'd');
    s.finishScan('d', report);
    expect(s.failStaleRunning()).toBe(2);
    expect(s.getScan('q')).toMatchObject({ status: 'failed', errorCode: 'restarted' });
    expect(s.getScan('r')).toMatchObject({ status: 'failed', errorCode: 'restarted' });
    expect(s.getScan('d')?.status).toBe('done');
    expect(s.failStaleRunning()).toBe(0);
  });

  it('a corrupt stored report reads as missing and never throws', () => {
    const file = join(dir, 'corrupt.db');
    const s = openStore(file, now);
    scan(s, 'a');
    s.finishScan('a', report);
    const token = randomToken();
    s.createReportLink({ tokenHash: hashToken(token), scanId: 'a', expiresAt: iso(new Date(clock.getTime() + DAY)) });
    const raw = new Database(file);
    raw.prepare("UPDATE scans SET report_json = '{not json'").run();
    raw.close();
    expect(() => s.getScan('a')).not.toThrow();
    expect(s.getScan('a')?.report).toBeUndefined();
    expect(s.getReportByToken(token)).toBeUndefined();
    const raw2 = new Database(file);
    raw2.prepare('UPDATE scans SET report_json = \'{"schemaVersion":2}\'').run();
    raw2.close();
    expect(s.getScan('a')?.report).toBeUndefined();
  });
});

describe('report links', () => {
  it('finds a report only by the original token, never by its hash, and not after expiry', () => {
    const s = fresh();
    scan(s, 'a');
    s.finishScan('a', report);
    const token = randomToken();
    s.createReportLink({ tokenHash: hashToken(token), scanId: 'a', expiresAt: iso(new Date(clock.getTime() + DAY)) });
    const hit = s.getReportByToken(token);
    expect(hit?.scan.id).toBe('a');
    expect(ReportSchema.safeParse(hit?.report).success).toBe(true);
    expect(s.getReportByToken(hashToken(token))).toBeUndefined();
    expect(s.getReportByToken(randomToken())).toBeUndefined();
    clock = new Date(clock.getTime() + DAY + 1000);
    expect(s.getReportByToken(token)).toBeUndefined();
  });

  it('deleteByToken deletes the report for that token and nothing for others', () => {
    const s = fresh();
    scan(s, 'a');
    s.finishScan('a', report);
    const token = randomToken();
    s.createReportLink({ tokenHash: hashToken(token), scanId: 'a', expiresAt: iso(new Date(clock.getTime() + DAY)) });
    expect(s.deleteByToken(randomToken())).toBe(false);
    expect(s.deleteByToken(token)).toBe(true);
    expect(s.getReportByToken(token)).toBeUndefined();
    expect(s.getScan('a')).toBeUndefined();
    expect(s.deleteByToken(token)).toBe(false);
  });
});

describe('deleteByToken after link expiry', () => {
  it('deletes the scan behind an expired link, keeps leads, and is false the second time', () => {
    const { s, raw } = withRaw();
    scan(s, 'a');
    s.finishScan('a', report);
    const token = randomToken();
    s.createReportLink({ tokenHash: hashToken(token), scanId: 'a', expiresAt: iso(new Date(clock.getTime() - 1000)) });
    s.addEmailRequest({ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'H' });
    s.addLead({
      id: 'l1', scanId: 'a', findingId: 'f', name: 'n', email: 'e', emailHash: 'H2',
      scanUrl: 'u', scanScore: null, findingTitle: 't', findingSeverity: 'info', status: 'pending',
    });
    expect(s.getReportByToken(token)).toBeUndefined();
    expect(s.deleteByToken(token)).toBe(true);
    expect(s.getScan('a')).toBeUndefined();
    expect(raw.prepare('SELECT count(*) c FROM report_links').get()).toEqual({ c: 0 });
    expect(raw.prepare('SELECT count(*) c FROM email_requests').get()).toEqual({ c: 0 });
    expect(s.pendingLeads().map((l) => l.id)).toEqual(['l1']);
    expect(s.deleteByToken(token)).toBe(false);
    expect(s.deleteByToken(randomToken())).toBe(false);
  });
});

describe('email requests', () => {
  it('markEmailSent blanks the raw address and keeps the hash', () => {
    const { s, raw } = withRaw();
    scan(s, 'a');
    s.addEmailRequest({ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'hash1' });
    expect(s.pendingEmails()).toMatchObject([{ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'hash1', attempts: 0 }]);
    s.markEmailSent('e1');
    expect(s.pendingEmails()).toEqual([]);
    expect(raw.prepare('SELECT email, email_hash FROM email_requests').get()).toEqual({ email: '', email_hash: 'hash1' });
  });

  it('claimEmailAttempt is atomic, honours the gap and only applies to pending rows', () => {
    const { s, raw } = withRaw();
    scan(s, 'a');
    s.addEmailRequest({ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'hash1' });
    expect(s.claimEmailAttempt('e1', 1800)).toBe(true);
    expect(s.claimEmailAttempt('e1', 1800)).toBe(false);
    expect(s.pendingEmails()[0]?.attempts).toBe(1);
    clock = new Date(clock.getTime() + 1799_000);
    expect(s.claimEmailAttempt('e1', 1800)).toBe(false);
    clock = new Date(clock.getTime() + 1_000);
    expect(s.claimEmailAttempt('e1', 1800)).toBe(true);
    expect(s.pendingEmails()[0]?.attempts).toBe(2);
    expect(s.claimEmailAttempt('nope', 0)).toBe(false);
    s.markEmailFailed('e1');
    expect(s.pendingEmails()).toEqual([]);
    clock = new Date(clock.getTime() + DAY);
    expect(s.claimEmailAttempt('e1', 1800)).toBe(false);
    expect(raw.prepare('SELECT email, email_hash FROM email_requests').get()).toEqual({ email: '', email_hash: 'hash1' });
    s.addEmailRequest({ id: 'e2', scanId: 'a', email: 'y@example.com', emailHash: 'hash2' });
    s.markEmailSent('e2');
    expect(s.claimEmailAttempt('e2', 0)).toBe(false);
  });
});

describe('leads', () => {
  const lead = (id: string, emailHash: string) => ({
    id,
    scanId: 'a',
    findingId: 'security.vulnerable-component',
    name: 'Ann',
    email: 'ann@example.com',
    emailHash,
    note: '<b>hi</b>',
    scanUrl: 'https://example.test/',
    scanScore: 58 as number | null,
    findingTitle: 'A hole',
    findingSeverity: 'critical',
    status: 'pending' as const,
  });

  it('stores a snapshot, lists pending, marks forwarded', () => {
    const s = fresh();
    s.addLead(lead('l1', 'h1'));
    s.addLead({ ...lead('l2', 'h2'), scanScore: null, note: undefined });
    expect(s.pendingLeads().map((l) => l.id)).toEqual(['l1', 'l2']);
    expect(s.pendingLeads()[0]).toMatchObject({ scanUrl: 'https://example.test/', scanScore: 58, findingTitle: 'A hole', note: '<b>hi</b>' });
    s.markLeadForwarded('l1');
    expect(s.pendingLeads().map((l) => l.id)).toEqual(['l2']);
  });
});

describe('limits and meta', () => {
  it('hit counts inside a window and resets after it', () => {
    const s = fresh();
    expect(s.hit('k', 60)).toBe(1);
    expect(s.hit('k', 60)).toBe(2);
    expect(s.hit('other', 60)).toBe(1);
    clock = new Date(clock.getTime() + 61_000);
    expect(s.hit('k', 60)).toBe(1);
  });

  it('a hit exactly windowSec old does not count', () => {
    const s = fresh();
    s.hit('k', 60);
    clock = new Date(clock.getTime() + 60_000);
    expect(s.hit('k', 60)).toBe(1);
  });

  it('hitsInWindow lists ascending timestamps, records nothing, and excludes a hit exactly windowSec old', () => {
    const s = fresh();
    const t0 = clock.getTime();
    s.hit('k', 600);
    clock = new Date(t0 + 10_000);
    s.hit('k', 600);
    s.hit('other', 600);
    clock = new Date(t0 + 20_000);
    expect(s.hitsInWindow('k', 600)).toEqual([t0, t0 + 10_000]);
    expect(s.hitsInWindow('k', 600)).toEqual([t0, t0 + 10_000]);
    expect(s.hitsInWindow('k', 20)).toEqual([t0 + 10_000]);
    expect(s.hitsInWindow('none', 600)).toEqual([]);
  });

  it('purgeHits drops old rows', () => {
    const s = fresh();
    s.hit('k', 3600);
    clock = new Date(clock.getTime() + 2 * 3600_000);
    s.purgeHits(iso(new Date(clock.getTime() - 3600_000)));
    expect(s.hit('k', 4 * 3600)).toBe(1);
  });

  it('meta round-trips and overwrites', () => {
    const s = fresh();
    expect(s.getMeta('a')).toBeUndefined();
    s.setMeta('a', '1');
    s.setMeta('a', '2');
    expect(s.getMeta('a')).toBe('2');
  });
});

describe('retention', () => {
  it('expire removes a 31-day scan with its report and link, keeps a 29-day one and a lead', () => {
    const { s, raw } = withRaw();
    clock = new Date(clock.getTime() - 31 * DAY);
    scan(s, 'old', 'https://old.test/');
    s.finishScan('old', report);
    s.createReportLink({ tokenHash: 'th-old', scanId: 'old', expiresAt: iso(new Date(clock.getTime() + 60 * DAY)) });
    s.addEmailRequest({ id: 'e-old', scanId: 'old', email: 'x@example.com', emailHash: 'h' });
    s.addLead({
      id: 'l1', scanId: 'old', findingId: 'f', name: 'n', email: 'e@example.com', emailHash: 'h',
      scanUrl: 'https://old.test/', scanScore: 10, findingTitle: 't', findingSeverity: 'warning', status: 'pending',
    });
    clock = new Date(clock.getTime() + 2 * DAY);
    scan(s, 'young', 'https://young.test/');
    s.finishScan('young', report);
    s.createReportLink({ tokenHash: 'th-young', scanId: 'young', expiresAt: iso(new Date(clock.getTime() + 60 * DAY)) });
    clock = new Date('2026-12-13T10:00:00.000Z');

    expect(s.expire(iso(clock), 30)).toEqual({ scans: 1, links: 1, emails: 1 });
    expect(s.getScan('old')).toBeUndefined();
    expect(s.getScan('young')?.status).toBe('done');
    expect(s.pendingEmails()).toEqual([]);
    expect(s.pendingLeads().map((l) => l.id)).toEqual(['l1']);
    expect(s.pendingLeads()[0]).toMatchObject({ findingId: 'f', scanUrl: 'https://old.test/' });
    expect(raw.prepare('SELECT count(*) c FROM report_links').get()).toEqual({ c: 1 });
  });

  it('deleteByEmailHash removes the requester\'s scans (with links and requests) and leads, and nothing else', () => {
    const { s, raw } = withRaw();
    const count = (t: string) => (raw.prepare(`SELECT count(*) c FROM ${t}`).get() as { c: number }).c;
    for (const id of ['a', 'b']) {
      scan(s, id, `https://${id}.test/`, id);
      s.finishScan(id, report);
    }
    const tokenA = randomToken();
    const tokenB = randomToken();
    s.createReportLink({ tokenHash: hashToken(tokenA), scanId: 'a', expiresAt: iso(new Date(clock.getTime() + DAY)) });
    s.createReportLink({ tokenHash: hashToken(tokenB), scanId: 'b', expiresAt: iso(new Date(clock.getTime() + DAY)) });
    s.addEmailRequest({ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'H1' });
    s.addEmailRequest({ id: 'e2', scanId: 'b', email: 'y@example.com', emailHash: 'H2' });
    const base = { findingId: 'f', name: 'n', email: 'e', scanUrl: 'u', scanScore: null, findingTitle: 't', findingSeverity: 'info', status: 'pending' as const };
    s.addLead({ ...base, id: 'l1', scanId: 'a', emailHash: 'H1' });
    s.addLead({ ...base, id: 'l2', scanId: 'b', emailHash: 'H2' });

    expect(s.deleteByEmailHash('H1')).toEqual({ scans: 1, emailRequests: 1, leads: 1 });
    expect(s.getScan('a')).toBeUndefined();
    expect(s.getReportByToken(tokenA)).toBeUndefined(); // the link went with the scan
    expect(s.getScan('b')?.status).toBe('done');
    expect(s.getReportByToken(tokenB)?.scan.id).toBe('b');
    expect(s.pendingEmails().map((e) => e.id)).toEqual(['e2']);
    expect(s.pendingLeads().map((l) => l.id)).toEqual(['l2']);
    expect([count('scans'), count('report_links'), count('email_requests'), count('leads')]).toEqual([1, 1, 1, 1]);
    expect(s.deleteByEmailHash('H1')).toEqual({ scans: 0, emailRequests: 0, leads: 0 });
  });

  it('deleteByEmailHash also covers a request whose address was already blanked (only the hash is left)', () => {
    const s = fresh();
    scan(s, 'a');
    s.finishScan('a', report);
    s.addEmailRequest({ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'H1' });
    s.markEmailSent('e1');
    expect(s.deleteByEmailHash('H1')).toEqual({ scans: 1, emailRequests: 1, leads: 0 });
    expect(s.getScan('a')).toBeUndefined();
  });

  it('a scan shared by two requesters is deleted for both', () => {
    const s = fresh();
    scan(s, 'a');
    s.finishScan('a', report);
    s.addEmailRequest({ id: 'e1', scanId: 'a', email: 'x@example.com', emailHash: 'H1' });
    s.addEmailRequest({ id: 'e2', scanId: 'a', email: 'y@example.com', emailHash: 'H2' });
    expect(s.deleteByEmailHash('H1')).toEqual({ scans: 1, emailRequests: 1, leads: 0 });
    expect(s.getScan('a')).toBeUndefined();
    expect(s.pendingEmails()).toEqual([]); // H2's request went with the shared scan
  });
});

describe('backup and schema', () => {
  it('backupTo writes a valid database with the same scans', async () => {
    const s = fresh();
    scan(s, 'a');
    s.finishScan('a', report);
    const file = join(dir, 'backup.db');
    await s.backupTo(file);
    const copy = openStore(file, now);
    expect(copy.getScan('a')?.status).toBe('done');
  });

  it('refuses a database with a newer schema_version using a fixed error', () => {
    const file = join(dir, 'newer.db');
    openStore(file, now);
    const raw = new Database(file);
    raw.prepare('UPDATE schema_version SET version = 999').run();
    raw.close();
    expect(() => openStore(file, now)).toThrow('unsupported_schema_version');
  });

  it('upgrades a database from before the failed-lead columns without losing data', () => {
    const file = join(dir, 'old-leads.db');
    const raw = new Database(file);
    raw.exec('CREATE TABLE schema_version (version INTEGER NOT NULL)');
    raw.exec(MIGRATIONS[0] as string);
    raw.exec(MIGRATIONS[1] as string);
    raw.prepare('INSERT INTO schema_version (version) VALUES (2)').run();
    const ins = raw.prepare(
      `INSERT INTO leads (id, scan_id, finding_id, name, email, email_hash, scan_url, scan_score, finding_title, finding_severity, status, created_at)
       VALUES (?, 's', 'f', 'N', 'a@example.org', 'h', 'https://e.test/', 50, 'T', 'info', ?, '2026-12-13T09:00:00.000Z')`,
    );
    ins.run('old-pending', 'pending');
    ins.run('old-done', 'forwarded');
    raw.close();
    const s = openStore(file, now);
    expect(s.pendingLeads().map((l) => l.id)).toEqual(['old-pending']);
    s.markLeadFailed('old-pending', 422);
    expect(s.pendingLeads()).toEqual([]);
    expect(s.failedLeadsToAlert()).toEqual([{ id: 'old-pending', status: 422 }]);
    s.markLeadFailureAlerted('old-pending');
    expect(s.failedLeadsToAlert()).toEqual([]);
    const check = new Database(file);
    expect((check.prepare('SELECT COUNT(*) AS c FROM leads').get() as { c: number }).c).toBe(2);
    expect((check.prepare('SELECT version FROM schema_version').get() as { version: number }).version).toBe(MIGRATIONS.length);
    check.close();
  });

  it('reopening a file database keeps data and applies migrations once', () => {
    const file = join(dir, 'reopen.db');
    const a = openStore(file, now);
    scan(a, 'a');
    const b = openStore(file, now);
    expect(b.getScan('a')?.id).toBe('a');
  });

  it('stores no page bodies: no body or html column anywhere', () => {
    const { raw } = withRaw();
    const tables = raw.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as { name: string }[];
    expect(tables.length).toBeGreaterThan(5);
    for (const { name } of tables) {
      const cols = raw.prepare(`PRAGMA table_info(${JSON.stringify(name)})`).all() as { name: string }[];
      for (const c of cols) expect(c.name).not.toMatch(/body|html/i);
    }
    const ddl = (raw.prepare("SELECT group_concat(sql, ' ') s FROM sqlite_master").get() as { s: string }).s;
    expect(ddl).not.toMatch(/\b(body|html)\b/i);
  });
});

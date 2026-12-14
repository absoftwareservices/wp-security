import Database from 'better-sqlite3';
import { ReportSchema, type Report } from '@absoftware/wp-audit-core';
import { hashToken } from '../security/hash.js';
import { MIGRATIONS } from './schema.js';

export type ScanStatus = 'queued' | 'running' | 'done' | 'failed';
export type ScanErrorCode = 'scan_failed' | 'restarted' | 'not_auditable';

export interface ScanRow {
  id: string;
  url: string;
  hostKey: string;
  status: ScanStatus;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  stage?: string;
  checksDone?: number;
  errorCode?: string;
  /** Present only when the stored report parses with ReportSchema; a corrupt one reads as missing. */
  report?: Report;
}

export interface EmailRow {
  id: string;
  scanId: string;
  email: string;
  emailHash: string;
  attempts: number;
  createdAt: string;
}

export interface LeadRow {
  id: string;
  scanId: string;
  findingId: string;
  name: string;
  email: string;
  emailHash: string;
  note?: string;
  scanUrl: string;
  scanScore: number | null;
  findingTitle: string;
  findingSeverity: string;
  status: 'pending' | 'forwarded';
  createdAt: string;
}

export type NewLead = Omit<LeadRow, 'createdAt' | 'status'> & { status: 'pending' };

export interface Store {
  createScan(s: { id: string; url: string; hostKey: string; ipHash: string; toolVersion: string; status: 'queued' }): void;
  getScan(id: string): ScanRow | undefined;
  setScanRunning(id: string): void;
  setScanProgress(id: string, p: { stage: string; checksDone: number }): void;
  finishScan(id: string, report: Report): void;
  failScan(id: string, code: ScanErrorCode): void;
  findCachedScan(url: string, sinceIso: string): ScanRow | undefined;
  failStaleRunning(): number;
  queueDepth(): number;

  createReportLink(l: { tokenHash: string; scanId: string; expiresAt: string }): void;
  getReportByToken(token: string): { scan: ScanRow; report: Report } | undefined;
  /** Deletes the scan (and its report and links) the token points to, even if the link has expired. */
  deleteByToken(token: string): boolean;

  addEmailRequest(r: { id: string; scanId: string; email: string; emailHash: string }): void;
  markEmailSent(id: string): void;
  /**
   * Atomically claims one send attempt: counts it and stamps the time, only if the row is
   * still pending and its last attempt is at least `minGapSec` ago (or there was none).
   * Returns true only for the single caller that got the claim.
   */
  claimEmailAttempt(id: string, minGapSec: number): boolean;
  markEmailFailed(id: string): void;
  pendingEmails(): EmailRow[];

  addLead(l: NewLead): void;
  markLeadForwarded(id: string): void;
  /** The receiver refused this lead for good: keep the row, stop retrying it. */
  markLeadFailed(id: string, status: number): void;
  /** Permanently failed leads whose one alert has not been raised yet. */
  failedLeadsToAlert(): { id: string; status: number }[];
  markLeadFailureAlerted(id: string): void;
  pendingLeads(): LeadRow[];

  /** `key` is an already-hashed string, never a raw IP, email or domain. */
  hit(key: string, windowSec: number): number;
  /** Read-only: ascending epoch-ms timestamps of hits inside the window (same exclusive boundary as `hit`). */
  hitsInWindow(key: string, windowSec: number): number[];
  purgeHits(olderThanIso: string): void;

  getMeta(k: string): string | undefined;
  setMeta(k: string, v: string): void;

  expire(nowIso: string, retentionDays: number): { scans: number; links: number; emails: number };
  /**
   * Delete on request, in one transaction: the scans this address's requests point at (their report
   * links and all requests on them go with them) and the address's leads. A scan shared by two
   * requesters is deleted for both. Counts are of rows found for the hash.
   */
  deleteByEmailHash(h: string): { scans: number; emailRequests: number; leads: number };
  backupTo(file: string): Promise<void>;
  /** Closes the database. The store is unusable afterwards. */
  close(): void;
}

const DAY_MS = 86_400_000;

interface ScanDbRow {
  id: string;
  url: string;
  host_key: string;
  status: ScanStatus;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  stage: string | null;
  checks_done: number | null;
  error_code: string | null;
  report_json: string | null;
}

function parseReport(json: string | null): Report | undefined {
  if (json === null) return undefined;
  try {
    const parsed = ReportSchema.safeParse(JSON.parse(json));
    return parsed.success ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}

function toScanRow(r: ScanDbRow): ScanRow {
  const row: ScanRow = { id: r.id, url: r.url, hostKey: r.host_key, status: r.status, createdAt: r.created_at };
  if (r.started_at !== null) row.startedAt = r.started_at;
  if (r.finished_at !== null) row.finishedAt = r.finished_at;
  if (r.stage !== null) row.stage = r.stage;
  if (r.checks_done !== null) row.checksDone = r.checks_done;
  if (r.error_code !== null) row.errorCode = r.error_code;
  const report = parseReport(r.report_json);
  if (report) row.report = report;
  return row;
}

function migrate(db: Database.Database): void {
  db.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)');
  const cur = db.prepare('SELECT version FROM schema_version').get() as { version: number } | undefined;
  const have = cur?.version ?? 0;
  if (have > MIGRATIONS.length) throw new Error('unsupported_schema_version');
  if (cur === undefined) db.prepare('INSERT INTO schema_version (version) VALUES (0)').run();
  for (let v = have; v < MIGRATIONS.length; v++) {
    db.transaction(() => {
      db.exec(MIGRATIONS[v] as string);
      db.prepare('UPDATE schema_version SET version = ?').run(v + 1);
    })();
  }
}

export function openStore(path: string, now: () => Date = () => new Date()): Store {
  const db = new Database(path);
  try {
    db.pragma('journal_mode = WAL');
    db.pragma('foreign_keys = ON');
    migrate(db);
  } catch (err) {
    db.close();
    throw err;
  }
  const iso = () => now().toISOString();

  const q = {
    createScan: db.prepare(
      `INSERT INTO scans (id, url, host_key, ip_hash, tool_version, status, created_at)
       VALUES (@id, @url, @hostKey, @ipHash, @toolVersion, @status, @createdAt)`,
    ),
    getScan: db.prepare('SELECT * FROM scans WHERE id = ?'),
    setRunning: db.prepare("UPDATE scans SET status = 'running', started_at = ? WHERE id = ?"),
    setProgress: db.prepare('UPDATE scans SET stage = ?, checks_done = ? WHERE id = ?'),
    finish: db.prepare("UPDATE scans SET status = 'done', finished_at = ?, report_json = ?, error_code = NULL WHERE id = ?"),
    fail: db.prepare("UPDATE scans SET status = 'failed', finished_at = ?, error_code = ? WHERE id = ?"),
    cached: db.prepare(
      `SELECT * FROM scans WHERE url = ? AND created_at >= ? AND status IN ('queued','running','done')
       ORDER BY created_at DESC, rowid DESC LIMIT 1`,
    ),
    failStale: db.prepare(
      "UPDATE scans SET status = 'failed', error_code = 'restarted', finished_at = ? WHERE status IN ('queued','running')",
    ),
    depth: db.prepare("SELECT count(*) AS c FROM scans WHERE status = 'queued'"),

    addLink: db.prepare('INSERT INTO report_links (token_hash, scan_id, expires_at) VALUES (?, ?, ?)'),
    linkScan: db.prepare(
      `SELECT s.* FROM report_links l JOIN scans s ON s.id = l.scan_id
       WHERE l.token_hash = ? AND l.expires_at > ?`,
    ),
    // Ignores expires_at on purpose: deletion on request works until the scan itself expires.
    deleteByLink: db.prepare('DELETE FROM scans WHERE id IN (SELECT scan_id FROM report_links WHERE token_hash = ?)'),

    addEmail: db.prepare(
      'INSERT INTO email_requests (id, scan_id, email, email_hash, created_at) VALUES (@id, @scanId, @email, @emailHash, @createdAt)',
    ),
    emailSent: db.prepare("UPDATE email_requests SET status = 'sent', email = '' WHERE id = ?"),
    emailFailed: db.prepare("UPDATE email_requests SET status = 'failed', email = '' WHERE id = ?"),
    claimAttempt: db.prepare(
      `UPDATE email_requests SET last_attempt_at = @now, attempts = attempts + 1
       WHERE id = @id AND status = 'pending' AND (last_attempt_at IS NULL OR last_attempt_at <= @cutoff)`,
    ),
    pendingEmails: db.prepare(
      `SELECT id, scan_id AS scanId, email, email_hash AS emailHash, attempts, created_at AS createdAt
       FROM email_requests WHERE status = 'pending' ORDER BY created_at, rowid`,
    ),

    addLead: db.prepare(
      `INSERT INTO leads (id, scan_id, finding_id, name, email, email_hash, note, scan_url, scan_score,
                          finding_title, finding_severity, status, created_at)
       VALUES (@id, @scanId, @findingId, @name, @email, @emailHash, @note, @scanUrl, @scanScore,
               @findingTitle, @findingSeverity, @status, @createdAt)`,
    ),
    leadForwarded: db.prepare("UPDATE leads SET status = 'forwarded' WHERE id = ?"),
    leadFailed: db.prepare("UPDATE leads SET failed_at = ?, failed_status = ? WHERE id = ? AND status = 'pending'"),
    failedLeadsToAlert: db.prepare(
      "SELECT id, failed_status AS status FROM leads WHERE failed_at IS NOT NULL AND failure_alerted = 0 ORDER BY failed_at, rowid",
    ),
    leadFailureAlerted: db.prepare('UPDATE leads SET failure_alerted = 1 WHERE id = ?'),
    pendingLeads: db.prepare(
      `SELECT id, scan_id AS scanId, finding_id AS findingId, name, email, email_hash AS emailHash, note,
              scan_url AS scanUrl, scan_score AS scanScore, finding_title AS findingTitle,
              finding_severity AS findingSeverity, status, created_at AS createdAt
       FROM leads WHERE status = 'pending' AND failed_at IS NULL ORDER BY created_at, rowid`,
    ),

    addHit: db.prepare('INSERT INTO limits (key, ts) VALUES (?, ?)'),
    countHits: db.prepare('SELECT count(*) AS c FROM limits WHERE key = ? AND ts > ?'),
    listHits: db.prepare('SELECT ts FROM limits WHERE key = ? AND ts > ? ORDER BY ts, rowid'),
    purgeHits: db.prepare('DELETE FROM limits WHERE ts < ?'),

    getMeta: db.prepare('SELECT v FROM meta WHERE k = ?'),
    setMeta: db.prepare('INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v'),

    oldScans: db.prepare('SELECT count(*) AS c FROM scans WHERE created_at < ?'),
    oldLinks: db.prepare('SELECT count(*) AS c FROM report_links WHERE scan_id IN (SELECT id FROM scans WHERE created_at < ?)'),
    oldEmails: db.prepare('SELECT count(*) AS c FROM email_requests WHERE scan_id IN (SELECT id FROM scans WHERE created_at < ?)'),
    deleteOld: db.prepare('DELETE FROM scans WHERE created_at < ?'),
    scanIdsByHash: db.prepare('SELECT DISTINCT scan_id AS id FROM email_requests WHERE email_hash = ?'),
    countEmailsByHash: db.prepare('SELECT count(*) AS c FROM email_requests WHERE email_hash = ?'),
    delScan: db.prepare('DELETE FROM scans WHERE id = ?'),
    delEmailsByHash: db.prepare('DELETE FROM email_requests WHERE email_hash = ?'),
    delLeadsByHash: db.prepare('DELETE FROM leads WHERE email_hash = ?'),
  };

  const getScan = (id: string): ScanRow | undefined => {
    const r = q.getScan.get(id) as ScanDbRow | undefined;
    return r ? toScanRow(r) : undefined;
  };

  return {
    createScan(s) {
      q.createScan.run({ ...s, createdAt: iso() });
    },
    getScan,
    setScanRunning(id) {
      q.setRunning.run(iso(), id);
    },
    setScanProgress(id, p) {
      q.setProgress.run(p.stage, p.checksDone, id);
    },
    finishScan(id, report) {
      q.finish.run(iso(), JSON.stringify(report), id);
    },
    failScan(id, code) {
      q.fail.run(iso(), code, id);
    },
    findCachedScan(url, sinceIso) {
      const r = q.cached.get(url, sinceIso) as ScanDbRow | undefined;
      return r ? toScanRow(r) : undefined;
    },
    failStaleRunning() {
      return q.failStale.run(iso()).changes;
    },
    queueDepth() {
      return (q.depth.get() as { c: number }).c;
    },

    createReportLink(l) {
      q.addLink.run(l.tokenHash, l.scanId, l.expiresAt);
    },
    getReportByToken(token) {
      const r = q.linkScan.get(hashToken(token), iso()) as ScanDbRow | undefined;
      if (!r) return undefined;
      const scan = toScanRow(r);
      if (scan.status !== 'done' || !scan.report) return undefined;
      return { scan, report: scan.report };
    },
    deleteByToken(token) {
      return q.deleteByLink.run(hashToken(token)).changes > 0;
    },

    addEmailRequest(r) {
      q.addEmail.run({ ...r, createdAt: iso() });
    },
    markEmailSent(id) {
      q.emailSent.run(id);
    },
    claimEmailAttempt(id, minGapSec) {
      const t = now().getTime();
      return q.claimAttempt.run({ id, now: new Date(t).toISOString(), cutoff: new Date(t - minGapSec * 1000).toISOString() }).changes > 0;
    },
    markEmailFailed(id) {
      q.emailFailed.run(id);
    },
    pendingEmails() {
      return q.pendingEmails.all() as EmailRow[];
    },

    addLead(l) {
      q.addLead.run({ ...l, note: l.note ?? null, createdAt: iso() });
    },
    markLeadForwarded(id) {
      q.leadForwarded.run(id);
    },
    markLeadFailed(id, status) {
      q.leadFailed.run(iso(), status, id);
    },
    failedLeadsToAlert() {
      return q.failedLeadsToAlert.all() as { id: string; status: number }[];
    },
    markLeadFailureAlerted(id) {
      q.leadFailureAlerted.run(id);
    },
    pendingLeads() {
      return (q.pendingLeads.all() as (Omit<LeadRow, 'note'> & { note: string | null })[]).map(({ note, ...rest }) =>
        note === null ? rest : { ...rest, note },
      );
    },

    hit(key, windowSec) {
      const t = now().getTime();
      q.addHit.run(key, t);
      return (q.countHits.get(key, t - windowSec * 1000) as { c: number }).c;
    },
    hitsInWindow(key, windowSec) {
      const t = now().getTime();
      return (q.listHits.all(key, t - windowSec * 1000) as { ts: number }[]).map((r) => r.ts);
    },
    purgeHits(olderThanIso) {
      q.purgeHits.run(new Date(olderThanIso).getTime());
    },

    getMeta(k) {
      return (q.getMeta.get(k) as { v: string } | undefined)?.v;
    },
    setMeta(k, v) {
      q.setMeta.run(k, v);
    },

    expire(nowIso, retentionDays) {
      const cutoff = new Date(new Date(nowIso).getTime() - retentionDays * DAY_MS).toISOString();
      return db.transaction(() => {
        const out = {
          scans: (q.oldScans.get(cutoff) as { c: number }).c,
          links: (q.oldLinks.get(cutoff) as { c: number }).c,
          emails: (q.oldEmails.get(cutoff) as { c: number }).c,
        };
        q.deleteOld.run(cutoff); // links and email rows go with their scan (ON DELETE CASCADE)
        return out;
      })();
    },
    deleteByEmailHash(h) {
      return db.transaction(() => {
        const emailRequests = (q.countEmailsByHash.get(h) as { c: number }).c;
        const ids = (q.scanIdsByHash.all(h) as { id: string }[]).map((r) => r.id);
        let scans = 0;
        // Links and email requests go with their scan (ON DELETE CASCADE).
        for (const id of ids) scans += q.delScan.run(id).changes;
        q.delEmailsByHash.run(h); // none are left (they cascaded); kept so no row for the hash can survive
        return { scans, emailRequests, leads: q.delLeadsByHash.run(h).changes };
      })();
    },
    async backupTo(file) {
      await db.backup(file);
    },
    close() {
      db.close();
    },
  };
}

import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import Database from 'better-sqlite3';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildIndex,
  createFetcher,
  OUTSIDE_LIMITS,
  runAudit,
  type AuditData,
  type Report,
  type TlsProbe,
  type WpOrgClient,
} from '@absoftware/wp-audit-core';
import { createRuntime, type Runtime } from '../src/runtime.js';
import { createLimits } from '../src/security/limits.js';
import { createFakeBotCheck } from '../src/security/botcheck.js';
import { createMemoryMailer } from '../src/mail/mailer.js';
import { createMemoryLeadSink } from '../src/leads/sink.js';
import { createLogger } from '../src/logger.js';
import { baseEnv } from './helpers.js';

/**
 * End to end, offline. A loopback server stands in for the audited WordPress site; every other
 * outside service is a fake. The allowlisted scan runner and limits are built HERE, in test code,
 * through the override seams: no environment variable or config value can do the same.
 */

const DAY = 86_400_000;

// A tiny Wordfence-shaped feed: one plugin ("example") with a stored XSS up to 1.2.3.
const FEED = {
  'aaaaaaaa-0000-4000-8000-000000000001': {
    id: 'aaaaaaaa-0000-4000-8000-000000000001',
    title: 'Example Plugin <= 1.2.3 - Authenticated Stored Cross-Site Scripting',
    software: [
      {
        type: 'plugin',
        name: 'Example Plugin',
        slug: 'example',
        affected_versions: { '1.0.0 - 1.2.3': { from_version: '1.0.0', from_inclusive: true, to_version: '1.2.3', to_inclusive: true } },
        patched: true,
        patched_versions: ['1.2.4'],
      },
    ],
    informational: false,
    references: ['https://www.wordfence.com/threat-intel/vulnerabilities/id/aaaaaaaa-0000-4000-8000-000000000001?source=api-prod'],
    cwe: { id: 79, name: 'Cross-site Scripting', description: '...' },
    cvss: { vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N', score: 6.4, rating: 'High' },
    published: '2024-05-01 10:00:00',
    updated: '2024-05-02 10:00:00',
    remediation: 'Update to version 1.2.4, or a newer patched version.',
    copyrights: {
      defiant: {
        notice: 'Copyright 2012-2024 Defiant Inc.',
        license: 'Test licence text.',
        license_url: 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/',
      },
    },
  },
};

interface FakeSite {
  url: string;
  hostPort: string;
  requests: string[];
  close(): Promise<void>;
}

async function startFakeWordPress(): Promise<FakeSite> {
  const requests: string[] = [];
  let origin = '';
  const html = (body: string) => ({ status: 200, type: 'text/html; charset=UTF-8', body });
  const route = (path: string): { status: number; type?: string; body: string } => {
    switch (path) {
      case '/':
        return html(
          `<!DOCTYPE html><html><head><title>Fake Site</title><meta name="description" content="A fake site.">` +
            `<link rel="canonical" href="${origin}/"><meta name="generator" content="WordPress 6.8">` +
            `<link rel="https://api.w.org/" href="${origin}/wp-json/">` +
            `<link rel="stylesheet" href="${origin}/wp-content/plugins/example/assets/style.css?ver=1.2.0">` +
            `<script src="${origin}/wp-content/plugins/example/assets/app.js?ver=1.2.0"></script></head>` +
            `<body><h1>Welcome-marker-7f3a</h1><p>hunter2-marker</p></body></html>`,
        );
      case '/readme.html':
        return html('<!DOCTYPE html><html><body><h1 id="logo">WordPress<br /> Version 6.8</h1></body></html>');
      case '/wp-login.php':
        return html('<!DOCTYPE html><html><body>Log in</body></html>');
      case '/wp-json/wp/v2/users':
        return { status: 200, type: 'application/json', body: '[{"id":1,"slug":"admin"}]' };
      case '/.env':
        return { status: 200, type: 'text/plain', body: 'DB_PASSWORD=hunter2\nAPI_KEY=envsecret-marker-5d1e\n' };
      default:
        return { status: 404, type: 'text/plain', body: 'not found' };
    }
  };
  const server: Server = createServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0]!;
    requests.push(`${req.method} ${path}`);
    const r = route(path);
    res.writeHead(r.status, { 'content-type': r.type ?? 'text/plain' });
    res.end(req.method === 'HEAD' ? undefined : r.body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  origin = `http://127.0.0.1:${port}`;
  return {
    url: origin,
    hostPort: `127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

const wporg: WpOrgClient = {
  latestCoreVersion: async () => '6.8',
  plugin: async (slug) => ({ status: 'open', slug, version: '1.2.0', lastUpdated: new Date() }),
  theme: async (slug) => ({ status: 'open', slug, version: '1.0', lastUpdated: new Date() }),
};
const pageSpeed: AuditData['pageSpeed'] = {
  async run() {
    return { score: 95, lab: { lcpMs: 1200, cls: 0, tbtMs: 50, ttfbMs: 200, totalBytes: 500_000 }, field: { lcpMs: 1200, cls: 0, inpMs: 100 }, opportunities: [] };
  },
};
const tls: TlsProbe = async () => ({ authorized: true, validTo: new Date(Date.now() + 90 * DAY) });

let site: FakeSite;
let dataDir: string;
let rt: Runtime | undefined;
let prodRt: Runtime | undefined;
let clock = new Date('2026-12-13T10:00:00.000Z');
const mailer = createMemoryMailer();
const leadSink = createMemoryLeadSink();
const lines: string[] = [];

function env(): Record<string, string> {
  return { ...baseEnv, DATA_DIR: dataDir };
}
const common = () => ({
  now: () => clock,
  logger: createLogger({ sink: (l: string) => lines.push(l) }),
  botCheck: createFakeBotCheck(true),
  mailer,
  leadSink,
  setTimer: () => () => {},
  listen: async () => {},
});

beforeAll(async () => {
  site = await startFakeWordPress();
  dataDir = mkdtempSync(join(tmpdir(), 'wpa-e2e-'));
  const hostPort = site.hostPort;
  const vulnIndex = await buildIndex(Readable.from([Buffer.from(JSON.stringify(FEED))]), new Date());
  rt = await createRuntime(env(), {
    ...common(),
    // TEST ONLY: the allowlist exists nowhere but in this file. Production wiring cannot pass one.
    createLimits: (store, cfg, now) => createLimits(store, cfg, now, { unsafeTestAllowlist: [hostPort] }),
    makeRunner: () => ({
      run: (url, onProgress) =>
        runAudit(url, {
          fetcher: createFetcher({ unsafeTestAllowlist: [hostPort], delayMs: 0 }),
          unsafeTestAllowlist: [hostPort],
          data: { wporg, pageSpeed, vulnIndex },
          tls,
          onProgress,
        }),
    }),
    feed: async () => {
      throw new Error('the feed must not be downloaded in this test');
    },
  });
  await rt.start();
});

afterAll(async () => {
  await rt?.stop();
  await prodRt?.stop();
  await site?.close();
  rmSync(dataDir, { recursive: true, force: true });
});

async function post(r: Runtime, url: string, payload: unknown) {
  return r.app.inject({ method: 'POST', url, payload: payload as object });
}

const BOT = 'turnstile-token-marker-91c2';
// Markers placed in the BODY text of the fake site (and a probed file). The audit counts and checks
// these pages but must never keep their text. Evidence may quote short header or meta values, so the
// markers are in body text only, never in a header, <title> or <meta>.
const BODY_MARKERS = ['Welcome-marker-7f3a', 'hunter2-marker', 'envsecret-marker-5d1e'];
const tokens: string[] = [];

/** Every value of every column of every table, as one lower-case string (blobs read as text). */
function dumpDatabase(): string {
  const db = new Database(join(dataDir, 'wp-audit.db'), { readonly: true });
  try {
    const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as { name: string }[]).map((t) => t.name);
    const parts: string[] = [];
    for (const t of tables) {
      for (const row of db.prepare(`SELECT * FROM "${t}"`).all() as Record<string, unknown>[]) {
        for (const v of Object.values(row)) parts.push(Buffer.isBuffer(v) ? v.toString('latin1') : String(v));
      }
    }
    return parts.join('\n').toLowerCase();
  } finally {
    db.close();
  }
}

function count(sql: string, ...args: string[]): number {
  const db = new Database(join(dataDir, 'wp-audit.db'), { readonly: true });
  try {
    return (db.prepare(sql).get(...args) as { c: number }).c;
  } finally {
    db.close();
  }
}

/** A finished scan of the fake site: reuses the cached one inside the hour, otherwise scans again. */
async function ensureScan(): Promise<string> {
  const res = await post(rt!, '/scan', { url: site.url, consent: true, botToken: BOT });
  if (res.statusCode === 200) return (res.json() as { id: string }).id;
  expect(res.statusCode).toBe(202);
  const id = (res.json() as { id: string }).id;
  const deadline = Date.now() + 20_000;
  for (;;) {
    const s = (await rt!.app.inject({ url: `/scan/${id}` })).json() as { status: string };
    if (s.status === 'done') return id;
    expect(['queued', 'running']).toContain(s.status);
    if (Date.now() > deadline) throw new Error('scan did not finish');
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

/** Asks for the emailed report and returns the token from the one new message. */
async function emailReport(scanId: string, address: string): Promise<string> {
  const before = mailer.sent.length;
  const res = await post(rt!, `/scan/${scanId}/email`, { email: address });
  expect(res.statusCode).toBe(202);
  expect(mailer.sent).toHaveLength(before + 1);
  const msg = mailer.sent[before]!;
  expect(msg.to).toBe(address.toLowerCase());
  const m = /\/report\/([A-Za-z0-9_-]{43})\b/.exec(msg.text);
  expect(m, 'the email carries the report link').not.toBeNull();
  expect(msg.text).toContain(`${rt!.config.publicBaseUrl}/report/`);
  for (const w of ['hacked', 'secure', 'safe']) expect(msg.text.toLowerCase()).not.toContain(w);
  tokens.push(m![1]!);
  return m![1]!;
}

async function vulnFindingId(scanId: string): Promise<string> {
  const stored = rt!.store.getScan(scanId)!.report as Report;
  const vuln = stored.findings.find((f) => f.id.startsWith('security.vulnerable-component'));
  expect(vuln, 'the fixture plugin version is reported as vulnerable').toBeDefined();
  return vuln!.id;
}

describe('end to end: the whole user journey', () => {
  it('scans the fake site and returns a summary with no page bodies', async () => {
    const scanId = await ensureScan();
    const res = await rt!.app.inject({ url: `/scan/${scanId}` });
    expect(res.statusCode).toBe(200);
    const s = res.json() as { status: string; summary: { score: number; counts: Record<string, number>; top: { id: string; title: string; evidence?: unknown }[]; totalFindings: number } };
    expect(s.status).toBe('done');
    expect((s.summary as unknown as { outsideLimits: string }).outsideLimits).toBe(OUTSIDE_LIMITS);
    expect(typeof s.summary.score).toBe('number');
    expect(s.summary.score).toBeLessThan(100);
    expect(s.summary.counts.critical).toBeGreaterThanOrEqual(1);
    expect(s.summary.top.length).toBeGreaterThanOrEqual(1);
    expect(s.summary.top.length).toBeLessThanOrEqual(3);
    expect(s.summary.totalFindings).toBeGreaterThanOrEqual(2);
    for (const f of s.summary.top) expect(f.evidence).toBeDefined();
    for (const marker of ['hunter2', ...BODY_MARKERS]) expect(res.body).not.toContain(marker);
    expect(res.body).not.toContain('<h1>');
    expect(res.body).not.toContain('report_json');

    const stored = rt!.store.getScan(scanId)!.report as Report;
    const vuln = stored.findings.find((f) => f.id.startsWith('security.vulnerable-component'));
    expect(vuln, 'the fixture plugin version is reported as vulnerable').toBeDefined();
    expect(JSON.stringify(vuln)).toContain('https://www.wordfence.com/threat-intel/vulnerabilities/id/aaaaaaaa-0000-4000-8000-000000000001');
    expect(JSON.stringify(stored)).toContain('Copyright 2012-2024 Defiant Inc.');
    expect(site.requests.length).toBeGreaterThan(0);
  });

  it('answers a second POST /scan for the same URL inside the hour with the cached id', async () => {
    const scanId = await ensureScan();
    const before = site.requests.length;
    const res = await post(rt!, '/scan', { url: site.url, consent: true, botToken: BOT });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ id: scanId, cached: true });
    expect(site.requests.length).toBe(before);
  });

  it('refuses a cloud metadata address with 400 and sends nothing to the fake site', async () => {
    const before = site.requests.length;
    const res = await post(rt!, '/scan', { url: 'http://169.254.169.254/', consent: true, botToken: BOT });
    expect(res.statusCode).toBe(400);
    expect(site.requests.length).toBe(before);
  });

  // One ordered phase with its own setup: each step needs the previous one's state.
  it('email, report, privacy of what is stored, lead, event, delete on request', async () => {
    const address = 'Visitor@Example.org';
    const scanId = await ensureScan();
    const findingId = await vulnFindingId(scanId);
    const token = await emailReport(scanId, address);

    // The emailed link opens the full report as JSON and HTML, with the privacy headers.
    const json = await rt!.app.inject({ url: `/report/${token}` });
    expect(json.statusCode).toBe(200);
    expect(json.headers['cache-control']).toBe('no-store');
    expect(json.headers['x-robots-tag']).toBe('noindex');
    expect(json.headers['referrer-policy']).toBe('no-referrer');
    expect((json.json() as Report).findings.some((f) => f.id === findingId)).toBe(true);
    const page = await rt!.app.inject({ url: `/report/${token}.html` });
    expect(page.statusCode).toBe(200);
    expect(String(page.headers['content-type'])).toContain('text/html');
    expect(page.headers['cache-control']).toBe('no-store');
    expect(page.headers['x-robots-tag']).toBe('noindex');
    expect(page.headers['referrer-policy']).toBe('no-referrer');
    expect(page.body).toContain('<html');
    const summary = await rt!.app.inject({ url: `/scan/${scanId}` });
    for (const [name, body] of [['report json', json.body], ['report html', page.body], ['scan summary', summary.body]] as const) {
      for (const marker of ['hunter2', ...BODY_MARKERS]) expect(body, `${name} must not contain page text`).not.toContain(marker);
    }

    // What is stored: the whole database (every table and column), before any lead exists.
    const dump = dumpDatabase();
    expect(dump).not.toContain('visitor@example.org'); // raw address: gone once the email was accepted
    expect(dump, 'only the hash of the report token is stored').not.toContain(token.toLowerCase());
    expect(dump, 'the bot-check token is never stored').not.toContain(BOT);
    expect(dump, 'the hash secret is never stored').not.toContain(baseEnv.HASH_SECRET);
    for (const marker of ['hunter2', ...BODY_MARKERS]) expect(dump, 'no page body text is stored').not.toContain(marker.toLowerCase());
    expect(dump).toContain('wordpress'); // sanity: the dump does hold the report, so the checks above can fail
    expect(count('SELECT count(*) AS c FROM report_links WHERE scan_id = ?', scanId)).toBe(1);
    const db = new Database(join(dataDir, 'wp-audit.db'), { readonly: true });
    const rows = db.prepare('SELECT email, email_hash, status FROM email_requests WHERE scan_id = ?').all(scanId) as { email: string; email_hash: string; status: string }[];
    db.close();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ email: '', status: 'sent' });
    expect(rows[0]!.email_hash).toMatch(/\S{20,}/);

    // A lead for a finding of that scan: the webhook payload comes from the stored report.
    const sentBefore = leadSink.sent.length;
    const lead = await post(rt!, '/lead', {
      scanId,
      findingId,
      name: 'A Visitor',
      email: address,
      note: 'Please help',
      // Request input that must never reach the webhook:
      scanUrl: 'https://evil.example/',
      findingTitle: 'spoofed',
      scanScore: 1,
    });
    expect(lead.statusCode).toBe(201);
    expect(leadSink.sent).toHaveLength(sentBefore + 1);
    const sentLead = leadSink.sent[sentBefore] as unknown as { scan: { id: string; url: string; score: number | null }; finding: { id: string; title: string; severity: string } };
    const stored = rt!.store.getScan(scanId)!.report as Report;
    const finding = stored.findings.find((f) => f.id === findingId)!;
    expect(sentLead.scan).toEqual({ id: scanId, url: stored.target.url, score: stored.score.value });
    expect(sentLead.finding).toEqual({ id: finding.id, title: finding.title, severity: finding.severity });
    expect(JSON.stringify(sentLead)).not.toContain('evil.example');
    expect(JSON.stringify(sentLead)).not.toContain('spoofed');

    expect((await post(rt!, '/event', { name: 'fix_clicked', scanId })).statusCode).toBe(204);

    // Delete on request: link, page and scan result are gone.
    expect((await rt!.app.inject({ method: 'DELETE', url: `/report/${token}` })).statusCode).toBe(204);
    expect((await rt!.app.inject({ url: `/report/${token}` })).statusCode).toBe(404);
    expect((await rt!.app.inject({ url: `/report/${token}.html` })).statusCode).toBe(404);
    const status = await rt!.app.inject({ url: `/scan/${scanId}` });
    expect(status.statusCode).toBe(404);
    expect(status.body).not.toContain('findings');
    expect(status.body).not.toContain('summary');
    expect(count('SELECT count(*) AS c FROM scans WHERE id = ?', scanId)).toBe(0);
  });

  // A second ordered phase with its own setup (a scan that has an emailed link and a lead).
  it('expires a 31-day-old scan and its emailed link, while the lead remains', async () => {
    const scanId = await ensureScan();
    const findingId = await vulnFindingId(scanId);
    const linksBefore = count('SELECT count(*) AS c FROM report_links WHERE scan_id = ?', scanId);
    const token = await emailReport(scanId, 'expiry@example.org');
    expect((await post(rt!, '/lead', { scanId, findingId, name: 'Expiry Visitor', email: 'expiry@example.org' })).statusCode).toBe(201);

    expect((await rt!.app.inject({ url: `/report/${token}` })).statusCode).toBe(200);
    expect((await rt!.app.inject({ url: `/report/${token}.html` })).statusCode).toBe(200);
    expect(count('SELECT count(*) AS c FROM report_links WHERE scan_id = ?', scanId)).toBeGreaterThan(linksBefore);
    expect(count('SELECT count(*) AS c FROM report_links WHERE scan_id = ?', scanId)).toBeGreaterThanOrEqual(1);
    expect(count('SELECT count(*) AS c FROM email_requests WHERE scan_id = ?', scanId)).toBeGreaterThanOrEqual(1);
    expect(count('SELECT count(*) AS c FROM leads WHERE scan_id = ?', scanId)).toBeGreaterThanOrEqual(1);

    clock = new Date(clock.getTime() + 31 * DAY);
    await rt!.scheduler.runNow('expiry');

    const gone = await rt!.app.inject({ url: `/report/${token}` });
    const goneHtml = await rt!.app.inject({ url: `/report/${token}.html` });
    const never = await rt!.app.inject({ url: `/report/${'A'.repeat(43)}` });
    expect(gone.statusCode).toBe(404);
    expect(goneHtml.statusCode).toBe(404);
    expect(goneHtml.body).toBe(gone.body);
    expect(gone.body).toBe(never.body); // the same answer as for a token that never existed
    expect(rt!.store.getScan(scanId)).toBeUndefined();
    expect((await rt!.app.inject({ url: `/scan/${scanId}` })).statusCode).toBe(404);
    expect(count('SELECT count(*) AS c FROM scans WHERE id = ?', scanId)).toBe(0);
    expect(count('SELECT count(*) AS c FROM report_links WHERE scan_id = ?', scanId)).toBe(0);
    expect(count('SELECT count(*) AS c FROM email_requests WHERE scan_id = ?', scanId)).toBe(0);
    // Retention rule in the store: expiry deletes scans (links and email rows cascade); leads are kept
    // as submitted and are removed only by delete-on-request (delete-email).
    expect(count('SELECT count(*) AS c FROM leads WHERE scan_id = ?', scanId)).toBeGreaterThanOrEqual(1);
  });

  it('never logs a report token or a raw address', () => {
    expect(tokens.length, 'the phases above produced tokens to look for').toBeGreaterThan(0);
    const all = lines.join('\n');
    for (const t of tokens) expect(all).not.toContain(t);
    expect(all.toLowerCase()).not.toContain('@example.org');
    expect(all).not.toContain(BOT);
  });
});

describe('end to end: SSRF stance of the production wiring', () => {
  it('refuses a loopback target with 400 and the fake site sees no request', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wpa-e2e-prod-'));
    try {
      // Built the production way: no createLimits, makeRunner, createFetcher or runAudit override.
      prodRt = await createRuntime({ ...baseEnv, DATA_DIR: dir, WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT: site.hostPort, UNSAFE_TEST_ALLOWLIST: site.hostPort }, common());
      await prodRt.start();
      const before = site.requests.length;
      for (const url of [site.url, `${site.url}/`, `http://localhost:${site.hostPort.split(':')[1]}/`]) {
        const res = await post(prodRt, '/scan', { url, consent: true, botToken: BOT });
        expect(res.statusCode).toBe(400);
        expect(res.json()).toMatchObject({ error: 'bad_request' });
      }
      // No wait needed: a refused address is answered before anything is queued, so no later request can follow.
      expect(site.requests.length).toBe(before);
      const db = new Database(join(dir, 'wp-audit.db'), { readonly: true });
      expect((db.prepare('SELECT count(*) AS c FROM scans').get() as { c: number }).c).toBe(0);
      db.close();
    } finally {
      await prodRt?.stop();
      prodRt = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

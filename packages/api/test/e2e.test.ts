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
            `<body><h1>Welcome</h1></body></html>`,
        );
      case '/readme.html':
        return html('<!DOCTYPE html><html><body><h1 id="logo">WordPress<br /> Version 6.8</h1></body></html>');
      case '/wp-login.php':
        return html('<!DOCTYPE html><html><body>Log in</body></html>');
      case '/wp-json/wp/v2/users':
        return { status: 200, type: 'application/json', body: '[{"id":1,"slug":"admin"}]' };
      case '/.env':
        return { status: 200, type: 'text/plain', body: 'DB_PASSWORD=hunter2\nAPI_KEY=abc\n' };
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

async function scanAndWait(r: Runtime, url: string): Promise<string> {
  const res = await post(r, '/scan', { url, consent: true, botToken: 'ok' });
  expect(res.statusCode).toBe(202);
  const id = (res.json() as { id: string }).id;
  const deadline = Date.now() + 20_000;
  for (;;) {
    const s = (await r.app.inject({ url: `/scan/${id}` })).json() as { status: string };
    if (s.status === 'done') return id;
    expect(['queued', 'running']).toContain(s.status);
    if (Date.now() > deadline) throw new Error('scan did not finish');
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

describe('end to end: the whole user journey', () => {
  const address = 'Visitor@Example.org';
  let scanId = '';
  let token = '';
  let findingId = '';

  it('scans the fake site and returns a summary with no page bodies', async () => {
    scanId = await scanAndWait(rt!, site.url);
    const res = await rt!.app.inject({ url: `/scan/${scanId}` });
    expect(res.statusCode).toBe(200);
    const s = res.json() as { status: string; summary: { score: number; counts: Record<string, number>; top: { id: string; title: string; evidence?: unknown }[]; totalFindings: number } };
    expect(s.status).toBe('done');
    expect(typeof s.summary.score).toBe('number');
    expect(s.summary.score).toBeLessThan(100);
    expect(s.summary.counts.critical).toBeGreaterThanOrEqual(1);
    expect(s.summary.top.length).toBeGreaterThanOrEqual(1);
    expect(s.summary.top.length).toBeLessThanOrEqual(3);
    expect(s.summary.totalFindings).toBeGreaterThanOrEqual(2);
    for (const f of s.summary.top) expect(f.evidence).toBeDefined();
    const text = res.body;
    expect(text).not.toContain('hunter2'); // contents of the exposed file are never kept
    expect(text).not.toContain('<h1>');
    expect(text).not.toContain('report_json');

    const stored = rt!.store.getScan(scanId)!.report as Report;
    const vuln = stored.findings.find((f) => f.id.startsWith('security.vulnerable-component'));
    expect(vuln, 'the fixture plugin version is reported as vulnerable').toBeDefined();
    expect(JSON.stringify(vuln)).toContain('https://www.wordfence.com/threat-intel/vulnerabilities/id/aaaaaaaa-0000-4000-8000-000000000001');
    expect(JSON.stringify(stored)).toContain('Copyright 2012-2024 Defiant Inc.');
    findingId = vuln!.id;
    expect(site.requests.length).toBeGreaterThan(0);
    expect(site.requests.length).toBeLessThanOrEqual(80);
  });

  it('answers a second POST /scan for the same URL inside the hour with the cached id', async () => {
    const before = site.requests.length;
    const res = await post(rt!, '/scan', { url: site.url, consent: true, botToken: 'ok' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ id: scanId, cached: true });
    expect(site.requests.length).toBe(before);
  });

  it('refuses a cloud metadata address with 400 and sends nothing to the fake site', async () => {
    const before = site.requests.length;
    const res = await post(rt!, '/scan', { url: 'http://169.254.169.254/', consent: true, botToken: 'ok' });
    expect(res.statusCode).toBe(400);
    expect(site.requests.length).toBe(before);
  });

  it('emails the report link once, with no raw address kept afterwards', async () => {
    const res = await post(rt!, `/scan/${scanId}/email`, { email: address });
    expect(res.statusCode).toBe(202);
    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0]!.to).toBe('visitor@example.org');
    const m = /\/report\/([A-Za-z0-9_-]{43})\b/.exec(mailer.sent[0]!.text);
    expect(m, 'the email carries the report link').not.toBeNull();
    expect(mailer.sent[0]!.text).toContain(`${rt!.config.publicBaseUrl}/report/`);
    token = m![1]!;
    for (const w of ['hacked', 'secure', 'safe']) expect(mailer.sent[0]!.text.toLowerCase()).not.toContain(w);
  });

  it('serves the full report as JSON and HTML with the privacy headers', async () => {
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
    expect(page.body).not.toContain('hunter2');
  });

  it('keeps no raw address outside the lead table (only the keyed hash)', () => {
    const db = new Database(join(dataDir, 'wp-audit.db'), { readonly: true });
    try {
      const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as { name: string }[]).map((t) => t.name);
      for (const t of tables.filter((n) => n !== 'leads')) {
        const dump = JSON.stringify(db.prepare(`SELECT * FROM ${t}`).all()).toLowerCase();
        expect(dump, `table ${t}`).not.toContain('visitor@example.org');
      }
      const rows = db.prepare('SELECT email, email_hash, status FROM email_requests').all() as { email: string; email_hash: string; status: string }[];
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ email: '', status: 'sent' });
      expect(rows[0]!.email_hash).toMatch(/\S{20,}/);
    } finally {
      db.close();
    }
  });

  it('stores a lead for a finding of that scan and sends a payload built from the stored report', async () => {
    const res = await post(rt!, '/lead', {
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
    expect(res.statusCode).toBe(201);
    expect(leadSink.sent).toHaveLength(1);
    const lead = leadSink.sent[0]!;
    const stored = rt!.store.getScan(scanId)!.report as Report;
    const finding = stored.findings.find((f) => f.id === findingId)!;
    const sent = lead as unknown as { scan: { id: string; url: string; score: number | null }; finding: { id: string; title: string; severity: string } };
    expect(sent.scan).toEqual({ id: scanId, url: stored.target.url, score: stored.score.value });
    expect(sent.finding).toEqual({ id: finding.id, title: finding.title, severity: finding.severity });
    expect(JSON.stringify(lead)).not.toContain('evil.example');
    expect(JSON.stringify(lead)).not.toContain('spoofed');
  });

  it('accepts a fix_clicked event with 204', async () => {
    const res = await post(rt!, '/event', { name: 'fix_clicked', scanId });
    expect(res.statusCode).toBe(204);
  });

  it('deletes the report on request: the link and the scan result are gone', async () => {
    const del = await rt!.app.inject({ method: 'DELETE', url: `/report/${token}` });
    expect(del.statusCode).toBe(204);
    expect((await rt!.app.inject({ url: `/report/${token}` })).statusCode).toBe(404);
    expect((await rt!.app.inject({ url: `/report/${token}.html` })).statusCode).toBe(404);
    const status = await rt!.app.inject({ url: `/scan/${scanId}` });
    expect(status.statusCode).toBe(404);
    expect(status.body).not.toContain('findings');
    expect(status.body).not.toContain('summary');
  });

  it('expires a 31-day-old scan with its links and removes it, while the lead row remains', async () => {
    // The first scan was deleted on request; scan again, then let 31 days pass.
    const id2 = await scanAndWait(rt!, site.url);
    expect(rt!.store.getScan(id2)).toBeDefined();
    clock = new Date(clock.getTime() + 31 * DAY);
    await rt!.scheduler.runNow('expiry');
    expect(rt!.store.getScan(id2)).toBeUndefined();
    expect((await rt!.app.inject({ url: `/scan/${id2}` })).statusCode).toBe(404);
    const db = new Database(join(dataDir, 'wp-audit.db'), { readonly: true });
    try {
      const scans = db.prepare('SELECT count(*) AS c FROM scans').get() as { c: number };
      const links = db.prepare('SELECT count(*) AS c FROM report_links').get() as { c: number };
      const leads = db.prepare('SELECT count(*) AS c FROM leads').get() as { c: number };
      expect(scans.c).toBe(0);
      expect(links.c).toBe(0);
      // Retention rule in the store: expiry deletes scans (links and email rows cascade); leads are kept
      // as submitted and are removed only by delete-on-request (delete-email).
      expect(leads.c).toBe(1);
    } finally {
      db.close();
    }
  });

  it('never logs the report token or the raw address', () => {
    const all = lines.join('\n');
    expect(all).not.toContain(token);
    expect(all.toLowerCase()).not.toContain('visitor@example.org');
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
        const res = await post(prodRt, '/scan', { url, consent: true, botToken: 'ok' });
        expect(res.statusCode).toBe(400);
        expect(res.json()).toMatchObject({ error: 'bad_request' });
      }
      await new Promise((resolve) => setTimeout(resolve, 200));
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

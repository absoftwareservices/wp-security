import { describe, expect, it, vi } from 'vitest';
import type { Report, SafeFetcher } from '@absoftware/wp-audit-core';
import { createFakeBotCheck, type BotCheck } from '../src/security/botcheck.js';
import { createProductionRunnerFactory, recoverStaleScans, type ScanRunnerFactory } from '../src/scans/service.js';
import type { EventName, EventSink } from '../src/events.js';
import { finding, makeReport } from './report-fixture.js';
import { makeHarness } from './helpers.js';

const tick = () => new Promise((r) => setTimeout(r, 0));
async function settle(h: ReturnType<typeof makeHarness>) {
  await h.queue.onIdle();
  await tick();
}
const post = (h: ReturnType<typeof makeHarness>, body: unknown, extra: { remoteAddress?: string; headers?: Record<string, string> } = {}) =>
  h.app.inject({ method: 'POST', url: '/scan', payload: body as object, ...extra });
const rawScanCount = (h: ReturnType<typeof makeHarness>) => (h.rawDb.prepare('SELECT count(*) AS c FROM scans').get() as { c: number }).c;
const corruptReport = (h: ReturnType<typeof makeHarness>, id: string) => void h.rawDb.prepare('UPDATE scans SET report_json = ? WHERE id = ?').run('{not json', id);

describe('POST /scan and GET /scan/:id', () => {
  it('rejects a missing consent with 400 and never calls the bot check', async () => {
    const verify = vi.fn(async () => true);
    const h = makeHarness({ botCheck: { verify } });
    for (const body of [{ url: 'example.com', botToken: 't' }, { url: 'example.com', consent: 'true', botToken: 't' }, { url: 'example.com', consent: false }]) {
      const res = await post(h, body);
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe('consent_required');
    }
    expect(verify).not.toHaveBeenCalled();
  });

  it.each([
    'http://169.254.169.254/',
    'http://localhost/',
    'http://127.1/',
    'http://0x7f.0.0.1/',
    'http://[::1]/',
    'http://user:pass@example.com/',
    'ftp://example.com/',
    'http://example.com:8080/',
    'https://example.com/' + 'a'.repeat(3000),
    42,
    null,
    '',
  ])('answers %s with the identical 400, no bot check, no runner, nothing stored', async (url) => {
    const verify = vi.fn(async () => true);
    const run = vi.fn(async () => makeReport());
    const h = makeHarness({ botCheck: { verify }, makeRunner: () => ({ run }) });
    const res = await post(h, { url, consent: true, botToken: 't' });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({ error: 'bad_request', message: "That address can't be scanned" });
    expect(res.body).not.toContain('169.254');
    expect(verify).not.toHaveBeenCalled();
    expect(run).not.toHaveBeenCalled();
    expect(h.store.queueDepth()).toBe(0);
    expect(rawScanCount(h)).toBe(0);
  });

  it('runs a valid request through queued/running to done with a summary', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const report = makeReport([finding('c1', 'critical'), finding('w1', 'warning'), finding('i1', 'info'), finding('w2', 'warning')]);
    const h = makeHarness({
      makeRunner: () => ({
        run: async (_url, onProgress) => {
          onProgress({ type: 'stage', stage: 'checking' });
          await gate;
          return report;
        },
      }),
    });
    const res = await post(h, { url: 'Example.com', consent: true, botToken: 't' });
    expect(res.statusCode).toBe(202);
    const { id } = res.json() as { id: string };
    expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    await tick();
    const mid = (await h.app.inject({ method: 'GET', url: `/scan/${id}` })).json();
    expect(['queued', 'running']).toContain(mid.status);
    expect(mid.status).toBe('running');
    expect(mid.stage).toBe('checking');
    expect(mid.summary).toBeUndefined();
    release();
    await settle(h);
    const done = (await h.app.inject({ method: 'GET', url: `/scan/${id}` })).json();
    expect(done.status).toBe('done');
    expect(done.summary.counts).toEqual({ critical: 1, warning: 2, info: 1 });
    expect(done.summary.top).toHaveLength(3);
    expect(done.summary.top[0]).toEqual(report.findings[0]);
    expect(done.scannedAt).toBe(report.scannedAt);
    expect(JSON.stringify(done)).not.toContain('finalUrl');
  });

  it('shows a queue position for a waiting scan', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const h = makeHarness({ env: { CONCURRENCY: '1' }, makeRunner: () => ({ run: async () => (await gate, makeReport()) }) });
    await post(h, { url: 'a.example.org', consent: true, botToken: 't' });
    const second = (await post(h, { url: 'b.example.org', consent: true, botToken: 't' })).json() as { id: string };
    await tick();
    const st = (await h.app.inject({ method: 'GET', url: `/scan/${second.id}` })).json();
    expect(st).toEqual({ id: second.id, status: 'queued', position: 1 });
    release();
    await settle(h);
  });

  it('returns the same id with cached: true within the hour, with no bot check', async () => {
    const verify = vi.fn(async () => true);
    const h = makeHarness({ botCheck: { verify } });
    const first = await post(h, { url: 'example.com', consent: true, botToken: 't' });
    await settle(h);
    expect(verify).toHaveBeenCalledTimes(1);
    const again = await post(h, { url: 'https://www.example.com/', consent: true });
    const same = await post(h, { url: 'example.com', consent: true });
    expect(first.statusCode).toBe(202);
    expect(same.statusCode).toBe(200);
    expect(same.json()).toEqual({ id: first.json().id, cached: true });
    expect(again.statusCode).toBe(202); // www is a different normalised URL
    expect(verify).toHaveBeenCalledTimes(2);
    h.advance(61 * 60_000);
    const later = await post(h, { url: 'example.com', consent: true, botToken: 't' });
    expect(later.statusCode).toBe(202);
    expect(later.json().id).not.toBe(first.json().id);
    await settle(h);
  });

  it('two overlapping creates for one URL give one scan, one id and one runner call', async () => {
    let release!: (v: boolean) => void;
    const slow = new Promise<boolean>((r) => (release = r));
    const run = vi.fn(async () => makeReport());
    const h = makeHarness({ botCheck: { verify: () => slow }, makeRunner: () => ({ run }) });
    const body = { url: 'example.com', consent: true, botToken: 't' };
    const a = post(h, body);
    const b = post(h, body);
    await tick();
    release(true);
    const [ra, rb] = await Promise.all([a, b]);
    await settle(h);
    expect(rawScanCount(h)).toBe(1);
    expect(ra.json().id).toBe(rb.json().id);
    expect([ra.statusCode, rb.statusCode].sort()).toEqual([200, 202]);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('a failing progress write does not fail the scan', async () => {
    const h = makeHarness({
      makeRunner: () => ({
        run: async (_u, onProgress) => {
          onProgress({ type: 'stage', stage: 'checking' });
          onProgress({ type: 'check-done', checkId: 'x', findings: 0 });
          return makeReport();
        },
      }),
    });
    h.store.setScanProgress = () => {
      throw new Error('db locked');
    };
    const { id } = (await post(h, { url: 'example.com', consent: true, botToken: 't' })).json() as { id: string };
    await settle(h);
    expect(((await h.app.inject({ method: 'GET', url: `/scan/${id}` })).json()).status).toBe('done');
    expect(h.lines.join('\n')).not.toContain('db locked');
  });

  it('a cached hit does not cost the rate limit', async () => {
    const h = makeHarness();
    await post(h, { url: 'example.com', consent: true, botToken: 't' });
    for (let i = 0; i < 10; i++) expect((await post(h, { url: 'example.com', consent: true })).statusCode).toBe(200);
    await settle(h);
  });

  it('does not treat a done scan with an unreadable report as cached', async () => {
    const h = makeHarness();
    const first = await post(h, { url: 'example.com', consent: true, botToken: 't' });
    await settle(h);
    corruptReport(h, first.json().id);
    const again = await post(h, { url: 'example.com', consent: true, botToken: 't' });
    expect(again.statusCode).toBe(202);
    expect(again.json().id).not.toBe(first.json().id);
    await settle(h);
  });

  it('a failed bot check gives 403 and stores nothing', async () => {
    const h = makeHarness({ botCheck: createFakeBotCheck(false) });
    const res = await post(h, { url: 'example.com', consent: true, botToken: 'bad' });
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toBe('bot_check_failed');
    expect(rawScanCount(h)).toBe(0);
  });

  it('gives 429 with Retry-After on the 6th request from one IP', async () => {
    const h = makeHarness();
    for (let i = 0; i < 5; i++) expect((await post(h, { url: `s${i}.example.org`, consent: true, botToken: 't' })).statusCode).toBe(202);
    const res = await post(h, { url: 's9.example.org', consent: true, botToken: 't' });
    expect(res.statusCode).toBe(429);
    expect(res.json().error).toBe('rate_limited');
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect(res.json().retryAfterSeconds).toBe(Number(res.headers['retry-after']));
    expect(rawScanCount(h)).toBe(5);
    await settle(h);
  });

  it('a full queue gives 503 with Retry-After and stores nothing', async () => {
    const gate = new Promise<void>(() => undefined);
    const h = makeHarness({ env: { CONCURRENCY: '1', MAX_QUEUE: '1' }, makeRunner: () => ({ run: async () => (await gate, makeReport()) }) });
    expect((await post(h, { url: 'a.example.org', consent: true, botToken: 't' })).statusCode).toBe(202);
    expect((await post(h, { url: 'b.example.org', consent: true, botToken: 't' })).statusCode).toBe(202);
    const res = await post(h, { url: 'c.example.org', consent: true, botToken: 't' });
    expect(res.statusCode).toBe(503);
    const wait = Number(res.headers['retry-after']);
    expect(wait).toBeGreaterThan(0);
    expect(res.json()).toEqual({ error: 'busy', message: 'busy, try again in a few minutes', retryAfterSeconds: wait });
    expect(rawScanCount(h)).toBe(2);
  });

  it('busy refusals do not charge the limits; the same domain and IP are accepted once the queue drains', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const h = makeHarness({ env: { CONCURRENCY: '1', MAX_QUEUE: '1' }, makeRunner: () => ({ run: async () => (await gate, makeReport()) }) });
    expect((await post(h, { url: 'a.example.org', consent: true, botToken: 't' })).statusCode).toBe(202);
    expect((await post(h, { url: 'b.example.org', consent: true, botToken: 't' })).statusCode).toBe(202);
    const hits = () => (h.rawDb.prepare('SELECT count(*) AS c FROM limits').get() as { c: number }).c;
    const before = hits();
    for (let i = 0; i < 6; i++) {
      const res = await post(h, { url: 'busy.example.org', consent: true, botToken: 't' });
      expect(res.statusCode).toBe(503);
    }
    expect(hits()).toBe(before);
    release();
    await settle(h);
    const ok = await post(h, { url: 'busy.example.org', consent: true, botToken: 't' });
    expect(ok.statusCode).toBe(202);
    await settle(h);
  });

  it('a runner that throws marks the scan failed with scan_failed and no error text', async () => {
    const h = makeHarness({ makeRunner: () => ({ run: async () => { throw new Error('secret internal detail http://10.0.0.1/'); } }) });
    const { id } = (await post(h, { url: 'example.com', consent: true, botToken: 't' })).json() as { id: string };
    await settle(h);
    const res = await h.app.inject({ method: 'GET', url: `/scan/${id}` });
    expect(res.json()).toEqual({ id, status: 'failed', error: 'scan_failed' });
    expect(res.body).not.toContain('secret');
    expect(h.lines.join('\n')).not.toContain('secret internal');
  });

  it('a failed scan is not served from cache', async () => {
    const h = makeHarness({ makeRunner: () => ({ run: async () => { throw new Error('x'); } }) });
    const a = (await post(h, { url: 'example.com', consent: true, botToken: 't' })).json();
    await settle(h);
    const b = await post(h, { url: 'example.com', consent: true, botToken: 't' });
    expect(b.statusCode).toBe(202);
    expect(b.json().id).not.toBe(a.id);
    await settle(h);
  });

  it('a scan left running before a restart reads failed/restarted after recoverStaleScans', async () => {
    const h = makeHarness();
    h.store.createScan({ id: 'A'.repeat(22), url: 'https://example.com/', hostKey: 'example.com', ipHash: 'x', toolVersion: '1', status: 'queued' });
    h.store.setScanRunning('A'.repeat(22));
    expect(recoverStaleScans(h.store)).toBe(1);
    const res = await h.app.inject({ method: 'GET', url: `/scan/${'A'.repeat(22)}` });
    expect(res.json()).toEqual({ id: 'A'.repeat(22), status: 'failed', error: 'restarted' });
  });

  it('unknown or malformed ids give 404 not_found', async () => {
    const h = makeHarness();
    for (const id of ['B'.repeat(22), 'short', 'x'.repeat(90), '..%2f..%2fetc', '%3Cscript%3E']) {
      const res = await h.app.inject({ method: 'GET', url: `/scan/${id}` });
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: 'not_found' });
    }
  });

  it('never echoes the submitted URL and a bad body gives 400', async () => {
    const h = makeHarness();
    const res = await post(h, { url: 'http://evil.example.net:99/<script>', consent: true, botToken: 't' });
    expect(res.body).not.toContain('evil');
    const raw = await h.app.inject({ method: 'POST', url: '/scan', payload: '{bad', headers: { 'content-type': 'application/json' } });
    expect(raw.statusCode).toBe(400);
    const none = await h.app.inject({ method: 'POST', url: '/scan' });
    expect(none.statusCode).toBe(400);
  });

  it('emits scan_started and scan_finished with no URL or address in props', async () => {
    const seen: { name: EventName; props?: Record<string, unknown> }[] = [];
    const events: EventSink = { emit: (name, props) => void seen.push({ name, props }) };
    const h = makeHarness({ events, report: makeReport([finding('c1', 'critical')]) });
    await post(h, { url: 'example.com', consent: true, botToken: 't' });
    await settle(h);
    await post(h, { url: 'example.com', consent: true }); // cached: no new event
    expect(seen.map((s) => s.name)).toEqual(['scan_started', 'scan_finished']);
    expect(JSON.stringify(seen)).not.toMatch(/example|http/);
  });

  it('does not emit scan_finished for a failed scan', async () => {
    const seen: EventName[] = [];
    const h = makeHarness({ events: { emit: (n) => void seen.push(n) }, makeRunner: () => ({ run: async () => { throw new Error('x'); } }) });
    await post(h, { url: 'example.com', consent: true, botToken: 't' });
    await settle(h);
    expect(seen).toEqual(['scan_started']);
  });
});

describe('client IP', () => {
  const env = { TRUSTED_PROXY_CIDRS: '10.0.0.0/8' };

  it('uses the forwarded address from a trusted proxy', async () => {
    const h = makeHarness({ env });
    for (let i = 0; i < 5; i++) {
      const res = await post(h, { url: `a${i}.example.org`, consent: true, botToken: 't' }, { remoteAddress: '10.0.0.1', headers: { 'x-forwarded-for': '203.0.113.7' } });
      expect(res.statusCode).toBe(202);
    }
    const sixth = await post(h, { url: 'a9.example.org', consent: true, botToken: 't' }, { remoteAddress: '10.0.0.1', headers: { 'x-forwarded-for': '203.0.113.7' } });
    expect(sixth.statusCode).toBe(429);
    // A different forwarded client behind the same proxy is separate.
    const other = await post(h, { url: 'a9.example.org', consent: true, botToken: 't' }, { remoteAddress: '10.0.0.1', headers: { 'x-forwarded-for': '203.0.113.8' } });
    expect(other.statusCode).toBe(202);
    await settle(h);
  });

  it('ignores the header from an untrusted peer', async () => {
    const h = makeHarness({ env });
    for (let i = 0; i < 5; i++) {
      const res = await post(h, { url: `a${i}.example.org`, consent: true, botToken: 't' }, { remoteAddress: '198.51.100.9', headers: { 'x-forwarded-for': `203.0.113.${i}` } });
      expect(res.statusCode).toBe(202);
    }
    const sixth = await post(h, { url: 'a9.example.org', consent: true, botToken: 't' }, { remoteAddress: '198.51.100.9', headers: { 'x-forwarded-for': '203.0.113.99' } });
    expect(sixth.statusCode).toBe(429);
    await settle(h);
  });
});

describe('production runner factory (SSRF)', () => {
  it('builds the fetcher with no arguments and passes no allowlist to runAudit', async () => {
    const fetcher = { fetch: vi.fn(), requestsMade: 0 } as unknown as SafeFetcher;
    const createFetcher = vi.fn(() => fetcher);
    const report = makeReport();
    const runAudit = vi.fn(async (_url: string, _opts?: unknown) => report as Report);
    const vulnIndex = { marker: 1 } as never;
    const factory = createProductionRunnerFactory({
      vulnSource: { current: () => vulnIndex },
      pagespeedApiKey: 'k',
      createFetcher,
      runAudit: runAudit as never,
    });
    const onProgress = vi.fn();
    expect(await factory().run('https://example.com/', onProgress)).toBe(report);
    expect(createFetcher).toHaveBeenCalledTimes(1);
    expect(createFetcher.mock.calls[0]).toEqual([]);
    const opts = runAudit.mock.calls[0]![1] as Record<string, unknown> & { data: Record<string, unknown> };
    expect(opts.fetcher).toBe(fetcher);
    expect(opts.onProgress).toBe(onProgress);
    expect('unsafeTestAllowlist' in opts).toBe(false);
    expect(Object.keys(opts).sort()).toEqual(['data', 'fetcher', 'onProgress']);
    expect(opts.data.vulnIndex).toBe(vulnIndex);
    expect(opts.data.wporg).toBeDefined();
    expect(opts.data.pageSpeed).toBeDefined();
  });

  it('works without a vulnerability snapshot or a PageSpeed key', async () => {
    const runAudit = vi.fn(async () => makeReport());
    const factory = createProductionRunnerFactory({ vulnSource: { current: () => undefined }, createFetcher: (() => ({}) as SafeFetcher) as never, runAudit: runAudit as never });
    await factory().run('https://example.com/', () => undefined);
    const opts = (runAudit.mock.calls[0] as unknown[])[1] as { data: { vulnIndex?: unknown } };
    expect(opts.data.vulnIndex).toBeUndefined();
  });
});


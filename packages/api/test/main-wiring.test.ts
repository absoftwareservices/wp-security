import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { buildIndex } from '@absoftware/wp-audit-core';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRuntime, type Runtime } from '../src/runtime.js';
import { createLogger } from '../src/logger.js';
import { createFakeBotCheck } from '../src/security/botcheck.js';
import { createMemoryMailer } from '../src/mail/mailer.js';
import { createMemoryLeadSink } from '../src/leads/sink.js';
import { emailHash } from '../src/security/hash.js';
import { runDeleteEmail } from '../src/delete-email.js';
import { openStore } from '../src/db/store.js';
import { baseEnv } from './helpers.js';
import { makeReport } from './report-fixture.js';

const open: Runtime[] = [];
afterEach(async () => {
  for (const r of open.splice(0)) await r.stop();
});

function env(extra: Record<string, string> = {}) {
  return { ...baseEnv, DATA_DIR: mkdtempSync(join(tmpdir(), 'wpa-rt-')), ...extra };
}

function overrides(extra: Record<string, unknown> = {}) {
  const lines: string[] = [];
  let clock = new Date('2026-12-13T10:00:00.000Z');
  return {
    lines,
    set: (d: Date) => (clock = d),
    o: {
      now: () => clock,
      logger: createLogger({ sink: (l: string) => lines.push(l) }),
      botCheck: createFakeBotCheck(true),
      mailer: createMemoryMailer(),
      leadSink: createMemoryLeadSink(),
      makeRunner: () => ({ run: async () => makeReport() }),
      setTimer: () => () => {},
      listen: async () => {},
      ...extra,
    },
  };
}

async function make(e: Record<string, string>, ov = overrides()) {
  const rt = await createRuntime(e, ov.o);
  open.push(rt);
  return { rt, ...ov };
}

describe('createRuntime', () => {
  const prod = { NODE_ENV: 'production', TURNSTILE_SECRET: 'ts-secret-value', RESEND_API_KEY: 'rk', LEAD_WEBHOOK_URL: 'https://hooks.example.com/lead', LEAD_WEBHOOK_TOKEN: 'lead-token-value' };

  it('refuses production without TURNSTILE_SECRET, RESEND_API_KEY, LEAD_WEBHOOK_URL or LEAD_WEBHOOK_TOKEN, naming only the variable', async () => {
    for (const missing of ['TURNSTILE_SECRET', 'RESEND_API_KEY', 'LEAD_WEBHOOK_URL', 'LEAD_WEBHOOK_TOKEN']) {
      const vars: Record<string, string> = { ...prod };
      delete vars[missing];
      let message = '';
      try {
        await createRuntime(env(vars), overrides().o);
      } catch (e) {
        message = String((e as Error).message);
      }
      expect(message, missing).toContain(missing);
      for (const value of ['ts-secret-value', 'rk', 'lead-token-value', 'hooks.example.com']) expect(message).not.toContain(value);
    }
    await expect(createRuntime({ ...env(), HASH_SECRET: '' }, overrides().o)).rejects.toThrow(/HASH_SECRET/);
    // with all four set, production starts
    const ok = await createRuntime(env(prod), overrides().o);
    await ok.stop();
  });

  it('outside production the lead webhook variables stay optional', async () => {
    const rt = await createRuntime(env(), overrides().o);
    await rt.stop();
  });

  it('starts, serves /healthz and stops within 1 s; stop closes the store', async () => {
    const { rt } = await make(env());
    await rt.start();
    const res = await rt.app.inject({ url: '/healthz' });
    expect(res.statusCode).toBe(200);
    const t = Date.now();
    await rt.stop();
    expect(Date.now() - t).toBeLessThan(1000);
    expect(() => rt.store.getMeta('x')).toThrow(); // closed
    await rt.stop(); // idempotent
  });

  it('outside production without a Turnstile secret the bot check refuses everyone and warns once', async () => {
    const ov = overrides({ botCheck: undefined });
    const { rt, lines } = await make(env(), ov);
    await rt.start();
    const res = await rt.app.inject({ method: 'POST', url: '/scan', payload: { url: 'https://example.com', consent: true, botToken: 'x' } });
    expect(res.statusCode).not.toBe(202);
    expect(res.statusCode).not.toBe(200);
    expect(lines.filter((l) => l.includes('bot_check_refuses_all')).length).toBe(1);
  });

  it('fails stale scans before listening', async () => {
    const e = env();
    const first = await make(e);
    first.rt.store.createScan({ id: 'a'.repeat(22), url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    await first.rt.stop();
    const order: string[] = [];
    const ov = overrides({
      listen: async () => {
        order.push('listen');
      },
    });
    const { rt } = await make(e, ov);
    const check = new Database(join(e.DATA_DIR, 'wp-audit.db'), { readonly: true });
    const row = check.prepare('select status from scans').get() as { status: string };
    check.close();
    expect(row.status).toBe('failed');
    await rt.start();
    expect(order).toEqual(['listen']);
  });

  it('never passes an allowlist to createLimits or the fetcher, whatever the environment', async () => {
    const createLimits = vi.fn((...a: unknown[]) => (realLimits as (...a: unknown[]) => unknown)(...a));
    const { createLimits: realLimits } = await import('../src/security/limits.js');
    const createFetcher = vi.fn((..._a: unknown[]) => ({}) as never);
    const runAudit = vi.fn(async () => makeReport());
    const hostile = {
      WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT: '127.0.0.1:8080',
      UNSAFE_TEST_ALLOWLIST: '127.0.0.1:8080',
      ALLOWLIST: 'localhost',
      TEST_ALLOWLIST: 'localhost',
    };
    const ov = overrides({ createLimits, createFetcher, runAudit, makeRunner: undefined });
    const { rt } = await make(env(hostile), ov);
    await rt.start();
    expect(createLimits).toHaveBeenCalledTimes(1);
    expect(createLimits.mock.calls[0]!.length).toBeLessThanOrEqual(3);
    expect(createLimits.mock.calls[0]![3]).toBeUndefined();
    const res = await rt.app.inject({ method: 'POST', url: '/scan', payload: { url: 'https://example.com', consent: true, botToken: 'x' } });
    expect(res.statusCode).toBe(202);
    await vi.waitFor(() => expect(createFetcher).toHaveBeenCalled());
    for (const c of createFetcher.mock.calls) expect(c).toHaveLength(0);
    // a local address is refused (no allowlist can have been introduced)
    const local = await rt.app.inject({ method: 'POST', url: '/scan', payload: { url: 'http://127.0.0.1:8080/', consent: true, botToken: 'x' } });
    expect(local.statusCode).toBe(400);
  });

  it('the expiry job removes a 31-day-old scan', async () => {
    const ov = overrides();
    const { rt, set } = await make(env(), ov);
    const id = 'b'.repeat(22);
    set(new Date('2026-11-12T10:00:00.000Z'));
    rt.store.createScan({ id, url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    rt.store.finishScan(id, makeReport());
    set(new Date('2026-12-13T10:00:00.000Z'));
    expect(rt.store.getScan(id)).toBeDefined();
    await rt.scheduler.runNow('expiry');
    expect(rt.store.getScan(id)).toBeUndefined();
  });

  it('the backup job writes a readable file and prunes to 7', async () => {
    const e = env();
    const { rt, set } = await make(e);
    for (let d = 1; d <= 9; d++) {
      set(new Date(`2026-12-${String(d).padStart(2, '0')}T03:00:00.000Z`));
      await rt.scheduler.runNow('backup');
    }
    const dir = join(e.DATA_DIR, 'backups');
    const files = readdirSync(dir).sort();
    expect(files).toEqual(['03', '04', '05', '06', '07', '08', '09'].map((d) => `2026-12-${d}.sqlite`));
    const db = new Database(join(dir, files[6]!), { readonly: true });
    expect(db.prepare('select count(*) c from scans').get()).toEqual({ c: 0 });
    db.close();
  });
});

const NOW = new Date('2026-12-13T10:00:00.000Z');
const DAY_MS = 86_400_000;
const sample = readFileSync(new URL('../../core/test/fixtures/wordfence-feed.sample.json', import.meta.url), 'utf8');
const sampleFeed = async () => Readable.from([Buffer.from(sample)]);

/** Writes a valid snapshot whose generatedAt is `ageMs` before NOW. */
async function seedSnapshot(dataDir: string, ageMs: number): Promise<void> {
  const index = await buildIndex(await sampleFeed(), new Date(NOW.getTime() - ageMs));
  mkdirSync(join(dataDir, 'vuln'), { recursive: true });
  writeFileSync(join(dataDir, 'vuln', 'vuln-index.json'), JSON.stringify(index));
}

function webhook() {
  const calls: Array<{ url: string; body: string; init: RequestInit }> = [];
  const http = (async (url: string, init: RequestInit) => {
    calls.push({ url, body: String(init.body), init });
    return new Response('ok');
  }) as unknown as typeof fetch;
  return { calls, http };
}

const alertLines = (lines: string[]) => lines.filter((l) => l.includes('"event":"alert"'));
const KEY = 'wf-key-SECRET';
const HOOK = 'https://hooks.example.com/x';

describe('staleness-alert', () => {
  async function setup(ageMs: number | undefined, extra: Record<string, string> = { WORDFENCE_API_KEY: KEY, ALERT_WEBHOOK_URL: HOOK }) {
    const e = env(extra);
    if (ageMs !== undefined) await seedSnapshot(e.DATA_DIR, ageMs);
    const w = webhook();
    const m = await make(e, overrides({ alertHttp: w.http }));
    return { ...m, w };
  }

  it('a fresh (1 day) snapshot gives no alert', async () => {
    const { rt, w, lines } = await setup(DAY_MS);
    await rt.scheduler.runNow('staleness-alert');
    expect(w.calls).toHaveLength(0);
    expect(alertLines(lines)).toHaveLength(0);
  });

  it('exactly 3 days gives no alert, 4 days gives one with the exact text, at error, posted as { text }', async () => {
    const three = await setup(3 * DAY_MS);
    await three.rt.scheduler.runNow('staleness-alert');
    expect(three.w.calls).toHaveLength(0);

    const { rt, w, lines, set } = await setup(4 * DAY_MS);
    await rt.scheduler.runNow('staleness-alert');
    expect(w.calls).toHaveLength(1);
    expect(w.calls[0]!.url).toBe(HOOK);
    expect(JSON.parse(w.calls[0]!.body)).toEqual({ text: 'vulnerability data is stale: 4 days old' });
    expect(w.calls[0]!.init.redirect).toBe('error');
    const logged = alertLines(lines);
    expect(logged).toHaveLength(1);
    expect(logged[0]).toContain('"level":"error"');
    expect(logged[0]).toContain('vulnerability data is stale: 4 days old');
    expect(lines.join('') + w.calls[0]!.body).not.toContain(KEY);

    // a second run within 24 h stays quiet; one after 24 h alerts again
    set(new Date(NOW.getTime() + 23 * 3600_000));
    await rt.scheduler.runNow('staleness-alert');
    expect(w.calls).toHaveLength(1);
    set(new Date(NOW.getTime() + 25 * 3600_000));
    await rt.scheduler.runNow('staleness-alert');
    expect(w.calls).toHaveLength(2);
    expect(JSON.parse(w.calls[1]!.body).text).toBe('vulnerability data is stale: 5 days old');
  });

  it('no snapshot with a key alerts; no key never alerts', async () => {
    const withKey = await setup(undefined);
    await withKey.rt.scheduler.runNow('staleness-alert');
    expect(withKey.w.calls).toHaveLength(1);
    expect(JSON.parse(withKey.w.calls[0]!.body).text).toContain('vulnerability data is stale');

    const noKey = await setup(undefined, { ALERT_WEBHOOK_URL: HOOK });
    await noKey.rt.scheduler.runNow('staleness-alert');
    expect(noKey.w.calls).toHaveLength(0);
    expect(alertLines(noKey.lines)).toHaveLength(0);
  });
});

describe('vuln-sync job', () => {
  it('success path writes the snapshot file and swaps the holder (healthz shows the date)', async () => {
    const e = env({ WORDFENCE_API_KEY: KEY });
    const feed = vi.fn(sampleFeed);
    const { rt } = await make(e, overrides({ feed: feed as never }));
    await rt.scheduler.runNow('vuln-sync');
    expect(feed).toHaveBeenCalledWith(KEY);
    expect(readFileSync(join(e.DATA_DIR, 'vuln', 'vuln-index.json'), 'utf8')).toContain('generatedAt');
    const health = await rt.app.inject({ url: '/healthz' });
    expect(health.json().vulnData.updatedAt).toBe(NOW.toISOString());
  });

  it('a failing feed does not leak the key and alerts with fixed text', async () => {
    const feed = vi.fn(async () => {
      throw new Error(`boom ${KEY}`);
    });
    const { rt, lines } = await make(env({ WORDFENCE_API_KEY: KEY }), overrides({ feed: feed as never }));
    await rt.scheduler.runNow('vuln-sync');
    expect(lines.join('')).not.toContain(KEY);
    expect(lines.join('')).toContain('Wordfence vulnerability sync failed');
  });

  it.each([
    ['key and no snapshot', undefined, true, true],
    ['key and a 2 day old snapshot', 2 * DAY_MS, true, true],
    ['key and a 2 hour old snapshot', 2 * 3600_000, true, false],
    ['no key', undefined, false, false],
  ])('runAtStart: %s', async (_n, ageMs, hasKey, runs) => {
    const e = env(hasKey ? { WORDFENCE_API_KEY: KEY } : {});
    if (ageMs !== undefined) await seedSnapshot(e.DATA_DIR, ageMs);
    const feed = vi.fn(sampleFeed);
    const { rt } = await make(e, overrides({ feed: feed as never }));
    await rt.start();
    await rt.scheduler.stop(); // waits for a started job
    expect(feed).toHaveBeenCalledTimes(runs ? 1 : 0);
  });

  it('without a key the job makes no request even when run by hand', async () => {
    const feed = vi.fn(sampleFeed);
    const { rt } = await make(env(), overrides({ feed: feed as never }));
    await rt.scheduler.runNow('vuln-sync');
    expect(feed).not.toHaveBeenCalled();
  });
});

describe('mail-retry job', () => {
  function pending(rt: Runtime, tag: string) {
    const id = tag.repeat(22);
    rt.store.createScan({ id, url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    rt.store.finishScan(id, makeReport());
    const addr = `${tag}@example.org`;
    rt.store.addEmailRequest({ id: `req-${tag}`, scanId: id, email: addr, emailHash: emailHash(baseEnv.HASH_SECRET, addr) });
    return { reqId: `req-${tag}`, addr };
  }

  it('retries a pending request and marks it sent; a gap-blocked one is not sent', async () => {
    const mailer = createMemoryMailer();
    const { rt } = await make(env(), overrides({ mailer }));
    const ready = pending(rt, 'm');
    const blocked = pending(rt, 'n');
    expect(rt.store.claimEmailAttempt(blocked.reqId, 1800)).toBe(true); // a send just tried, still inside the gap
    await rt.scheduler.runNow('mail-retry');
    expect(mailer.sent.map((m) => m.to)).toEqual([ready.addr]);
    expect(rt.store.pendingEmails().map((r) => r.id)).toEqual([blocked.reqId]);
  });
});

describe('lead-retry job', () => {
  function addLead(rt: Runtime) {
    const id = 'd'.repeat(22);
    rt.store.createScan({ id, url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    rt.store.finishScan(id, makeReport());
    rt.store.addLead({
      id: 'lead1', scanId: id, findingId: 'a', name: 'Secret Name', email: 'x@example.org', emailHash: emailHash(baseEnv.HASH_SECRET, 'x@example.org'),
      scanUrl: 'https://example.com/', scanScore: 70, findingTitle: 'T', findingSeverity: 'info', status: 'pending',
    } as never);
  }

  it('success forwards the lead and logs no warning', async () => {
    const leadSink = createMemoryLeadSink();
    const { rt, lines } = await make(env(), overrides({ leadSink }));
    addLead(rt);
    await rt.scheduler.runNow('lead-retry');
    expect(leadSink.sent).toHaveLength(1);
    expect(rt.store.pendingLeads()).toHaveLength(0);
    expect(lines.filter((l) => l.includes('"level":"warn"') && l.includes('lead_forward_failed'))).toHaveLength(0);
  });

  it('failure warns with counts only', async () => {
    const leadSink = createMemoryLeadSink();
    leadSink.forward = async () => false;
    const { rt, lines } = await make(env(), overrides({ leadSink }));
    addLead(rt);
    await rt.scheduler.runNow('lead-retry');
    const warn = lines.filter((l) => l.includes('lead_forward_failed'));
    expect(warn).toHaveLength(1);
    expect(warn[0]).toContain('"level":"warn"');
    expect(warn[0]).toContain('"pending":1');
    expect(warn[0]).toContain('"failed":1');
    const all = lines.join('\n');
    for (const secret of ['Secret Name', 'example.org', 'x@']) expect(all).not.toContain(secret);
  });
});

describe('directory and file modes', () => {
  it('forces the data directory and the backups directory to 0700 and new backups to 0600', async () => {
    const e = env();
    chmodSync(e.DATA_DIR, 0o755);
    mkdirSync(join(e.DATA_DIR, 'backups'), { mode: 0o755 });
    chmodSync(join(e.DATA_DIR, 'backups'), 0o755);
    const { rt } = await make(e);
    expect(statSync(e.DATA_DIR).mode & 0o777).toBe(0o700);
    await rt.scheduler.runNow('backup');
    expect(statSync(join(e.DATA_DIR, 'backups')).mode & 0o777).toBe(0o700);
    const [file] = readdirSync(join(e.DATA_DIR, 'backups'));
    expect(statSync(join(e.DATA_DIR, 'backups', file!)).mode & 0o777).toBe(0o600);
  });
});

describe('delete-email', () => {
  it('deletes rows and leads for one address only and prints only counts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wpa-del-'));
    mkdirSync(dir, { recursive: true });
    const secret = baseEnv.HASH_SECRET;
    const store = openStore(join(dir, 'wp-audit.db'));
    const id = 'c'.repeat(22);
    store.createScan({ id, url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    store.finishScan(id, makeReport());
    for (const addr of ['gone@example.org', 'stay@example.org']) {
      store.addEmailRequest({ id: `e-${addr}`, scanId: id, email: addr, emailHash: emailHash(secret, addr) });
      store.addLead({
        id: `l-${addr}`, scanId: id, findingId: 'a', name: 'N', email: addr, emailHash: emailHash(secret, addr),
        scanUrl: 'https://example.com/', scanScore: 70, findingTitle: 'T', findingSeverity: 'info', status: 'pending',
      } as never);
    }
    store.close();
    const out: string[] = [];
    const code = await runDeleteEmail([' Gone@Example.org '], { ...baseEnv, DATA_DIR: dir }, (l) => out.push(l));
    expect(code).toBe(0);
    expect(out.join('\n')).not.toContain('gone@');
    expect(out.join('\n').toLowerCase()).not.toContain('example.org');
    expect(out.join('\n')).toMatch(/emails: 1/);
    expect(out.join('\n')).toMatch(/leads: 1/);
    const s2 = openStore(join(dir, 'wp-audit.db'));
    expect(s2.pendingEmails().map((r) => r.email)).toEqual(['stay@example.org']);
    expect(s2.pendingLeads().map((r) => r.email)).toEqual(['stay@example.org']);
    s2.close();
    expect(await runDeleteEmail([], { ...baseEnv, DATA_DIR: dir }, () => {})).toBe(2);
  });
});

describe('backup job: start, failure and staleness', () => {
  const HOUR_MS = 3_600_000;
  const today = '2026-12-13.sqlite';

  it('runs at start when today has no backup file, and does not double-run when it has one', async () => {
    const e = env();
    const first = await make(e);
    await first.rt.start();
    await first.rt.scheduler.stop();
    expect(readdirSync(join(e.DATA_DIR, 'backups'))).toEqual([today]);
    const stamp = statSync(join(e.DATA_DIR, 'backups', today)).mtimeMs;
    await first.rt.stop();

    // A restart on the same day finds today's file and leaves it alone.
    utimesSync(join(e.DATA_DIR, 'backups', today), new Date(stamp - 5000), new Date(stamp - 5000));
    const before = statSync(join(e.DATA_DIR, 'backups', today)).mtimeMs;
    const second = await make(e);
    await second.rt.start();
    await second.rt.scheduler.stop();
    expect(statSync(join(e.DATA_DIR, 'backups', today)).mtimeMs).toBe(before);
    expect(readdirSync(join(e.DATA_DIR, 'backups'))).toEqual([today]);
  });

  it('a failed backup alerts once per 24 hours with fixed text, and still logs job_failed', async () => {
    const e = env({ ALERT_WEBHOOK_URL: HOOK });
    const w = webhook();
    const { rt, lines, set } = await make(e, overrides({ alertHttp: w.http }));
    writeFileSync(join(e.DATA_DIR, 'backups'), 'not a directory'); // makes every backup attempt fail
    await rt.scheduler.runNow('backup');
    expect(w.calls.map((c) => JSON.parse(c.body))).toEqual([{ text: 'backup failed' }]);
    expect(lines.filter((l) => l.includes('job_failed') && l.includes('"job":"backup"'))).toHaveLength(1);
    expect(lines.join('')).not.toContain(e.DATA_DIR);
    set(new Date(NOW.getTime() + 23 * HOUR_MS));
    await rt.scheduler.runNow('backup');
    expect(w.calls).toHaveLength(1);
    set(new Date(NOW.getTime() + 25 * HOUR_MS));
    await rt.scheduler.runNow('backup');
    expect(w.calls).toHaveLength(2);
  });

  it('stale backups (newest over 36 hours old) alert with the same text and share the 24 hour limit', async () => {
    const e = env({ ALERT_WEBHOOK_URL: HOOK });
    const w = webhook();
    const { rt, set } = await make(e, overrides({ alertHttp: w.http }));
    const dir = join(e.DATA_DIR, 'backups');
    mkdirSync(dir, { recursive: true });
    const file = join(dir, '2026-12-10.sqlite');
    writeFileSync(file, 'x');
    const at = (ms: number) => utimesSync(file, new Date(ms), new Date(ms));
    at(NOW.getTime() - 35 * HOUR_MS);
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(0);
    at(NOW.getTime() - 37 * HOUR_MS);
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls.map((c) => JSON.parse(c.body))).toEqual([{ text: 'backup failed' }]);
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(1);
    // no backup at all: quiet for a young process, an alert once it has been up over 36 hours
    const bare = await make(env({ ALERT_WEBHOOK_URL: HOOK }), overrides({ alertHttp: w.http }));
    await bare.rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(1);
    bare.set(new Date(NOW.getTime() + 37 * HOUR_MS));
    await bare.rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(2);
    set(NOW);
  });
});

describe('lead-retry alert', () => {
  const HOUR_MS = 3_600_000;
  function addStuckLead(rt: Runtime) {
    const id = 'f'.repeat(22);
    rt.store.createScan({ id, url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    rt.store.finishScan(id, makeReport());
    rt.store.addLead({
      id: 'lead-stuck', scanId: id, findingId: 'a', name: 'Secret Name', email: 'x@example.org', emailHash: emailHash(baseEnv.HASH_SECRET, 'x@example.org'),
      scanUrl: 'https://example.com/', scanScore: 70, findingTitle: 'T', findingSeverity: 'info', status: 'pending',
    } as never);
  }

  it('alerts only after a lead has been pending over an hour, once per 24 hours, with a status and no lead data', async () => {
    const leadSink = createMemoryLeadSink();
    leadSink.fail = true;
    leadSink.failStatus = 401;
    const w = webhook();
    const { rt, lines, set } = await make(env({ ALERT_WEBHOOK_URL: HOOK }), overrides({ leadSink, alertHttp: w.http }));
    addStuckLead(rt);
    set(new Date(NOW.getTime() + 30 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(0); // pending only 30 minutes
    expect(lines.filter((l) => l.includes('lead_forward_failed'))[0]).toContain('"status":401');

    set(new Date(NOW.getTime() + 61 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(1);
    expect(JSON.parse(w.calls[0]!.body).text).toBe('lead forwarding is failing: 1 pending (last status 401)');
    const all = lines.join('\n') + w.calls[0]!.body;
    for (const secret of ['Secret Name', 'example.org', 'x@']) expect(all).not.toContain(secret);

    set(new Date(NOW.getTime() + 61 * 60_000 + 23 * HOUR_MS));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(1);
    set(new Date(NOW.getTime() + 61 * 60_000 + 25 * HOUR_MS));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(2);
  });

  it('without status information the alert is exactly the fixed text', async () => {
    const leadSink = createMemoryLeadSink();
    leadSink.forward = async () => false; // no lastStatus reporting at all
    delete (leadSink as { lastStatus?: unknown }).lastStatus;
    const w = webhook();
    const { rt, set } = await make(env({ ALERT_WEBHOOK_URL: HOOK }), overrides({ leadSink, alertHttp: w.http }));
    addStuckLead(rt);
    set(new Date(NOW.getTime() + 2 * HOUR_MS));
    await rt.scheduler.runNow('lead-retry');
    expect(JSON.parse(w.calls[0]!.body).text).toBe('lead forwarding is failing: 1 pending');
  });

  it('a forwarded lead raises no alert', async () => {
    const w = webhook();
    const { rt, set } = await make(env({ ALERT_WEBHOOK_URL: HOOK }), overrides({ alertHttp: w.http }));
    addStuckLead(rt);
    set(new Date(NOW.getTime() + 2 * HOUR_MS));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(0);
  });
});

describe('vuln-sync follow-up after failure', () => {
  function capture() {
    const timers: Array<{ fn: () => void; ms: number; cancelled: boolean }> = [];
    const setTimer = (fn: () => void, ms: number) => {
      const t = { fn, ms, cancelled: false };
      timers.push(t);
      return () => {
        t.cancelled = true;
      };
    };
    return { timers, setTimer, live: () => timers.filter((t) => !t.cancelled) };
  }

  it('a failed sync schedules a follow-up in 1 hour; a rate limit follows the recorded backoff, capped at 12 hours', async () => {
    const cap = capture();
    const feed = vi.fn(async () => {
      throw new Error('x');
    });
    const { rt } = await make(env({ WORDFENCE_API_KEY: KEY }), overrides({ feed: feed as never, setTimer: cap.setTimer }));
    await rt.scheduler.runNow('vuln-sync');
    const retry = cap.live().filter((t) => t.ms === 3_600_000);
    expect(retry).toHaveLength(1);
    // the follow-up runs the sync again (and, failing again, schedules the next one)
    retry[0]!.fn();
    await rt.scheduler.stop();
    expect(feed).toHaveBeenCalledTimes(2);
  });

  it('rate limited: the delay is the recorded backoff within 1 to 12 hours', async () => {
    const { FeedRateLimitedError } = await import('@absoftware/wp-audit-core');
    const cap = capture();
    const feed = vi.fn(async () => {
      throw new FeedRateLimitedError();
    });
    const { rt } = await make(env({ WORDFENCE_API_KEY: KEY }), overrides({ feed: feed as never, setTimer: cap.setTimer }));
    rt.store.setMeta('vuln.rateLimitCount', '4'); // next backoff: 2^4 hours, capped at 12
    await rt.scheduler.runNow('vuln-sync');
    expect(cap.live().map((t) => t.ms)).toContain(12 * 3_600_000);
  });

  it('a successful sync schedules no follow-up', async () => {
    const cap = capture();
    const { rt } = await make(env({ WORDFENCE_API_KEY: KEY }), overrides({ feed: sampleFeed as never, setTimer: cap.setTimer }));
    await rt.scheduler.runNow('vuln-sync');
    expect(cap.timers).toHaveLength(0); // the scheduler was never started: no regular timers, no follow-up
  });
});

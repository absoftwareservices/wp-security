import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { buildIndex } from '@absoftware/wp-audit-core';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRuntime, describeStartupFailure, MissingSecretError, type Runtime } from '../src/runtime.js';
import { ConfigError } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { createFakeBotCheck } from '../src/security/botcheck.js';
import { createMemoryMailer } from '../src/mail/mailer.js';
import { createMemoryLeadSink } from '../src/leads/sink.js';
import { emailHash, hashToken } from '../src/security/hash.js';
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
  it('deletes the scans, links, requests and leads of one address only and prints only counts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wpa-del-'));
    mkdirSync(dir, { recursive: true });
    const secret = baseEnv.HASH_SECRET;
    const store = openStore(join(dir, 'wp-audit.db'));
    const token = 'T'.repeat(43);
    for (const [tag, addr] of [['c', 'gone@example.org'], ['d', 'stay@example.org']] as const) {
      const id = tag.repeat(22);
      store.createScan({ id, url: `https://${tag}.example.com/`, hostKey: `${tag}.example.com`, ipHash: 'h', toolVersion: '1', status: 'queued' });
      store.finishScan(id, makeReport());
      store.createReportLink({ tokenHash: hashToken(tag === 'c' ? token : 'U'.repeat(43)), scanId: id, expiresAt: '2027-01-01T00:00:00.000Z' });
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
    expect(out).toEqual(['deleted: scans: 1, email requests: 1, leads: 1']);
    expect(out.join('\n')).not.toContain('gone@');
    expect(out.join('\n').toLowerCase()).not.toContain('example.org');
    const s2 = openStore(join(dir, 'wp-audit.db'));
    expect(s2.getReportByToken(token)).toBeUndefined();
    expect(s2.getScan('c'.repeat(22))).toBeUndefined();
    expect(s2.getScan('d'.repeat(22))).toBeDefined();
    expect(s2.pendingEmails().map((r) => r.email)).toEqual(['stay@example.org']);
    expect(s2.pendingLeads().map((r) => r.email)).toEqual(['stay@example.org']);
    s2.close();
    // idempotent
    const again: string[] = [];
    expect(await runDeleteEmail(['gone@example.org'], { ...baseEnv, DATA_DIR: dir }, (l) => again.push(l))).toBe(0);
    expect(again).toEqual(['deleted: scans: 0, email requests: 0, leads: 0']);
    expect(await runDeleteEmail([], { ...baseEnv, DATA_DIR: dir }, () => {})).toBe(2);
  });
});

describe('describeStartupFailure', () => {
  it('names the error and its code but never the message', () => {
    const e = Object.assign(new Error('EACCES: permission denied, mkdir /secret/path hunter2'), { code: 'EACCES' });
    const text = describeStartupFailure(e);
    expect(text).toBe('Failed to start (Error, EACCES)');
    expect(text).not.toContain('hunter2');
    expect(describeStartupFailure(new TypeError('x'))).toBe('Failed to start (TypeError, unknown)');
    expect(describeStartupFailure('a string with hunter2')).toBe('Failed to start (unknown, unknown)');
    expect(describeStartupFailure(Object.assign(new Error('m'), { code: 'bad code with spaces hunter2' }))).toBe('Failed to start (Error, unknown)');
  });

  it('keeps the variable-name-only text for configuration errors', () => {
    expect(describeStartupFailure(new ConfigError(['HASH_SECRET']))).toBe('Invalid configuration: HASH_SECRET');
    expect(describeStartupFailure(new MissingSecretError('RESEND_API_KEY'))).toBe('Missing required environment variable: RESEND_API_KEY');
  });
});

const H = 3600_000;
const T0 = new Date('2026-12-13T10:00:00.000Z');
const at = (ms: number) => new Date(T0.getTime() + ms);

describe('backup alert paths', () => {
  async function setup() {
    const e = env({ ALERT_WEBHOOK_URL: HOOK });
    const w = webhook();
    const m = await make(e, overrides({ alertHttp: w.http }));
    return { ...m, w, dir: join(e.DATA_DIR, 'backups') };
  }
  const texts = (w: ReturnType<typeof webhook>) => w.calls.map((c) => JSON.parse(c.body).text);

  /** Makes the backup job fail: a regular file where the backups directory should be. */
  function breakBackups(dir: string) {
    rmSync(dir, { recursive: true, force: true });
    writeFileSync(dir, 'not a directory');
  }

  it('a failing backup raises one "backup failed" alert; a second failure within 24 h raises none, one after 24 h does', async () => {
    const { rt, w, dir, set } = await setup();
    breakBackups(dir);
    await rt.scheduler.runNow('backup');
    expect(texts(w)).toEqual(['backup failed']);
    set(at(23 * H));
    await rt.scheduler.runNow('backup');
    expect(texts(w)).toEqual(['backup failed']);
    set(at(25 * H));
    await rt.scheduler.runNow('backup');
    expect(texts(w)).toEqual(['backup failed', 'backup failed']);
  });

  it('a healthy backup raises no alert', async () => {
    const { rt, w, lines } = await setup();
    await rt.scheduler.runNow('backup');
    expect(w.calls).toHaveLength(0);
    expect(alertLines(lines)).toHaveLength(0);
  });

  it('runAtStart: backs up at start when today\'s file is missing, not when it exists', async () => {
    const missing = env();
    const a = await make(missing);
    await a.rt.start();
    await a.rt.scheduler.stop();
    expect(readdirSync(join(missing.DATA_DIR, 'backups'))).toEqual(['2026-12-13.sqlite']);

    const present = env();
    mkdirSync(join(present.DATA_DIR, 'backups'), { recursive: true });
    writeFileSync(join(present.DATA_DIR, 'backups', '2026-12-13.sqlite'), 'sentinel');
    const b = await make(present);
    await b.rt.start();
    await b.rt.scheduler.stop();
    expect(readFileSync(join(present.DATA_DIR, 'backups', '2026-12-13.sqlite'), 'utf8')).toBe('sentinel'); // not overwritten
  });

  it('a newest backup older than 36 h raises the staleness alert once a day; a fresh one raises none', async () => {
    const { rt, w, dir, set } = await setup();
    await rt.scheduler.runNow('backup');
    const [file] = readdirSync(dir);
    const mtime = statSync(join(dir, file!)).mtimeMs; // the file system's clock; the fake clock is compared against it
    set(new Date(mtime + 35 * H));
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(0);
    set(new Date(mtime + 37 * H));
    await rt.scheduler.runNow('backup-staleness');
    expect(texts(w)).toEqual(['backup failed']);
    set(new Date(mtime + 40 * H)); // same day window
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(1);
    set(new Date(mtime + 62 * H)); // more than 24 h after the first alert
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(2);
  });

  it('with no backup at all, a young process stays quiet and one older than 36 h alerts', async () => {
    const { rt, w, set } = await setup();
    set(at(35 * H));
    await rt.scheduler.runNow('backup-staleness');
    expect(w.calls).toHaveLength(0);
    set(at(37 * H));
    await rt.scheduler.runNow('backup-staleness');
    expect(texts(w)).toEqual(['backup failed']);
  });
});

describe('lead forwarding alert', () => {
  function addLead(rt: Runtime) {
    const id = 'e'.repeat(22);
    rt.store.createScan({ id, url: 'https://example.com/', hostKey: 'example.com', ipHash: 'h', toolVersion: '1', status: 'queued' });
    rt.store.finishScan(id, makeReport());
    rt.store.addLead({
      id: 'lead-stale', scanId: id, findingId: 'a', name: 'Secret Name', email: 'x@example.org', emailHash: emailHash(baseEnv.HASH_SECRET, 'x@example.org'),
      scanUrl: 'https://example.com/', scanScore: 70, findingTitle: 'T', findingSeverity: 'info', status: 'pending',
    } as never);
  }
  async function setup(sink = createMemoryLeadSink()) {
    const w = webhook();
    const m = await make(env({ ALERT_WEBHOOK_URL: HOOK }), overrides({ alertHttp: w.http, leadSink: sink }));
    return { ...m, w, sink };
  }
  const texts = (w: ReturnType<typeof webhook>) => w.calls.map((c) => JSON.parse(c.body).text);

  it('a lead pending over an hour raises one alert with the count and last status and no lead data; none for a fresh lead', async () => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    sink.failStatus = 503;
    const { rt, w, set } = await setup(sink);
    addLead(rt); // created at T0
    set(at(30 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(0); // fresh: pending for 30 minutes only
    set(at(61 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(texts(w)).toEqual(['lead forwarding is failing: 1 pending (last status 503)']);
    const body = w.calls[0]!.body;
    for (const secret of ['Secret Name', 'example.org', 'x@', 'example.com', 'lead-stale']) expect(body).not.toContain(secret);
    // dedupe: another run inside 24 h raises none
    set(at(90 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(1);
    set(at(26 * H));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(2);
  });

  it('a network failure is reported as such', async () => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    const { rt, w, set } = await setup(sink);
    addLead(rt);
    set(at(2 * H));
    await rt.scheduler.runNow('lead-retry');
    expect(texts(w)).toEqual(['lead forwarding is failing: 1 pending (last status network)']);
  });

  it.each([401, 403, 407])('a %i answer stays pending and still raises the "lead forwarding is failing" alert with the status, then delivers once fixed', async (status) => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    sink.failStatus = status;
    const { rt, w, set } = await setup(sink);
    addLead(rt);
    set(at(30 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(0);
    expect(rt.store.pendingLeads()).toHaveLength(1);
    expect(rt.store.failedLeadsToAlert()).toEqual([]);
    set(at(61 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(texts(w)).toEqual([`lead forwarding is failing: 1 pending (last status ${status})`]);
    sink.fail = false; // operator fixed the token
    set(at(90 * 60_000));
    await rt.scheduler.runNow('lead-retry');
    expect(sink.sent).toHaveLength(1);
    expect(rt.store.pendingLeads()).toHaveLength(0);
  });

  it.each([400, 422])('a permanent %i failure raises one fixed alert per lead without lead data, is never counted as pending, and is not retried', async (status) => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    sink.failStatus = status;
    const { rt, w, set } = await setup(sink);
    addLead(rt);
    await rt.scheduler.runNow('lead-retry');
    expect(texts(w)).toEqual([`a lead was refused by the receiver and will not be retried (status ${status})`]);
    const body = w.calls[0]!.body;
    for (const secret of ['Secret Name', 'example.org', 'x@', 'example.com', 'lead-stale']) expect(body).not.toContain(secret);
    set(at(3 * H));
    sink.fail = false;
    await rt.scheduler.runNow('lead-retry');
    set(at(30 * H));
    await rt.scheduler.runNow('lead-retry');
    expect(w.calls).toHaveLength(1); // one alert per lead, no pending-lead alert
    expect(sink.sent).toHaveLength(0); // never retried
    expect(rt.store.pendingLeads()).toHaveLength(0);
  });

  it('no alert while forwarding succeeds, even for an old lead', async () => {
    const { rt, w, sink, set } = await setup();
    addLead(rt);
    set(at(3 * H));
    await rt.scheduler.runNow('lead-retry');
    expect(sink.sent).toHaveLength(1);
    expect(w.calls).toHaveLength(0);
  });
});

describe('vuln-sync retry and alert dedupe', () => {
  function fakeTimers() {
    const timers: Array<{ fn: () => void; ms: number; cancelled: boolean }> = [];
    const setTimer = (fn: () => void, ms: number) => {
      const t = { fn, ms, cancelled: false };
      timers.push(t);
      return () => {
        t.cancelled = true;
      };
    };
    return { setTimer, live: () => timers.filter((t) => !t.cancelled) };
  }
  const failing = () => {
    throw new Error('boom');
  };

  it('repeated failures back off 1, 2, 4, 8 then 12 h; a success resets to 1 h', async () => {
    const ft = fakeTimers();
    let ok = false;
    const feed = vi.fn(async () => {
      if (!ok) failing();
      return sampleFeed();
    });
    const w = webhook();
    const { rt, set } = await make(env({ WORDFENCE_API_KEY: KEY, ALERT_WEBHOOK_URL: HOOK }), overrides({ feed: feed as never, setTimer: ft.setTimer, alertHttp: w.http }));
    const followUp = () => ft.live().filter((t) => t.ms !== DAY_MS).map((t) => t.ms / H);
    let clock = 0;
    const seq: number[][] = [];
    for (let i = 0; i < 7; i++) {
      set(at(clock));
      await rt.scheduler.runNow('vuln-sync');
      seq.push(followUp());
      clock += 13 * H;
    }
    expect(seq).toEqual([[1], [2], [4], [8], [12], [12], [12]]);
    ok = true;
    await rt.scheduler.runNow('vuln-sync');
    expect(followUp()).toEqual([]); // success: no follow-up
    ok = false;
    // a fresh failure after the success starts again at 1 h
    set(at(clock + 2 * DAY_MS));
    await rt.scheduler.runNow('vuln-sync');
    expect(followUp()).toEqual([1]);
  });

  it('a follow-up fires the job again and the sync alert goes out once per day', async () => {
    const ft = fakeTimers();
    const feed = vi.fn(async () => failing());
    const w = webhook();
    const { rt, set } = await make(env({ WORDFENCE_API_KEY: KEY, ALERT_WEBHOOK_URL: HOOK }), overrides({ feed: feed as never, setTimer: ft.setTimer, alertHttp: w.http }));
    await rt.scheduler.runNow('vuln-sync');
    const retry = ft.live().find((t) => t.ms === H)!;
    expect(retry).toBeDefined();
    set(at(H));
    retry.fn(); // the one-off follow-up
    await rt.scheduler.stop();
    expect(feed).toHaveBeenCalledTimes(2);
    await vi.waitFor(() => expect(w.calls).toHaveLength(1)); // two failures within a day, one alert
    expect(JSON.parse(w.calls[0]!.body).text).toBe('Wordfence vulnerability sync failed (unknown); the last good snapshot is still in use.');
  });

  it('a failure more than a day later alerts again', async () => {
    const feed = vi.fn(async () => failing());
    const w = webhook();
    const { rt, set } = await make(env({ WORDFENCE_API_KEY: KEY, ALERT_WEBHOOK_URL: HOOK }), overrides({ feed: feed as never, alertHttp: w.http }));
    await rt.scheduler.runNow('vuln-sync');
    await vi.waitFor(() => expect(w.calls).toHaveLength(1));
    set(at(23 * H));
    await rt.scheduler.runNow('vuln-sync');
    await new Promise((r) => setTimeout(r, 20));
    expect(w.calls).toHaveLength(1);
    set(at(25 * H));
    await rt.scheduler.runNow('vuln-sync');
    await vi.waitFor(() => expect(w.calls).toHaveLength(2));
  });
});

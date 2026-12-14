import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import Database from 'better-sqlite3';
import { loadConfig } from '../src/config.js';
import { openStore } from '../src/db/store.js';
import { createLimits } from '../src/security/limits.js';

const HOUR = 3_600_000;
const secret = 'h'.repeat(40);
const env = {
  PUBLIC_BASE_URL: 'https://api.example.test',
  WEBSITE_ORIGIN: 'https://www.example.test',
  MAIL_FROM: 'a@example.test',
  HASH_SECRET: secret,
  DATA_DIR: '/data',
};
const mkCfg = (extra: Record<string, string> = {}) => loadConfig({ ...env, ...extra });

function setup(extra: Record<string, string> = {}, opts?: { unsafeTestAllowlist?: string[] }) {
  let clock = new Date('2026-12-13T10:00:00.000Z');
  const now = () => clock;
  const store = openStore(':memory:', now);
  const limits = createLimits(store, mkCfg(extra), now, opts);
  return { store, limits, advance: (ms: number) => (clock = new Date(clock.getTime() + ms)) };
}

describe('scan limits', () => {
  it('refuses the 6th scan from one IP in an hour and allows it again later', () => {
    const { limits, advance } = setup();
    for (let i = 0; i < 5; i++) expect(limits.checkScanRequest({ ip: '203.0.113.5', hostKey: `s${i}.test` })).toEqual({ ok: true });
    const r = limits.checkScanRequest({ ip: '203.0.113.5', hostKey: 's9.test' });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.reason).toBe('ip_hourly');
      expect(Number.isInteger(r.retryAfterSec)).toBe(true);
      expect(r.retryAfterSec).toBeGreaterThan(0);
      expect(r.retryAfterSec).toBeLessThanOrEqual(3600);
    }
    advance(HOUR + 1000);
    expect(limits.checkScanRequest({ ip: '203.0.113.5', hostKey: 's9.test' })).toEqual({ ok: true });
  });

  it('gives ip_daily on the 21st scan in a day', () => {
    const { limits, advance } = setup();
    let last: ReturnType<typeof limits.checkScanRequest> = { ok: true };
    for (let i = 0; i < 21; i++) {
      last = limits.checkScanRequest({ ip: '203.0.113.5', hostKey: `d${i}.test` });
      if (i < 20) expect(last).toEqual({ ok: true });
      advance(40 * 60_000);
    }
    expect(last.ok).toBe(false);
    if (!last.ok) {
      expect(last.reason).toBe('ip_daily');
      expect(last.retryAfterSec).toBeGreaterThan(0);
      expect(last.retryAfterSec).toBeLessThanOrEqual(86_400);
    }
  });

  it('caps one domain at 3 an hour across clients', () => {
    const { limits } = setup();
    for (const ip of ['1.1.1.1', '2.2.2.2', '3.3.3.3']) expect(limits.checkScanRequest({ ip, hostKey: 'victim.test' })).toEqual({ ok: true });
    const r = limits.checkScanRequest({ ip: '4.4.4.4', hostKey: 'victim.test' });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe('domain_hourly');
  });

  it('shares one count between www and bare host', () => {
    const { limits } = setup();
    const p = limits.parseTarget('www.example.com');
    const q = limits.parseTarget('example.com');
    expect(p.ok && q.ok && p.hostKey === q.hostKey).toBe(true);
  });

  it('email and lead limits', () => {
    const { limits, advance } = setup();
    for (let i = 0; i < 3; i++) expect(limits.checkEmailRequest({ ip: `9.9.9.${i}`, emailHash: 'abc' })).toEqual({ ok: true });
    const e = limits.checkEmailRequest({ ip: '9.9.9.9', emailHash: 'abc' });
    expect(e.ok).toBe(false);
    if (!e.ok) expect(e.retryAfterSec).toBeGreaterThan(0);
    for (let i = 0; i < 3; i++) expect(limits.checkEmailRequest({ ip: '8.8.8.8', emailHash: `h${i}` })).toEqual({ ok: true });
    expect(limits.checkEmailRequest({ ip: '8.8.8.8', emailHash: 'h9' }).ok).toBe(false);
    for (let i = 0; i < 5; i++) expect(limits.checkLead({ ip: '7.7.7.7' })).toEqual({ ok: true });
    expect(limits.checkLead({ ip: '7.7.7.7' }).ok).toBe(false);
    advance(HOUR + 1000);
    expect(limits.checkLead({ ip: '7.7.7.7' })).toEqual({ ok: true });
  });
});

describe('parseTarget', () => {
  const { limits } = setup({ DENY_DOMAINS: 'blocked.test' });
  const FAIL = { ok: false };

  it.each([
    'http://169.254.169.254/',
    'http://localhost/',
    'http://127.1/',
    'http://0x7f.0.0.1/',
    'http://2130706433/',
    'http://[::1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://user:pass@example.com/',
    'ftp://example.com/',
    'http://example.com:8080/',
    'javascript:alert(1)',
    'https://example.com/' + 'a'.repeat(3000),
    42,
    null,
    undefined,
    {},
    'blocked.test',
    'www.blocked.test',
    'a.b.blocked.test',
    'https://BLOCKED.test./x',
  ])('refuses %s with the identical failure', (input) => {
    expect(limits.parseTarget(input)).toEqual(FAIL);
    expect(Object.keys(limits.parseTarget(input))).toEqual(['ok']);
  });

  it('normalises as core does', () => {
    expect(limits.parseTarget('example.com')).toEqual({ ok: true, url: 'https://example.com/', hostKey: 'example.com' });
    expect(limits.parseTarget('https://Example.com/path?x=1')).toEqual({ ok: true, url: 'https://example.com/path/', hostKey: 'example.com' });
    expect(limits.parseTarget('https://WWW.Example.com/')).toMatchObject({ ok: true, hostKey: 'example.com' });
  });

  it('matches deny entries on host boundaries only', () => {
    expect(limits.parseTarget('notblocked.test').ok).toBe(true);
  });

  it('refuses the loopback test server without the allowlist and accepts the exact entry with it', () => {
    const url = 'http://127.0.0.1:43210/';
    expect(setup().limits.parseTarget(url)).toEqual(FAIL);
    const ok = setup({}, { unsafeTestAllowlist: ['127.0.0.1:43210'] }).limits.parseTarget(url);
    expect(ok.ok).toBe(true);
    expect(setup({}, { unsafeTestAllowlist: ['127.0.0.1:43210'] }).limits.parseTarget('http://127.0.0.1:43211/')).toEqual(FAIL);
  });

  it('Config has no allowlist field and loadConfig ignores such an env var', () => {
    const cfg = mkCfg({ UNSAFE_TEST_ALLOWLIST: '127.0.0.1:1', ALLOWLIST: '127.0.0.1:1' });
    expect(Object.keys(cfg).join(' ').toLowerCase()).not.toContain('allowlist');
  });
});

describe('stored keys', () => {
  it('contain no raw IP, domain or email', () => {
    const dir = mkdtempSync(join(tmpdir(), 'limits-keys-'));
    const path = join(dir, 'k.db');
    const store = openStore(path);
    const limits = createLimits(store, mkCfg());
    limits.checkScanRequest({ ip: '203.0.113.5', hostKey: 'example.com' });
    limits.checkEmailRequest({ ip: '203.0.113.5', emailHash: 'deadbeef' });
    limits.checkLead({ ip: '203.0.113.5' });
    const db = new Database(path, { readonly: true });
    const keys = (db.prepare('SELECT key FROM limits').all() as { key: string }[]).map((r) => r.key);
    db.close();
    rmSync(dir, { recursive: true, force: true });
    expect(keys.length).toBeGreaterThan(0);
    for (const k of keys) {
      expect(k).not.toContain('203.0.113.5');
      expect(k).not.toContain('example.com');
    }
  });
});

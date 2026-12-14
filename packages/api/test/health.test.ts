import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { buildIndex } from '@absoftware/wp-audit-core';
import { describe, expect, it } from 'vitest';
import { makeHarness } from './helpers.js';

const sample = readFileSync(new URL('../../core/test/fixtures/wordfence-feed.sample.json', import.meta.url), 'utf8');
const at = (iso: string) => buildIndex(Readable.from([Buffer.from(sample)]), new Date(iso));
const KEY = { WORDFENCE_API_KEY: 'k'.repeat(20) };

describe('GET /healthz vulnData', () => {
  it('fresh snapshot: 200, stale false', async () => {
    const h = makeHarness({ env: KEY });
    h.vulnHolder.replace(await at('2026-12-12T10:00:00.000Z'));
    const res = await h.app.inject({ url: '/healthz' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({
      ok: true,
      version: '9.9.9',
      vulnData: { configured: true, updatedAt: '2026-12-12T10:00:00.000Z', ageDays: 1, stale: false },
    });
  });

  it('4-day-old snapshot: 503 every time, route is silent and read-only', async () => {
    const h = makeHarness({ env: KEY });
    h.vulnHolder.replace(await at('2026-12-09T10:00:00.000Z'));
    const dump = () => JSON.stringify(h.rawDb.prepare('SELECT k, v FROM meta ORDER BY k').all());
    const before = dump();
    for (let i = 0; i < 5; i++) {
      const res = await h.app.inject({ url: '/healthz' });
      expect(res.statusCode).toBe(503);
      expect(res.json().ok).toBe(false);
      expect(res.json().vulnData.stale).toBe(true);
    }
    expect(h.lines).toEqual([]);
    expect(dump()).toBe(before);
  });

  it('key but no snapshot: 503 stale', async () => {
    const h = makeHarness({ env: KEY });
    const res = await h.app.inject({ url: '/healthz' });
    expect(res.statusCode).toBe(503);
    expect(res.json().vulnData).toEqual({ configured: true, stale: true });
  });

  it('no key: 200 with configured false, not stale', async () => {
    const h = makeHarness();
    const res = await h.app.inject({ url: '/healthz' });
    expect(res.statusCode).toBe(200);
    expect(res.json().vulnData).toEqual({ configured: false, stale: false });
  });

  // The harness clock is 2026-12-13T10:00:00Z.
  it.each([
    ['exactly 3 days', '2026-12-10T10:00:00.000Z', 200, false],
    ['just over 3 days', '2026-12-10T09:59:00.000Z', 503, true],
    ['a future generatedAt', '2026-12-20T10:00:00.000Z', 200, false],
  ])('boundary: %s', async (_n, iso, status, stale) => {
    const h = makeHarness({ env: KEY });
    h.vulnHolder.replace(await at(iso));
    const res = await h.app.inject({ url: '/healthz' });
    expect(res.statusCode).toBe(status);
    expect(res.json().vulnData.stale).toBe(stale);
  });
});

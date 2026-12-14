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

  it('4-day-old snapshot: 503, stale true, sends no alert', async () => {
    const h = makeHarness({ env: KEY });
    h.vulnHolder.replace(await at('2026-12-09T10:00:00.000Z'));
    const res = await h.app.inject({ url: '/healthz' });
    expect(res.statusCode).toBe(503);
    expect(res.json().ok).toBe(false);
    expect(res.json().vulnData.stale).toBe(true);
    // The route only reads: AppDeps has no alert channel to send on.
    expect(h.deps).not.toHaveProperty('alert');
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
});

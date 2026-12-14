import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { buildIndex, parseIndex } from '@absoftware/wp-audit-core';
import { describe, expect, it } from 'vitest';
import { makeHarness } from './helpers.js';

const sample = readFileSync(new URL('../../core/test/fixtures/wordfence-feed.sample.json', import.meta.url), 'utf8');
const index = () => buildIndex(Readable.from([Buffer.from(sample)]), new Date('2026-12-13T09:00:00.000Z'));

describe('GET /vuln-index.json', () => {
  it('is the fixed 404 when publicVulnIndex is false, even with a snapshot', async () => {
    const h = makeHarness();
    h.vulnHolder.replace(await index());
    const res = await h.app.inject({ url: '/vuln-index.json' });
    const unknown = await h.app.inject({ url: '/nope' });
    expect(res.statusCode).toBe(404);
    expect(res.body).toBe(unknown.body);
  });

  it('serves the snapshot with every notice when on', async () => {
    const h = makeHarness({ env: { PUBLIC_VULN_INDEX: 'true' } });
    const idx = await index();
    h.vulnHolder.replace(idx);
    const res = await h.app.inject({ url: '/vuln-index.json' });
    expect(res.statusCode).toBe(200);
    expect(res.headers['cache-control']).toBe('public, max-age=3600');
    expect(res.headers['content-type']).toContain('application/json');
    const parsed = parseIndex(JSON.parse(res.body));
    expect(parsed).toEqual(idx);
    expect(res.body).toBe(JSON.stringify(idx));
    expect(parsed.notices).toEqual(idx.notices);
    expect(parsed.notices.length).toBeGreaterThan(0);
  });

  it('is 404 when on but there is no snapshot', async () => {
    const h = makeHarness({ env: { PUBLIC_VULN_INDEX: 'true' } });
    expect((await h.app.inject({ url: '/vuln-index.json' })).statusCode).toBe(404);
  });
});

import { describe, expect, it } from 'vitest';
import { buildSnapshot, detectBlocked } from '../src/snapshot.js';
import { FetchError } from '../src/net/safe-fetcher.js';
import { normalizeTarget } from '../src/target.js';
import { stubFetcher } from './helpers/stub-fetcher.js';

describe('detectBlocked', () => {
  it.each([
    [403, { 'cf-mitigated': 'challenge' }, '', 'Cloudflare'],
    [503, {}, '<html><head><title>Just a moment...</title></head></html>', 'Cloudflare'],
    [403, {}, '<h1>Sucuri Website Firewall - Access Denied</h1>', 'Sucuri'],
    [403, {}, '<p>Your access to this site has been limited by the site owner</p>', 'Wordfence'],
    [429, {}, '', 'rate-limited'],
    [403, {}, '', 'blocked'],
  ] as const)('status %s -> %s', (status, headers, body, expected) => {
    expect(detectBlocked(status, { ...headers }, body)).toContain(expected);
  });

  it('returns undefined for ordinary pages', () => {
    expect(detectBlocked(200, {}, '<html><title>Hi</title></html>')).toBeUndefined();
    expect(detectBlocked(404, {}, '<html><title>Not found</title></html>')).toBeUndefined();
  });
});

describe('buildSnapshot', () => {
  const target = normalizeTarget('https://example.com');
  const home = 'https://example.com/';
  const html = { 'content-type': 'text/html; charset=UTF-8' };

  it('parses an ordinary page', async () => {
    const s = await buildSnapshot(stubFetcher({ [home]: { headers: html, body: '<html><title>Hello</title></html>' } }), target);
    expect(s.$('title').text()).toBe('Hello');
    expect(s.status).toBe(200);
    expect(s.notHtml).toBe(false);
    expect(s.blocked).toBeUndefined();
    expect(s.unreachable).toBeUndefined();
    expect(s.requestedUrl).toBe(home);
  });

  it('flags non-HTML', async () => {
    const s = await buildSnapshot(stubFetcher({ [home]: { headers: { 'content-type': 'application/pdf' }, body: '%PDF' } }), target);
    expect(s.notHtml).toBe(true);
  });

  it('turns a timeout into unreachable', async () => {
    const s = await buildSnapshot(stubFetcher({ [home]: new FetchError('timeout', 'x') }), target);
    expect(s.unreachable).toContain('timed out');
  });

  it('turns a 404 into unreachable', async () => {
    const s = await buildSnapshot(stubFetcher({ [home]: { status: 404, headers: html, body: 'x' } }), target);
    expect(s.unreachable).toBe('the homepage returned HTTP 404');
  });

  it('marks a challenge page blocked, not unreachable', async () => {
    const s = await buildSnapshot(
      stubFetcher({ [home]: { status: 403, headers: { ...html, 'cf-mitigated': 'challenge' }, body: '<html></html>' } }),
      target,
    );
    expect(s.blocked).toContain('Cloudflare');
    expect(s.unreachable).toBeUndefined();
  });
});

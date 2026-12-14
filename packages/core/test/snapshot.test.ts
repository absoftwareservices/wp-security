import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildSnapshot, detectBlocked } from '../src/snapshot.js';
import { FetchError } from '../src/net/safe-fetcher.js';
import { normalizeTarget } from '../src/target.js';
import { wpSiteRoutes } from './helpers/wp-fixture.js';
import { detectWordPress } from '../src/detect/wordpress.js';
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

  describe('bot-check interstitials', () => {
    const fixture = readFileSync(new URL('./fixtures/interstitial-one-moment.html', import.meta.url), 'utf8');
    const page = (title: string, body = '<p>hello</p>'): string => `<html><head><title>${title}</title></head><body>${body}</body></html>`;

    it('flags the self-reloading "One moment, please..." page on a 200', () => {
      expect(detectBlocked(200, {}, fixture)).toContain('browser-check page');
    });
    it.each(['Checking your browser', 'Please wait while we verify', 'Verifying you are human'])('flags a 200 page titled %s', (t) => {
      expect(detectBlocked(200, {}, page(t))).toContain('browser-check page');
    });
    it('keeps the Cloudflare reason for the exact Cloudflare title on a 200', () => {
      expect(detectBlocked(200, {}, page('Just a moment...'))).toBe('a Cloudflare challenge page');
    });
    it('ignores the words in body text under a different title', () => {
      expect(detectBlocked(200, {}, page('Welcome', '<p>One moment, please...</p>'))).toBeUndefined();
    });
    it('ignores the words in an HTML comment under a different title', () => {
      expect(detectBlocked(200, {}, page('Welcome', '<!-- <title>One moment, please...</title> -->'))).toBeUndefined();
    });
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

  const page = (body: string, extra: Record<string, unknown> = {}) =>
    stubFetcher({ [home]: { headers: html, body, ...extra } });

  const attrs = (n: number): string => '<div ' + Array.from({ length: n }, (_, i) => `a${i}=1`).join(' ') + '>';
  const payloads: [string, string][] = [
    ['200k nested divs', '<div>'.repeat(200_000)],
    ['900 KB nested divs', '<div>'.repeat(180_000)],
    ['49k <div/>', '<div/>'.repeat(49_000)],
    ['stray closes', '<div></x>'.repeat(24_000)],
    ['<script> in attribute then divs', '<a t="<script>">' + '<div>'.repeat(49_000)],
    ['<!-- in attribute then divs', '<a t="<!--">' + '<div>'.repeat(49_000)],
    ['60k attributes', attrs(60_000)],
    ['100k attributes', attrs(100_000)],
    ['1 MB unclosed <b>', '<b>'.repeat(330_000)],
    ['1 MB unclosed <font>', '<font>'.repeat(140_000)],
    ['unclosed <a>', '<a href=x>'.repeat(90_000)],
    ['nested tables', '<table><tr><td>'.repeat(60_000)],
    ['nested select', '<select>'.repeat(120_000)],
    ['nested svg and math', '<svg>'.repeat(100_000) + '<math>'.repeat(100_000)],
    ['1 MB <', '<'.repeat(1_000_000)],
    ['1 MB &', '&'.repeat(1_000_000)],
    ['25k flat spans', '<span></span>'.repeat(25_000)],
    ['90k flat spans', '<span></span>'.repeat(90_000)],
  ];
  it.each(payloads)('bounded time on hostile markup: %s', async (_n, body) => {
    const t0 = Date.now();
    const s = await buildSnapshot(page(body), target);
    s.$('[src],[href]').each(() => {});
    expect(Date.now() - t0).toBeLessThan(1000);
    if (s.unreachable !== undefined) {
      expect(s.unreachable).toBe('page too complex to read');
      expect(s.html).toBe('');
    }
  });

  it('refuses deep nesting as too complex', async () => {
    const s = await buildSnapshot(page('<div>'.repeat(200_000)), target);
    expect(s.unreachable).toBe('page too complex to read');
    expect((await buildSnapshot(page('<div/>'.repeat(49_000)), target)).unreachable).toBe('page too complex to read');
  });

  it('parses a page with 20k elements and refuses 90k quickly', async () => {
    const s = await buildSnapshot(page(`<body>${'<span></span>'.repeat(20_000)}</body>`), target);
    expect(s.unreachable).toBeUndefined();
    const t0 = Date.now();
    expect((await buildSnapshot(page('<span></span>'.repeat(90_000)), target)).unreachable).toBe('page too complex to read');
    expect(Date.now() - t0).toBeLessThan(1000);
  });

  it('still parses a realistic WordPress homepage', async () => {
    const s = await buildSnapshot(stubFetcher(wpSiteRoutes('https://example.com')), target);
    expect(s.unreachable).toBeUndefined();
    expect(s.$('h1').length).toBe(1);
  });

  it('still parses legitimately deep nesting and large flat pages', async () => {
    const deep = await buildSnapshot(page(`${'<div>'.repeat(60)}x${'</div>'.repeat(60)}`), target);
    expect(deep.unreachable).toBeUndefined();
    const flat = await buildSnapshot(page(`<body>${'<p>hello'.repeat(5000)}</body>`), target);
    expect(flat.unreachable).toBeUndefined();
    expect(flat.$('p').length).toBe(5000);
  });

  it('does not count void or self-closing tags as depth', async () => {
    const s = await buildSnapshot(page(`<div>${'<br><img src="a"><hr/>'.repeat(5000)}</div>`), target);
    expect(s.unreachable).toBeUndefined();
  });

  it('flags a 200 interstitial on a small non-WordPress page', async () => {
    for (const body of [
      '<html><head><title>Just a moment...</title></head></html>',
      '<html><head><title>Access Denied</title></head></html>',
      '<html><head><title>Attention Required! | Cloudflare</title></head></html>',
      '<html><body>Generated by Wordfence</body></html>',
    ]) {
      const s = await buildSnapshot(page(body), target);
      expect(s.blocked).toBeDefined();
    }
  });

  it('never flags a WordPress page or a legitimate page that mentions cloudflare', async () => {
    const wp = await buildSnapshot(
      page('<html><head><meta name="generator" content="WordPress 6.8"><title>Access Denied</title></head></html>'),
      target,
    );
    expect(wp.blocked).toBeUndefined();
    const art = await buildSnapshot(
      page('<html><head><title>Blog</title></head><body><article>We moved to Cloudflare. Cloudflare also offers a firewall and a CDN.</article></body></html>'),
      target,
    );
    expect(art.blocked).toBeUndefined();
  });

  it.each([24_999, 1_001, 1_000])('flat root with %s siblings stays fast for queries', async (n) => {
    const t0 = Date.now();
    const s = await buildSnapshot(page('<i></i>'.repeat(n)), target);
    detectWordPress(s);
    s.$('*').length;
    s.$('[src],[href]').length;
    s.$('title').text();
    expect(Date.now() - t0).toBeLessThan(1000);
    if (n > 1_000) expect(s.unreachable).toBe('page too complex to read');
    else expect(s.unreachable).toBeUndefined();
  });

  it('still parses and detects a 5k-children body and the fixture', async () => {
    const big = await buildSnapshot(
      page(`<html><head><meta name="generator" content="WordPress 6.8"></head><body>${'<i></i>'.repeat(5000)}</body></html>`),
      target,
    );
    expect(big.unreachable).toBeUndefined();
    expect(detectWordPress(big).detected).toBe(true);
    const fx = await buildSnapshot(stubFetcher(wpSiteRoutes('https://example.com')), target);
    expect(detectWordPress(fx).detected).toBe(true);
  });
});

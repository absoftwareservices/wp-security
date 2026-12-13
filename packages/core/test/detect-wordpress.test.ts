import { describe, expect, it } from 'vitest';
import { buildSnapshot } from '../src/snapshot.js';
import { detectWordPress } from '../src/detect/wordpress.js';
import { normalizeTarget } from '../src/target.js';
import { stubFetcher } from './helpers/stub-fetcher.js';
import { wpSiteRoutes } from './helpers/wp-fixture.js';

async function detect(body: string, headers: Record<string, string> = {}) {
  const target = normalizeTarget('https://example.com');
  const f = stubFetcher({ 'https://example.com/': { headers: { 'content-type': 'text/html', ...headers }, body } });
  return detectWordPress(await buildSnapshot(f, target));
}

describe('detectWordPress', () => {
  it.each([
    ['generator meta', '<meta name="generator" content="WordPress 6.8">', {}],
    ['api.w.org link tag', '<link rel="https://api.w.org/" href="https://example.com/wp-json/">', {}],
    ['Link header', '<p>x</p>', { link: '<https://example.com/wp-json/>; rel="https://api.w.org/"' }],
    ['wp-content asset', '<script src="/wp-content/themes/x/a.js"></script>', {}],
    ['wp-includes asset', '<link rel="stylesheet" href="/wp-includes/css/a.css">', {}],
  ])('detects via %s', async (_n, body, headers) => {
    const d = await detect(`<html><head>${body}</head></html>`, headers);
    expect(d.detected).toBe(true);
    expect(d.signals.length).toBeGreaterThan(0);
  });

  it('records the matched value as evidence', async () => {
    const d = await detect('<meta name="generator" content="WordPress 6.8.1">');
    expect(d.signals[0]).toContain('WordPress 6.8.1');
  });

  it('caps evidence at 300 characters', async () => {
    const d = await detect(`<meta name="generator" content="WordPress ${'9'.repeat(1000)}">`);
    expect(d.signals[0]!.length).toBeLessThan(340);
  });

  it('ignores anchors and cross-origin images pointing at wp-content', async () => {
    const d = await detect(
      '<a href="https://other.example/wp-content/uploads/x.pdf">x</a><img src="https://other.example/wp-content/uploads/y.png"><script src="https://cdn.shopify.com/a.js"></script>',
    );
    expect(d.detected).toBe(false);
  });

  it('counts a same-host image under wp-content', async () => {
    expect((await detect('<img src="/wp-content/uploads/y.png">')).detected).toBe(true);
  });

  it.each([
    ['a Shopify page', '<html><head><script src="https://cdn.shopify.com/s/a.js"></script></head></html>'],
    ['text mentioning WordPress', '<html><body><p>We migrated from WordPress last year.</p></body></html>'],
    ['an empty page', ''],
  ])('does not detect %s', async (_n, body) => {
    expect((await detect(body)).detected).toBe(false);
  });

  it('detects the fixture site', async () => {
    const target = normalizeTarget('https://example.com');
    const s = await buildSnapshot(stubFetcher(wpSiteRoutes('https://example.com')), target);
    expect(detectWordPress(s).detected).toBe(true);
  });

  it('never detects from a blocked snapshot', async () => {
    const target = normalizeTarget('https://example.com');
    const f = stubFetcher({ 'https://example.com/': { status: 403, headers: { 'content-type': 'text/html' }, body: '<script src="/wp-content/a.js">' } });
    expect(detectWordPress(await buildSnapshot(f, target)).detected).toBe(false);
  });
});

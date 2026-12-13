import { describe, expect, it } from 'vitest';
import { buildSnapshot } from '../src/snapshot.js';
import { detectCoreVersion, isValidVersion } from '../src/detect/core-version.js';
import { createMemo } from '../src/memo.js';
import { normalizeTarget } from '../src/target.js';
import { stubFetcher } from './helpers/stub-fetcher.js';

const O = 'https://example.com';
const REAL_README = `<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width" /><title>WordPress &rsaquo; ReadMe</title></head>
<body><h1 id="logo">
\t<a href="https://wordpress.org/"><img alt="WordPress" src="wp-admin/images/wordpress-logo.png" /></a>
\t<br /> Version 6.2.1
</h1><p style="text-align: center">Semantic Personal Publishing Platform</p><h2>First Things First</h2></body></html>`;
const page = (head: string) => ({ headers: { 'content-type': 'text/html' }, body: `<html><head>${head}</head></html>` });

async function run(head: string, routes: Record<string, object> = {}) {
  const target = normalizeTarget(O);
  const f = stubFetcher({ [`${O}/`]: page(head), ...routes });
  const snapshot = await buildSnapshot(f, target);
  f.calls.length = 0;
  const result = await detectCoreVersion({ snapshot, fetcher: f, target, memo: createMemo() });
  return { result, calls: f.calls };
}

describe('detectCoreVersion', () => {
  it('reads the generator meta with no fetches', async () => {
    const { result, calls } = await run('<meta name="generator" content="WordPress 6.4.2">');
    expect(result).toMatchObject({ version: '6.4.2', versionSource: 'generator', confidence: 'exact' });
    expect(calls).toEqual([]);
  });

  it('falls back to the feed', async () => {
    const { result, calls } = await run('', {
      [`${O}/feed/`]: { body: '<rss><channel><generator>https://wordpress.org/?v=6.3.1</generator></channel></rss>' },
    });
    expect(result).toMatchObject({ version: '6.3.1', versionSource: 'feed', confidence: 'exact' });
    expect(calls).toEqual([`${O}/feed/`]);
  });

  it('falls back to readme.html when the feed is 404', async () => {
    const { result } = await run('', { [`${O}/readme.html`]: { headers: { 'content-type': 'text/html' }, body: REAL_README.replace('6.2.1', '6.2') } });
    expect(result).toMatchObject({ version: '6.2', versionSource: 'readme', confidence: 'exact' });
  });

  it('falls back to the OPML generator', async () => {
    const { result } = await run('', { [`${O}/wp-links-opml.php`]: { body: '<opml generator="WordPress/6.1"></opml>' } });
    expect(result).toMatchObject({ version: '6.1', versionSource: 'opml', confidence: 'exact' });
  });

  it('infers from a core asset ?ver= last', async () => {
    const { result } = await run(`<script src="${O}/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2"></script>`);
    expect(result).toMatchObject({ version: '6.4.2', versionSource: 'asset', confidence: 'inferred' });
  });

  it('reports no version and every source tried', async () => {
    const { result } = await run('');
    expect(result.version).toBeUndefined();
    expect(result.tried).toHaveLength(5);
  });

  it('rejects hostile version text', async () => {
    const { result } = await run(`<meta name="generator" content="WordPress 6.4.2<script>">`);
    expect(result.version).toBeUndefined();
    expect(isValidVersion('1'.repeat(40))).toBe(false);
    expect(isValidVersion('6.4.2-beta1')).toBe(true);
  });

  it('shares the feed fetch through the memo', async () => {
    const target = normalizeTarget(O);
    const f = stubFetcher({ [`${O}/`]: page('') });
    const snapshot = await buildSnapshot(f, target);
    const memo = createMemo();
    await detectCoreVersion({ snapshot, fetcher: f, target, memo });
    await detectCoreVersion({ snapshot, fetcher: f, target, memo });
    expect(f.calls.filter((c) => c.endsWith('/feed/'))).toHaveLength(1);
  });

  it('reads an exact version from a realistic readme.html', async () => {
    const { result } = await run('', { [`${O}/readme.html`]: { headers: { 'content-type': 'text/html' }, body: REAL_README } });
    expect(result).toMatchObject({ version: '6.2.1', versionSource: 'readme', confidence: 'exact' });
  });

  it('ignores a soft-404 HTML page that mentions "Version 3"', async () => {
    const { result } = await run('', { [`${O}/readme.html`]: { headers: { 'content-type': 'text/html' }, body: '<h1>Our product</h1> Version 3 released' } });
    expect(result.version).toBeUndefined();
  });

  it('ignores a readme.html served as JSON', async () => {
    const { result } = await run('', { [`${O}/readme.html`]: { headers: { 'content-type': 'application/json' }, body: REAL_README } });
    expect(result.version).toBeUndefined();
  });

  it('rejects timestamp cache-busters and non-core shapes from the asset fallback', async () => {
    for (const v of ['1731234567', '2024', '1.2.3.4', '123.4', '6']) {
      const { result } = await run(`<script src="${O}/wp-includes/js/wp-embed.min.js?ver=${v}"></script>`);
      expect(result.version, v).toBeUndefined();
    }
  });
});

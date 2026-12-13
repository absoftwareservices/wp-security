import { describe, expect, it } from 'vitest';
import { buildSnapshot } from '../src/snapshot.js';
import { findExtensions, resolveExtensionVersions, MAX_EXTENSIONS, type DetectedExtension } from '../src/detect/extensions.js';
import { normalizeTarget } from '../src/target.js';
import { FetchError } from '../src/net/safe-fetcher.js';
import { stubFetcher } from './helpers/stub-fetcher.js';

const O = 'https://example.com';
const target = normalizeTarget(O);

async function find(body: string, core?: string) {
  const f = stubFetcher({ [`${O}/`]: { headers: { 'content-type': 'text/html' }, body: `<html><body>${body}</body></html>` } });
  return findExtensions(await buildSnapshot(f, target), core);
}
const plugin = (slug: string, extra: Partial<DetectedExtension> = {}): DetectedExtension => ({ type: 'plugin', slug, assetUrls: [], ...extra });

describe('findExtensions', () => {
  it('finds plugins and themes across src, CDN, srcset and inline url()', async () => {
    const exts = await find(`
      <script src="/wp-content/plugins/akismet/x.js?ver=5.3"></script>
      <link href="https://cdn.example.net/wp-content/plugins/jetpack/y.css?ver=13.0">
      <img srcset="/wp-content/plugins/gallery/a.png 1x, /wp-content/plugins/gallery/b.png 2x">
      <div style="background:url(/wp-content/themes/twentytwentyfour/f.woff2)"></div>`);
    expect(exts.filter((e) => e.type === 'plugin').map((e) => e.slug).sort()).toEqual(['akismet', 'gallery', 'jetpack']);
    expect(exts.find((e) => e.type === 'theme')?.slug).toBe('twentytwentyfour');
    expect(exts.find((e) => e.slug === 'akismet')).toMatchObject({ version: '5.3', versionSource: 'asset', confidence: 'inferred' });
  });

  it('ignores a ?ver= equal to the core version and timestamp cache busters', async () => {
    const exts = await find(`<script src="/wp-content/plugins/a/x.js?ver=6.4.2"></script><script src="/wp-content/plugins/b/x.js?ver=1731234567"></script>`, '6.4.2');
    expect(exts.map((e) => e.version)).toEqual([undefined, undefined]);
  });

  it('picks the most frequent valid version', async () => {
    const exts = await find(`<script src="/wp-content/plugins/a/1.js?ver=1.0"></script><script src="/wp-content/plugins/a/2.js?ver=2.0"></script><script src="/wp-content/plugins/a/3.js?ver=2.0"></script>`);
    expect(exts[0]!.version).toBe('2.0');
  });

  it('returns nothing without plugin paths, and ignores anchors', async () => {
    expect(await find('<p>hi</p><a href="/wp-content/plugins/zzz/readme.txt">x</a>')).toEqual([]);
  });

  it('drops unsafe slugs and caps how many it keeps', async () => {
    const bad = `<script src="/wp-content/plugins/a%3Cb/x.js"></script><script src="/wp-content/plugins/${'a'.repeat(200)}/x.js"></script>`;
    const many = Array.from({ length: 500 }, (_, i) => `<script src="/wp-content/plugins/p${i}/x.js"></script>`).join('');
    const exts = await find(bad + many);
    expect(exts.some((e) => e.slug.includes('%'))).toBe(false);
    expect(exts).toHaveLength(MAX_EXTENSIONS + 2); // kept + unsafe placeholder + overflow placeholder
  });

  it('keeps a placeholder for an unsafe folder name instead of dropping it', async () => {
    const exts = await find('<script src="/wp-content/plugins/dot.name/x.js"></script>');
    expect(exts).toEqual([{ type: 'plugin', slug: '(unsafe name)', assetUrls: [], unresolvedReason: 'plugin folder name not safe to request' }]);
  });

  it('counts several unsafe names in one placeholder, per type', async () => {
    const exts = await find('<script src="/wp-content/plugins/a.b/x.js"></script><script src="/wp-content/plugins/c.d/x.js"></script><script src="/wp-content/themes/t.t/x.js"></script>');
    expect(exts.find((e) => e.type === 'plugin')?.unresolvedReason).toBe('2 plugin folders with unsafe names');
    expect(exts.find((e) => e.type === 'theme')?.unresolvedReason).toBe('theme folder name not safe to request');
  });

  it('keeps 100 of 120 plugins and one overflow placeholder with the count', async () => {
    const many = Array.from({ length: 120 }, (_, i) => `<script src="/wp-content/plugins/p${i}/x.js"></script>`).join('');
    const exts = await find(many);
    expect(exts).toHaveLength(101);
    expect(exts[100]).toMatchObject({ type: 'plugin', slug: '(more plugins)', unresolvedReason: '20 more plugins not checked (limit 100)' });
  });

  it('never requests placeholders', async () => {
    const many = Array.from({ length: 120 }, (_, i) => `<script src="/wp-content/plugins/p${i}/x.js"></script>`).join('');
    const exts = await find(many + '<script src="/wp-content/plugins/a.b/x.js"></script>');
    const f = stubFetcher({});
    const out = await resolveExtensionVersions(exts, f, target, { maxPlugins: 1000, maxThemes: 3 });
    expect(f.calls).toHaveLength(100);
    expect(out.filter((e) => e.slug.startsWith('(')).every((e) => e.unresolvedReason)).toBe(true);
  });

  it('ignores a plugin path inside another URL\'s query string', async () => {
    expect(await find('<link href="/share?u=https://o.com/wp-content/plugins/inq/x.css?ver=9.9">')).toEqual([]);
  });

  it('dedupes slugs case-insensitively', async () => {
    const exts = await find('<script src="/wp-content/plugins/Akismet/x.js?ver=1.0"></script><script src="/wp-content/plugins/akismet/y.js?ver=1.0"></script>');
    expect(exts.map((e) => e.slug)).toEqual(['akismet']);
  });

  it('labels an asset ?ver= equal to the core version as inferred when core is unknown', async () => {
    const exts = await find('<script src="/wp-content/plugins/p/x.js?ver=6.4.2"></script>');
    expect(exts[0]).toMatchObject({ version: '6.4.2', confidence: 'inferred' });
  });
});

describe('resolveExtensionVersions', () => {
  const readme = (tag: string) => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: `=== x ===\nStable tag: ${tag}\n` });

  it('reads the readme from the target even when assets came from a CDN', async () => {
    const f = stubFetcher({ [`${O}/wp-content/plugins/jetpack/readme.txt`]: readme('13.1.2') });
    const [r] = await resolveExtensionVersions([plugin('jetpack', { assetUrls: ['https://cdn.example.net/wp-content/plugins/jetpack/y.css'] })], f, target);
    expect(r).toMatchObject({ version: '13.1.2', versionSource: 'readme', confidence: 'exact' });
    expect(f.calls).toEqual([`${O}/wp-content/plugins/jetpack/readme.txt`]);
  });

  it('falls back to the asset version on Stable tag: trunk', async () => {
    const f = stubFetcher({ [`${O}/wp-content/plugins/a/readme.txt`]: readme('trunk') });
    const [r] = await resolveExtensionVersions([plugin('a', { version: '2.0', versionSource: 'asset', confidence: 'inferred' })], f, target);
    expect(r).toMatchObject({ version: '2.0', versionSource: 'asset', confidence: 'inferred' });
  });

  it('reads a theme style.css Version', async () => {
    const f = stubFetcher({ [`${O}/wp-content/themes/t/style.css`]: { body: '/*\nTheme Name: T\nVersion: 2.1\n*/' } });
    const [r] = await resolveExtensionVersions([{ type: 'theme', slug: 't', assetUrls: [] }], f, target);
    expect(r).toMatchObject({ version: '2.1', versionSource: 'style', confidence: 'exact' });
  });

  it('never invents a version: unreadable readme and no asset version', async () => {
    const f = stubFetcher({});
    const [r] = await resolveExtensionVersions([plugin('a')], f, target);
    expect(r!.version).toBeUndefined();
    expect(r!.unresolvedReason).toBe('readme.txt not readable');
  });

  it('rejects a hostile Stable tag', async () => {
    const f = stubFetcher({ [`${O}/wp-content/plugins/a/readme.txt`]: readme('<script>alert(1)</script>') });
    const [r] = await resolveExtensionVersions([plugin('a')], f, target);
    expect(r!.version).toBeUndefined();
    expect(r!.unresolvedReason).toBeDefined();
  });

  it('reads only the first 25 of 30 plugins', async () => {
    const f = stubFetcher({});
    const exts = Array.from({ length: 30 }, (_, i) => plugin(`p${i}`));
    const out = await resolveExtensionVersions(exts, f, target);
    expect(f.calls).toHaveLength(25);
    expect(out.slice(25).every((e) => e.unresolvedReason?.includes('more than 25'))).toBe(true);
    expect(out[0]).not.toBe(exts[0]);
  });

  it('stops requesting when the budget runs out', async () => {
    const f = stubFetcher({}, { budget: 2 });
    const out = await resolveExtensionVersions(Array.from({ length: 6 }, (_, i) => plugin(`p${i}`)), f, target);
    expect(f.calls.length).toBeLessThanOrEqual(3);
    expect(out.every((e) => e.version === undefined && e.unresolvedReason)).toBe(true);
  });

  it('treats a failed fetch as unreadable', async () => {
    const f = stubFetcher({ [`${O}/wp-content/plugins/a/readme.txt`]: new FetchError('timeout', 't') });
    const [r] = await resolveExtensionVersions([plugin('a')], f, target);
    expect(r!.unresolvedReason).toBe('readme.txt not readable');
  });

  it('a valid readme version overrides an asset version', async () => {
    const f = stubFetcher({ [`${O}/wp-content/plugins/a/readme.txt`]: readme('3.0') });
    const [r] = await resolveExtensionVersions([plugin('a', { version: '2.0', versionSource: 'asset', confidence: 'inferred' })], f, target);
    expect(r).toMatchObject({ version: '3.0', versionSource: 'readme', confidence: 'exact' });
  });

  it('reads only 3 themes and says so', async () => {
    const f = stubFetcher({});
    const out = await resolveExtensionVersions(Array.from({ length: 5 }, (_, i) => ({ type: 'theme' as const, slug: `t${i}`, assetUrls: [] })), f, target);
    expect(f.calls).toHaveLength(3);
    expect(out[3]!.unresolvedReason).toContain('more than 3');
  });

  it('gives the budget reason, also for the extension hit mid-fetch', async () => {
    const f = stubFetcher({}, { budget: 1 });
    const out = await resolveExtensionVersions([plugin('a'), plugin('b'), plugin('c')], f, target);
    expect(out[0]!.unresolvedReason).toBe('readme.txt not readable');
    expect(out[1]!.unresolvedReason).toBe('request budget used up before the version could be read');
    expect(out[2]!.unresolvedReason).toBe('request budget used up before the version could be read');
  });

  it('resolves under a subdirectory install', async () => {
    const sub = normalizeTarget(`${O}/blog/`);
    const f = stubFetcher({ [`${O}/blog/wp-content/plugins/a/readme.txt`]: readme('1.2') });
    const [r] = await resolveExtensionVersions([plugin('a')], f, sub);
    expect(r!.version).toBe('1.2');
  });

  it('rejects an HTML 200 for style.css and a style.css without a theme header', async () => {
    const f = stubFetcher({
      [`${O}/wp-content/themes/a/style.css`]: { headers: { 'content-type': 'text/html' }, body: '<html>/* Theme Name: x\nVersion: 9 */</html>' },
      [`${O}/wp-content/themes/b/style.css`]: { headers: { 'content-type': 'text/css' }, body: '/* just css */ body{} /* Version: 9 */' },
    });
    const out = await resolveExtensionVersions([{ type: 'theme', slug: 'a', assetUrls: [] }, { type: 'theme', slug: 'b', assetUrls: [] }], f, target);
    expect(out.map((e) => e.version)).toEqual([undefined, undefined]);
    expect(out[0]!.unresolvedReason).toBe('style.css not readable');
  });
});

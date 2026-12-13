import { check as copyrightYear } from '../../src/checks/upkeep/copyright-year.js';
import { check as recentPosts } from '../../src/checks/upkeep/recent-posts.js';
import { check as themeAbandoned } from '../../src/checks/upkeep/theme-abandoned.js';
import { check as manyPlugins } from '../../src/checks/upkeep/many-plugins.js';
import { makeContext } from '../helpers/context.js';
import { FetchError, type FetchResult } from '../../src/net/safe-fetcher.js';
import type { CheckContext } from '../../src/checks/types.js';
import type { DirectoryEntry } from '../../src/data/wporg.js';
import type { DetectedExtension } from '../../src/detect/extensions.js';
import type { stubFetcher } from '../helpers/stub-fetcher.js';

const O = 'https://example.test';
const sev = (o: { findings: { severity: string }[] }): string[] => o.findings.map((f) => f.severity);
const calls = (ctx: CheckContext): string[] => (ctx.fetcher as ReturnType<typeof stubFetcher>).calls;

describe('upkeep.copyright-year (now = 2026-12-12)', () => {
  it.each([
    ['current year', '&copy; 2026 Clean Site', undefined],
    ['last year', '&copy; 2025 Clean Site', undefined],
    ['range ending this year', '© 2019-2026 Clean Site', undefined],
    ['range ending last year', '© 2019 - 2025', undefined],
    ['two years ago', '&copy; 2024 Clean Site', 'info'],
    ['old range', 'Copyright © 2010–2022', 'info'],
    ['(c) form', '(c) 2020 Someone', 'info'],
    ['no copyright text', 'Powered by WordPress', undefined],
    ['year without a copyright mark', 'Founded in 2001', undefined],
    ['"to" range', '© 2019 to 2026', undefined],
    ['comma list', '© 2019, 2020, 2026', undefined],
    ['em dash range', '© 2019—2026', undefined],
    ['en dash range stale', '© 2010–2012', 'info'],
    ['digits run on', '© 20241234', undefined],
  ])('%s', async (_n, footer, expected) => {
    const out = await copyrightYear.run(await makeContext({ site: { footer } }));
    expect(sev(out)).toEqual(expected ? [expected] : []);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it('uses ctx.now, not the real clock', async () => {
    const out = await copyrightYear.run(await makeContext({ site: { footer: '© 2019' }, now: new Date('2020-06-01T00:00:00Z') }));
    expect(out.findings).toEqual([]);
    const later = await copyrightYear.run(await makeContext({ site: { footer: '© 2019' }, now: new Date('2021-06-01T00:00:00Z') }));
    expect(sev(later)).toEqual(['info']);
  });
  it('ignores script text inside the footer', async () => {
    const out = await copyrightYear.run(await makeContext({ site: { footer: '<script>var s="© 2010"</script>© 2026' } }));
    expect(out.findings).toEqual([]);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await copyrightYear.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('evidence is capped and clean', async () => {
    const out = await copyrightYear.run(await makeContext({ site: { footer: `© 2001 ${'\u001b[31m x'.repeat(400)}` } }));
    expect(out.findings[0]!.evidence.every((e) => e.length <= 300 && !/\u001b/.test(e))).toBe(true);
  });
});

describe('upkeep.recent-posts (now = 2026-12-12)', () => {
  const feed = (...dates: string[]): Partial<FetchResult> => ({
    status: 200,
    headers: { 'content-type': 'application/rss+xml' },
    body: `<rss><channel>${dates.map((d) => `<item><pubDate>${d}</pubDate></item>`).join('')}</channel></rss>`,
  });
  const rest = (date: string): Partial<FetchResult> => ({ status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify([{ date }]) });
  const REST = `${O}/wp-json/wp/v2/posts?per_page=1&_fields=date`;
  it.each([
    ['last month', 'Tue, 03 Nov 2026 10:00:00 +0000', undefined],
    ['exactly 12 months ago', 'Sat, 12 Dec 2025 00:00:00 +0000', undefined],
    ['12 months and a day ago', 'Thu, 11 Dec 2025 00:00:00 +0000', 'info'],
    ['years ago', 'Mon, 01 Jan 2018 00:00:00 +0000', 'info'],
    ['two days ahead is tolerated', 'Mon, 14 Dec 2026 00:00:00 +0000', undefined],
  ])('feed: %s', async (_n, date, expected) => {
    const out = await recentPosts.run(await makeContext({ routes: { [`${O}/feed/`]: feed(date) } }));
    expect(sev(out)).toEqual(expected ? [expected] : []);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it.each([['far future', 'Fri, 01 Jan 2099 00:00:00 +0000'], ['three days ahead', 'Tue, 15 Dec 2026 12:00:00 +0000']])(
    'feed date %s is ignored: couldn\'t tell, never hides a stale site',
    async (_n, date) => {
      const out = await recentPosts.run(await makeContext({ routes: { [`${O}/feed/`]: feed(date, 'Mon, 01 Jan 2018 00:00:00 +0000') } }));
      expect(sev(out)).toEqual(['info']);
      const only = await recentPosts.run(await makeContext({ routes: { [`${O}/feed/`]: feed(date) } }));
      expect(only.findings).toEqual([]);
      expect(only.couldntTell?.length).toBe(1);
    },
  );
  it('takes the newest item, not the first', async () => {
    const out = await recentPosts.run(await makeContext({ routes: { [`${O}/feed/`]: feed('Mon, 01 Jan 2018 00:00:00 +0000', 'Tue, 03 Nov 2026 10:00:00 +0000') } }));
    expect(out.findings).toEqual([]);
  });
  it('reads the shared feed memo, no second feed request', async () => {
    const ctx = await makeContext();
    await recentPosts.run(ctx);
    expect(calls(ctx).filter((u) => u === `${O}/feed/`)).toHaveLength(1);
  });
  it('REST fallback when there is no feed', async () => {
    const ctx = await makeContext({ routes: { [`${O}/feed/`]: { status: 404 }, [REST]: rest('2024-01-05T10:00:00') } });
    expect(sev(await recentPosts.run(ctx))).toEqual(['info']);
    const ctx2 = await makeContext({ routes: { [`${O}/feed/`]: { status: 404 }, [REST]: rest('2026-11-05T10:00:00') } });
    expect((await recentPosts.run(ctx2)).findings).toEqual([]);
  });
  it('feed that is catch-all HTML falls back to REST', async () => {
    const ctx = await makeContext({ routes: { [`${O}/feed/`]: { status: 200, headers: { 'content-type': 'text/html' }, body: '<html>hi</html>' }, [REST]: rest('2026-11-05T10:00:00') } });
    expect((await recentPosts.run(ctx)).findings).toEqual([]);
    expect((await recentPosts.run(ctx)).couldntTell ?? []).toEqual([]);
  });
  it.each([
    ['no feed, no REST', { [`${O}/feed/`]: { status: 404 } }],
    ['empty REST list', { [`${O}/feed/`]: { status: 404 }, [REST]: { status: 200, body: '[]', headers: { 'content-type': 'application/json' } } }],
    ['unparseable feed date', { [`${O}/feed/`]: feed('soon') }],
    ['unparseable REST date', { [`${O}/feed/`]: { status: 404 }, [REST]: rest('not a date') }],
    ['REST not JSON', { [`${O}/feed/`]: { status: 404 }, [REST]: { status: 200, body: '<html>', headers: { 'content-type': 'text/html' } } }],
    ['REST failure', { [`${O}/feed/`]: { status: 404 }, [REST]: new FetchError('timeout', 'x') }],
  ])('%s: couldn\'t tell', async (_n, routes) => {
    const out = await recentPosts.run(await makeContext({ routes }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('budget exhausted: couldn\'t tell', async () => {
    const base = await makeContext({ routes: { [`${O}/feed/`]: { status: 404 } } });
    const { stubFetcher: sf } = await import('../helpers/stub-fetcher.js');
    const out = await recentPosts.run({ ...base, memo: (await import('../../src/memo.js')).createMemo(), fetcher: sf({}, { budget: 0 }) });
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await recentPosts.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.couldntTell?.length).toBe(1);
  });
});

describe('upkeep.theme-abandoned', () => {
  const withThemes = (ctx: CheckContext, themes: DetectedExtension[], theme: (slug: string) => Promise<DirectoryEntry>): CheckContext => ({
    ...ctx, detected: { ...ctx.detected, themes }, data: { ...ctx.data, wporg: { ...ctx.data.wporg, theme } },
  });
  const t = (slug: string, over: Partial<DetectedExtension> = {}): DetectedExtension => ({ type: 'theme', slug, assetUrls: [], ...over });
  const open = (slug: string, lastUpdated?: Date): DirectoryEntry => ({ status: 'open', slug, version: '1.0', lastUpdated });

  it.each([
    ['closed', { status: 'closed', slug: 'a' } as DirectoryEntry, 'warning'],
    ['updated 2 years + 1 day ago', open('a', new Date('2024-12-11T00:00:00Z')), 'info'],
    ['updated exactly 2 years ago', open('a', new Date('2024-12-12T00:00:00Z')), undefined],
    ['updated last month', open('a', new Date('2026-11-01T00:00:00Z')), undefined],
  ])('%s', async (_n, entry, expected) => {
    const ctx = withThemes(await makeContext(), [t('a')], async () => entry);
    const out = await themeAbandoned.run(ctx);
    expect(sev(out)).toEqual(expected ? [expected] : []);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it('clean fixture: nothing', async () => {
    const out = await themeAbandoned.run(await makeContext());
    expect(out.findings).toEqual([]);
  });
  it.each([
    ['not on wordpress.org', async (slug: string): Promise<DirectoryEntry> => ({ status: 'not-found', slug })],
    ['lookup error', async (slug: string): Promise<DirectoryEntry> => ({ status: 'error', slug, reason: 'timeout' })],
    ['no last-updated date', async (slug: string): Promise<DirectoryEntry> => open(slug)],
  ])('%s: couldn\'t tell', async (_n, theme) => {
    const out = await themeAbandoned.run(withThemes(await makeContext(), [t('a')], theme));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('looks up at most 3 themes and says the rest were not checked', async () => {
    const asked: string[] = [];
    const ctx = withThemes(await makeContext(), ['a', 'b', 'c', 'd', 'e'].map((s) => t(s)), async (slug) => {
      asked.push(slug);
      return open(slug, new Date('2026-11-01T00:00:00Z'));
    });
    const out = await themeAbandoned.run(ctx);
    expect(asked).toEqual(['a', 'b', 'c']);
    expect(out.couldntTell?.join(' ')).toMatch(/2/);
  });
  it('placeholders are never looked up and are couldn\'t tell', async () => {
    const asked: string[] = [];
    const ph = t('(unsafe name)', { unresolvedReason: 'name not safe to look up' });
    const out = await themeAbandoned.run(withThemes(await makeContext(), [ph], async (slug) => { asked.push(slug); return open(slug); }));
    expect(asked).toEqual([]);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await themeAbandoned.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('no themes detected: couldn\'t tell', async () => {
    const out = await themeAbandoned.run(withThemes(await makeContext(), [], async (slug) => open(slug)));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('hostile slug is cleaned in evidence', async () => {
    const ctx = withThemes(await makeContext(), [t('x\u001b[31m'.padEnd(64, 'y'))], async (slug) => ({ status: 'closed', slug }));
    const out = await themeAbandoned.run(ctx);
    expect(out.findings[0]!.evidence.every((e) => e.length <= 300 && !/\u001b/.test(e))).toBe(true);
  });
});

describe('upkeep.many-plugins', () => {
  const plugins = (n: number): DetectedExtension[] => Array.from({ length: n }, (_v, i) => ({ type: 'plugin', slug: `p${i}`, assetUrls: [] }));
  const withPlugins = (ctx: CheckContext, p: DetectedExtension[]): CheckContext => ({ ...ctx, detected: { ...ctx.detected, plugins: p } });
  it.each([
    [29, undefined],
    [30, 'info'],
    [45, 'info'],
  ])('%i plugins', async (n, expected) => {
    const out = await manyPlugins.run(withPlugins(await makeContext(), plugins(n)));
    expect(sev(out)).toEqual(expected ? [expected] : []);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it('clean fixture: nothing', async () => {
    expect((await manyPlugins.run(await makeContext())).findings).toEqual([]);
  });
  it('placeholder counts add up and fire', async () => {
    const ph: DetectedExtension = { type: 'plugin', slug: '(more plugins)', assetUrls: [], unresolvedReason: '12 more plugins not listed' };
    const out = await manyPlugins.run(withPlugins(await makeContext(), [...plugins(20), ph]));
    expect(sev(out)).toEqual(['info']);
  });
  it('placeholders keep a low count from being clean', async () => {
    const ph: DetectedExtension = { type: 'plugin', slug: '(unsafe name)', assetUrls: [], unresolvedReason: 'name not safe' };
    const out = await manyPlugins.run(withPlugins(await makeContext(), [...plugins(5), ph]));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await manyPlugins.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
});

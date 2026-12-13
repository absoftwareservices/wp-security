import { check as noindex } from '../../src/checks/search/noindex.js';
import { check as robots } from '../../src/checks/search/robots.js';
import { check as sitemap } from '../../src/checks/search/sitemap.js';
import { check as titleMeta } from '../../src/checks/search/title-meta.js';
import { check as h1Canonical } from '../../src/checks/search/h1-canonical.js';
import { check as redirectConsistency } from '../../src/checks/search/redirect-consistency.js';
import { check as notFoundStatus } from '../../src/checks/search/not-found-status.js';
import { getNotFound, getRobots, NOT_FOUND_PATH } from '../../src/checks/shared.js';
import { evaluateRobots, parseRobots } from '../../src/checks/search/robots-rules.js';
import { makeContext } from '../helpers/context.js';
import { stubFetcher } from '../helpers/stub-fetcher.js';
import { FetchError, type FetchResult } from '../../src/net/safe-fetcher.js';
import { createMemo } from '../../src/memo.js';
import { normalizeTarget } from '../../src/target.js';
import type { CheckContext } from '../../src/checks/types.js';

const O = 'https://example.test';
const text = (body: string, status = 200): Partial<FetchResult> => ({ status, body, headers: { 'content-type': 'text/plain' } });
const xml = (body: string): Partial<FetchResult> => ({ status: 200, body, headers: { 'content-type': 'application/xml' } });
const html = (body = '<html><body>Not found, but 200</body></html>'): Partial<FetchResult> => ({ status: 200, body, headers: { 'content-type': 'text/html' } });
const sev = (o: { findings: { severity: string }[] }): string[] => o.findings.map((f) => f.severity);
const ROBOTS = `${O}/robots.txt`;

/** Same snapshot, a different target and routes (for subdirectory installs). */
async function atTarget(url: string, routes: Record<string, Partial<FetchResult> | FetchError>): Promise<{ ctx: CheckContext; fetcher: ReturnType<typeof stubFetcher> }> {
  const base = await makeContext();
  const fetcher = stubFetcher(routes);
  return { ctx: { ...base, target: normalizeTarget(url), fetcher }, fetcher };
}

describe('robots rules parser', () => {
  const blocked = (txt: string, path = '/', ua: 'googlebot' | '*' = '*'): boolean => evaluateRobots(parseRobots(txt), path, ua) === 'blocked';
  it.each([
    ['Disallow: / blocks everything', 'User-agent: *\nDisallow: /', '/', true],
    ['empty Disallow allows everything', 'User-agent: *\nDisallow:', '/', false],
    ['field names are case-insensitive', 'USER-AGENT: *\nDISALLOW: /', '/', true],
    ['comments are stripped', 'User-agent: * # all\nDisallow: / # everything', '/', true],
    ['commented-out rule does nothing', 'User-agent: *\n# Disallow: /', '/', false],
    ['/wp-admin/ does not block the home page', 'User-agent: *\nDisallow: /wp-admin/', '/', false],
    ['longest Allow beats Disallow', 'User-agent: *\nDisallow: /\nAllow: /blog/', '/blog/', false],
    ['Allow wins a tie', 'User-agent: *\nDisallow: /\nAllow: /', '/', false],
    ['wildcard', 'User-agent: *\nDisallow: /*', '/x', true],
    ['$ anchors', 'User-agent: *\nDisallow: /$', '/x', false],
    ['$ anchors root', 'User-agent: *\nDisallow: /$', '/', true],
    ['rules before any user-agent are ignored', 'Disallow: /', '/', false],
    ['other bots do not count', 'User-agent: badbot\nDisallow: /', '/', false],
    ['multiple user-agent lines share rules', 'User-agent: badbot\nUser-agent: *\nDisallow: /', '/', true],
    ['CRLF and BOM', '﻿User-agent: *\r\nDisallow: /\r\n', '/', true],
    ['two * groups merge', 'User-agent: *\nAllow: /\n\nUser-agent: *\nDisallow: /', '/', false],
  ])('%s', (_n, txt, path, expected) => {
    expect(blocked(txt, path)).toBe(expected);
  });
  it('googlebot-specific group wins for googlebot', () => {
    const txt = 'User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /';
    expect(blocked(txt, '/', 'googlebot')).toBe(false);
    expect(blocked(txt, '/', '*')).toBe(true);
  });
  it('collects Sitemap lines anywhere, bounded', () => {
    const lines = Array.from({ length: 50 }, (_v, i) => `Sitemap: https://example.test/s${i}.xml`).join('\n');
    expect(parseRobots(lines).sitemaps.length).toBeLessThanOrEqual(10);
    expect(parseRobots('sitemap: https://example.test/a.xml').sitemaps).toEqual(['https://example.test/a.xml']);
  });
  it('survives huge and hostile input quickly', () => {
    const t0 = Date.now();
    const rules = `User-agent: *\nDisallow: /${'*a'.repeat(2000)}b$\n`.repeat(3000);
    expect(() => evaluateRobots(parseRobots(rules + 'x'.repeat(2_000_000)), `/${'a'.repeat(5000)}`, '*')).not.toThrow();
    expect(Date.now() - t0).toBeLessThan(2000);
  });
});

describe('getRobots / getNotFound', () => {
  it('fetches robots.txt at the host root, once', async () => {
    const { ctx, fetcher } = await atTarget('https://x.com/blog/', { 'https://x.com/robots.txt': text('User-agent: *\nDisallow:') });
    const a = await getRobots(ctx);
    const b = await getRobots(ctx);
    expect(a).toEqual({ status: 200, body: 'User-agent: *\nDisallow:' });
    expect(b).toBe(a);
    expect(fetcher.calls).toEqual(['https://x.com/robots.txt']);
  });
  it('reports failures as status 0 and memoises them', async () => {
    const ctx = await makeContext({ routes: { [ROBOTS]: new FetchError('timeout', 'slow') } });
    expect((await getRobots(ctx)).status).toBe(0);
    await getRobots(ctx);
    expect((ctx.fetcher as ReturnType<typeof stubFetcher>).calls.filter((u) => u === ROBOTS)).toHaveLength(1);
  });
  it.each([['429', { status: 429 }], ['500', { status: 500 }]])('%s is status 0', async (_n, r) => {
    const ctx = await makeContext({ routes: { [ROBOTS]: r } });
    expect((await getRobots(ctx)).status).toBe(0);
  });
  it('a same-origin redirect is not the robots file', async () => {
    const ctx = await makeContext({ routes: { [ROBOTS]: { status: 200, body: 'User-agent: *\nDisallow: /', redirects: [`${O}/`], finalUrl: `${O}/` } } });
    expect((await getRobots(ctx)).status).toBe(404);
  });
  it('getNotFound makes one GET inside the install path, memoised', async () => {
    const { ctx, fetcher } = await atTarget('https://x.com/blog/', {});
    expect(await getNotFound(ctx)).toEqual({ status: 404 });
    await getNotFound(ctx);
    expect(fetcher.calls).toHaveLength(1);
    expect(fetcher.calls[0]).toBe(`https://x.com/blog/${NOT_FOUND_PATH}`);
  });
  it.each([
    ['redirect', { status: 200, redirects: [`${O}/`], finalUrl: `${O}/` }],
    ['429', { status: 429 }],
    ['500', { status: 500 }],
    ['failure', new FetchError('timeout', 'slow')],
  ])('getNotFound: %s is status 0', async (_n, r) => {
    const ctx = await makeContext({ routes: { [`${O}/${NOT_FOUND_PATH}`]: r } });
    expect((await getNotFound(ctx)).status).toBe(0);
  });
});

describe('search.noindex', () => {
  it('clean site: nothing', async () => {
    const out = await noindex.run(await makeContext());
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it.each([
    ['robots meta noindex', { site: { robotsMeta: 'noindex, follow' } }],
    ['robots meta none', { site: { robotsMeta: 'none' } }],
    ['X-Robots-Tag', { site: { headers: { 'x-robots-tag': 'noindex, nofollow' } } }],
    ['X-Robots-Tag googlebot', { site: { headers: { 'x-robots-tag': 'googlebot: noindex' } } }],
    ['robots.txt Disallow: /', { routes: { [ROBOTS]: text('User-agent: *\nDisallow: /\n') } }],
    ['robots.txt Googlebot Disallow: /', { routes: { [ROBOTS]: text('User-agent: Googlebot\nDisallow: /\n') } }],
  ])('%s -> critical', async (_n, over) => {
    const out = await noindex.run(await makeContext(over));
    expect(sev(out)).toEqual(['critical']);
    expect(out.findings[0]!.evidence.every((e) => e.length <= 300)).toBe(true);
  });
  it.each([
    ['Disallow: /wp-admin/', { routes: { [ROBOTS]: text('User-agent: *\nDisallow: /wp-admin/\n') } }],
    ['index meta', { site: { robotsMeta: 'index, follow' } }],
    ['X-Robots-Tag for another bot', { site: { headers: { 'x-robots-tag': 'otherbot: noindex' } } }],
    ['X-Robots-Tag nofollow only', { site: { headers: { 'x-robots-tag': 'nofollow' } } }],
    ['catch-all HTML at robots.txt', { routes: { [ROBOTS]: html('<html>User-agent: *\nDisallow: /</html>') } }],
  ])('%s -> nothing', async (_n, over) => {
    const out = await noindex.run(await makeContext(over));
    expect(out.findings).toEqual([]);
  });
  it('quotes the actual matching rule', async () => {
    const out = await noindex.run(await makeContext({ routes: { [ROBOTS]: text('User-agent: *\nDisallow: /*\n') } }));
    expect(out.findings[0]!.evidence.join(' ')).toContain('Disallow: /*');
    expect(out.findings[0]!.evidence.join(' ')).toMatch(/all crawlers/);
    const g = await noindex.run(await makeContext({ routes: { [ROBOTS]: text('User-agent: Googlebot\nDisallow: /\nAllow: /x\n') } }));
    expect(g.findings[0]!.evidence.join(' ')).toContain('Disallow: /');
    expect(g.findings[0]!.evidence.join(' ')).toMatch(/Googlebot/);
  });
  it('* blocks but Googlebot allowed: unscored info, rule quoted, Googlebot interpretation stated', async () => {
    const out = await noindex.run(await makeContext({ routes: { [ROBOTS]: text('User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /\n') } }));
    expect(sev(out)).toEqual(['info']);
    const ev = out.findings[0]!.evidence.join(' ');
    expect(ev).toMatch(/other crawlers/);
    expect(ev).toMatch(/Bing/);
    expect(ev).toContain('Disallow: /');
    expect(ev).toMatch(/Googlebot/);
  });
  it('* blocks, Googlebot allowed, and meta noindex: critical plus the info note', async () => {
    const out = await noindex.run(await makeContext({ site: { robotsMeta: 'noindex' }, routes: { [ROBOTS]: text('User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /\n') } }));
    expect(sev(out).sort()).toEqual(['critical', 'info']);
  });
  it('subdirectory install: Allow for /blog/ keeps it indexable', async () => {
    const { ctx } = await atTarget('https://x.com/blog/', { 'https://x.com/robots.txt': text('User-agent: *\nDisallow: /\nAllow: /blog/\n') });
    expect((await noindex.run(ctx)).findings).toEqual([]);
  });
  it('robots.txt unreadable and nothing else found: couldn\'t tell', async () => {
    const out = await noindex.run(await makeContext({ routes: { [ROBOTS]: new FetchError('timeout', 'slow') } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await noindex.run(await makeContext({ routes: { [`${O}/`]: { status: 403, body: 'Attention Required! | Cloudflare' } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('hostile meta content is cleaned and capped', async () => {
    const evil = `noindex, ${'\u001b[31m'.repeat(200)}`;
    const out = await noindex.run(await makeContext({ site: { robotsMeta: evil } }));
    expect(out.findings[0]!.evidence.join('')).not.toMatch(/\u001b/);
    expect(out.findings[0]!.evidence.every((e) => e.length <= 300)).toBe(true);
  });
});

describe('search.robots', () => {
  it('real robots.txt: nothing', async () => {
    const out = await robots.run(await makeContext());
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it.each([['empty file', ''], ['comments only', '# nothing here\n# really\n']])('%s is a valid allow-all file', async (_n, body) => {
    const ctx = await makeContext({ routes: { [ROBOTS]: text(body) } });
    expect((await robots.run(ctx)).findings).toEqual([]);
    expect((await noindex.run(ctx)).findings).toEqual([]);
  });
  it.each([
    ['404', { status: 404 }],
    ['410', { status: 410 }],
    ['catch-all HTML 200', html()],
    ['redirect to homepage', { status: 200, body: 'User-agent: *', redirects: [`${O}/`], finalUrl: `${O}/` }],
  ])('%s -> info', async (_n, r) => {
    const out = await robots.run(await makeContext({ routes: { [ROBOTS]: r } }));
    expect(sev(out)).toEqual(['info']);
    expect(out.findings[0]!.evidence.join(' ')).toContain('/robots.txt');
  });
  it.each([['403', { status: 403 }], ['429', { status: 429 }], ['500', { status: 500 }], ['timeout', new FetchError('timeout', 'x')]])(
    '%s -> couldn\'t tell',
    async (_n, r) => {
      const out = await robots.run(await makeContext({ routes: { [ROBOTS]: r } }));
      expect(out.findings).toEqual([]);
      expect(out.couldntTell?.length).toBe(1);
    },
  );
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await robots.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('subdirectory install: evidence names the host-root robots.txt', async () => {
    const { ctx } = await atTarget('https://x.com/blog/', {});
    const out = await robots.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('https://x.com/robots.txt');
  });
});

describe('search.sitemap', () => {
  const R = (lines: string): Record<string, Partial<FetchResult>> => ({ [ROBOTS]: text(`User-agent: *\nDisallow:\n${lines}`) });
  it('Sitemap line that answers <urlset>: nothing, only that URL requested', async () => {
    const ctx = await makeContext({ routes: { ...R(`Sitemap: ${O}/custom.xml`), [`${O}/custom.xml`]: xml('<?xml version="1.0"?><urlset></urlset>') } });
    const out = await sitemap.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
    const calls = (ctx.fetcher as ReturnType<typeof stubFetcher>).calls;
    expect(calls).toContain(`${O}/custom.xml`);
    expect(calls.filter((u) => /sitemap/i.test(u))).toEqual([]);
  });
  it.each([
    ['application/gzip', true],
    ['application/x-gzip', true],
    ['application/octet-stream', true],
    ['application/json', false],
    ['text/html', false],
  ])('listed .xml.gz with %s', async (type, ok) => {
    const ctx = await makeContext({ routes: { ...R(`Sitemap: ${O}/s.xml.gz`), [`${O}/s.xml.gz`]: { status: 200, body: 'xx', headers: { 'content-type': type } } } });
    const out = await sitemap.run(ctx);
    expect(sev(out)).toEqual(ok ? [] : ['warning']);
  });
  it('<sitemapindex> counts', async () => {
    const ctx = await makeContext({ routes: { ...R(`Sitemap: ${O}/idx.xml`), [`${O}/idx.xml`]: xml('<sitemapindex xmlns="x"></sitemapindex>') } });
    expect((await sitemap.run(ctx)).findings).toEqual([]);
  });
  it('Sitemap line that 404s -> warning', async () => {
    const out = await sitemap.run(await makeContext({ routes: R(`Sitemap: ${O}/gone.xml`) }));
    expect(sev(out)).toEqual(['warning']);
    expect(out.findings[0]!.evidence.join(' ')).toContain('gone.xml');
  });
  it('Sitemap line answering catch-all HTML -> warning', async () => {
    const out = await sitemap.run(await makeContext({ routes: { ...R(`Sitemap: ${O}/s.xml`), [`${O}/s.xml`]: html() } }));
    expect(sev(out)).toEqual(['warning']);
  });
  it('Sitemap line through a redirect to a real sitemap: nothing', async () => {
    const ctx = await makeContext({ routes: { ...R(`Sitemap: ${O}/s.xml`), [`${O}/s.xml`]: { ...xml('<urlset/>'), redirects: [`${O}/real.xml`], finalUrl: `${O}/real.xml` } } });
    expect((await sitemap.run(ctx)).findings).toEqual([]);
  });
  it('no Sitemap line, /wp-sitemap.xml answers: nothing', async () => {
    const out = await sitemap.run(await makeContext({ routes: { [ROBOTS]: text('User-agent: *\nDisallow:\n'), [`${O}/wp-sitemap.xml`]: xml('<urlset></urlset>') } }));
    expect(out.findings).toEqual([]);
  });
  it('falls through to /sitemap_index.xml', async () => {
    const out = await sitemap.run(await makeContext({ routes: { [ROBOTS]: { status: 404 }, [`${O}/wp-sitemap.xml`]: { status: 404 }, [`${O}/sitemap_index.xml`]: xml('<sitemapindex/>') } }));
    expect(out.findings).toEqual([]);
  });
  it('nothing anywhere -> warning', async () => {
    const out = await sitemap.run(await makeContext({ routes: { [ROBOTS]: { status: 404 }, [`${O}/wp-sitemap.xml`]: { status: 404 } } }));
    expect(sev(out)).toEqual(['warning']);
  });
  it('catch-all HTML 200 at every sitemap path -> warning', async () => {
    const out = await sitemap.run(
      await makeContext({ routes: { [ROBOTS]: { status: 404 }, [`${O}/wp-sitemap.xml`]: html(), [`${O}/sitemap.xml`]: html(), [`${O}/sitemap_index.xml`]: html() } }),
    );
    expect(sev(out)).toEqual(['warning']);
  });
  it('robots.txt that is HTML is not parsed for Sitemap lines', async () => {
    const out = await sitemap.run(await makeContext({ routes: { [ROBOTS]: html(`<html>Sitemap: ${O}/trap.xml</html>`), [`${O}/wp-sitemap.xml`]: xml('<urlset/>') } }));
    expect(out.findings).toEqual([]);
    expect((out.couldntTell ?? [])).toEqual([]);
  });
  it('fetch failure on the only candidate: couldn\'t tell, never a warning', async () => {
    const out = await sitemap.run(await makeContext({ routes: { ...R(`Sitemap: ${O}/s.xml`), [`${O}/s.xml`]: new FetchError('timeout', 'x') } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('robots.txt unreadable and no default answers: couldn\'t tell', async () => {
    const out = await sitemap.run(await makeContext({ routes: { [ROBOTS]: { status: 429 }, [`${O}/wp-sitemap.xml`]: { status: 404 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('budget exhausted: couldn\'t tell', async () => {
    const base = await makeContext();
    const out = await sitemap.run({ ...base, fetcher: stubFetcher({}, { budget: 0 }) });
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('Sitemap on another host is not requested: couldn\'t tell', async () => {
    const ctx = await makeContext({ routes: R('Sitemap: https://other.test/s.xml') });
    const out = await sitemap.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
    expect((ctx.fetcher as ReturnType<typeof stubFetcher>).calls).not.toContain('https://other.test/s.xml');
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await sitemap.run(await makeContext({ routes: { [`${O}/`]: { status: 403, body: 'x' } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('target /blog/: robots at host root, sitemap inside /blog/', async () => {
    const { ctx, fetcher } = await atTarget('https://x.com/blog/', {
      'https://x.com/robots.txt': text('User-agent: *\nDisallow:\n'),
      'https://x.com/blog/wp-sitemap.xml': xml('<urlset/>'),
    });
    expect((await sitemap.run(ctx)).findings).toEqual([]);
    expect(fetcher.calls).toEqual(['https://x.com/robots.txt', 'https://x.com/blog/wp-sitemap.xml']);
  });
  it('shares the robots fetch with other checks', async () => {
    const ctx = await makeContext();
    await robots.run(ctx);
    await noindex.run(ctx);
    await sitemap.run(ctx);
    expect((ctx.fetcher as ReturnType<typeof stubFetcher>).calls.filter((u) => u === ROBOTS)).toHaveLength(1);
  });
});

describe('search.title-meta', () => {
  it('clean: nothing', async () => {
    const out = await titleMeta.run(await makeContext());
    expect(out.findings).toEqual([]);
  });
  it.each([
    ['no title', { site: { title: '' } }, 'warning'],
    ['default tagline (site)', { site: { title: 'Foo | Just another WordPress site' } }, 'warning'],
    ['default tagline (weblog)', { site: { title: 'just another wordpress weblog' } }, 'warning'],
    ['no meta description', { site: { metaDescription: false } }, 'info'],
  ])('%s', async (_n, over, expected) => {
    const out = await titleMeta.run(await makeContext(over));
    expect(sev(out)).toEqual([expected]);
  });
  it('both problems give two findings with distinct ids', async () => {
    const out = await titleMeta.run(await makeContext({ site: { title: '', metaDescription: false } }));
    expect(out.findings.map((f) => f.severity).sort()).toEqual(['info', 'warning']);
    expect(new Set(out.findings.map((f) => f.subject)).size).toBe(2);
  });
  it('blocked homepage: couldn\'t tell, not "missing title"', async () => {
    const out = await titleMeta.run(await makeContext({ routes: { [`${O}/`]: { status: 403, body: 'Attention Required! | Cloudflare' } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('non-HTML homepage: couldn\'t tell', async () => {
    const out = await titleMeta.run(await makeContext({ routes: { [`${O}/`]: { status: 200, body: '{}', headers: { 'content-type': 'application/json' } } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('hostile title is cleaned and capped in evidence', async () => {
    const out = await titleMeta.run(await makeContext({ site: { title: `Just another WordPress site ${'\u001b[31m<img onerror=x>'.repeat(60)}` } }));
    const ev = out.findings[0]!.evidence.join('');
    expect(ev).not.toMatch(/\u001b/);
    expect(out.findings[0]!.evidence.every((e) => e.length <= 300)).toBe(true);
  });
});

describe('search.h1-canonical', () => {
  it('clean: nothing', async () => {
    expect((await h1Canonical.run(await makeContext())).findings).toEqual([]);
  });
  it.each([
    ['zero h1', { site: { h1Count: 0 } }],
    ['two h1', { site: { h1Count: 2 } }],
    ['no canonical', { site: { canonical: false } }],
  ])('%s -> info', async (_n, over) => {
    expect(sev(await h1Canonical.run(await makeContext(over)))).toEqual(['info']);
  });
  it('both -> two findings', async () => {
    const out = await h1Canonical.run(await makeContext({ site: { h1Count: 3, canonical: false } }));
    expect(sev(out)).toEqual(['info', 'info']);
    expect(new Set(out.findings.map((f) => f.subject)).size).toBe(2);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await h1Canonical.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
});

describe('search.redirect-consistency', () => {
  const home = (): Partial<FetchResult> => ({ status: 200, body: '<html></html>', headers: { 'content-type': 'text/html' } });
  it('bare host redirecting www to it: nothing', async () => {
    const out = await redirectConsistency.run(await makeContext());
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it('both answer 200 with no redirect -> warning', async () => {
    const out = await redirectConsistency.run(await makeContext({ routes: { 'https://www.example.test/': home() } }));
    expect(sev(out)).toEqual(['warning']);
  });
  it('a harmless same-host hop does not hide a real duplicate', async () => {
    const out = await redirectConsistency.run(await makeContext({ routes: { 'https://www.example.test/': { ...home(), redirects: ['https://www.example.test/'], finalUrl: 'https://www.example.test/' } } }));
    expect(sev(out)).toEqual(['warning']);
  });
  it('www target: bare host answering 200 -> warning', async () => {
    const base = await makeContext();
    const f = stubFetcher({ 'https://example.test/': home() });
    const ctx: CheckContext = { ...base, target: normalizeTarget('https://www.example.test/'), fetcher: f, snapshot: { ...base.snapshot, finalUrl: 'https://www.example.test/', redirects: [] } };
    expect(sev(await redirectConsistency.run(ctx))).toEqual(['warning']);
  });
  it('target already redirected to the other host: nothing', async () => {
    const base = await makeContext();
    const f = stubFetcher({});
    const ctx: CheckContext = { ...base, fetcher: f, snapshot: { ...base.snapshot, finalUrl: 'https://www.example.test/', redirects: ['https://www.example.test/'] } };
    expect((await redirectConsistency.run(ctx)).findings).toEqual([]);
    expect(f.calls).toEqual([]);
  });
  it('three-label non-www host: couldn\'t tell, nothing requested', async () => {
    const base = await makeContext();
    const f = stubFetcher({});
    const ctx: CheckContext = { ...base, target: normalizeTarget('https://shop.example.test/'), fetcher: f, snapshot: { ...base.snapshot, finalUrl: 'https://shop.example.test/', redirects: [] } };
    const out = await redirectConsistency.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
    expect(f.calls).toEqual([]);
  });
  it('IP literal host: couldn\'t tell', async () => {
    const base = await makeContext();
    const ctx: CheckContext = { ...base, target: normalizeTarget('https://93.184.216.34/'), fetcher: stubFetcher({}), snapshot: { ...base.snapshot, finalUrl: 'https://93.184.216.34/', redirects: [] } };
    expect((await redirectConsistency.run(ctx)).couldntTell?.length).toBe(1);
  });
  it('other host does not exist (DNS): nothing', async () => {
    const out = await redirectConsistency.run(await makeContext({ routes: { 'https://www.example.test/': new FetchError('dns', 'nx') } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it.each([
    ['timeout', new FetchError('timeout', 'x')],
    ['429', { status: 429 }],
    ['403', { status: 403 }],
    ['500', { status: 500 }],
  ])('other host %s: couldn\'t tell', async (_n, r) => {
    const out = await redirectConsistency.run(await makeContext({ routes: { 'https://www.example.test/': r } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('other host 404: nothing', async () => {
    const out = await redirectConsistency.run(await makeContext({ routes: { 'https://www.example.test/': { status: 404 } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it('blocked homepage: couldn\'t tell', async () => {
    const out = await redirectConsistency.run(await makeContext({ routes: { [`${O}/`]: { status: 429 } } }));
    expect(out.couldntTell?.length).toBe(1);
  });
});

describe('search.not-found-status', () => {
  const NF = `${O}/${NOT_FOUND_PATH}`;
  it('404: nothing', async () => {
    const out = await notFoundStatus.run(await makeContext());
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it('200 for a made-up path -> warning', async () => {
    const out = await notFoundStatus.run(await makeContext({ routes: { [NF]: html() } }));
    expect(sev(out)).toEqual(['warning']);
  });
  it('blocked homepage: couldn\'t tell and nothing requested', async () => {
    const ctx = await makeContext({ routes: { [`${O}/`]: { status: 429 } } });
    const out = await notFoundStatus.run(ctx);
    expect(out.couldntTell?.length).toBe(1);
    expect((ctx.fetcher as ReturnType<typeof stubFetcher>).calls).not.toContain(NF);
  });
  it.each([['404', 404], ['410', 410]])('%s is clean', async (_n, status) => {
    const out = await notFoundStatus.run(await makeContext({ routes: { [NF]: { status } } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });
  it.each([
    ['timeout', new FetchError('timeout', 'x')],
    ['401', { status: 401 }],
    ['403', { status: 403 }],
    ['500', { status: 500 }],
    ['429', { status: 429 }],
    ['400', { status: 400 }],
    ['301 to same origin', { status: 200, redirects: [`${O}/`], finalUrl: `${O}/` }],
  ])('%s: couldn\'t tell', async (_n, r) => {
    const out = await notFoundStatus.run(await makeContext({ routes: { [NF]: r } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('budget exhausted: couldn\'t tell', async () => {
    const base = await makeContext();
    const out = await notFoundStatus.run({ ...base, memo: createMemo(), fetcher: stubFetcher({}, { budget: 0 }) });
    expect(out.couldntTell?.length).toBe(1);
  });
  it('subdirectory install: evidence shows the path actually requested', async () => {
    const { ctx } = await atTarget('https://x.com/blog/', { [`https://x.com/blog/${NOT_FOUND_PATH}`]: html() });
    const out = await notFoundStatus.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain(`/blog/${NOT_FOUND_PATH}`);
  });
});

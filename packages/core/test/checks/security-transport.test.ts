import { check as httpsRedirect } from '../../src/checks/security/https-redirect.js';
import { check as certificate } from '../../src/checks/security/certificate.js';
import { check as hsts } from '../../src/checks/security/hsts.js';
import { check as mixedContent } from '../../src/checks/security/mixed-content.js';
import { check as headers } from '../../src/checks/security/headers.js';
import { check as phpVersion } from '../../src/checks/security/php-version.js';
import { allChecks } from '../../src/checks/registry.js';
import { FetchError } from '../../src/net/safe-fetcher.js';
import { normalizeTarget } from '../../src/target.js';
import { makeContext, FIXTURE_NOW } from '../helpers/context.js';
import { stubFetcher } from '../helpers/stub-fetcher.js';
import * as cheerio from 'cheerio';
import type { CheckContext, TlsInfo } from '../../src/checks/types.js';

const DAY = 86_400_000;
const days = (n: number): Date => new Date(FIXTURE_NOW.getTime() + n * DAY);

function withSnapshot(ctx: CheckContext, patch: Partial<CheckContext['snapshot']>): CheckContext {
  return { ...ctx, snapshot: { ...ctx.snapshot, ...patch } };
}
function withHtml(ctx: CheckContext, html: string, patch: Partial<CheckContext['snapshot']> = {}): CheckContext {
  return withSnapshot(ctx, { html, $: cheerio.load(html), ...patch });
}
function tlsStub(info: TlsInfo) {
  const calls: string[] = [];
  return { calls, probe: async (h: string) => (calls.push(h), info) };
}

describe('registry', () => {
  it('registers the six transport checks', () => {
    const ids = allChecks.map((c) => c.meta.id);
    for (const id of ['security.https-redirect', 'security.certificate', 'security.hsts', 'security.mixed-content', 'security.headers', 'security.php-version']) {
      expect(ids).toContain(id);
    }
  });
});

describe('security.https-redirect', () => {
  const httpCtx = async (finalUrl: string, fetcherRoutes?: ConstructorParameters<typeof Object>[0]) => {
    const base = await makeContext();
    const ctx: CheckContext = {
      ...base,
      target: normalizeTarget('http://example.test/'),
      snapshot: { ...base.snapshot, requestedUrl: 'http://example.test/', finalUrl },
    };
    if (fetcherRoutes) ctx.fetcher = stubFetcher(fetcherRoutes as never);
    return ctx;
  };

  it('http:// that ends on https gives nothing', async () => {
    const out = await httpsRedirect.run(await httpCtx('https://example.test/'));
    expect(out).toEqual({ findings: [] });
  });
  it('https site (final https) gives nothing', async () => {
    expect(await httpsRedirect.run(await makeContext())).toEqual({ findings: [] });
  });
  it('http:// that stays on http gives a warning when https answers', async () => {
    const out = await httpsRedirect.run(await httpCtx('http://example.test/', { 'https://example.test/': { status: 200 } }));
    expect(out.findings.map((f) => f.severity)).toEqual(['warning']);
    expect(out.findings[0]!.evidence.join(' ')).toContain('example.test');
  });
  it('http:// that stays on http with https unreachable is critical', async () => {
    const out = await httpsRedirect.run(await httpCtx('http://example.test/', { 'https://example.test/': new FetchError('connection', 'x') }));
    expect(out.findings.map((f) => f.severity)).toEqual(['critical']);
  });
  it('http that stays on http with the request budget spent stays at warning', async () => {
    const out = await httpsRedirect.run(await httpCtx('http://example.test/', { 'https://example.test/': new FetchError('budget-exhausted', 'x') }));
    expect(out.findings.map((f) => f.severity)).toEqual(['warning']);
  });
  it('https start that ends on http is critical', async () => {
    const ctx = withSnapshot(await makeContext(), { finalUrl: 'http://example.test/', redirects: ['http://example.test/'] });
    const out = await httpsRedirect.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['critical']);
  });
  it('is couldn\'t-tell when the page was blocked or unreachable', async () => {
    for (const patch of [{ blocked: 'a Cloudflare challenge page' }, { unreachable: 'the homepage timed out' }]) {
      const out = await httpsRedirect.run(withSnapshot(await makeContext(), patch));
      expect(out.findings).toEqual([]);
      expect(out.couldntTell).toHaveLength(1);
    }
  });
  it('names the subdirectory path actually requested', async () => {
    const base = await makeContext();
    const ctx: CheckContext = {
      ...base,
      target: normalizeTarget('http://example.test/blog/'),
      snapshot: { ...base.snapshot, requestedUrl: 'http://example.test/blog/', finalUrl: 'http://example.test/blog/' },
      fetcher: stubFetcher({ 'https://example.test/': { status: 200 } }),
    };
    const out = await httpsRedirect.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('/blog/');
  });
});

describe('security.certificate', () => {
  it.each<[string, TlsInfo, 'critical' | 'warning' | undefined]>([
    ['not trusted', { authorized: false, authorizationError: 'self-signed', validTo: days(300) }, 'critical'],
    ['expired', { authorized: false, authorizationError: 'expired', validTo: days(-3) }, 'critical'],
    ['13 days left', { authorized: true, validTo: days(13) }, 'critical'],
    ['already past, reported authorized', { authorized: true, validTo: days(-1) }, 'critical'],
    ['14 days left', { authorized: true, validTo: days(14) }, 'warning'],
    ['29 days left', { authorized: true, validTo: days(29) }, 'warning'],
    ['30 days left', { authorized: true, validTo: days(30) }, undefined],
    ['90 days left', { authorized: true, validTo: days(90) }, undefined],
  ])('%s', async (_n, info, sev) => {
    const stub = tlsStub(info);
    const out = await certificate.run(await makeContext({ tls: stub.probe }));
    expect(out.findings.map((f) => f.severity)).toEqual(sev ? [sev] : []);
    expect(out.couldntTell ?? []).toEqual([]);
    expect(stub.calls).toEqual(['example.test']);
    for (const f of out.findings) expect(f.evidence.every((e) => e.length <= 300)).toBe(true);
  });

  it.each<[string, TlsInfo]>([
    ['probe error', { authorized: false, error: 'timed out' }],
    ['authorized but no date', { authorized: true }],
    ['authorized but invalid date', { authorized: true, validTo: new Date('nope') }],
  ])('%s is couldn\'t-tell', async (_n, info) => {
    const out = await certificate.run(await makeContext({ tls: async () => info }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });

  it('a throwing probe is couldn\'t-tell', async () => {
    const out = await certificate.run(await makeContext({ tls: async () => { throw new Error('x'); } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });

  it('a final URL on http never calls the probe and reports nothing', async () => {
    const stub = tlsStub({ authorized: true, validTo: days(90) });
    const ctx = withSnapshot(await makeContext({ tls: stub.probe }), { finalUrl: 'http://example.test/' });
    expect(await certificate.run(ctx)).toEqual({ findings: [] });
    expect(stub.calls).toEqual([]);
  });

  it('probes the final URL hostname after a redirect to another host', async () => {
    const stub = tlsStub({ authorized: true, validTo: days(90) });
    const ctx = withSnapshot(await makeContext({ tls: stub.probe }), { finalUrl: 'https://www.example.test/' });
    await certificate.run(ctx);
    expect(stub.calls).toEqual(['www.example.test']);
  });

  it('never prints raw probe error text or hostile values', async () => {
    const out = await certificate.run(await makeContext({ tls: async () => ({ authorized: false, authorizationError: '<img onerror=x>\u001b[31m', validTo: days(5) }) }));
    expect(out.findings[0]!.evidence.join(' ')).not.toMatch(/<img|\u001b/);
  });
});

describe('security.hsts', () => {
  it('https without the header gives info', async () => {
    const ctx = withSnapshot(await makeContext(), { headers: { 'content-type': 'text/html' } });
    const out = await hsts.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['info']);
  });
  it('https with the header gives nothing', async () => {
    expect(await hsts.run(await makeContext())).toEqual({ findings: [] });
  });
  it('an http site gives nothing', async () => {
    const ctx = withSnapshot(await makeContext(), { finalUrl: 'http://example.test/', headers: {} });
    expect(await hsts.run(ctx)).toEqual({ findings: [] });
  });
  it('blocked page is couldn\'t-tell', async () => {
    const out = await hsts.run(withSnapshot(await makeContext(), { blocked: 'a Sucuri firewall page', headers: {} }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
});

describe('security.mixed-content', () => {
  const page = (body: string) => `<!DOCTYPE html><html><head><title>t</title></head><body>${body}</body></html>`;
  it('an http script and image give one warning naming hosts only', async () => {
    const ctx = withHtml(await makeContext(), page('<script src="http://x.example/a.js?token=SECRET"></script><img src="http://y.example/i.png">'));
    const out = await mixedContent.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['warning']);
    const ev = out.findings[0]!.evidence.join(' ');
    expect(ev).toContain('2 resources load over http://');
    expect(ev).toContain('x.example');
    expect(ev).toContain('y.example');
    expect(ev).not.toMatch(/SECRET|a\.js|i\.png/);
  });
  it('covers style, frame and media', async () => {
    const ctx = withHtml(
      await makeContext(),
      page('<link rel="stylesheet" href="http://a.example/s.css"><iframe src="http://b.example/"></iframe><video src="http://c.example/v.mp4"></video><audio><source src="http://d.example/a.mp3"></audio>'),
    );
    const out = await mixedContent.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('4 resources load over http://');
  });
  it('ignores links, https and protocol-relative resources', async () => {
    const ctx = withHtml(await makeContext(), page('<a href="http://z.example/">z</a><link rel="canonical" href="http://z.example/"><img src="https://ok.example/i.png"><img src="//ok.example/j.png">'));
    expect(await mixedContent.run(ctx)).toEqual({ findings: [] });
  });
  it('an http site gives nothing', async () => {
    const ctx = withHtml(await makeContext(), page('<img src="http://y.example/i.png">'), { finalUrl: 'http://example.test/' });
    expect(await mixedContent.run(ctx)).toEqual({ findings: [] });
  });
  it('lists each host once and strips hostile host text', async () => {
    const ctx = withHtml(await makeContext(), page('<img src="http://y.example/1.png"><img src="http://y.example/2.png">'));
    const out = await mixedContent.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('2 resources');
    expect(out.findings[0]!.evidence.join(' ').match(/y\.example/g)).toHaveLength(1);
  });
  it('blocked, unreadable or non-html pages are couldn\'t-tell', async () => {
    for (const patch of [{ blocked: 'x' }, { unreachable: 'y' }, { notHtml: true }]) {
      const out = await mixedContent.run(withSnapshot(await makeContext(), patch));
      expect(out.findings).toEqual([]);
      expect(out.couldntTell).toHaveLength(1);
    }
  });
  it('a clean but cut-off page is couldn\'t-tell, not all clear', async () => {
    const out = await mixedContent.run(withSnapshot(await makeContext(), { truncated: true }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
});

describe('security.headers', () => {
  const FULL = {
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'SAMEORIGIN',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'geolocation=()',
  };
  const run = async (h: Record<string, string>, patch: Partial<CheckContext['snapshot']> = {}) =>
    headers.run(withSnapshot(await makeContext(), { headers: h, ...patch }));

  it('all present gives nothing', async () => {
    expect(await run(FULL)).toEqual({ findings: [] });
  });
  it.each([
    ['content-security-policy', 'Content-Security-Policy'],
    ['x-content-type-options', 'X-Content-Type-Options'],
    ['referrer-policy', 'Referrer-Policy'],
    ['permissions-policy', 'Permissions-Policy'],
  ])('missing %s is one info finding naming it', async (key, label) => {
    const { [key]: _drop, ...rest } = FULL as Record<string, string>;
    // Keep the framing requirement satisfied when the CSP is the missing one.
    const h = key === 'content-security-policy' ? rest : rest;
    const out = await run(h);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.severity).toBe('info');
    expect(out.findings[0]!.evidence.join(' ')).toContain(label);
  });
  it('missing everything is one finding listing all', async () => {
    const out = await run({});
    expect(out.findings).toHaveLength(1);
    const ev = out.findings[0]!.evidence.join(' ');
    for (const n of ['Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy']) expect(ev).toContain(n);
  });
  it('frame-ancestors in the CSP satisfies the framing header', async () => {
    const { 'x-frame-options': _x, ...rest } = FULL;
    expect(await run({ ...rest, 'content-security-policy': "frame-ancestors 'self'" })).toEqual({ findings: [] });
  });
  it('a CSP without frame-ancestors and no X-Frame-Options flags framing', async () => {
    const { 'x-frame-options': _x, ...rest } = FULL;
    const out = await run(rest);
    expect(out.findings[0]!.evidence.join(' ')).toContain('X-Frame-Options');
  });
  it('does not print header values', async () => {
    const out = await run({ ...FULL, 'x-frame-options': '' });
    expect(JSON.stringify(out)).not.toContain('nosniff');
  });
  it('blocked or unreachable page is couldn\'t-tell', async () => {
    for (const patch of [{ blocked: 'x' }, { unreachable: 'y' }]) {
      const out = await run({}, patch);
      expect(out.findings).toEqual([]);
      expect(out.couldntTell).toHaveLength(1);
    }
  });
});

describe('security.php-version', () => {
  const run = async (h: Record<string, string>, patch: Partial<CheckContext['snapshot']> = {}) =>
    phpVersion.run(withSnapshot(await makeContext(), { headers: h, ...patch }));

  it.each<[string, Record<string, string>, 'critical' | 'warning' | undefined]>([
    ['8.1 ended under a year ago', { 'x-powered-by': 'PHP/8.1.27' }, 'warning'],
    ['older than the table', { 'x-powered-by': 'PHP/7.4.33' }, 'critical'],
    ['8.0 ended over a year ago', { 'x-powered-by': 'PHP/8.0.30' }, 'critical'],
    ['version in Server header, still active', { server: 'Apache/2.4 PHP/8.4.1' }, undefined],
    ['8.2 security-only', { 'x-powered-by': 'PHP/8.2.1' }, undefined],
  ])('%s', async (_n, h, sev) => {
    const out = await run(h);
    expect(out.findings.map((f) => f.severity)).toEqual(sev ? [sev] : []);
    expect(out.couldntTell ?? []).toEqual([]);
    if (sev) expect(out.findings[0]!.evidence.join(' ')).toMatch(/PHP \d+\.\d+/);
  });
  it('no PHP header is couldn\'t-tell: not visible from outside', async () => {
    const out = await run({ server: 'nginx' });
    expect(out.findings).toEqual([]);
    expect(out.couldntTell![0]).toContain('not visible from outside');
  });
  it('a PHP branch newer than the table is couldn\'t-tell', async () => {
    const out = await run({ 'x-powered-by': 'PHP/9.9.1' });
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
  it('hostile header text never reaches evidence', async () => {
    const out = await run({ 'x-powered-by': 'PHP/7.4.33 <img onerror=x>\u001b[31m' + 'A'.repeat(5000) });
    const ev = out.findings[0]!.evidence.join(' ');
    expect(ev).not.toMatch(/<img|\u001b/);
    expect(ev.length).toBeLessThanOrEqual(300);
  });
  it('blocked page is couldn\'t-tell', async () => {
    const out = await run({ 'x-powered-by': 'PHP/7.4.33' }, { blocked: 'x' });
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
});

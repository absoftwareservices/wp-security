import { runAudit, type AuditData, type AuditOptions, type ProgressEvent } from '../src/runner.js';
import { ReportSchema, type Report } from '../src/types.js';
import { FetchError } from '../src/net/safe-fetcher.js';
import { parseIndex } from '../src/data/vuln-index.js';
import { TargetError } from '../src/target.js';
import type { Check } from '../src/checks/types.js';
import type { DirectoryEntry, WpOrgClient } from '../src/data/wporg.js';
import type { PageSpeedClient } from '../src/data/pagespeed.js';
import { stubFetcher } from './helpers/stub-fetcher.js';
import { wpSiteRoutes, type WpFixtureOptions } from './helpers/wp-fixture.js';
import { FIXTURE_NOW } from './helpers/context.js';

const O = 'https://example.test';
const now = FIXTURE_NOW;

function fakeData(versions: Record<string, string> = { akismet: '5.3', 'contact-form-7': '6.0', twentytwentyfive: '1.0' }): Partial<AuditData> & { pageSpeed: PageSpeedClient & { calls: number } } {
  const lastUpdated = new Date(Date.UTC(2026, 10, 1));
  const entry = (slug: string): DirectoryEntry => ({ status: 'open', slug, version: versions[slug] ?? '1.0', lastUpdated });
  const wporg: WpOrgClient = { latestCoreVersion: async () => '6.8', plugin: async (s) => entry(s), theme: async (s) => entry(s) };
  const pageSpeed = {
    calls: 0,
    async run() {
      this.calls++;
      return { score: 95, lab: { lcpMs: 1200, cls: 0, tbtMs: 50, ttfbMs: 200, totalBytes: 500_000 }, field: { lcpMs: 1200, cls: 0, inpMs: 100 }, opportunities: [] };
    },
  };
  const vulnIndex = parseIndex({ schemaVersion: 1, generatedAt: '2026-12-11T00:00:00Z', notices: [], records: {} });
  return { wporg, pageSpeed, vulnIndex };
}

const tls = async () => ({ authorized: true, validTo: new Date(now.getTime() + 90 * 86_400_000) });

async function audit(input: string, fetcher: ReturnType<typeof stubFetcher>, extra: AuditOptions = {}): Promise<Report> {
  const r = await runAudit(input, { fetcher, data: fakeData(), tls, now, ...extra });
  expect(() => ReportSchema.parse(r)).not.toThrow();
  return r;
}

const wp = (options?: WpFixtureOptions, origin = O) => wpSiteRoutes(origin, options);

describe('runAudit: a clean WordPress site', () => {
  it('has no findings, scores 100 and matches the golden report', async () => {
    const r = await audit(O, stubFetcher(wp()));
    expect(r.findings).toEqual([]);
    expect(r.score.value).toBe(100);
    expect(r.wordpress.detected).toBe(true);
    await expect(JSON.stringify(r, null, 2) + '\n').toMatchFileSnapshot('./golden/clean.report.json');
  });

  it('lists the detected core, plugins and theme with honest confidence', async () => {
    const r = await audit(O, stubFetcher(wp()));
    expect(r.detected.find((d) => d.type === 'core')).toMatchObject({ slug: 'wordpress', version: '6.8', versionSource: 'generator', confidence: 'exact' });
    expect(r.detected.find((d) => d.slug === 'akismet')).toMatchObject({ type: 'plugin', versionSource: 'asset', confidence: 'inferred' });
  });

  it('makes fewer than 80 requests with 25 plugins and reports the real count', async () => {
    const plugins = Array.from({ length: 25 }, (_, i) => ({ slug: `plugin-${i}`, ver: '1.0' }));
    const stub = stubFetcher(wp({ plugins }));
    const r = await audit(O, stub);
    expect(stub.requestsMade).toBeLessThan(80);
    expect(r.notes).toContain(`Made ${stub.requestsMade} requests to the site.`);
  });
});

describe('runAudit: findings and score', () => {
  it('sorts findings critical, warning, warning, info and scores 86', async () => {
    const routes = wp({ plugins: [{ slug: 'akismet', ver: '5.0', stableTag: '5.0' }, { slug: 'contact-form-7', ver: '6.0' }] });
    routes[`${O}/wp-json/wp/v2/users`] = { status: 200, headers: { 'content-type': 'application/json' }, body: '[{"id":1,"slug":"admin"}]' };
    routes[`${O}/.env`] = { status: 200, headers: { 'content-type': 'text/plain' }, body: 'DB_PASSWORD=hunter2\nAPI_KEY=abc\n' };
    delete routes[`${O}/`]!.headers!['content-security-policy'];
    const r = await audit(O, stubFetcher(routes));
    expect(r.findings.map((f) => [f.id.split(':')[0], f.severity])).toEqual([
      ['security.exposed-files', 'critical'],
      ['security.plugin-outdated', 'warning'],
      ['security.user-enumeration', 'warning'],
      ['security.headers', 'info'],
    ]);
    expect(r.score.value).toBe(86);
    expect(r.score.counts).toEqual({ critical: 1, warning: 2, info: 1 });
    expect(JSON.stringify(r)).not.toContain('hunter2');
  });
});

describe('runAudit: not WordPress', () => {
  const shopifyRoutes = {
    'https://shop.example/': {
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: '<!DOCTYPE html><html><head><title>Shop</title><meta name="generator" content="Shopify"></head><body><h1>Shop</h1></body></html>',
    },
  };

  it('does not score a site that is not WordPress', async () => {
    const stub = stubFetcher(shopifyRoutes);
    const r = await audit('https://shop.example', stub);
    expect(r.score.value).toBeNull();
    expect(r.wordpress.detected).toBe(false);
    expect(r.findings).toHaveLength(0);
    expect(r.couldntTell.map((c) => c.checkId)).toEqual(['detect.wordpress']);
    expect(r.couldntTell[0]!.reason).toMatch(/doesn't look like a WordPress site/);
    expect(JSON.stringify(r)).not.toMatch(/is not WordPress/i);
    expect(stub.calls).toEqual(['https://shop.example/']);
  });

  it('runs the checks anyway with force, still saying it is not WordPress', async () => {
    const stub = stubFetcher(shopifyRoutes);
    const r = await audit('https://shop.example', stub, { force: true });
    expect(stub.calls.length).toBeGreaterThan(5);
    expect(r.wordpress.detected).toBe(false);
    expect(r.notes.some((n) => /doesn't look like WordPress/.test(n))).toBe(true);
    expect(r.couldntTell.some((c) => c.checkId === 'detect.wordpress')).toBe(false);
  });
});

describe('runAudit: the homepage could not be read', () => {
  it('treats a Cloudflare challenge as blocked, with only the homepage requested', async () => {
    const stub = stubFetcher({
      [`${O}/`]: { status: 403, headers: { 'content-type': 'text/html' }, body: '<html><head><title>Attention Required! | Cloudflare</title></head></html>' },
    });
    const r = await audit(O, stub);
    expect(r.score.value).toBeNull();
    expect(r.findings).toEqual([]);
    expect(r.couldntTell).toHaveLength(1);
    expect(r.couldntTell[0]).toMatchObject({ checkId: 'access.blocked', group: 'general' });
    expect(r.couldntTell[0]!.reason).toContain('Cloudflare');
    expect(stub.calls).toEqual([`${O}/`]);
  });

  it('reports an unreachable site', async () => {
    const stub = stubFetcher({ [`${O}/`]: new FetchError('dns', 'x') });
    const r = await audit(O, stub);
    expect(r.score.value).toBeNull();
    expect(r.couldntTell.map((c) => c.checkId)).toEqual(['access.unreachable']);
    expect(stub.calls).toEqual([`${O}/`]);
  });

  it('reports a page that is not HTML', async () => {
    const stub = stubFetcher({ [`${O}/`]: { status: 200, headers: { 'content-type': 'application/pdf' }, body: '%PDF' } });
    const r = await audit(O, stub);
    expect(r.score.value).toBeNull();
    expect(r.couldntTell.map((c) => c.checkId)).toEqual(['access.not-html']);
  });

  it('lets a TargetError propagate before any request', async () => {
    const stub = stubFetcher({});
    await expect(runAudit('http://127.0.0.1/', { fetcher: stub })).rejects.toBeInstanceOf(TargetError);
    expect(stub.calls).toEqual([]);
  });
});

describe('runAudit: redirects', () => {
  it('audits the final host after an apex -> www redirect and notes it', async () => {
    const stub = stubFetcher(wp({}, 'https://www.example.test'));
    const r = await audit(O, stub);
    expect(r.notes).toContain('Audited https://www.example.test/ (https://example.test/ redirected there)');
    expect(r.target).toEqual({ url: 'https://example.test/', finalUrl: 'https://www.example.test/' });
    expect(stub.calls).toContain('https://www.example.test/robots.txt');
    expect(stub.calls).not.toContain('https://example.test/robots.txt');
    expect(r.couldntTell.filter((c) => c.group === 'search')).toEqual([]);
    expect(r.score.value).toBe(100);
  });

  it('audits the https site after an http -> https redirect', async () => {
    const stub = stubFetcher(wp());
    const r = await audit('http://example.test', stub);
    expect(r.notes).toContain('Audited https://example.test/ (http://example.test/ redirected there)');
    expect(stub.calls).toContain('https://example.test/robots.txt');
    expect(stub.calls).not.toContain('http://example.test/robots.txt');
    expect(r.findings.filter((f) => f.id === 'security.https-redirect')).toEqual([]);
  });

  it('does not audit another site after a cross-site redirect', async () => {
    const routes = wp({}, 'https://other.example');
    const stub = stubFetcher({ [`${O}/`]: { ...routes['https://other.example/']!, finalUrl: 'https://other.example/', redirects: ['https://other.example/'] } });
    const r = await audit(O, stub);
    expect(r.score.value).toBeNull();
    expect(r.findings).toEqual([]);
    expect(r.couldntTell.map((c) => c.checkId)).toEqual(['access.unreachable']);
    expect(r.couldntTell[0]!.reason).toMatch(/redirects to a different address/);
    expect(stub.calls).toEqual([`${O}/`]);
  });
});

describe('runAudit: checks that misbehave', () => {
  const okCheck: Check = {
    meta: { id: 'security.ok', group: 'security', title: 'Fine', why: 'Because.', fix: ['Do it.'], effort: 'about 5 minutes', canFix: true },
    run: async () => ({ findings: [{ severity: 'warning', evidence: ['seen'] }] }),
  };
  const mk = (id: string, run: Check['run'], group: Check['meta']['group'] = 'security'): Check => ({ meta: { ...okCheck.meta, id, group }, run });

  it('turns a throw, a rejection, junk output and a hang into couldn\'t-tell and keeps going', async () => {
    const secret = new Error('boom at /srv/app/secret.js connect 10.1.2.3', { cause: new Error('10.9.9.9') });
    const checks = [
      okCheck,
      mk('security.thrower', () => { throw secret; }),
      mk('security.rejecter', () => Promise.reject(secret)),
      mk('security.junk', (async () => ({ findings: 'nope' })) as unknown as Check['run']),
      mk('security.no-evidence', async () => ({ findings: [{ severity: 'info', evidence: [] }] })),
      mk('security.bad-severity', (async () => ({ findings: [{ severity: 'huge', evidence: ['x'] }] })) as unknown as Check['run']),
      mk('security.hang', () => new Promise(() => {})),
    ];
    const r = await audit(O, stubFetcher(wp()), { checks, timeouts: { checkMs: 30 } });
    expect(r.findings.map((f) => f.id)).toEqual(['security.ok']);
    const tell = Object.fromEntries(r.couldntTell.map((c) => [c.checkId, c.reason]));
    expect(tell['security.thrower']).toBeUndefined(); // collapsed with the same reason
    expect(r.couldntTell.find((c) => c.reason === 'this check failed unexpectedly')).toBeDefined();
    expect(r.couldntTell.find((c) => c.reason === 'this check did not finish in time')).toMatchObject({ checkId: 'security.hang' });
    const text = JSON.stringify(r);
    expect(text).not.toMatch(/10\.1\.2\.3|10\.9\.9\.9|secret\.js|boom|\bat \//);
    expect(r.score.value).toBe(97);
  });

  it('says the budget was used up when a check hits it', async () => {
    const hit = mk('security.budget', async () => { throw new FetchError('budget-exhausted', 'internal text', { cause: new Error('10.0.0.9') }); });
    const r = await audit(O, stubFetcher(wp()), { checks: [hit] });
    expect(r.couldntTell).toEqual([{ checkId: 'security.budget', group: 'security', reason: 'the request budget for this scan was used up' }]);
    expect(JSON.stringify(r)).not.toContain('10.0.0.9');
  });

  it('never reports a clean result when the request budget runs out', async () => {
    const stub = stubFetcher(wp(), { budget: 6 });
    const r = await audit(O, stub);
    expect(stub.requestsMade).toBe(6);
    expect(r.couldntTell.some((c) => c.reason.includes('the request budget for this scan was used up'))).toBe(true);
    expect(r.notes).toContain('Made 6 requests to the site.');
  });

  it('degrades every wordpress.org-dependent check when the client throws', async () => {
    const boom = async (): Promise<never> => { throw new Error('dns 10.8.8.8'); };
    const data = { ...fakeData(), wporg: { latestCoreVersion: boom, plugin: boom, theme: boom } };
    const r = await audit(O, stubFetcher(wp()), { data });
    expect(r.findings).toEqual([]);
    expect(r.couldntTell.some((c) => /wordpress\.org/.test(c.reason))).toBe(true);
    expect(JSON.stringify(r)).not.toContain('10.8.8.8');
  });

  it('collapses entries with the same group and reason', async () => {
    const same = (id: string) => mk(id, async () => ({ findings: [], couldntTell: ['no data'] }), 'speed');
    const r = await audit(O, stubFetcher(wp()), { checks: [same('speed.a'), same('speed.b')] });
    expect(r.couldntTell).toEqual([{ checkId: 'speed.*', group: 'speed', reason: 'no data' }]);
  });

  it('turns checks that cannot start before the overall time limit into couldn\'t-tell', async () => {
    const r = await audit(O, stubFetcher(wp()), { checks: [okCheck], timeouts: { totalMs: 0 } });
    expect(r.findings).toEqual([]);
    expect(r.couldntTell[0]!.reason).toBe('the scan ran out of time before this check could run');
  });
});

describe('runAudit: report text is hostile data', () => {
  const big: Check = {
    meta: { id: 'security.big', group: 'security', title: 'Big', why: 'Because.', fix: ['Do it.'], effort: 'about 5 minutes', canFix: true },
    run: async () => ({
      findings: [
        { severity: 'info', evidence: ['x'.repeat(400)], subject: 'a\u001b[31mred' },
        { severity: 'info', evidence: Array.from({ length: 30 }, (_, i) => `line ${i}`), subject: 'many' },
      ],
    }),
  };

  it('caps an evidence line at 300 characters and 30 lines at 20 plus "and 10 more"', async () => {
    const r = await audit(O, stubFetcher(wp()), { checks: [big] });
    const long = r.findings.find((f) => f.id.startsWith('security.big:a'))!;
    expect(long.evidence[0]).toHaveLength(300);
    expect(long.id).not.toMatch(/\u001b/);
    const many = r.findings.find((f) => f.id === 'security.big:many')!;
    expect(many.evidence).toHaveLength(21);
    expect(many.evidence[20]).toBe('...and 10 more');
  });
});

describe('runAudit: progress, groups and speed data', () => {
  it('reports stages and one check-done per check', async () => {
    const events: ProgressEvent[] = [];
    await audit(O, stubFetcher(wp()), { onProgress: (e) => events.push(e) });
    const stages = events.flatMap((e) => (e.type === 'stage' ? [e.stage] : []));
    expect(stages).toEqual(['fetching', 'detecting', 'checking', 'scoring']);
    const done = events.filter((e) => e.type === 'check-done');
    expect(done).toHaveLength(36);
    expect(events.at(-1)).toEqual({ type: 'stage', stage: 'scoring' });
    expect(events.findIndex((e) => e.type === 'check-done')).toBe(3);
  });

  it('keeps going when the progress listener throws', async () => {
    const r = await audit(O, stubFetcher(wp()), { onProgress: () => { throw new Error('listener'); } });
    expect(r.score.value).toBe(100);
  });

  it('runs only the chosen groups and never calls PageSpeed without speed checks', async () => {
    const data = fakeData();
    const events: ProgressEvent[] = [];
    await audit(O, stubFetcher(wp()), { groups: ['security'], data, onProgress: (e) => events.push(e) });
    const ids = events.flatMap((e) => (e.type === 'check-done' ? [e.checkId] : []));
    expect(ids.length).toBe(14);
    expect(ids.every((id) => id.startsWith('security.'))).toBe(true);
    expect(data.pageSpeed.calls).toBe(0);
  });

  it('calls PageSpeed once for a full run', async () => {
    const data = fakeData();
    await audit(O, stubFetcher(wp()), { data });
    expect(data.pageSpeed.calls).toBe(1);
  });

  it('collapses the speed checks into one entry when there is no PageSpeed client', async () => {
    const data = { ...fakeData(), pageSpeed: undefined };
    const r = await audit(O, stubFetcher(wp()), { data });
    expect(r.couldntTell.filter((c) => c.group === 'speed')).toHaveLength(1);
    expect(r.couldntTell.find((c) => c.group === 'speed')!.checkId).toBe('speed.*');
    expect(r.score.value).toBe(100);
  });
});

describe('runAudit: extension coverage', () => {
  it('counts unreadable plugins as not checked and lists no placeholders as detected', async () => {
    const r = await audit(O, stubFetcher(wp({ plugins: [{ slug: 'akismet', ver: '5.3', stableTag: '5.3' }, { slug: 'a.b', ver: '1.0' }] })));
    expect(r.detected.some((d) => d.slug.startsWith('('))).toBe(false);
    expect(r.notes.some((n) => /plugins? seen:.*not checked/.test(n))).toBe(true);
  });
});

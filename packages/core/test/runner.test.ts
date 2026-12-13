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
import { renderText, renderMarkdown, renderHtml } from '../src/index.js';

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

  it('runs the checks anyway with force, but gives no score and says why', async () => {
    const stub = stubFetcher(shopifyRoutes);
    const r = await audit('https://shop.example', stub, { force: true });
    expect(stub.calls.length).toBeGreaterThan(5);
    expect(r.wordpress.detected).toBe(false);
    expect(r.score.value).toBeNull();
    expect(r.score.counts).toEqual({ critical: r.findings.filter((f) => f.severity === 'critical').length, warning: r.findings.filter((f) => f.severity === 'warning').length, info: r.findings.filter((f) => f.severity === 'info').length });
    expect(r.couldntTell.find((c) => c.checkId === 'detect.forced')).toEqual({ checkId: 'detect.forced', group: 'general', reason: "doesn't look like WordPress; checks were forced" });
    expect(r.couldntTell.some((c) => c.checkId === 'detect.wordpress')).toBe(false);
    expect(renderText(r)).toContain("Not scored: doesn't look like WordPress; checks were forced");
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
    expect(r.couldntTell.find((c) => c.checkId === 'security.ok')!.reason).toBe('the scan ran out of time before this check could run');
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

describe('final fix wave: runner (I-1, M-2 to M-6)', () => {
  const okCheck: Check = {
    meta: { id: 'security.ok', group: 'security', title: 'Fine', why: 'Because.', fix: ['Do it.'], effort: 'about 5 minutes', canFix: true },
    run: async () => ({ findings: [{ severity: 'warning', evidence: ['seen'] }] }),
  };
  const mk = (id: string, run: Check['run'], group: Check['meta']['group'] = 'security'): Check => ({ meta: { ...okCheck.meta, id, group }, run });

  it('I-1: groups that were left out are said to be unchecked, so no renderer claims nothing was left unchecked', async () => {
    const r = await audit(O, stubFetcher(wp()), { groups: ['security', 'search', 'upkeep'] });
    const speed = r.couldntTell.filter((c) => c.group === 'speed');
    expect(speed).toEqual([{ checkId: 'speed.*', group: 'speed', reason: 'speed checks were not run in this scan' }]);
    expect(renderText(r)).not.toContain('Nothing was left unchecked');
    expect(renderMarkdown(r)).not.toContain('Nothing was left unchecked');
    expect(renderHtml(r)).not.toContain('Nothing was left unchecked');
    expect(renderText(r)).toContain('not counted in this score');
  });

  it('I-1: a security-only run lists every other group once', async () => {
    const r = await audit(O, stubFetcher(wp()), { groups: ['security'] });
    expect(r.couldntTell.filter((c) => /were not run in this scan/.test(c.reason)).map((c) => c.checkId).sort()).toEqual(['search.*', 'speed.*', 'upkeep.*']);
  });

  it('I-1: a full run does not add them', async () => {
    const r = await audit(O, stubFetcher(wp()));
    expect(r.couldntTell.some((c) => /were not run in this scan/.test(c.reason))).toBe(false);
  });

  it('M-2: an invalid now never throws and the report has a valid date', async () => {
    for (const bad of [new Date(NaN), 'yesterday' as unknown as Date, null as unknown as Date]) {
      const r = await audit(O, stubFetcher(wp()), { now: bad });
      expect(Number.isNaN(Date.parse(r.scannedAt))).toBe(false);
    }
    // the failure path builds its base report from the same date
    const boom = { get requestsMade(): number { throw new Error('x'); }, fetch: async () => { throw new Error('x'); } };
    const r = await runAudit(O, { fetcher: boom, now: new Date(NaN) });
    expect(Number.isNaN(Date.parse(r.scannedAt))).toBe(false);
    expect(r.couldntTell[0]!.checkId).toBe('scan.failed');
  });

  it('M-3: a timed-out check cannot make requests after the report is built', async () => {
    const stub = stubFetcher(wp());
    let late: unknown = 'no call';
    const lateCheck = mk('security.late', async (ctx) => {
      await new Promise((r) => setTimeout(r, 120));
      try {
        await ctx.fetcher.fetch(`${O}/late-request`);
        late = 'went through';
      } catch (e) {
        late = e;
      }
      return { findings: [] };
    });
    const r = await audit(O, stub, { checks: [lateCheck], timeouts: { checkMs: 20 } });
    const made = stub.requestsMade;
    expect(r.notes).toContain(`Made ${made} request${made === 1 ? '' : 's'} to the site.`);
    await new Promise((r2) => setTimeout(r2, 250));
    expect(late).toBeInstanceOf(FetchError);
    expect((late as FetchError).kind).toBe('budget-exhausted');
    expect(stub.requestsMade).toBe(made);
    expect(stub.calls).not.toContain(`${O}/late-request`);
  });

  it('M-4: a fetcher that never answers still gives a schema-valid report within the overall limit', async () => {
    const never = { requestsMade: 0, fetch: () => new Promise<never>(() => {}) };
    const t0 = Date.now();
    const r = await runAudit(O, { fetcher: never, data: fakeData(), tls, now, timeouts: { overallMs: 60 } });
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(() => ReportSchema.parse(r)).not.toThrow();
    expect(r.score.value).toBeNull();
    expect(r.couldntTell.some((c) => /ran out of time/.test(c.reason))).toBe(true);
  });

  it('M-4: detection that hangs after a readable homepage ends at the overall limit, with every unfinished check couldn\'t-tell', async () => {
    const inner = stubFetcher(wp({ plugins: [{ slug: 'akismet', ver: '5.3', stableTag: '5.3' }] }));
    const fetcher = {
      get requestsMade() { return inner.requestsMade; },
      fetch: (url: string, o?: Parameters<typeof inner.fetch>[1]) => (url === `${O}/` ? inner.fetch(url, o) : new Promise<never>(() => {})),
    };
    const t0 = Date.now();
    const r = await runAudit(O, { fetcher, data: fakeData(), tls, now, timeouts: { overallMs: 150 } });
    expect(Date.now() - t0).toBeLessThan(3000);
    expect(() => ReportSchema.parse(r)).not.toThrow();
    expect(r.couldntTell.find((c) => c.checkId === 'scan.time')).toBeDefined();
    expect(renderText(r)).toContain('Not scored: the scan ran out of time before all checks finished');
  });

  it('M-5: several findings without a subject get distinct ids', async () => {
    const dup = mk('security.dup', async () => ({ findings: [{ severity: 'info', evidence: ['a'] }, { severity: 'info', evidence: ['b'] }, { severity: 'info', evidence: ['c'] }] }));
    const r = await audit(O, stubFetcher(wp()), { checks: [dup] });
    expect(r.findings.map((f) => f.id).sort()).toEqual(['security.dup', 'security.dup#2', 'security.dup#3']);
  });

  it('M-6: the final address in the report is capped at 300 characters', async () => {
    const routes = wp();
    routes[`${O}/`] = { ...routes[`${O}/`]!, finalUrl: `${O}/?${'a'.repeat(3000)}` };
    const r = await audit(O, stubFetcher(routes), { checks: [okCheck] });
    expect(r.target.finalUrl.length).toBeLessThanOrEqual(300);
  });
});

describe('timeout and budget score rule (follow-up)', () => {
  const okCheck: Check = {
    meta: { id: 'security.ok', group: 'security', title: 'Fine', why: 'Because.', fix: ['Do it.'], effort: 'about 5 minutes', canFix: true },
    run: async () => ({ findings: [] }),
  };
  const mk = (id: string, run: Check['run']): Check => ({ meta: { ...okCheck.meta, id }, run });
  const hangAfterHomepage = () => {
    const inner = stubFetcher(wp({ plugins: [{ slug: 'akismet', ver: '5.3', stableTag: '5.3' }] }));
    return { get requestsMade() { return inner.requestsMade; }, fetch: (url: string, o?: Parameters<typeof inner.fetch>[1]) => (url === `${O}/` ? inner.fetch(url, o) : new Promise<never>(() => {})) };
  };
  const all = (r: Report) => [renderText(r), renderMarkdown(r).replace(/\\/g, ''), renderHtml(r).replace(/<[^>]+>/g, ' ')];

  it('(a) homepage loads, then everything hangs: not scored, counts checks, never "found nothing"', async () => {
    const r = await runAudit(O, { fetcher: hangAfterHomepage(), data: fakeData(), tls, now, timeouts: { overallMs: 400 } });
    expect(() => ReportSchema.parse(r)).not.toThrow();
    expect(r.score.value).toBeNull();
    expect(r.coverage).toMatchObject({ checksRun: 0, checksSkipped: 0 });
    expect(r.coverage!.checksNotRun).toBe(36);
    for (const o of all(r)) {
      expect(o).toContain('Not scored: the scan ran out of time before all checks finished');
      expect(o).not.toContain('found nothing to report');
      expect(o).not.toMatch(/\b100\/100/);
    }
  });

  it('(b) the budget runs out early (fewer than half of the checks finish): not scored', async () => {
    const greedy = (id: string) => mk(id, async (ctx) => {
      for (let i = 0; i < 50; i++) await ctx.fetcher.fetch(`${O}/g-${i}`);
      return { findings: [] };
    });
    const r = await audit(O, stubFetcher(wp(), { budget: 4 }), { checks: [okCheck, greedy('security.g1'), greedy('security.g2'), greedy('security.g3')] });
    expect(r.score.value).toBeNull();
    expect(r.coverage).toEqual({ checksRun: 1, checksNotRun: 3, checksSkipped: 0 });
    for (const o of all(r)) expect(o).toContain('Not scored: the request budget ran out before all checks finished');
  });

  it.each([10, 20, 24])('(b2) the real 36 checks with a request budget of %i: any cut leaves checks unrun, so not scored', async (budget) => {
    const r = await audit(O, stubFetcher(wp(), { budget }));
    expect(r.score.value).toBeNull();
    expect(r.coverage!.checksNotRun).toBeGreaterThan(0);
    for (const o of all(r)) {
      expect(o).toContain('Not scored: the request budget ran out before all checks finished');
      expect(o).not.toMatch(/\b100\/100/);
    }
  });

  it('(c) the budget runs out late (3 of 4 checks done): still not scored', async () => {
    const greedy = mk('security.greedy', async (ctx) => {
      for (let i = 0; i < 200; i++) await ctx.fetcher.fetch(`${O}/greedy-${i}`);
      return { findings: [] };
    });
    const warn = mk('security.warn', async () => ({ findings: [{ severity: 'warning', evidence: ['seen'] }] }));
    const r = await audit(O, stubFetcher(wp(), { budget: 40 }), { checks: [okCheck, mk('security.ok2', async () => ({ findings: [] })), warn, greedy] });
    expect(r.score.value).toBeNull();
    expect(r.score.counts.warning).toBe(1); // counts are kept
    expect(r.coverage).toEqual({ checksRun: 3, checksNotRun: 1, checksSkipped: 0 });
    for (const o of all(r)) expect(o).toContain('Not scored: the request budget ran out before all checks finished');
  });

  it('a check that times out on its own (no scan-wide cut) keeps the score and says how many checks could not be run', async () => {
    const hang = mk('security.hang', () => new Promise(() => {}));
    const r = await audit(O, stubFetcher(wp()), { checks: [okCheck, mk('security.ok2', async () => ({ findings: [{ severity: 'warning', evidence: ['seen'] }] })), hang], timeouts: { checkMs: 30 } });
    expect(r.score.value).toBe(97);
    expect(r.coverage).toEqual({ checksRun: 2, checksNotRun: 1, checksSkipped: 0 });
    for (const o of all(r)) expect(o).toContain('1 of 3 checks could not be run and are not counted in this score');
  });

  it('(d) a normal full scan is unchanged: 100, everything ran, no caveat', async () => {
    const r = await audit(O, stubFetcher(wp()));
    expect(r.score.value).toBe(100);
    expect(r.coverage).toEqual({ checksRun: 36, checksNotRun: 0, checksSkipped: 0 });
    for (const o of all(r)) expect(o).not.toContain('could not be run');
  });

  it('(e) --no-speed: scored; deliberate exclusions are a distinct line, not "could not be run"', async () => {
    const r = await audit(O, stubFetcher(wp()), { groups: ['security', 'search', 'upkeep'] });
    expect(r.score.value).toBe(100);
    expect(r.coverage!.checksNotRun).toBe(0);
    expect(r.coverage!.checksSkipped).toBeGreaterThan(0);
    expect(r.coverage!.checksRun + r.coverage!.checksSkipped).toBe(36);
    expect(r.couldntTell.some((c) => c.checkId === 'speed.*')).toBe(true);
    const n = r.coverage!.checksSkipped;
    for (const o of all(r)) {
      expect(o).toContain(`${n} checks were not run (speed checks excluded)`);
      expect(o).not.toContain('could not be run');
      expect(o).not.toContain('This scan was incomplete');
    }
  });

  it('older Reports without coverage stay valid', () => {
    const r = ReportSchema.parse({ ...JSON.parse(JSON.stringify({ schemaVersion: 1, tool: { name: 'x', version: '1' }, target: { url: 'a', finalUrl: 'a' }, scannedAt: 'x', wordpress: { detected: true, signals: [] }, score: { value: 100, counts: { critical: 0, warning: 0, info: 0 } }, findings: [], couldntTell: [], detected: [], caching: [], notes: [], dataFreshness: {} })) });
    expect(r.coverage).toBeUndefined();
  });

  it('duplicate-id suffixes cannot collide with a real subject', async () => {
    const f = (subject?: string) => ({ severity: 'info' as const, evidence: ['x'], ...(subject ? { subject } : {}) });
    const dup = mk('security.dup', async () => ({ findings: [f('a#2'), f('a'), f('a'), f('a')] }));
    const r = await audit(O, stubFetcher(wp()), { checks: [dup] });
    const ids = r.findings.map((x) => x.id);
    expect(new Set(ids).size).toBe(4);
    expect(ids).toEqual(expect.arrayContaining(['security.dup:a', 'security.dup:a#2']));
  });
});

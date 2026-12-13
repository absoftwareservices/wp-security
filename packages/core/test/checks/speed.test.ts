import { cleanText, evidenceLine } from '../../src/checks/shared.js';
import { allChecks } from '../../src/checks/registry.js';
import { PageSpeedError, type PageSpeedClient, type PageSpeedSummary } from '../../src/data/pagespeed.js';
import { makeContext } from '../helpers/context.js';
import type { Check, CheckContext } from '../../src/checks/types.js';
import type { DetectedExtension } from '../../src/detect/extensions.js';

const byId = (id: string): Check => {
  const c = allChecks.find((x) => x.meta.id === id);
  if (!c) throw new Error(`not registered: ${id}`);
  return c;
};

/** Hand-written default: a fast, light site with no opportunities. */
function makeSummary(o: {
  score?: number;
  lab?: PageSpeedSummary['lab'];
  field?: PageSpeedSummary['field'];
  opportunities?: PageSpeedSummary['opportunities'];
} = {}): PageSpeedSummary {
  const s: PageSpeedSummary = {
    score: o.score ?? 95,
    lab: { lcpMs: 1500, cls: 0.02, tbtMs: 100, ttfbMs: 200, totalBytes: 1_000_000, ...o.lab },
    opportunities: o.opportunities ?? [],
  };
  if (o.field) s.field = o.field;
  return s;
}

function stubClient(summary: PageSpeedSummary | Error) {
  const run = vi.fn(async (_url: string) => {
    if (summary instanceof Error) throw summary;
    return summary;
  });
  const client: PageSpeedClient = { run };
  return { client, run };
}

async function ctxWith(summary: PageSpeedSummary | Error, extra: Partial<CheckContext> = {}) {
  const { client, run } = stubClient(summary);
  const ctx = { ...(await makeContext({ data: { pageSpeed: client } })), ...extra };
  return { ctx, run };
}

type Sev = 'warning' | 'info' | 'none';
async function severityOf(id: string, summary: PageSpeedSummary): Promise<Sev> {
  const { ctx } = await ctxWith(summary);
  const out = await byId(id).run(ctx);
  expect(out.couldntTell ?? []).toEqual([]);
  if (out.findings.length === 0) return 'none';
  expect(out.findings).toHaveLength(1);
  return out.findings[0]!.severity as Sev;
}
const opp = (id: string, extra: { savingsMs?: number; savingsBytes?: number }) => ({ id, title: id, ...extra });
const KB = 1024;
const MB = 1024 * 1024;

describe('registry', () => {
  it('registers the eleven speed checks', () => {
    const ids = allChecks.map((c) => c.meta.id);
    for (const id of ['performance-score', 'lcp', 'cls', 'responsiveness', 'ttfb', 'page-weight', 'images', 'render-blocking', 'compression', 'caching-headers', 'plugin-bloat']) {
      expect(ids).toContain(`speed.${id}`);
    }
  });
});

describe('speed thresholds (boundaries)', () => {
  const rows: [string, string, PageSpeedSummary, Sev][] = [
    ['performance-score', 'score 95', makeSummary({ score: 95 }), 'none'],
    ['performance-score', 'score 90', makeSummary({ score: 90 }), 'none'],
    ['performance-score', 'score 89', makeSummary({ score: 89 }), 'info'],
    ['performance-score', 'score 50', makeSummary({ score: 50 }), 'info'],
    ['performance-score', 'score 49', makeSummary({ score: 49 }), 'warning'],
    ['lcp', 'lab 2500', makeSummary({ lab: { lcpMs: 2500 } }), 'none'],
    ['lcp', 'lab 2501', makeSummary({ lab: { lcpMs: 2501 } }), 'info'],
    ['lcp', 'lab 4000', makeSummary({ lab: { lcpMs: 4000 } }), 'info'],
    ['lcp', 'lab 4001', makeSummary({ lab: { lcpMs: 4001 } }), 'warning'],
    ['lcp', 'field beats lab (field fine, lab awful)', makeSummary({ lab: { lcpMs: 9000 }, field: { lcpMs: 2000 } }), 'none'],
    ['lcp', 'field beats lab (field bad, lab fine)', makeSummary({ lab: { lcpMs: 1000 }, field: { lcpMs: 4500 } }), 'warning'],
    ['cls', 'lab 0.1', makeSummary({ lab: { cls: 0.1 } }), 'none'],
    ['cls', 'lab 0.11', makeSummary({ lab: { cls: 0.11 } }), 'info'],
    ['cls', 'lab 0.25', makeSummary({ lab: { cls: 0.25 } }), 'info'],
    ['cls', 'lab 0.26', makeSummary({ lab: { cls: 0.26 } }), 'warning'],
    ['cls', 'field beats lab', makeSummary({ lab: { cls: 0.5 }, field: { cls: 0.05 } }), 'none'],
    ['responsiveness', 'field INP 200', makeSummary({ field: { inpMs: 200 } }), 'none'],
    ['responsiveness', 'field INP 201', makeSummary({ field: { inpMs: 201 } }), 'info'],
    ['responsiveness', 'field INP 500', makeSummary({ field: { inpMs: 500 } }), 'info'],
    ['responsiveness', 'field INP 501', makeSummary({ field: { inpMs: 501 } }), 'warning'],
    ['responsiveness', 'field INP beats lab TBT', makeSummary({ lab: { tbtMs: 5000 }, field: { inpMs: 100 } }), 'none'],
    ['responsiveness', 'no field: TBT 200', makeSummary({ lab: { tbtMs: 200 } }), 'none'],
    ['responsiveness', 'no field: TBT 201', makeSummary({ lab: { tbtMs: 201 } }), 'info'],
    ['responsiveness', 'no field: TBT 600', makeSummary({ lab: { tbtMs: 600 } }), 'info'],
    ['responsiveness', 'no field: TBT 601', makeSummary({ lab: { tbtMs: 601 } }), 'warning'],
    ['ttfb', 'ttfb 600', makeSummary({ lab: { ttfbMs: 600 } }), 'none'],
    ['ttfb', 'ttfb 601', makeSummary({ lab: { ttfbMs: 601 } }), 'info'],
    ['ttfb', 'ttfb 800', makeSummary({ lab: { ttfbMs: 800 } }), 'info'],
    ['ttfb', 'ttfb 801', makeSummary({ lab: { ttfbMs: 801 } }), 'warning'],
    ['page-weight', '2.5 MB', makeSummary({ lab: { totalBytes: 2.5 * MB } }), 'none'],
    ['page-weight', 'just over 2.5 MB', makeSummary({ lab: { totalBytes: 2.5 * MB + 1 } }), 'info'],
    ['page-weight', '4 MB', makeSummary({ lab: { totalBytes: 4 * MB } }), 'info'],
    ['page-weight', 'just over 4 MB', makeSummary({ lab: { totalBytes: 4 * MB + 1 } }), 'warning'],
    ['images', 'uses-optimized-images 49 KB', makeSummary({ opportunities: [opp('uses-optimized-images', { savingsBytes: 49 * KB })] }), 'none'],
    ['images', 'uses-optimized-images 50 KB', makeSummary({ opportunities: [opp('uses-optimized-images', { savingsBytes: 50 * KB })] }), 'info'],
    ['images', 'image-delivery-insight 199 KB', makeSummary({ opportunities: [opp('image-delivery-insight', { savingsBytes: 199 * KB })] }), 'info'],
    ['images', 'image-delivery-insight 200 KB', makeSummary({ opportunities: [opp('image-delivery-insight', { savingsBytes: 200 * KB })] }), 'warning'],
    ['images', 'overlapping audits are not added (2 x 110 KB)', makeSummary({ opportunities: [opp('uses-optimized-images', { savingsBytes: 110 * KB }), opp('modern-image-formats', { savingsBytes: 110 * KB })] }), 'info'],
    ['images', 'largest single audit decides (200 KB + 60 KB)', makeSummary({ opportunities: [opp('offscreen-images', { savingsBytes: 200 * KB }), opp('uses-responsive-images', { savingsBytes: 60 * KB })] }), 'warning'],
    ['render-blocking', '2 x 250 ms is the same as one 250 ms', makeSummary({ opportunities: [opp('render-blocking-resources', { savingsMs: 250 }), opp('render-blocking-insight', { savingsMs: 250 })] }), 'info'],
    ['images', 'non-matching id ignored', makeSummary({ opportunities: [opp('unused-css-rules', { savingsBytes: 900 * KB })] }), 'none'],
    ['render-blocking', '199 ms', makeSummary({ opportunities: [opp('render-blocking-resources', { savingsMs: 199 })] }), 'none'],
    ['render-blocking', '200 ms', makeSummary({ opportunities: [opp('render-blocking-resources', { savingsMs: 200 })] }), 'info'],
    ['render-blocking', '499 ms', makeSummary({ opportunities: [opp('render-blocking-insight', { savingsMs: 499 })] }), 'info'],
    ['render-blocking', '500 ms', makeSummary({ opportunities: [opp('render-blocking-insight', { savingsMs: 500 })] }), 'warning'],
    ['compression', '49 KB', makeSummary({ opportunities: [opp('uses-text-compression', { savingsBytes: 49 * KB })] }), 'none'],
    ['compression', '50 KB', makeSummary({ opportunities: [opp('uses-text-compression', { savingsBytes: 50 * KB })] }), 'warning'],
    ['caching-headers', '199 KB', makeSummary({ opportunities: [opp('uses-long-cache-ttl', { savingsBytes: 199 * KB })] }), 'none'],
    ['caching-headers', '200 KB', makeSummary({ opportunities: [opp('uses-long-cache-ttl', { savingsBytes: 200 * KB })] }), 'info'],
    ['caching-headers', 'cache-insight 1 MB', makeSummary({ opportunities: [opp('cache-insight', { savingsBytes: MB })] }), 'info'],
  ];
  it.each(rows)('speed.%s: %s -> %s', async (id, _label, summary, expected) => {
    expect(await severityOf(`speed.${id}`, summary)).toBe(expected);
  });

  it('a clean fast summary raises nothing anywhere', async () => {
    const { ctx } = await ctxWith(makeSummary());
    for (const c of allChecks.filter((x) => x.meta.group === 'speed' && x.meta.id !== 'speed.plugin-bloat')) {
      const out = await c.run(ctx);
      expect(out.findings, c.meta.id).toEqual([]);
      expect(out.couldntTell ?? [], c.meta.id).toEqual([]);
    }
  });
});

describe('speed wording and evidence', () => {
  it('lab findings say lab test; origin field data is not claimed as this page', async () => {
    const { ctx } = await ctxWith(makeSummary({ lab: { lcpMs: 5000 } }));
    const lab = (await byId('speed.lcp').run(ctx)).findings[0]!;
    expect(lab.evidence.join(' ')).toMatch(/lab test/i);
    const f = await ctxWith(makeSummary({ field: { lcpMs: 5000, inpMs: 600, cls: 0.3 } }));
    for (const id of ['speed.lcp', 'speed.responsiveness', 'speed.cls']) {
      const ev = (await byId(id).run(f.ctx)).findings[0]!.evidence.join(' ');
      expect(ev).toMatch(/this site overall \(origin\)/);
      expect(ev).not.toMatch(/this page's (own )?field/i);
    }
  });

  it('evidence lines are at most 300 chars, free of control chars, even with hostile titles', async () => {
    const hostile = { id: 'uses-optimized-images', title: '\u001b[31mevil\u0000' + 'x'.repeat(2000), savingsBytes: 900 * KB };
    const { ctx } = await ctxWith(makeSummary({ opportunities: [hostile] }));
    const out = await byId('speed.images').run(ctx);
    for (const line of out.findings.flatMap((f) => f.evidence)) {
      expect(line.length).toBeLessThanOrEqual(300);
      expect(line).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
    }
    expect(out.findings.length).toBe(1);
  });

  it('never uses forbidden claims', async () => {
    for (const c of allChecks.filter((x) => x.meta.group === 'speed')) {
      expect([c.meta.title, c.meta.why, ...c.meta.fix].join(' ')).not.toMatch(/\b(rank|ranking|google ranking|hacked|secure|safe)\b/i);
    }
  });
});

describe('unparseable metrics are couldn-t-tell, never 0 or fine', () => {
  const bad = [Number.NaN, -5, Number.POSITIVE_INFINITY, 1e15];
  it.each(bad)('lab lcp %s', async (v) => {
    const { ctx } = await ctxWith(makeSummary({ lab: { lcpMs: v } }));
    const out = await byId('speed.lcp').run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it.each(bad)('score %s', async (v) => {
    const { ctx } = await ctxWith(makeSummary({ score: v }));
    const out = await byId('speed.performance-score').run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });
  it('missing metric', async () => {
    const s = makeSummary();
    const { ctx } = await ctxWith({ ...s, lab: {} });
    for (const id of ['speed.lcp', 'speed.cls', 'speed.responsiveness', 'speed.ttfb', 'speed.page-weight']) {
      const out = await byId(id).run(ctx);
      expect(out.findings, id).toEqual([]);
      expect(out.couldntTell?.length, id).toBe(1);
    }
  });
  it('bad savings are ignored', async () => {
    const { ctx } = await ctxWith(makeSummary({ opportunities: [opp('uses-optimized-images', { savingsBytes: Number.NaN }), opp('image-x', { savingsBytes: -1 })] }));
    expect((await byId('speed.images').run(ctx)).findings).toEqual([]);
  });
});

describe('PageSpeed unavailable', () => {
  const psiIds = ['performance-score', 'lcp', 'cls', 'responsiveness', 'ttfb', 'page-weight', 'images', 'render-blocking', 'compression', 'caching-headers'].map((x) => `speed.${x}`);

  async function allOutcomes(ctx: CheckContext) {
    return Promise.all(psiIds.map(async (id) => [id, await byId(id).run(ctx)] as const));
  }

  it('no client: couldn-t-tell, one shared reason, no findings', async () => {
    const ctx = await makeContext();
    const outs = await allOutcomes(ctx);
    const reasons = new Set<string>();
    for (const [id, o] of outs) {
      expect(o.findings, id).toEqual([]);
      expect(o.couldntTell, id).toHaveLength(1);
      reasons.add(o.couldntTell![0]!);
    }
    expect(reasons.size).toBe(1);
    expect([...reasons][0]).toMatch(/skipped/);
  });

  it('rate-limited: same single reason, run called once', async () => {
    const { ctx, run } = await ctxWith(new PageSpeedError('rate-limited'));
    const outs = await allOutcomes(ctx);
    const reasons = new Set(outs.map(([, o]) => o.couldntTell![0]));
    for (const [id, o] of outs) {
      expect(o.findings, id).toEqual([]);
      expect(o.couldntTell, id).toHaveLength(1);
    }
    expect(reasons.size).toBe(1);
    expect([...reasons][0]).toBe('Google PageSpeed was rate-limited; set a PageSpeed API key');
    expect(run).toHaveBeenCalledTimes(1);
  });

  it.each(['failed', 'timeout'] as const)('%s: could not test, never a score of 0', async (kind) => {
    const { ctx, run } = await ctxWith(new PageSpeedError(kind));
    const outs = await allOutcomes(ctx);
    for (const [id, o] of outs) {
      expect(o.findings, id).toEqual([]);
      expect(o.couldntTell![0]).toBe('Google PageSpeed could not test this site');
    }
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('an unexpected throw is also just unavailable', async () => {
    const { ctx } = await ctxWith(new TypeError('boom secret'));
    const o = await byId('speed.lcp').run(ctx);
    expect(o.findings).toEqual([]);
    expect(o.couldntTell![0]).toBe('Google PageSpeed could not test this site');
  });

  it('one run per scan across every check, asked for the requested URL', async () => {
    const { ctx, run } = await ctxWith(makeSummary({ score: 40 }));
    await Promise.all(psiIds.map((id) => byId(id).run(ctx)));
    await Promise.all(psiIds.map((id) => byId(id).run(ctx)));
    expect(run).toHaveBeenCalledTimes(1);
    expect(run).toHaveBeenCalledWith(ctx.target.url.href);
  });
});

describe('long hostile audit titles keep the list within budget', () => {
  const hostile = (n: number, idp: string) =>
    Array.from({ length: n }, (_, i) => ({ id: `${idp}-${i}`, title: `\u001b[31mA very long audit title ${i} \u0000` + 'word '.repeat(80), savingsBytes: (900 - i) * KB }));
  it.each([
    ['speed.images', 'uses-optimized-image'],
    ['speed.caching-headers', 'uses-long-cache-ttl'],
  ])('%s: <=300 chars, headline and overlap clause intact, ends with the right "N more"', async (id, idp) => {
    const { ctx } = await ctxWith(makeSummary({ opportunities: hostile(7, idp) }));
    const lines = (await byId(id).run(ctx)).findings[0]!.evidence;
    const head = lines[0]!;
    expect(head).toMatch(/^the largest single audit saves .*; related audits overlap and should not be added together$/);
    expect(head).toMatch(/lab test/);
    const list = lines[1]!;
    for (const l of lines) {
      expect(l.length).toBeLessThanOrEqual(300);
      expect(l).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
    }
    const shown = list.split('; ').filter((x) => !/^\d+ more$/.test(x)).length;
    expect(shown).toBeGreaterThanOrEqual(1);
    expect(list).toMatch(new RegExp(`; ${7 - shown} more$`));
  });
});

describe('speed.caching-headers evidence', () => {
  it('lists each audit separately, says they overlap, and does not assert a cause', async () => {
    const { ctx } = await ctxWith(makeSummary({ opportunities: [opp('uses-long-cache-ttl', { savingsBytes: 300 * KB }), opp('cache-insight', { savingsBytes: 250 * KB })] }));
    const ev = (await byId('speed.caching-headers').run(ctx)).findings[0]!.evidence.join(' ');
    expect(ev).toMatch(/largest single audit saves/);
    expect(ev).toMatch(/overlap and should not be added together/);
    expect(ev).toMatch(/uses-long-cache-ttl/);
    expect(ev).toMatch(/cache-insight/);
    expect(ev).not.toMatch(/does not cover/);
  });

  it('mentions a detected caching layer as a separate fact', async () => {
    const { ctx } = await ctxWith(makeSummary({ opportunities: [opp('uses-long-cache-ttl', { savingsBytes: MB })] }));
    const c2 = { ...ctx, snapshot: { ...ctx.snapshot, headers: { ...ctx.snapshot.headers, 'cf-cache-status': 'HIT' } } };
    const out = await byId('speed.caching-headers').run(c2);
    expect(out.findings[0]!.evidence.join(' ')).toMatch(/Cloudflare/);
  });
});

describe('speed.plugin-bloat', () => {
  const ext = (slug: string, urls: string[], extra: Partial<DetectedExtension> = {}): DetectedExtension => ({ type: 'plugin', slug, assetUrls: urls, ...extra });
  const files = (n: number, base = 'https://example.test/wp-content/plugins/p') =>
    Array.from({ length: n }, (_, i) => `${base}${i}/a${i}.${i % 2 ? 'js' : 'css'}?ver=1`);
  async function bloat(plugins: DetectedExtension[], themes: DetectedExtension[] = []) {
    const base = await makeContext();
    const ctx = { ...base, detected: { ...base.detected, plugins, themes } };
    return byId('speed.plugin-bloat').run(ctx);
  }

  it.each([
    [14, 'none'],
    [15, 'info'],
    [24, 'info'],
    [25, 'warning'],
    [26, 'warning'],
  ] as const)('%i distinct files -> %s', async (n, sev) => {
    // spread over plugins, as detection caps URLs per plugin
    const plugins = Array.from({ length: n }, (_, i) => ext(`p${i}`, [`https://example.test/wp-content/plugins/q${i}/x.js?ver=1`]));
    const out = await bloat(plugins);
    if (sev === 'none') expect(out.findings).toEqual([]);
    else expect(out.findings.map((f) => f.severity)).toEqual([sev]);
  });

  it('counts distinct files only (query strings and repeats collapse), css and js only', async () => {
    const out = await bloat([
      ext('a', ['https://example.test/wp-content/plugins/a/x.js?ver=1', 'https://example.test/wp-content/plugins/a/x.js?ver=2', 'https://example.test/wp-content/plugins/a/logo.png']),
    ]);
    expect(out.findings).toEqual([]);
  });

  it('page builder adds an info note even with few files', async () => {
    const out = await bloat([ext('elementor', ['https://example.test/wp-content/plugins/elementor/assets/css/frontend.min.css'])]);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.severity).toBe('info');
    expect(out.findings[0]!.evidence.join(' ')).toMatch(/page builder/i);
    expect(out.findings[0]!.evidence.join(' ')).toMatch(/Elementor/);
  });

  it('page builder note rides on a warning too', async () => {
    const plugins = [ext('elementor', files(26))];
    const out = await bloat(plugins);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.severity).toBe('warning');
    expect(out.findings[0]!.evidence.join(' ')).toMatch(/page builder/i);
  });

  it('detects Divi theme, WPBakery and Beaver Builder', async () => {
    for (const [p, t, name] of [
      [[], [{ type: 'theme', slug: 'Divi', assetUrls: [] } as DetectedExtension], 'Divi'],
      [[ext('js_composer', [])], [], 'WPBakery'],
      [[ext('beaver-builder-lite-version', [])], [], 'Beaver Builder'],
    ] as const) {
      const out = await bloat([...p], [...t]);
      expect(out.findings[0]?.evidence.join(' '), name).toMatch(name);
    }
  });

  it('unchecked plugins make a quiet result a couldn-t-tell, not an all-clear', async () => {
    const out = await bloat([ext('(more plugins)', [], { unresolvedReason: '5 more plugins were not looked up' })]);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.length).toBe(1);
  });

  it('does not call PageSpeed', async () => {
    const { client, run } = stubClient(makeSummary());
    const base = await makeContext({ data: { pageSpeed: client } });
    await byId('speed.plugin-bloat').run(base);
    expect(run).not.toHaveBeenCalled();
  });
});

/** Node 22 isWellFormed(); the repo's TS lib predates its typings. */
const wellFormed = (str: string): boolean => (str as unknown as { isWellFormed(): boolean }).isWellFormed();

describe('caps never split a surrogate pair', () => {
  const pieces = ['😀', '𠮷', '漢', 'é', 'a'];
  const cap = (s: string, n: number) => cleanText(s, n);

  it.each([40, 60, 300])('cleanText cap %i: every astral straddle is well formed and within the cap', (n) => {
    for (const p of pieces) {
      for (let pad = n - 3; pad <= n + 2; pad++) {
        const out = cap('x'.repeat(pad) + p + 'tail' + p, n);
        expect(wellFormed(out), `${p} pad ${pad}`).toBe(true);
        expect(out.length).toBeLessThanOrEqual(n);
      }
    }
  });

  it('strips lone surrogates from input', () => {
    expect(wellFormed(cleanText('a\ud83db\ude00c\udc00d', 100))).toBe(true);
    expect(cleanText('a\ud83d', 100)).toBe('a');
  });

  it('keeps whole pairs that fit', () => {
    expect(cleanText('😀😀', 4)).toBe('😀😀');
    expect(cleanText('😀😀', 3)).toBe('😀');
  });

  it('evidenceLine stays well formed and <=300', () => {
    for (let pad = 296; pad <= 301; pad++) {
      const out = evidenceLine('y'.repeat(pad) + '😀😀');
      expect(wellFormed(out)).toBe(true);
      expect(out.length).toBeLessThanOrEqual(300);
    }
  });

  it.each([
    ['speed.images', 'uses-optimized-image'],
    ['speed.caching-headers', 'uses-long-cache-ttl'],
  ])('%s: astral titles at the 40-char cut keep lines well formed and the N more suffix right', async (id, idp) => {
    for (let pad = 36; pad <= 41; pad++) {
      const opps = Array.from({ length: 9 }, (_, i) => ({ id: `${idp}-${i}`, title: 'z'.repeat(pad) + '😀😀😀', savingsBytes: (900 - i) * KB }));
      const { ctx } = await ctxWith(makeSummary({ opportunities: opps }));
      const lines = (await byId(id).run(ctx)).findings[0]!.evidence;
      for (const l of lines) {
        expect(wellFormed(l), `pad ${pad}`).toBe(true);
        expect(l.length).toBeLessThanOrEqual(300);
      }
      const list = lines[1]!;
      const shown = list.split('; ').filter((x) => !/^\d+ more$/.test(x)).length;
      expect(list).toMatch(new RegExp(`; ${9 - shown} more$`));
    }
  });
});

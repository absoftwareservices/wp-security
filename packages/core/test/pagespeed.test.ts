import { readFileSync } from 'node:fs';
import { PageSpeedError, createPageSpeedClient, summarizePageSpeed } from '../src/data/pagespeed.js';
import { USER_AGENT } from '../src/constants.js';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/psi-sample.json', import.meta.url), 'utf8')) as Record<string, any>;

function stub(handler: (url: URL, init?: RequestInit) => Response | Promise<Response>) {
  const calls: { url: URL; init?: RequestInit }[] = [];
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    calls.push({ url, init });
    return handler(url, init);
  }) as typeof fetch;
  return { http, calls };
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const kindOf = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof PageSpeedError ? e.kind : `other:${String(e)}`;
  }
  return 'resolved';
};

describe('summarizePageSpeed', () => {
  it('reads score, lab, field and opportunities from the fixture', () => {
    const s = summarizePageSpeed(fixture);
    expect(s.score).toBe(47);
    expect(s.lab).toEqual({ lcpMs: 4523.7, cls: 0.134, tbtMs: 640, ttfbMs: 910.5, totalBytes: 3145728 });
    expect(s.field).toEqual({ lcpMs: 3100, cls: 0.12, inpMs: 240 });
    const ids = s.opportunities.map((o) => o.id);
    expect(ids).toEqual(['server-response-time', 'render-blocking-resources', 'offscreen-images', 'unused-css-rules', 'uses-long-cache-ttl']);
    expect(s.opportunities.find((o) => o.id === 'offscreen-images')).toEqual({
      id: 'offscreen-images',
      title: 'Defer offscreen images',
      savingsMs: 300,
      savingsBytes: 262144,
    });
    // fallback to numericValue/numericUnit when no overall savings
    expect(s.opportunities.find((o) => o.id === 'uses-long-cache-ttl')).toEqual({
      id: 'uses-long-cache-ttl',
      title: 'Serve static assets with an efficient cache policy',
      savingsBytes: 51200,
    });
  });

  it('missing audits and field data stay undefined', () => {
    const s = summarizePageSpeed({ lighthouseResult: { categories: { performance: { score: 0.9 } }, audits: {} } });
    expect(s).toEqual({ score: 90, lab: {}, opportunities: [] });
    expect(s.field).toBeUndefined();
  });

  it('wrong-typed fields are dropped, not thrown', () => {
    const s = summarizePageSpeed({
      loadingExperience: { metrics: { LARGEST_CONTENTFUL_PAINT_MS: { percentile: 'slow' } } },
      lighthouseResult: {
        categories: { performance: { score: 0.5 } },
        audits: { 'largest-contentful-paint': { numericValue: 'x' }, 'total-blocking-time': { numericValue: 100 } },
      },
    });
    expect(s.lab).toEqual({ tbtMs: 100 });
    expect(s.field).toBeUndefined();
  });

  it.each([[null], ['x'], [{}], [{ lighthouseResult: { categories: { performance: { score: null } } } }]])(
    'no usable score -> failed (%j)',
    (raw) => {
      expect(() => summarizePageSpeed(raw)).toThrow(PageSpeedError);
    },
  );
});

describe('summarizePageSpeed hardening', () => {
  const lh = (audits: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
    lighthouseResult: { categories: { performance: { score: 0.9 } }, audits, ...extra },
  });
  it.each([0, 0.9])('runtimeError with score %s -> failed', (score) => {
    const raw = { lighthouseResult: { runtimeError: { code: 'FAILED_DOCUMENT_REQUEST', message: 'SECRETMSG' }, categories: { performance: { score } }, audits: {} } };
    expect(() => summarizePageSpeed(raw)).toThrow(PageSpeedError);
    try {
      summarizePageSpeed(raw);
    } catch (e) {
      expect((e as PageSpeedError).kind).toBe('failed');
      expect((e as Error).message).not.toContain('SECRETMSG');
    }
  });
  it('strips control characters and collapses whitespace in titles, keeps 200 cap', () => {
    const s = summarizePageSpeed(
      lh({
        a: { id: 'a', title: '<img onerror=x>\u001b[31mred\u0085  \n\t x', details: { overallSavingsMs: 5 } },
        b: { id: 'b', title: 'y'.repeat(500), details: { overallSavingsMs: 5 } },
      }),
    );
    expect(s.opportunities[0]!.title).toBe('<img onerror=x> [31mred x');
    expect(/[\u0000-\u001f\u007f-\u009f]/.test(s.opportunities[0]!.title)).toBe(false);
    expect(s.opportunities[1]!.title).toHaveLength(200);
  });
  it('drops absurd savings values', () => {
    const s = summarizePageSpeed(
      lh({
        a: { id: 'a', title: 'a', details: { overallSavingsMs: 1e308, overallSavingsBytes: 1e308 } },
        b: { id: 'b', title: 'b', details: { overallSavingsMs: 1e308, overallSavingsBytes: 100 } },
      }),
    );
    expect(s.opportunities).toEqual([{ id: 'b', title: 'b', savingsBytes: 100 }]);
  });
  it('reads insight audits with only metricSavings (max), tolerating odd shapes', () => {
    const s = summarizePageSpeed(
      lh({
        'lcp-insight': { id: 'lcp-insight', title: 'LCP', details: { type: 'insight' }, metricSavings: { LCP: 300, FCP: 450, CLS: 0.1 } },
        odd: { id: 'odd', title: 'odd', metricSavings: { LCP: 'x', FCP: -1, TBT: 1e99 } },
        odd2: { id: 'odd2', metricSavings: 5, details: 'nope' },
      }),
    );
    expect(s.opportunities).toEqual([{ id: 'lcp-insight', title: 'LCP', savingsMs: 450 }]);
  });
  it('result is frozen', () => {
    const s = summarizePageSpeed(fixture);
    expect(Object.isFrozen(s) && Object.isFrozen(s.lab) && Object.isFrozen(s.opportunities) && Object.isFrozen(s.opportunities[0])).toBe(true);
    expect(() => {
      (s.opportunities as unknown[]).push(1);
    }).toThrow();
  });
});

describe('pagespeed client', () => {
  it('a body read that stalls past the timeout -> timeout', async () => {
    const stalled = new ReadableStream<Uint8Array>({ start() {} });
    const c = createPageSpeedClient({ http: stub(() => new Response(stalled, { status: 200 })).http, timeoutMs: 30 });
    expect(await kindOf(c.run('https://example.com/'))).toBe('timeout');
  });
  it('cached summary cannot be mutated by one caller to affect another', async () => {
    const c = createPageSpeedClient({ http: stub(() => json(fixture)).http });
    const a = await c.run('https://example.com/');
    const b = await c.run('https://example.com/');
    expect(a).toBe(b);
    expect(() => {
      (a.lab as { lcpMs?: number }).lcpMs = 1;
    }).toThrow();
    expect(b.lab.lcpMs).toBe(4523.7);
  });

  it('asks for mobile performance of the given URL, no key by default, project UA, no cookies', async () => {
    const s = stub(() => json(fixture));
    const c = createPageSpeedClient({ http: s.http });
    expect((await c.run('https://example.com/')).score).toBe(47);
    const u = s.calls[0]!.url;
    expect(u.origin + u.pathname).toBe('https://www.googleapis.com/pagespeedonline/v5/runPagespeed');
    expect(u.searchParams.get('url')).toBe('https://example.com/');
    expect(u.searchParams.get('strategy')).toBe('mobile');
    expect(u.searchParams.get('category')).toBe('performance');
    expect(u.searchParams.has('key')).toBe(false);
    const h = new Headers(s.calls[0]!.init?.headers);
    expect(h.get('user-agent')).toBe(USER_AGENT);
    expect(h.get('cookie')).toBeNull();
    expect(s.calls[0]!.init?.redirect).toBe('error');
    expect(s.calls[0]!.init?.credentials).toBe('omit');
  });

  it('sends key=K when given and only the normalised audited URL', async () => {
    const s = stub(() => json(fixture));
    const c = createPageSpeedClient({ apiKey: 'K', http: s.http });
    await c.run('HTTPS://Example.com');
    const u = s.calls[0]!.url;
    expect(u.searchParams.get('key')).toBe('K');
    expect(u.searchParams.get('url')).toBe('https://example.com/');
    expect([...u.searchParams.keys()].sort()).toEqual(['category', 'key', 'strategy', 'url']);
  });

  it('rejects non-http(s) URLs without calling out', async () => {
    const s = stub(() => json(fixture));
    const c = createPageSpeedClient({ http: s.http });
    expect(await kindOf(c.run('file:///etc/passwd'))).toBe('failed');
    expect(await kindOf(c.run('not a url'))).toBe('failed');
    expect(s.calls).toHaveLength(0);
  });

  it('429 -> rate-limited, whatever the body says', async () => {
    const c = createPageSpeedClient({ http: stub(() => new Response('quota for key SECRET', { status: 429 })).http });
    expect(await kindOf(c.run('https://example.com/'))).toBe('rate-limited');
  });

  it('abort/timeout -> timeout', async () => {
    const abort = (async () => {
      throw new DOMException('aborted', 'AbortError');
    }) as typeof fetch;
    expect(await kindOf(createPageSpeedClient({ http: abort }).run('https://example.com/'))).toBe('timeout');
    const to = (async () => {
      throw new DOMException('t', 'TimeoutError');
    }) as typeof fetch;
    expect(await kindOf(createPageSpeedClient({ http: to }).run('https://example.com/'))).toBe('timeout');
  });

  it('real timeout fires on a hanging request', async () => {
    const hang = ((_u: unknown, init?: RequestInit) =>
      new Promise((_r, rej) => init?.signal?.addEventListener('abort', () => rej(init.signal!.reason)))) as unknown as typeof fetch;
    const c = createPageSpeedClient({ http: hang, timeoutMs: 20 });
    expect(await kindOf(c.run('https://example.com/'))).toBe('timeout');
  });

  it.each([
    ['500', () => json({ error: { message: 'boom' } }, 500)],
    ['403', () => json({}, 403)],
    ['bad json', () => new Response('<html>', { status: 200 })],
    ['no score', () => json({ lighthouseResult: { categories: {} } })],
    ['redirect-ish', () => new Response('', { status: 302 })],
  ])('%s -> failed', async (_n, h) => {
    const c = createPageSpeedClient({ http: stub(h).http });
    expect(await kindOf(c.run('https://example.com/'))).toBe('failed');
  });

  it('oversized body (declared or streamed) -> failed', async () => {
    const declared = createPageSpeedClient({
      http: stub(() => new Response('{}', { status: 200, headers: { 'content-length': '99999999' } })).http,
    });
    expect(await kindOf(declared.run('https://example.com/'))).toBe('failed');
    const big = 'x'.repeat(6_000_000);
    const streamed = createPageSpeedClient({ http: stub(() => new Response(big, { status: 200 })).http });
    expect(await kindOf(streamed.run('https://example.com/'))).toBe('failed');
  });

  it('never leaks the key or a body through error text, reason or cause', async () => {
    const KEY = 'AIzaSECRETKEY123';
    const cases: (() => Response | Promise<Response>)[] = [
      () => new Response(`bad key ${KEY}`, { status: 400 }),
      () => new Response(`quota ${KEY}`, { status: 429 }),
      () => {
        throw new Error(`fetch failed for https://x/?key=${KEY}`);
      },
      () => new Response(`not json ${KEY}`, { status: 200 }),
    ];
    for (const h of cases) {
      const c = createPageSpeedClient({ apiKey: KEY, http: stub(h).http });
      let err: unknown;
      try {
        await c.run('https://example.com/');
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(PageSpeedError);
      const e = err as PageSpeedError;
      expect(e.cause).toBeUndefined();
      expect(JSON.stringify({ m: e.message, s: e.stack, k: e.kind })).not.toContain(KEY);
      expect(e.message).not.toContain('not json');
    }
  });

  it('caches per URL for the scan, failures included', async () => {
    const s = stub(() => json(fixture));
    const c = createPageSpeedClient({ http: s.http });
    await Promise.all([c.run('https://example.com/'), c.run('https://example.com')]);
    expect(s.calls).toHaveLength(1);
    const f = stub(() => json({}, 500));
    const c2 = createPageSpeedClient({ http: f.http });
    await kindOf(c2.run('https://example.com/'));
    await kindOf(c2.run('https://example.com/'));
    expect(f.calls).toHaveLength(1);
  });
});

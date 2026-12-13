import { z } from 'zod';
import { USER_AGENT } from '../constants.js';

export interface PageSpeedSummary {
  score: number; // 0-100
  lab: { lcpMs?: number; cls?: number; tbtMs?: number; ttfbMs?: number; totalBytes?: number };
  field?: { lcpMs?: number; cls?: number; inpMs?: number }; // CrUX p75, when present
  opportunities: { id: string; title: string; savingsMs?: number; savingsBytes?: number }[];
}

export type PageSpeedFailure = 'rate-limited' | 'timeout' | 'failed';

const MESSAGES: Record<PageSpeedFailure, string> = {
  'rate-limited': 'PageSpeed rate limit reached',
  timeout: 'PageSpeed request timed out',
  failed: 'PageSpeed request failed',
};

/** Fixed messages only: never a response body, URL, key or underlying error text. */
export class PageSpeedError extends Error {
  readonly kind: PageSpeedFailure;
  constructor(kind: PageSpeedFailure) {
    super(MESSAGES[kind]);
    this.name = 'PageSpeedError';
    this.kind = kind;
  }
}

export interface PageSpeedClient {
  run(url: string): Promise<PageSpeedSummary>;
}

const ENDPOINT = 'https://www.googleapis.com/pagespeedonline/v5/runPagespeed';
// Google's public API, not the audited site: its own fetch path, timeout and size cap,
// never counted against the site's request budget. The only things sent are the
// normalised audited URL (by design) and, if the user supplied one, their own key.
const MAX_BODY_BYTES = 5_000_000; // a full Lighthouse JSON is several hundred KB
const MAX_OPPORTUNITIES = 50;

/** A number, or undefined for anything else (missing, wrong type, NaN, negative). */
const num = z.number().finite().nonnegative().optional().catch(undefined);
// Sanity ceilings on savings: anything absurd is dropped like any other invalid number.
const MAX_SAVINGS_MS = 1e7;
const MAX_SAVINGS_BYTES = 1e10;
const savingsMsNum = z.number().finite().nonnegative().max(MAX_SAVINGS_MS).optional().catch(undefined);
const savingsBytesNum = z.number().finite().nonnegative().max(MAX_SAVINGS_BYTES).optional().catch(undefined);
const metric = z.object({ percentile: num }).loose().optional().catch(undefined);
const audit = z
  .object({
    id: z.string().max(100).optional().catch(undefined),
    title: z.string().optional().catch(undefined),
    numericValue: num,
    numericUnit: z.string().max(30).optional().catch(undefined),
    // Newer Lighthouse "insight" audits: per-metric savings, e.g. { LCP: 300, FCP: 100 }.
    metricSavings: z.record(z.string(), z.unknown()).optional().catch(undefined),
    details: z
      .object({
        type: z.string().max(30).optional().catch(undefined),
        overallSavingsMs: savingsMsNum,
        overallSavingsBytes: savingsBytesNum,
      })
      .loose()
      .optional()
      .catch(undefined),
  })
  .loose();
const rawSchema = z
  .object({
    lighthouseResult: z
      .object({
        categories: z
          .object({ performance: z.object({ score: z.number().min(0).max(1).nullable().optional().catch(undefined) }).loose() })
          .loose()
          .optional()
          .catch(undefined),
        audits: z.record(z.string(), audit.optional().catch(undefined)).optional().catch(undefined),
      })
      .loose(),
    loadingExperience: z
      .object({
        metrics: z
          .object({
            LARGEST_CONTENTFUL_PAINT_MS: metric,
            CUMULATIVE_LAYOUT_SHIFT_SCORE: metric,
            INTERACTION_TO_NEXT_PAINT: metric,
          })
          .loose()
          .optional()
          .catch(undefined),
      })
      .loose()
      .optional()
      .catch(undefined),
  })
  .loose();

/** Strips C0/C1 control characters (incl. ESC) and collapses whitespace. Not HTML-escaped: renderers escape. */
function cleanText(s: string): string {
  return s.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
}

const OPPORTUNITY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

/** Tolerant: missing or wrong-typed fields stay undefined. Throws PageSpeedError('failed') only if there is no performance score. */
export function summarizePageSpeed(raw: unknown): PageSpeedSummary {
  const p = rawSchema.safeParse(raw);
  const score = p.success ? p.data.lighthouseResult.categories?.performance.score : undefined;
  if (!p.success || typeof score !== 'number') throw new PageSpeedError('failed');
  // A 200 whose Lighthouse run errored (e.g. FAILED_DOCUMENT_REQUEST) is Google failing to load the
  // site, not a performance verdict, whatever score it carries. The error text is never copied.
  if (p.data.lighthouseResult.runtimeError !== undefined) throw new PageSpeedError('failed');
  const audits = p.data.lighthouseResult.audits ?? {};
  const value = (id: string) => audits[id]?.numericValue;

  const lab: PageSpeedSummary['lab'] = {};
  const setIf = <K extends keyof PageSpeedSummary['lab']>(k: K, v: number | undefined) => {
    if (v !== undefined) lab[k] = v;
  };
  setIf('lcpMs', value('largest-contentful-paint'));
  setIf('cls', value('cumulative-layout-shift'));
  setIf('tbtMs', value('total-blocking-time'));
  setIf('ttfbMs', value('server-response-time'));
  setIf('totalBytes', value('total-byte-weight'));

  const m = p.data.loadingExperience?.metrics;
  const field: NonNullable<PageSpeedSummary['field']> = {};
  // Note: loadingExperience may be origin-level data when Google reports origin_fallback, so callers
  // must not over-claim this as "your page's" field data.
  const lcp = m?.LARGEST_CONTENTFUL_PAINT_MS?.percentile;
  const cls = m?.CUMULATIVE_LAYOUT_SHIFT_SCORE?.percentile;
  const inp = m?.INTERACTION_TO_NEXT_PAINT?.percentile;
  if (lcp !== undefined) field.lcpMs = lcp;
  if (cls !== undefined) field.cls = cls / 100; // CrUX reports CLS multiplied by 100
  if (inp !== undefined) field.inpMs = inp;

  // Opportunities, read generically (Lighthouse "opportunity" audits and newer "insight" audits differ):
  // an audit whose details carry overallSavingsMs/Bytes; failing that, an opportunity-type audit's own
  // numericValue in its numericUnit. Zero savings is not an opportunity.
  const opportunities: PageSpeedSummary['opportunities'] = [];
  for (const [key, a] of Object.entries(audits)) {
    if (!a || opportunities.length >= MAX_OPPORTUNITIES) continue;
    const id = a.id ?? key;
    if (!OPPORTUNITY_ID_RE.test(id)) continue;
    let savingsMs = a.details?.overallSavingsMs;
    let savingsBytes = a.details?.overallSavingsBytes;
    if (savingsMs === undefined && savingsBytes === undefined && a.details?.type === 'opportunity' && a.numericValue !== undefined) {
      if (a.numericUnit === 'millisecond' && a.numericValue <= MAX_SAVINGS_MS) savingsMs = a.numericValue;
      else if (a.numericUnit === 'byte' && a.numericValue <= MAX_SAVINGS_BYTES) savingsBytes = a.numericValue;
    }
    if (savingsMs === undefined && savingsBytes === undefined) {
      // Insight audits: only metricSavings. Take the largest valid per-metric figure.
      let best: number | undefined;
      for (const v of Object.values(a.metricSavings ?? {})) {
        if (typeof v === 'number' && Number.isFinite(v) && v > 0 && v <= MAX_SAVINGS_MS && (best === undefined || v > best)) best = v;
      }
      savingsMs = best;
    }
    if (!(savingsMs && savingsMs > 0) && !(savingsBytes && savingsBytes > 0)) continue;
    const o: PageSpeedSummary['opportunities'][number] = { id, title: (cleanText(a.title ?? '') || id).slice(0, 200) };
    if (savingsMs && savingsMs > 0) o.savingsMs = savingsMs;
    if (savingsBytes && savingsBytes > 0) o.savingsBytes = savingsBytes;
    opportunities.push(o);
  }

  const out: PageSpeedSummary = { score: Math.round(score * 100), lab, opportunities };
  if (Object.keys(field).length > 0) out.field = field;
  for (const o of opportunities) Object.freeze(o);
  Object.freeze(opportunities);
  Object.freeze(lab);
  if (out.field) Object.freeze(out.field);
  return Object.freeze(out);
}

/** Reads at most MAX_BODY_BYTES; returns undefined if the body is bigger or unreadable. */
async function readCapped(res: Response, signal: AbortSignal): Promise<string | undefined> {
  const declared = Number(res.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    void res.body?.cancel().catch(() => {});
    return undefined;
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  const aborted = new Promise<never>((_, reject) => {
    const fail = () => reject(signal.reason ?? new DOMException('aborted', 'AbortError'));
    if (signal.aborted) fail();
    else signal.addEventListener('abort', fail, { once: true });
  });
  aborted.catch(() => {});
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), aborted]);
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        void reader.cancel().catch(() => {});
        return undefined;
      }
      chunks.push(value);
    }
  } catch (e) {
    void reader.cancel().catch(() => {});
    // A timeout/abort must surface as such, not be swallowed into "unreadable".
    const name = e instanceof Error ? e.name : '';
    if (name === 'TimeoutError' || name === 'AbortError') throw e;
    return undefined;
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function createPageSpeedClient(opts: { apiKey?: string; http?: typeof fetch; timeoutMs?: number } = {}): PageSpeedClient {
  const http = opts.http ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const apiKey = opts.apiKey?.trim() || undefined;
  const cache = new Map<string, Promise<PageSpeedSummary>>();

  async function fetchSummary(target: string): Promise<PageSpeedSummary> {
    const q = new URLSearchParams({ url: target, strategy: 'mobile', category: 'performance' });
    if (apiKey) q.set('key', apiKey);
    const signal = AbortSignal.timeout(timeoutMs);
    let res: Response;
    try {
      res = await http(`${ENDPOINT}?${q.toString()}`, {
        method: 'GET',
        headers: { 'user-agent': USER_AGENT, accept: 'application/json' },
        redirect: 'error',
        credentials: 'omit',
        signal,
      });
    } catch (e) {
      // Never forward the underlying error: its message can carry the request URL, key included.
      const name = e instanceof Error ? e.name : '';
      throw new PageSpeedError(name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'failed');
    }
    // Status before body: no body text is trusted or read on a non-200.
    if (res.status === 429) {
      void res.body?.cancel().catch(() => {});
      throw new PageSpeedError('rate-limited');
    }
    if (res.status !== 200) {
      void res.body?.cancel().catch(() => {});
      throw new PageSpeedError('failed');
    }
    let text: string | undefined;
    try {
      text = await readCapped(res, signal);
    } catch (e) {
      const name = e instanceof Error ? e.name : '';
      throw new PageSpeedError(name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'failed');
    }
    if (text === undefined) throw new PageSpeedError('failed');
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      throw new PageSpeedError('failed');
    }
    return summarizePageSpeed(body);
  }

  return {
    run(url) {
      let target: string;
      try {
        const u = new URL(url);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error();
        u.username = '';
        u.password = '';
        u.hash = '';
        target = u.href;
      } catch {
        return Promise.reject(new PageSpeedError('failed'));
      }
      let p = cache.get(target);
      if (!p) {
        p = fetchSummary(target);
        cache.set(target, p);
      }
      return p;
    },
  };
}

import { z } from 'zod';
import { USER_AGENT } from '../constants.js';

export type DirectoryEntry =
  | { status: 'open'; slug: string; version: string; lastUpdated?: Date }
  | { status: 'closed'; slug: string; closedDate?: Date }
  | { status: 'not-found'; slug: string }
  | { status: 'error'; slug: string; reason: string };

export interface WpOrgClient {
  latestCoreVersion(): Promise<string | undefined>;
  plugin(slug: string): Promise<DirectoryEntry>;
  theme(slug: string): Promise<DirectoryEntry>;
}

const BASE = 'https://api.wordpress.org';
// api.wordpress.org is a public API we choose to talk to, not the audited site:
// it has its own small fetch path, timeout and size cap, and never counts
// against the site's request budget. Only slugs go out: no domain, no cookies.
const MAX_BODY_BYTES = 1_000_000;
const SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const VERSION_RE = /^\d+(?:\.\d+){0,3}(?:[-+.][0-9A-Za-z.-]{1,30})?$/;

const versionString = z.string().max(40).regex(VERSION_RE);
const coreSchema = z.object({ offers: z.array(z.object({ version: versionString }).loose()).min(1) }).loose();
const infoSchema = z
  .object({
    version: versionString,
    last_updated: z.string().max(60).optional().catch(undefined),
  })
  .loose();
const errorSchema = z
  .object({ error: z.string().max(200), closed_date: z.string().max(60).optional().catch(undefined) })
  .loose();

/** Reads at most MAX_BODY_BYTES; returns undefined if the body is bigger or unreadable. */
async function readCapped(res: Response): Promise<string | undefined> {
  const declared = Number(res.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    void res.body?.cancel().catch(() => {});
    return undefined;
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        void reader.cancel().catch(() => {});
        return undefined;
      }
      chunks.push(value);
    }
  } catch {
    return undefined;
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** '2024-05-29 3:17pm GMT' or '2024-05-29' (UTC). Anything else: undefined. */
function parseDate(s: string | undefined): Date | undefined {
  if (!s) return undefined;
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:\s+(\d{1,2}):(\d{2})\s*(am|pm)?(?:\s*GMT|\s*UTC)?)?$/i.exec(s.trim());
  if (!m) return undefined;
  let hour = m[4] ? Number(m[4]) : 0;
  const minute = m[5] ? Number(m[5]) : 0;
  const ap = m[6]?.toLowerCase();
  if (ap) {
    if (hour < 1 || hour > 12) return undefined;
    hour = (hour % 12) + (ap === 'pm' ? 12 : 0);
  }
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), hour, minute));
  return Number.isNaN(d.getTime()) || d.getUTCMonth() !== Number(m[2]) - 1 ? undefined : d;
}

export function createWpOrgClient(opts: { http?: typeof fetch; timeoutMs?: number } = {}): WpOrgClient {
  const http = opts.http ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 8000;

  async function get(url: string): Promise<{ status: number; body: unknown; empty: boolean } | { failure: string }> {
    try {
      const res = await http(url, {
        method: 'GET',
        headers: { 'user-agent': USER_AGENT, accept: 'application/json' },
        redirect: 'error',
        credentials: 'omit',
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await readCapped(res);
      if (text === undefined) return { failure: 'response too large or unreadable' };
      return { status: res.status, body: text === '' ? undefined : parseJson(text), empty: text.trim() === '' };
    } catch (e) {
      const name = e instanceof Error ? e.name : '';
      return { failure: name === 'TimeoutError' || name === 'AbortError' ? 'timed out' : 'request failed' };
    }
  }

  async function latestCore(): Promise<string | undefined> {
    const r = await get(`${BASE}/core/version-check/1.7/`);
    if ('failure' in r || r.status !== 200) return undefined;
    const p = coreSchema.safeParse(r.body);
    return p.success ? p.data.offers[0]!.version : undefined;
  }

  async function lookup(kind: 'plugin' | 'theme', slug: string): Promise<DirectoryEntry> {
    slug = slug.toLowerCase();
    if (!SLUG_RE.test(slug)) return { status: 'error', slug: slug.slice(0, 100), reason: 'invalid slug' };
    const q = new URLSearchParams(
      kind === 'plugin'
        ? { action: 'plugin_information', 'request[slug]': slug }
        : { action: 'theme_information', 'request[slug]': slug },
    );
    const r = await get(`${BASE}/${kind}s/info/1.2/?${q.toString()}`);
    if ('failure' in r) return { status: 'error', slug, reason: r.failure };

    // Parse the body first, but only trust its verdict text on 200/404:
    // a 429/5xx body ("Service closed for maintenance") is a failed fetch, not a verdict.
    if (r.status !== 200 && r.status !== 404) return { status: 'error', slug, reason: `HTTP ${r.status}` };
    const err = errorSchema.safeParse(r.body);
    if (err.success) {
      const msg = err.data.error.toLowerCase();
      if (msg.includes('closed')) {
        const closedDate = parseDate(err.data.closed_date);
        return closedDate ? { status: 'closed', slug, closedDate } : { status: 'closed', slug };
      }
      if (msg.includes('not found')) return { status: 'not-found', slug };
    }
    if (r.status === 404) {
      // A bare empty 404 means not-found; anything else (HTML from a proxy, unknown error text) is couldn't tell.
      return r.empty ? { status: 'not-found', slug } : { status: 'error', slug, reason: 'HTTP 404 with unrecognised body' };
    }
    const info = infoSchema.safeParse(r.body);
    if (!info.success) return { status: 'error', slug, reason: 'unexpected response' };
    const lastUpdated = parseDate(info.data.last_updated);
    return lastUpdated
      ? { status: 'open', slug, version: info.data.version, lastUpdated }
      : { status: 'open', slug, version: info.data.version };
  }

  let core: Promise<string | undefined> | undefined;
  const cache = { plugin: new Map<string, Promise<DirectoryEntry>>(), theme: new Map<string, Promise<DirectoryEntry>>() };
  const cached = (kind: 'plugin' | 'theme', rawSlug: string) => {
    const slug = rawSlug.toLowerCase();
    let p = cache[kind].get(slug);
    if (!p) {
      p = lookup(kind, slug);
      cache[kind].set(slug, p);
    }
    return p;
  };

  return {
    latestCoreVersion: () => (core ??= latestCore()),
    plugin: (slug) => cached('plugin', slug),
    theme: (slug) => cached('theme', slug),
  };
}

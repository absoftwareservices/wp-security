import { FetchError, type SafeFetcher } from '../net/safe-fetcher.js';
import type { SiteSnapshot } from '../snapshot.js';
import { siteUrl, type Target } from '../target.js';
import { isValidVersion } from './core-version.js';

/** Most distinct plugins plus themes kept from a page. A hostile page can name thousands; the rest are dropped. */
export const MAX_EXTENSIONS = 100;
const MAX_ASSET_URLS = 10;
const MAX_URL_LENGTH = 300;
const MAX_SLUG_LENGTH = 64;
const SLUG_RE = /^[A-Za-z0-9_-]+$/;
const README_BYTES = 20_000;
const STYLE_BYTES = 8_000;

export interface DetectedExtension {
  type: 'plugin' | 'theme';
  slug: string;
  version?: string;
  versionSource?: 'readme' | 'style' | 'asset';
  confidence?: 'exact' | 'inferred';
  assetUrls: string[];
  unresolvedReason?: string;
}

const PATH_RE = /\/wp-content\/(plugins|themes)\/([^/?#"'()\s\\]+)\/?[^?#"'()\s]*(?:\?([^#"'()\s]*))?/g;
const TIMESTAMP_LIKE = /^\d{6,}$/;

function extractVersion(query: string | undefined): string | undefined {
  if (!query) return undefined;
  const m = /(?:^|&|&amp;)ver=([^&]{1,64})/.exec(query);
  return m && isValidVersion(m[1]) && !TIMESTAMP_LIKE.test(m[1]) ? m[1] : undefined;
}

/** All candidate URL strings from attributes that load resources, plus inline CSS url(...) values. No network. */
function candidates($: SiteSnapshot['$']): string[] {
  const out: string[] = [];
  $('[src],[href],[data-src],[srcset],[style]').each((_i, el) => {
    if ('tagName' in el && el.tagName === 'a') return; // links to a path are not evidence the site loads it
    const attrs = ['src', 'href', 'data-src', 'srcset', 'style'];
    for (const a of attrs) {
      const v = $(el).attr(a);
      if (v) out.push(v);
    }
  });
  $('style').each((_i, el) => {
    out.push($(el).text());
  });
  return out;
}

/** Placeholder entries (slug starts with "(") stand for extensions we saw but will not request. Never fetched. */
function isPlaceholder(ext: DetectedExtension): boolean {
  return ext.slug.startsWith('(');
}

/**
 * Whether the match sits in its own URL's path, not inside another URL's query string or fragment
 * (e.g. /share?u=https://o.com/wp-content/plugins/x/...). Looks back to the start of the URL token.
 */
function inOwnPath(text: string, index: number): boolean {
  let start = index;
  while (start > 0 && !/[\s"'(,]/.test(text[start - 1]!)) start--;
  const prefix = text.slice(start, index);
  return !prefix.includes('?') && !prefix.includes('#');
}

export function findExtensions(snapshot: SiteSnapshot, coreVersion?: string): DetectedExtension[] {
  type Acc = { type: 'plugin' | 'theme'; slug: string; counts: Map<string, number>; urls: string[] };
  const found = new Map<string, Acc>();
  const unsafe = { plugin: new Set<string>(), theme: new Set<string>() };
  const overflow = { plugin: new Set<string>(), theme: new Set<string>() };
  for (const text of candidates(snapshot.$)) {
    for (const m of text.matchAll(PATH_RE)) {
      if (!inOwnPath(text, m.index)) continue;
      const type = m[1] === 'plugins' ? 'plugin' : 'theme';
      const raw = m[2]!;
      if (raw.length > MAX_SLUG_LENGTH || !SLUG_RE.test(raw)) {
        if (unsafe[type].size < MAX_EXTENSIONS) unsafe[type].add(raw.slice(0, MAX_SLUG_LENGTH));
        continue;
      }
      // Folder names are matched case-insensitively: one entry, lowercase.
      const slug = raw.toLowerCase();
      const key = `${type}:${slug}`;
      let acc = found.get(key);
      if (!acc) {
        if (found.size >= MAX_EXTENSIONS) {
          overflow[type].add(key);
          continue;
        }
        acc = { type, slug, counts: new Map(), urls: [] };
        found.set(key, acc);
      }
      const ver = extractVersion(m[3]);
      // Core is passed when known. When it is not, a plugin's ?ver= may really be the core's (WordPress stamps assets
      // enqueued without a version with the core version), so it stays 'inferred' (low confidence); Task 10 treats it so.
      if (ver !== undefined && ver !== coreVersion) acc.counts.set(ver, (acc.counts.get(ver) ?? 0) + 1);
      if (acc.urls.length < MAX_ASSET_URLS) acc.urls.push(m[0].slice(0, MAX_URL_LENGTH));
    }
  }
  const list: DetectedExtension[] = [...found.values()].map((acc) => {
    let best: string | undefined;
    let bestN = 0;
    for (const [v, n] of acc.counts) {
      if (n > bestN) {
        best = v;
        bestN = n;
      }
    }
    const ext: DetectedExtension = { type: acc.type, slug: acc.slug, assetUrls: acc.urls };
    if (best !== undefined) {
      ext.version = best;
      ext.versionSource = 'asset';
      ext.confidence = 'inferred';
    }
    return ext;
  });
  for (const type of ['plugin', 'theme'] as const) {
    const n = unsafe[type].size;
    if (n > 0) {
      list.push({
        type, slug: '(unsafe name)', assetUrls: [],
        unresolvedReason: n === 1 ? `${type} folder name not safe to request` : `${n} ${type} folders with unsafe names`,
      });
    }
  }
  for (const type of ['plugin', 'theme'] as const) {
    const n = overflow[type].size;
    if (n > 0) {
      list.push({
        type, slug: `(more ${type}s)`, assetUrls: [],
        unresolvedReason: `${n} more ${type}s not checked (limit ${MAX_EXTENSIONS})`,
      });
    }
  }
  return list;
}

const BUDGET_REASON = 'request budget used up before the version could be read';
const HTML_START = /^\s*(?:<!doctype|<html|<\?xml|<head|<body)/i;

async function readHead(fetcher: SafeFetcher, url: string, bytes: number): Promise<{ text?: string; exhausted?: boolean }> {
  try {
    const res = await fetcher.fetch(url, { maxBytes: bytes });
    if (res.status !== 200) return {};
    const ct = res.contentType.toLowerCase();
    const text = res.body.slice(0, bytes);
    // A soft-404 or catch-all page answering 200 with HTML is not a readme or style sheet.
    if (ct.includes('html') || HTML_START.test(text)) return {};
    return { text };
  } catch (e) {
    if (e instanceof FetchError) return e.kind === 'budget-exhausted' ? { exhausted: true } : {};
    throw e;
  }
}

/**
 * Reads at most `limits` plugin readmes and theme style sheets (one request each). Extensions past the limit,
 * or after the request budget runs out, keep any asset version and get an `unresolvedReason`. Never invents a version.
 */
export async function resolveExtensionVersions(
  exts: DetectedExtension[],
  fetcher: SafeFetcher,
  target: Target,
  limits: { maxPlugins: number; maxThemes: number } = { maxPlugins: 25, maxThemes: 3 },
): Promise<DetectedExtension[]> {
  const used = { plugin: 0, theme: 0 };
  let exhausted = false;
  const out: DetectedExtension[] = [];
  for (const ext of exts) {
    const next: DetectedExtension = { ...ext, assetUrls: [...ext.assetUrls] };
    out.push(next);
    if (isPlaceholder(ext)) continue; // never requested; keeps its reason
    const isPlugin = ext.type === 'plugin';
    const max = isPlugin ? limits.maxPlugins : limits.maxThemes;
    const label = isPlugin ? 'readme.txt' : 'style.css';
    if (used[ext.type] >= max) {
      next.unresolvedReason = `more than ${max} ${ext.type}s on the page; version not read`;
      continue;
    }
    if (exhausted) {
      next.unresolvedReason = BUDGET_REASON;
      continue;
    }
    used[ext.type]++;
    const path = isPlugin ? `wp-content/plugins/${ext.slug}/readme.txt` : `wp-content/themes/${ext.slug}/style.css`;
    const res = await readHead(fetcher, siteUrl(target, path).href, isPlugin ? README_BYTES : STYLE_BYTES);
    if (res.exhausted) exhausted = true;
    let m: RegExpExecArray | null = null;
    if (res.text) {
      if (isPlugin) {
        m = /^[ \t]*Stable tag:[ \t]*(\S+)/im.exec(res.text);
      } else {
        // Only a real theme header comment counts: /* Theme Name: ... Version: ... */
        const header = /\/\*([\s\S]*?)\*\//.exec(res.text)?.[1];
        if (header !== undefined && /^[ \t*]*Theme Name:/im.test(header)) m = /^[ \t*]*Version:[ \t]*(\S+)/im.exec(header);
      }
    }
    if (m && isValidVersion(m[1])) {
      next.version = m[1];
      next.versionSource = isPlugin ? 'readme' : 'style';
      next.confidence = 'exact';
      delete next.unresolvedReason;
    } else if (next.version === undefined) {
      next.unresolvedReason = res.exhausted ? BUDGET_REASON : m ? `${label} has no usable version` : `${label} not readable`;
    }
  }
  return out;
}

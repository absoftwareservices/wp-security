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

export function findExtensions(snapshot: SiteSnapshot, coreVersion?: string): DetectedExtension[] {
  type Acc = { type: 'plugin' | 'theme'; slug: string; counts: Map<string, number>; urls: string[] };
  const found = new Map<string, Acc>();
  for (const text of candidates(snapshot.$)) {
    for (const m of text.matchAll(PATH_RE)) {
      const type = m[1] === 'plugins' ? 'plugin' : 'theme';
      const slug = m[2]!;
      if (slug.length > MAX_SLUG_LENGTH || !SLUG_RE.test(slug)) continue;
      const key = `${type}:${slug}`;
      let acc = found.get(key);
      if (!acc) {
        if (found.size >= MAX_EXTENSIONS) continue;
        acc = { type, slug, counts: new Map(), urls: [] };
        found.set(key, acc);
      }
      const ver = extractVersion(m[3]);
      if (ver !== undefined && ver !== coreVersion) acc.counts.set(ver, (acc.counts.get(ver) ?? 0) + 1);
      if (acc.urls.length < MAX_ASSET_URLS) acc.urls.push(m[0].slice(0, MAX_URL_LENGTH));
    }
  }
  return [...found.values()].map((acc) => {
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
}

async function readHead(fetcher: SafeFetcher, url: string, bytes: number): Promise<{ text?: string; exhausted?: boolean }> {
  try {
    const res = await fetcher.fetch(url, { maxBytes: bytes });
    return res.status === 200 ? { text: res.body.slice(0, bytes) } : {};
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
    const isPlugin = ext.type === 'plugin';
    const max = isPlugin ? limits.maxPlugins : limits.maxThemes;
    const label = isPlugin ? 'readme.txt' : 'style.css';
    if (used[ext.type] >= max) {
      next.unresolvedReason = `more than ${max} ${ext.type}s on the page; version not read`;
      continue;
    }
    if (exhausted) {
      next.unresolvedReason = 'request budget used up before the version could be read';
      continue;
    }
    used[ext.type]++;
    const path = isPlugin ? `wp-content/plugins/${ext.slug}/readme.txt` : `wp-content/themes/${ext.slug}/style.css`;
    const res = await readHead(fetcher, siteUrl(target, path).href, isPlugin ? README_BYTES : STYLE_BYTES);
    if (res.exhausted) exhausted = true;
    const m = res.text
      ? (isPlugin ? /^[ \t]*Stable tag:[ \t]*(\S+)/im : /^[ \t]*Version:[ \t]*(\S+)/im).exec(res.text)
      : null;
    if (m && isValidVersion(m[1])) {
      next.version = m[1];
      next.versionSource = isPlugin ? 'readme' : 'style';
      next.confidence = 'exact';
      delete next.unresolvedReason;
    } else if (next.version === undefined) {
      next.unresolvedReason = m ? `${label} has no usable version` : `${label} not readable`;
    }
  }
  return out;
}

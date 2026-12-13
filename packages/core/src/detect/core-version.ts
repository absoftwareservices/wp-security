import { FetchError, type SafeFetcher } from '../net/safe-fetcher.js';
import type { SiteSnapshot } from '../snapshot.js';
import { siteUrl, type Target } from '../target.js';
import type { Memo } from '../memo.js';
import type { DetectedItem } from '../types.js';

export interface DetectedVersion {
  version?: string;
  versionSource?: DetectedItem['versionSource'];
  confidence?: 'exact' | 'inferred';
  tried: string[];
}

const MAX_VERSION_LENGTH = 32;
const VERSION_SHAPE = /^\d+(\.\d+){0,3}([-.][0-9A-Za-z]+)*$/;
/** Only the start of a page is read for a version. */
const READ_BYTES = 20_000;

/** A version from the site is data: shape-checked and length-capped before use (the length cap also bounds the regex). */
export function isValidVersion(v: string | undefined): v is string {
  return v !== undefined && v.length > 0 && v.length <= MAX_VERSION_LENGTH && VERSION_SHAPE.test(v);
}

const ASSET_RE =
  /wp-includes\/(?:css\/dist\/block-library\/style\.min\.css|js\/wp-emoji-release\.min\.js|js\/wp-embed\.min\.js)\?(?:[^"'\s>]{0,200}?(?:&amp;|&|;))?ver=([^"'\s&>;]{1,64})/i;

/** A version-like number that is really a cache-busting timestamp. */
const TIMESTAMP_LIKE = /^\d{6,}$/;
/** WordPress core versions are small: 1-2 digit major, minor, optional patch. Asset ?ver= values must look like that. */
const CORE_SHAPE = /^\d{1,2}\.\d{1,2}(\.\d{1,2})?$/;
/** The real readme.html puts "<br /> Version N.N" right after the logo heading. */
const README_HTML_RE = /<h1[^>]*id="logo"[^>]*>[\s\S]{0,300}?<br\s*\/?>\s*Version\s+(\d+\.\d+(?:\.\d+)?)/i;

async function fetchText(
  fetcher: SafeFetcher,
  url: string,
  accept: (contentType: string) => boolean = () => true,
): Promise<string | undefined> {
  try {
    const res = await fetcher.fetch(url, { maxBytes: READ_BYTES });
    if (res.status !== 200) return undefined;
    if (!accept(res.contentType.toLowerCase())) return undefined;
    return res.body.slice(0, READ_BYTES);
  } catch (e) {
    if (e instanceof FetchError) return undefined;
    throw e;
  }
}

/** The site feed text (memo key 'feed' in detection and in checks), or undefined when it did not answer 200. */
export function fetchFeedText(fetcher: SafeFetcher, target: Target): Promise<string | undefined> {
  return fetchText(fetcher, siteUrl(target, 'feed/').href);
}

function fromGenerator($: SiteSnapshot['$']): string | undefined {
  let found: string | undefined;
  $('meta[name]').each((_i, el) => {
    if (found) return;
    if (($(el).attr('name') ?? '').toLowerCase() !== 'generator') return;
    const m = /^WordPress\s+(\S+)/i.exec(($(el).attr('content') ?? '').trim().slice(0, 100));
    if (m && isValidVersion(m[1])) found = m[1];
  });
  return found;
}

export async function detectCoreVersion(deps: {
  snapshot: SiteSnapshot;
  fetcher: SafeFetcher;
  target: Target;
  memo: Memo;
}): Promise<DetectedVersion> {
  const { snapshot, fetcher, target, memo } = deps;
  const tried: string[] = [];
  const hit = (version: string, versionSource: DetectedItem['versionSource'], confidence: 'exact' | 'inferred'): DetectedVersion => ({
    version, versionSource, confidence, tried,
  });

  tried.push('generator');
  const gen = fromGenerator(snapshot.$);
  if (gen) return hit(gen, 'generator', 'exact');

  tried.push('feed');
  const feed = await memo('feed', () => fetchFeedText(fetcher, target));
  const fm = feed ? /<generator>\s*https?:\/\/wordpress\.org\/\?v=([^<\s]{1,64})\s*<\/generator>/i.exec(feed) : null;
  if (fm && isValidVersion(fm[1])) return hit(fm[1], 'feed', 'exact');

  tried.push('readme.html');
  const readme = await fetchText(fetcher, siteUrl(target, 'readme.html').href, (ct) => ct.includes('html') || ct.includes('text'));
  const rm = readme ? README_HTML_RE.exec(readme) : null;
  if (rm && isValidVersion(rm[1])) return hit(rm[1], 'readme', 'exact');

  tried.push('wp-links-opml.php');
  const opml = await fetchText(fetcher, siteUrl(target, 'wp-links-opml.php').href);
  const om = opml ? /generator="WordPress\/([^"\s]{1,64})"/i.exec(opml) : null;
  if (om && isValidVersion(om[1])) return hit(om[1], 'opml', 'exact');

  tried.push('asset versions');
  const am = ASSET_RE.exec(snapshot.html);
  if (am && isValidVersion(am[1]) && !TIMESTAMP_LIKE.test(am[1]) && CORE_SHAPE.test(am[1])) {
    return hit(am[1], 'asset', 'inferred');
  }

  return { tried };
}

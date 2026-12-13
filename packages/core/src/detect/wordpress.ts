import type { SiteSnapshot } from '../snapshot.js';

export interface WordPressDetection {
  detected: boolean;
  /** Evidence lines: what matched, with the matched value capped at 300 characters. */
  signals: string[];
}

const cap = (v: string): string => (v.length > 300 ? `${v.slice(0, 300)}...` : v);

/**
 * Strong signals only: generator meta, REST API discovery link or header, or core asset paths in script/link
 * (any origin, CDNs are common) and img/source (same host only). Anchors and cross-origin images never count.
 */
export function detectWordPress(snapshot: SiteSnapshot): WordPressDetection {
  const signals: string[] = [];
  if (snapshot.blocked || snapshot.unreachable || snapshot.notHtml) return { detected: false, signals };
  const $ = snapshot.$;
  let pageHost = '';
  try {
    pageHost = new URL(snapshot.finalUrl).hostname;
  } catch {
    /* leave empty: no same-host match */
  }

  $('meta[name]').each((_, el) => {
    const content = $(el).attr('content') ?? '';
    if (($(el).attr('name') ?? '').toLowerCase() === 'generator' && /^\s*wordpress\b/i.test(content)) {
      signals.push(`generator meta tag: ${cap(content)}`);
    }
  });
  let api = false;
  $('link[href]').each((_, el) => {
    const href = $(el).attr('href') ?? '';
    const rel = $(el).attr('rel') ?? '';
    if (!api && (href.includes('api.w.org') || rel.includes('api.w.org'))) {
      api = true;
      signals.push(`REST API discovery link tag: ${cap(rel.includes('api.w.org') ? `${rel} ${href}` : href)}`);
    }
  });
  const linkHeader = snapshot.headers['link'] ?? '';
  if (linkHeader.includes('api.w.org')) signals.push(`REST API discovery Link header: ${cap(linkHeader)}`);

  const sameHost = (v: string): boolean => {
    try {
      return new URL(v, snapshot.finalUrl).hostname === pageHost;
    } catch {
      return false;
    }
  };
  let content: string | undefined;
  let includes: string | undefined;
  const look = (v: string): void => {
    if (content === undefined && v.includes('/wp-content/')) content = v;
    if (includes === undefined && v.includes('/wp-includes/')) includes = v;
  };
  $('script[src]').each((_, el) => look($(el).attr('src') ?? ''));
  $('link[href]').each((_, el) => look($(el).attr('href') ?? ''));
  $('img[src],source[src]').each((_, el) => {
    const v = $(el).attr('src') ?? '';
    if (sameHost(v)) look(v);
  });
  if (content !== undefined) signals.push(`asset under /wp-content/: ${cap(content)}`);
  if (includes !== undefined) signals.push(`asset under /wp-includes/: ${cap(includes)}`);
  return { detected: signals.length > 0, signals };
}

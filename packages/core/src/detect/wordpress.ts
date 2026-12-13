import type { SiteSnapshot } from '../snapshot.js';

export interface WordPressDetection {
  detected: boolean;
  /** Evidence lines, each at most 300 characters in total. */
  signals: string[];
}

const MAX_EVIDENCE = 300;
const evidence = (label: string, value: string): string => {
  const line = `${label}: ${value}`;
  return line.length > MAX_EVIDENCE ? `${line.slice(0, MAX_EVIDENCE - 3)}...` : line;
};

const LINK_RELS = ['stylesheet', 'icon', 'shortcut icon', 'apple-touch-icon'];

function relTokens(rel: string): string[] {
  return rel.toLowerCase().split(/\s+/).filter(Boolean);
}

/** Asset-bearing link rel: stylesheet/icon kinds, or preload/modulepreload of a script or style. */
function isAssetLink(rel: string, as: string): boolean {
  const t = relTokens(rel);
  if (t.some((x) => LINK_RELS.includes(x))) return true;
  return (t.includes('preload') || t.includes('modulepreload')) && ['script', 'style'].includes(as.toLowerCase());
}

/**
 * Strong signals: generator meta, REST API discovery link or header, and core asset paths (/wp-content/, /wp-includes/)
 * in same-host script, stylesheet/icon link, preload (script/style), img or source URLs. Cross-origin script URLs
 * (CDNs) are a weak signal only: reported as evidence but never sufficient alone. Anchors, alternate/canonical links
 * and cross-origin images or links never count.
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
  const sameHost = (v: string): boolean => {
    try {
      return new URL(v, snapshot.finalUrl).hostname === pageHost;
    } catch {
      return false;
    }
  };

  $('meta[name]').each((_, el) => {
    const content = $(el).attr('content') ?? '';
    if (($(el).attr('name') ?? '').toLowerCase() === 'generator' && /^\s*wordpress\b/i.test(content)) {
      signals.push(evidence('generator meta tag', content));
    }
  });
  let api = false;
  $('link[href]').each((_, el) => {
    const href = $(el).attr('href') ?? '';
    const rel = $(el).attr('rel') ?? '';
    if (!api && (href.includes('api.w.org') || rel.includes('api.w.org'))) {
      api = true;
      signals.push(evidence('REST API discovery link tag', rel.includes('api.w.org') ? `${rel} ${href}` : href));
    }
  });
  const linkHeader = snapshot.headers['link'] ?? '';
  if (linkHeader.includes('api.w.org')) signals.push(evidence('REST API discovery Link header', linkHeader));

  let content: string | undefined;
  let includes: string | undefined;
  let weak: string | undefined;
  const look = (v: string): void => {
    if (content === undefined && v.includes('/wp-content/')) content = v;
    if (includes === undefined && v.includes('/wp-includes/')) includes = v;
  };
  $('script[src]').each((_, el) => {
    const v = $(el).attr('src') ?? '';
    if (sameHost(v)) look(v);
    else if (weak === undefined && (v.includes('/wp-content/') || v.includes('/wp-includes/'))) weak = v;
  });
  $('link[href]').each((_, el) => {
    const v = $(el).attr('href') ?? '';
    if (isAssetLink($(el).attr('rel') ?? '', $(el).attr('as') ?? '') && sameHost(v)) look(v);
  });
  $('img[src],source[src]').each((_, el) => {
    const v = $(el).attr('src') ?? '';
    if (sameHost(v)) look(v);
  });
  if (content !== undefined) signals.push(evidence('asset under /wp-content/', content));
  if (includes !== undefined) signals.push(evidence('asset under /wp-includes/', includes));
  const detected = signals.length > 0;
  if (detected && weak !== undefined) signals.push(evidence('cross-origin script (weak signal)', weak));
  return { detected, signals };
}

import type { SiteSnapshot } from '../snapshot.js';

export interface WordPressDetection {
  detected: boolean;
  signals: string[];
}

/** Strong signals only: generator meta, REST API discovery link, or core asset paths. A page merely mentioning "WordPress" is not a signal. */
export function detectWordPress(snapshot: SiteSnapshot): WordPressDetection {
  const signals: string[] = [];
  if (snapshot.blocked || snapshot.unreachable || snapshot.notHtml) return { detected: false, signals };
  const $ = snapshot.$;

  $('meta[name]').each((_, el) => {
    if (($(el).attr('name') ?? '').toLowerCase() === 'generator' && /^\s*wordpress\b/i.test($(el).attr('content') ?? '')) {
      signals.push('generator meta tag names WordPress');
    }
  });
  $('link[href]').each((_, el) => {
    if (($(el).attr('href') ?? '').includes('api.w.org') || ($(el).attr('rel') ?? '').includes('api.w.org')) {
      if (!signals.includes('REST API discovery link tag')) signals.push('REST API discovery link tag');
    }
  });
  if ((snapshot.headers['link'] ?? '').includes('api.w.org')) signals.push('REST API discovery Link header');

  let content = false;
  let includes = false;
  $('[src],[href]').each((_, el) => {
    const v = `${$(el).attr('src') ?? ''} ${$(el).attr('href') ?? ''}`;
    if (v.includes('/wp-content/')) content = true;
    if (v.includes('/wp-includes/')) includes = true;
  });
  if (content) signals.push('asset under /wp-content/');
  if (includes) signals.push('asset under /wp-includes/');
  return { detected: signals.length > 0, signals };
}

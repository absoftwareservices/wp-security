import { siteUrl } from '../../target.js';
import { cleanText, evidenceLine, getRobots, noun, probeUrl, snapshotBlockNote } from '../shared.js';
import { classifyRobots } from './robots-rules.js';
import type { Check, CheckContext } from '../types.js';

const SITEMAP_BYTES = 20_000;
const MAX_LISTED = 3;
const DEFAULT_PATHS = ['wp-sitemap.xml', 'sitemap.xml', 'sitemap_index.xml'];
const SIGNATURE = /<(?:[\w.-]+:)?(?:urlset|sitemapindex)[\s>/]/i;

type Verdict = 'ok' | 'absent' | 'unknown';

/** One request per URL per scan. A real sitemap is XML with a <urlset> or <sitemapindex> root: a catch-all HTML page is not one. */
function checkSitemap(ctx: CheckContext, url: string): Promise<Verdict> {
  return ctx.memo<Verdict>(`sitemap:${url}`, async () => {
    const r = await probeUrl(ctx, url, SITEMAP_BYTES, { allowRedirect: true });
    if (r.kind === 'unknown') return 'unknown';
    if (r.kind === 'absent' || r.res.status !== 200) return 'absent';
    const type = r.res.contentType.toLowerCase();
    if (type.includes('html')) return 'absent';
    if (/\.gz$/i.test(new URL(url).pathname)) {
      // Compressed sitemaps cannot be read here: accept only content types a gzip file or XML is served with.
      return /gzip|xml|octet-stream/.test(type) ? 'ok' : 'absent';
    }
    return SIGNATURE.test(r.res.body.slice(0, SITEMAP_BYTES)) ? 'ok' : 'absent';
  });
}

export const check: Check = {
  meta: {
    id: 'search.sitemap',
    group: 'search',
    title: 'No working sitemap was found',
    why: 'A sitemap lists the pages you want search engines to find, which helps new and deep pages get discovered. A sitemap address that does not answer gives crawlers nothing to read.',
    fix: [
      'WordPress makes one at /wp-sitemap.xml by default; check that no plugin or server rule has turned it off.',
      'If an SEO plugin makes your sitemap, open its sitemap settings and make sure it is on.',
      'Make sure the Sitemap: line in robots.txt points to an address that opens.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };

    const answer = await getRobots(ctx);
    const { state, parsed } = classifyRobots(answer);
    const robotsUrl = new URL('/robots.txt', ctx.target.url);
    const origin = ctx.target.url.origin;

    const listed: URL[] = [];
    let otherHost = 0;
    for (const raw of state === 'file' ? parsed.sitemaps : []) {
      let u: URL;
      try {
        u = new URL(raw, robotsUrl);
      } catch {
        continue;
      }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
      if (u.origin !== origin) {
        otherHost++;
        continue;
      }
      u.hash = '';
      if (!listed.some((x) => x.href === u.href)) listed.push(u);
    }
    const hadLine = state === 'file' && parsed.sitemaps.length > 0;
    const candidates = hadLine ? listed.slice(0, MAX_LISTED) : DEFAULT_PATHS.map((p) => siteUrl(ctx.target, p));

    let unknown = state === 'unknown' ? 1 : 0;
    const tried: string[] = [];
    for (const u of candidates) {
      const v = await checkSitemap(ctx, u.href);
      if (v === 'ok') return { findings: [] };
      if (v === 'unknown') unknown++;
      tried.push(u.pathname);
    }
    if (hadLine && otherHost > 0) unknown++;
    if (unknown > 0 || candidates.length === 0) {
      const reason = hadLine && candidates.length === 0
        ? 'robots.txt lists a sitemap on another host, which was not requested'
        : 'a request failed, was rate-limited, or the request budget ran out';
      return { findings: [], couldntTell: [evidenceLine(`whether the site has a sitemap could not be checked (${reason})`)] };
    }
    const shown = tried.map((p) => cleanText(p, 60)).join(', ');
    const evidence = hadLine
      ? `robots.txt lists ${noun(candidates.length, 'sitemap')} but none answers as a sitemap: ${shown}`
      : `no Sitemap line in robots.txt and none of ${shown} answers as a sitemap`;
    return { findings: [{ severity: 'warning', evidence: [evidenceLine(evidence)] }] };
  },
};

import { fetchFeedText } from '../../detect/core-version.js';
import { siteUrl } from '../../target.js';
import { evidenceLine, probeUrl, snapshotBlockNote } from '../shared.js';
import type { Check, CheckContext } from '../types.js';

const FUTURE_SLACK_MS = 2 * 86_400_000;

/** Newest parseable date among feed items (RSS pubDate, Atom updated/published). Dates are data: unparseable ones are skipped. */
/** Dates more than 2 days after `now` are ignored: a hostile or broken feed must not hide a stale site. */
function newestFromFeed(feed: string, now: Date): Date | undefined {
  if (!/<(?:rss|feed|channel)[\s>]/i.test(feed.slice(0, 2000))) return undefined; // not a feed (catch-all HTML)
  let newest: Date | undefined;
  for (const m of feed.matchAll(/<(?:pubDate|published|updated)>\s*([^<]{1,60}?)\s*<\/(?:pubDate|published|updated)>/gi)) {
    const t = Date.parse(m[1]!);
    if (Number.isFinite(t) && t <= now.getTime() + FUTURE_SLACK_MS && (!newest || t > newest.getTime())) newest = new Date(t);
  }
  return newest;
}

/** newest date from the REST posts route, or undefined when it could not be read. */
function restPostDate(ctx: CheckContext): Promise<Date | undefined> {
  return ctx.memo<Date | undefined>('rest-latest-post', async () => {
    const url = siteUrl(ctx.target, 'wp-json/wp/v2/posts?per_page=1&_fields=date').href;
    const r = await probeUrl(ctx, url, 4096);
    if (r.kind !== 'answer' || r.res.status !== 200 || r.res.contentType.toLowerCase().includes('html')) return undefined;
    try {
      const data: unknown = JSON.parse(r.res.body);
      const date = Array.isArray(data) && typeof data[0] === 'object' && data[0] !== null ? (data[0] as { date?: unknown }).date : undefined;
      if (typeof date !== 'string' || date.length > 40) return undefined;
      const t = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(date) ? date : `${date}Z`);
      return Number.isFinite(t) && t <= ctx.now.getTime() + FUTURE_SLACK_MS ? new Date(t) : undefined;
    } catch {
      return undefined;
    }
  });
}

export const check: Check = {
  meta: {
    id: 'upkeep.recent-posts',
    group: 'upkeep',
    title: 'The newest post is over 12 months old',
    why: 'A blog with nothing new for a year can look abandoned to visitors, and search engines have little fresh to show. This only matters if the site is meant to publish regularly.',
    fix: [
      'Decide whether the blog is still meant to be active.',
      'If it is, publish a short update or schedule a few posts.',
      'If it is not, consider hiding the blog or dates from the home page so the site does not look unmaintained.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const feed = await ctx.memo('feed', () => fetchFeedText(ctx.fetcher, ctx.target));
    const newest = (feed ? newestFromFeed(feed, ctx.now) : undefined) ?? (await restPostDate(ctx));
    if (!newest) {
      return { findings: [], couldntTell: ['the date of the newest post could not be read from the feed or the WordPress API'] };
    }
    const cutoff = new Date(ctx.now);
    cutoff.setUTCFullYear(cutoff.getUTCFullYear() - 1);
    if (newest.getTime() >= cutoff.getTime()) return { findings: [] };
    return {
      findings: [{ severity: 'info', evidence: [evidenceLine(`the newest post found is dated ${newest.toISOString().slice(0, 10)}, more than 12 months before ${ctx.now.toISOString().slice(0, 10)}`)] }],
    };
  },
};

import { cleanText, evidenceLine, getRobots, snapshotBlockNote, snapshotHeader } from '../shared.js';
import { classifyRobots, matchRobots } from './robots-rules.js';
import type { Check, FindingDraft } from '../types.js';

const GOOGLE_NAMES = new Set(['googlebot', 'google', '*']);
const NOT_AGENTS = new Set(['unavailable_after', 'max-snippet', 'max-image-preview', 'max-video-preview', 'indexifembedded']);

/** True when an X-Robots-Tag value applies to Google and says noindex (or none). Rules for other named bots are ignored. */
function headerNoindex(value: string): boolean {
  let agent: string | undefined;
  for (const raw of value.slice(0, 1000).toLowerCase().split(',')) {
    let token = raw.trim();
    const m = /^([a-z0-9_.*-]+)\s*:\s*(.*)$/.exec(token);
    if (m && !NOT_AGENTS.has(m[1]!)) {
      agent = m[1];
      token = m[2]!.trim();
    }
    if (agent !== undefined && !GOOGLE_NAMES.has(agent)) continue;
    if (token === 'noindex' || token === 'none') return true;
  }
  return false;
}

export const check: Check = {
  meta: {
    id: 'search.noindex',
    group: 'search',
    title: 'The site asks search engines not to list it',
    why: 'A noindex setting or a robots.txt that blocks everything keeps the site out of search results. It is often left on by accident after a site is built.',
    fix: [
      'In WordPress, open Settings, then Reading, and untick "Discourage search engines from indexing this site".',
      'Check your SEO plugin for a site-wide noindex setting.',
      'Open yoursite.com/robots.txt and remove any "Disallow: /" line under "User-agent: *".',
    ],
    effort: 'about 15 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const evidence: string[] = [];

    ctx.snapshot.$('meta[name]').each((_i, el) => {
      const name = (ctx.snapshot.$(el).attr('name') ?? '').trim().toLowerCase();
      if (name !== 'robots' && name !== 'googlebot') return;
      const content = (ctx.snapshot.$(el).attr('content') ?? '').slice(0, 300);
      const tokens = content.toLowerCase().split(',').map((t) => t.trim());
      if (tokens.includes('noindex') || tokens.includes('none')) {
        evidence.push(evidenceLine(`the home page has <meta name="${name}" content="${cleanText(content, 80)}">`));
      }
    });

    const tag = snapshotHeader(ctx, 'x-robots-tag');
    if (tag !== undefined && headerNoindex(tag)) {
      evidence.push(evidenceLine(`the home page is sent with the header X-Robots-Tag: ${cleanText(tag, 120)}`));
    }

    const extra: FindingDraft[] = [];
    const answer = await getRobots(ctx);
    const { state, parsed } = classifyRobots(answer);
    if (state === 'file') {
      const path = ctx.target.url.pathname;
      const star = matchRobots(parsed, path, '*');
      const google = matchRobots(parsed, path, 'googlebot');
      const hasGoogleGroup = parsed.groups.some((g) => g.agents.includes('googlebot'));
      const shownPath = cleanText(path, 80);
      // A Googlebot-specific group replaces the "*" group for Google, so "*" alone does not decide for Google.
      if (hasGoogleGroup && google.verdict === 'blocked') {
        evidence.push(evidenceLine(`robots.txt has a Googlebot-specific group, which Google follows instead of "User-agent: *"; it blocks ${shownPath} (${cleanText(google.rule, 120)})`));
      } else if (!hasGoogleGroup && star.verdict === 'blocked') {
        evidence.push(evidenceLine(`robots.txt blocks all crawlers (User-agent: *) from ${shownPath} (${cleanText(star.rule, 120)})`));
      } else if (hasGoogleGroup && star.verdict === 'blocked') {
        extra.push({
          severity: 'info',
          subject: 'other-crawlers',
          title: 'robots.txt blocks all other crawlers but allows Googlebot',
          evidence: [
            evidenceLine(`robots.txt blocks all other crawlers (e.g. Bing) from ${shownPath} (${cleanText(star.rule, 120)} under User-agent: *) but allows Googlebot`),
            evidenceLine('Google follows only its own Googlebot group when there is one, so Googlebot is judged by that group; other crawlers use the "*" group'),
          ],
        });
      }
    }
    const findings: FindingDraft[] = evidence.length > 0 ? [{ severity: 'critical', evidence }, ...extra] : extra;
    if (findings.length > 0) return { findings };
    if (state === 'unknown') {
      return { findings: [], couldntTell: [evidenceLine('robots.txt could not be read, so whether it blocks search engines is unknown (the home page itself has no noindex)')] };
    }
    return { findings: [] };
  },
};

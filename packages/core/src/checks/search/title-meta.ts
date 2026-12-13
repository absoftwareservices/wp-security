import { cleanText, evidenceLine, snapshotBlockNote } from '../shared.js';
import type { Check, FindingDraft } from '../types.js';

export const check: Check = {
  meta: {
    id: 'search.title-meta',
    group: 'search',
    title: 'The home page title or description needs attention',
    why: 'The page title and description are what search results usually show for your site. A missing title, or the default "Just another WordPress site" line, makes the listing look unfinished.',
    fix: [
      'In WordPress, open Settings, then General, and write a real Site Title and Tagline.',
      'If you use an SEO plugin, set the home page title and description there.',
      'Keep the description to one or two sentences that say what the site is for.',
    ],
    effort: 'about 15 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    if (ctx.snapshot.notHtml) return { findings: [], couldntTell: ['the home page is not an HTML page, so its title could not be read'] };
    const $ = ctx.snapshot.$;
    const findings: FindingDraft[] = [];

    const title = $('head title').first().text().replace(/\s+/g, ' ').trim() || $('title').first().text().replace(/\s+/g, ' ').trim();
    if (title === '') {
      findings.push({ severity: 'warning', subject: 'title', title: 'The home page has no title', evidence: ['the home page has no <title> text'] });
    } else if (/just another wordpress (?:site|weblog)/i.test(title)) {
      findings.push({
        severity: 'warning',
        subject: 'title',
        title: 'The home page title still has the default WordPress tagline',
        evidence: [evidenceLine(`the home page title is "${cleanText(title, 120)}"`)],
      });
    }

    let description = '';
    $('meta[name]').each((_i, el) => {
      if (($(el).attr('name') ?? '').trim().toLowerCase() === 'description' && description === '') {
        description = ($(el).attr('content') ?? '').trim();
      }
    });
    if (description === '') {
      findings.push({ severity: 'info', subject: 'description', title: 'The home page has no meta description', evidence: ['the home page has no <meta name="description"> text'] });
    }
    return { findings };
  },
};

import { evidenceLine, noun, snapshotBlockNote } from '../shared.js';
import type { Check, FindingDraft } from '../types.js';

export const check: Check = {
  meta: {
    id: 'search.h1-canonical',
    group: 'search',
    title: 'The home page heading or canonical link needs attention',
    why: 'One main heading (h1) tells visitors and search engines what the page is about. A canonical link says which address is the official one when the same page can be reached in several ways.',
    fix: [
      'Make sure the home page has exactly one top-level heading (h1), often the site title or a headline.',
      'In your theme or page builder, change extra h1 headings to h2.',
      'Turn on canonical links in your SEO plugin (WordPress adds one by default for posts and pages).',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    if (ctx.snapshot.notHtml) return { findings: [], couldntTell: ['the home page is not an HTML page, so its headings could not be read'] };
    const $ = ctx.snapshot.$;
    const findings: FindingDraft[] = [];

    const h1s = $('h1').length;
    if (h1s !== 1) {
      findings.push({
        severity: 'info',
        subject: 'h1',
        title: h1s === 0 ? 'The home page has no h1 heading' : 'The home page has more than one h1 heading',
        evidence: [evidenceLine(`the home page has ${noun(h1s, 'h1 heading')} (one is expected)`)],
      });
    }

    let canonical = false;
    $('link[rel]').each((_i, el) => {
      const rel = ($(el).attr('rel') ?? '').toLowerCase().split(/\s+/);
      if (rel.includes('canonical') && ($(el).attr('href') ?? '').trim() !== '') canonical = true;
    });
    if (!canonical) {
      findings.push({ severity: 'info', subject: 'canonical', title: 'The home page has no canonical link', evidence: ['the home page has no <link rel="canonical"> address'] });
    }
    return { findings };
  },
};

import { evidenceLine, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

const MAX_TEXT = 5_000;
const COPYRIGHT = /(?:©|&copy;|\(c\)|copyright)[^0-9]{0,40}((?:19|20)\d{2})(?:\s*[-–—,]\s*((?:19|20)\d{2}))?/gi;

export const check: Check = {
  meta: {
    id: 'upkeep.copyright-year',
    group: 'upkeep',
    title: 'The footer copyright year looks out of date',
    why: 'A footer that still shows an old year can make visitors wonder whether the site is looked after. It is a small sign, and an easy one to fix.',
    fix: [
      'Edit the footer text in the theme, the Site Editor or the page builder.',
      'Replace the fixed year with the current year, or with a year range ending this year.',
      'Some themes and plugins can fill in the current year automatically.',
    ],
    effort: 'about 15 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const $ = ctx.snapshot.$;
    const years: number[] = [];
    $('footer, [role="contentinfo"], [class*="copyright" i], [id*="copyright" i]').each((_i, el) => {
      const text = $(el).clone().find('script, style, noscript').remove().end().text().replace(/\s+/g, ' ').slice(0, MAX_TEXT);
      for (const m of text.matchAll(COPYRIGHT)) {
        years.push(Number(m[1]));
        if (m[2]) years.push(Number(m[2]));
      }
    });
    if (years.length === 0) return { findings: [] };
    const newest = Math.max(...years);
    const thisYear = ctx.now.getUTCFullYear();
    if (newest >= thisYear - 1) return { findings: [] };
    return {
      findings: [{ severity: 'info', evidence: [evidenceLine(`the newest copyright year in the footer is ${newest} (the year is ${thisYear})`)] }],
    };
  },
};

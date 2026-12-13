import { evidenceLine, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

const MAX_TEXT = 5_000;
const YEAR = '(?:19|20)\\d{2}(?!\\d)';
// A mark, then a year followed by any number of "- / en dash / em dash / comma / to / and / &" separated years.
const COPYRIGHT = new RegExp(`(?:©|&copy;|\\(c\\)|copyright)[^0-9]{0,40}(${YEAR}(?:\\s*(?:[-–—,&]|to|and)\\s*${YEAR})*)`, 'gi');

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
        for (const y of m[1]!.match(/(?:19|20)\d{2}/g) ?? []) years.push(Number(y));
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

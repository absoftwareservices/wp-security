import { cleanText, evidenceLine, isPlaceholder, noun, placeholderNote, snapshotBlockNote } from '../shared.js';
import { mapLimit } from '../../util/map-limit.js';
import type { Check, FindingDraft } from '../types.js';

const MAX_THEMES = 3;

export const check: Check = {
  meta: {
    id: 'upkeep.theme-abandoned',
    group: 'upkeep',
    title: 'The theme is closed or no longer updated',
    why: 'A theme that wordpress.org has closed, or that has not been updated in years, may stop working with current WordPress and may not get fixes if a problem is found.',
    fix: [
      'Check the theme page on wordpress.org, or ask the theme author, to see whether it is still maintained.',
      'If not, pick a maintained theme and try it on a copy of the site first.',
      'Switch themes, then check the main pages and menus.',
    ],
    effort: 'about 4 hours',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const real = ctx.detected.themes.filter((t) => !isPlaceholder(t));
    const couldntTell: string[] = [];
    const note = placeholderNote(ctx.detected.themes, 'theme');
    if (note) couldntTell.push(note);
    if (real.length === 0 && !note) couldntTell.push('no theme was detected on the home page, so none could be checked');
    const checked = real.slice(0, MAX_THEMES);
    if (real.length > checked.length) couldntTell.push(`${noun(real.length - checked.length, 'more theme')} on the page were not checked`);

    const cutoff = new Date(ctx.now);
    cutoff.setUTCFullYear(cutoff.getUTCFullYear() - 2);
    const lookups = await mapLimit(checked, 3, async (ext) => ({ ext, entry: await ctx.data.wporg.theme(ext.slug) }));
    const findings: FindingDraft[] = [];
    let unlisted = 0;
    for (const { ext, entry } of lookups) {
      const name = cleanText(ext.slug, 64);
      if (entry.status === 'closed') {
        findings.push({ severity: 'warning', subject: ext.slug, title: `Theme "${name}" is closed on wordpress.org`, evidence: [evidenceLine(`wordpress.org lists theme "${name}" as closed`)] });
      } else if (entry.status === 'open' && entry.lastUpdated !== undefined) {
        if (entry.lastUpdated.getTime() < cutoff.getTime()) {
          const day = entry.lastUpdated.toISOString().slice(0, 10);
          findings.push({
            severity: 'info',
            subject: ext.slug,
            title: `Theme "${name}" has not been updated since ${day}`,
            evidence: [evidenceLine(`wordpress.org shows theme "${name}" last updated ${day}, more than 2 years before ${ctx.now.toISOString().slice(0, 10)}`)],
          });
        }
      } else {
        unlisted++;
      }
    }
    if (unlisted > 0) couldntTell.push(`${noun(unlisted, 'theme')} could not be checked (not on wordpress.org, no update date, or wordpress.org could not be reached)`);
    return { findings, couldntTell };
  },
};

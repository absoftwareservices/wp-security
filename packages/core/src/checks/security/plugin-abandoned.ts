import { cleanText, evidenceLine, lookupFailureNote, lookupPlugins, noun, placeholderNote } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'security.plugin-abandoned',
    group: 'security',
    title: 'A plugin has not been updated in over 2 years',
    why: 'A plugin that nobody has updated for years may no longer work with current WordPress and PHP. If a problem is found in it, nobody may fix it.',
    fix: [
      'Check whether the plugin still does something the site needs.',
      'If it does, look for a maintained alternative and test it on a copy of the site.',
      'Switch over, then deactivate and delete the old plugin.',
    ],
    effort: 'about 2 hours',
    canFix: true,
  },
  async run(ctx) {
    const lookups = await lookupPlugins(ctx);
    const cutoff = new Date(ctx.now);
    cutoff.setUTCFullYear(cutoff.getUTCFullYear() - 2);
    const findings = lookups.flatMap(({ ext, entry }) =>
      entry.status === 'open' && entry.lastUpdated !== undefined && entry.lastUpdated.getTime() < cutoff.getTime()
        ? [
            {
              severity: 'warning' as const,
              subject: ext.slug,
              title: `Plugin "${cleanText(ext.slug, 64)}" has not been updated since ${entry.lastUpdated.toISOString().slice(0, 10)}`,
              evidence: [
                evidenceLine(
                  `wordpress.org shows plugin "${cleanText(ext.slug, 64)}" last updated ${entry.lastUpdated.toISOString().slice(0, 10)}, more than 2 years before ${ctx.now.toISOString().slice(0, 10)}.`,
                ),
              ],
            },
          ]
        : [],
    );
    const noDate = lookups.filter(({ entry }) => entry.status === 'open' && entry.lastUpdated === undefined).map(({ ext }) => cleanText(ext.slug, 40));
    const noDateNote =
      noDate.length > 0
        ? evidenceLine(`wordpress.org shows no last-updated date for ${noun(noDate.length, 'plugin')} (${noDate.slice(0, 5).join(', ')}), so ${noDate.length === 1 ? 'it was' : 'they were'} not checked for being abandoned`)
        : undefined;
    const couldntTell = [lookupFailureNote(lookups), noDateNote, placeholderNote(ctx.detected.plugins, 'plugin')].filter((s): s is string => s !== undefined);
    return { findings, couldntTell };
  },
};

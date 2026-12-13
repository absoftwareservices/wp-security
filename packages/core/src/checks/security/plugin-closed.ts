import { cleanText, evidenceLine, lookupFailureNote, lookupPlugins, placeholderNote } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'security.plugin-closed',
    group: 'security',
    title: 'A plugin has been closed on wordpress.org',
    why: 'The plugin directory closes a plugin when it has a serious problem or is no longer maintained. A closed plugin gets no more fixes.',
    fix: [
      'Open the plugin page on wordpress.org to read the reason it was closed.',
      'Find a maintained replacement and set it up in a test copy first.',
      'Switch the site over, then deactivate and delete the closed plugin.',
    ],
    effort: 'about 2 hours',
    canFix: true,
  },
  async run(ctx) {
    const lookups = await lookupPlugins(ctx);
    const findings = lookups.flatMap(({ ext, entry }) =>
      entry.status === 'closed'
        ? [
            {
              severity: 'warning' as const,
              subject: ext.slug,
              title: `Plugin "${cleanText(ext.slug, 64)}" is closed on wordpress.org`,
              evidence: [
                evidenceLine(
                  `wordpress.org lists plugin "${cleanText(ext.slug, 64)}" as closed${entry.closedDate ? ` (since ${entry.closedDate.toISOString().slice(0, 10)})` : ''}.`,
                ),
              ],
            },
          ]
        : [],
    );
    const couldntTell = [lookupFailureNote(lookups), placeholderNote(ctx.detected.plugins, 'plugin')].filter((s): s is string => s !== undefined);
    return { findings, couldntTell };
  },
};

import { evidenceLine, isPlaceholder, placeholderCount, placeholderNote, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

const THRESHOLD = 30;

export const check: Check = {
  meta: {
    id: 'upkeep.many-plugins',
    group: 'upkeep',
    title: 'The site uses a lot of plugins',
    why: 'Every plugin is more code to keep updated and more that can slow the site or clash with another plugin. A long list is worth a tidy-up.',
    fix: [
      'In the WordPress dashboard, open Plugins and list the ones the site really uses.',
      'Deactivate and delete plugins that are unused or that duplicate each other.',
      'Test the main pages after each removal.',
    ],
    effort: 'about 2 hours',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const plugins = ctx.detected.plugins;
    const real = plugins.filter((p) => !isPlaceholder(p)).length;
    const unseen = plugins.filter((p) => isPlaceholder(p)).reduce((sum, p) => sum + placeholderCount(p), 0);
    const total = real + unseen;
    if (total >= THRESHOLD) {
      return {
        findings: [{ severity: 'info', evidence: [evidenceLine(`${total} plugins were seen loading on the home page (plugins that load nothing there cannot be seen, so the real number may be higher)`)] }],
      };
    }
    const note = placeholderNote(plugins, 'plugin');
    return { findings: [], couldntTell: note ? [note] : [] };
  },
};

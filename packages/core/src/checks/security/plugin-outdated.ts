import { compareVersionsSafe } from '../../data/version.js';
import { cleanText, describeVersionSource, evidenceLine, lookupFailureNote, lookupPlugins, noun, placeholderNote } from '../shared.js';
import type { Check } from '../types.js';

const MAX_LISTED = 20;

export const check: Check = {
  meta: {
    id: 'security.plugin-outdated',
    group: 'security',
    title: 'Some plugins are not on their latest version',
    why: 'Plugin updates often fix security problems and bugs. An out-of-date plugin keeps whatever was fixed later.',
    fix: [
      'Take a full backup of the files and the database.',
      'In the WordPress dashboard, open Plugins and update each plugin listed here.',
      'Check the site afterwards, and remove any plugin you no longer use.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const lookups = await lookupPlugins(ctx);
    const couldntTell: string[] = [];
    const outdated: string[] = [];
    let exactOutdated = 0;
    let notOnDirectory = 0;
    const noVersion: string[] = [];
    const unreadable: string[] = [];

    for (const { ext, entry } of lookups) {
      if (ext.version === undefined || compareVersionsSafe(ext.version, '0') === 'unknown') {
        noVersion.push(ext.slug);
        continue;
      }
      if (entry.status === 'not-found') notOnDirectory++;
      if (entry.status !== 'open') continue;
      const c = compareVersionsSafe(ext.version, entry.version);
      if (c === 'unknown') unreadable.push(ext.slug);
      else if (c === -1) {
        if (ext.confidence !== 'inferred') exactOutdated++;
        outdated.push(
          evidenceLine(
            `${cleanText(ext.slug, 64)}: installed ${cleanText(ext.version, 40)} (${describeVersionSource(ext)}), latest on wordpress.org ${cleanText(entry.version, 40)}`,
          ),
        );
      }
    }

    if (notOnDirectory > 0) {
      couldntTell.push(`${noun(notOnDirectory, 'plugin')} ${notOnDirectory === 1 ? 'is' : 'are'} not on wordpress.org (premium or custom), so ${notOnDirectory === 1 ? 'its version' : 'their versions'} could not be compared with a latest release`);
    }
    const failed = lookupFailureNote(lookups.filter((l) => !noVersion.includes(l.ext.slug)));
    if (failed) couldntTell.push(failed);
    if (noVersion.length > 0) {
      couldntTell.push(evidenceLine(`${noun(noVersion.length, 'plugin')} detected without a readable version (${noVersion.slice(0, 5).map((s) => cleanText(s, 40)).join(', ')}), so ${noVersion.length === 1 ? 'it was' : 'they were'} not checked for updates`));
    }
    if (unreadable.length > 0) {
      couldntTell.push(evidenceLine(`${noun(unreadable.length, 'plugin')} had a version that could not be compared (${unreadable.slice(0, 5).map((s) => cleanText(s, 40)).join(', ')})`));
    }
    const ph = placeholderNote(ctx.detected.plugins, 'plugin');
    if (ph) couldntTell.push(ph);

    if (outdated.length === 0) return { findings: [], couldntTell };
    const shown = outdated.slice(0, MAX_LISTED);
    if (outdated.length > MAX_LISTED) shown.push(`and ${outdated.length - MAX_LISTED} more`);
    // Versions inferred from asset ?ver= values can be cache-busters: when that is all there is, only "may be out of date".
    const onlyInferred = exactOutdated === 0;
    if (onlyInferred) shown.push('These versions were only inferred from page assets (low confidence) and may not be the installed ones, so this is rated info, not a warning.');
    return {
      findings: [
        {
          severity: onlyInferred ? 'info' : 'warning',
          title: onlyInferred
            ? `${noun(outdated.length, 'plugin')} may be out of date (versions only inferred)`
            : `${noun(outdated.length, 'plugin')} ${outdated.length === 1 ? 'is' : 'are'} not on the latest version`,
          evidence: shown,
        },
      ],
      couldntTell,
    };
  },
};

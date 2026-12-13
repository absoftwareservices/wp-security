import { compareVersionsSafe } from '../../data/version.js';
import { cleanText, describeVersionSource, evidenceLine } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'security.core-outdated',
    group: 'security',
    title: 'WordPress is not on the latest release',
    why: 'Each WordPress release fixes problems found since the last one. Sites that fall behind keep the known ones.',
    fix: [
      'Take a full backup of the files and the database.',
      'In the WordPress dashboard, open Dashboard, then Updates, and update WordPress.',
      'Open the site afterwards and check the pages that matter most.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const core = ctx.detected.core;
    if (core.version === undefined) {
      return { findings: [], couldntTell: ['the WordPress version is hidden, so it could not be compared with the latest release'] };
    }
    const latest = await ctx.data.wporg.latestCoreVersion();
    if (latest === undefined) {
      return { findings: [], couldntTell: ['the latest WordPress release could not be looked up (wordpress.org could not be reached)'] };
    }
    const c = compareVersionsSafe(core.version, latest);
    if (c === 'unknown') {
      return {
        findings: [],
        couldntTell: [evidenceLine(`the WordPress version "${cleanText(core.version, 40)}" could not be compared with the latest release`)],
      };
    }
    if (c !== -1) return { findings: [] };
    // A version guessed from asset ?ver= values can be a cache-buster: it only supports "may be out of date".
    const inferred = core.confidence === 'inferred';
    return {
      findings: [
        {
          severity: inferred ? 'info' : 'warning',
          title: inferred
            ? `WordPress may be out of date (a version of ${cleanText(core.version, 40)} was inferred; the latest release is ${cleanText(latest, 40)})`
            : `WordPress ${cleanText(core.version, 40)} is older than the latest release (${cleanText(latest, 40)})`,
          evidence: [
            evidenceLine(`Detected WordPress ${cleanText(core.version, 40)} (${describeVersionSource(core)}).`),
            evidenceLine(`Latest release on wordpress.org: ${cleanText(latest, 40)}.`),
            ...(inferred ? ['The version was only inferred from page assets (low confidence) and may not be the installed one, so this is rated info, not a warning.'] : []),
          ],
        },
      ],
    };
  },
};

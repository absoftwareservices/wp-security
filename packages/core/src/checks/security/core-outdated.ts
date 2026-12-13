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
      'In the WordPress dashboard, open Dashboards, then Updates, and update WordPress.',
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
    return {
      findings: [
        {
          severity: 'warning',
          title: `WordPress ${cleanText(core.version, 40)} is older than the latest release (${cleanText(latest, 40)})`,
          evidence: [
            evidenceLine(`Detected WordPress ${cleanText(core.version, 40)} (${describeVersionSource(core)}).`),
            evidenceLine(`Latest release on wordpress.org: ${cleanText(latest, 40)}.`),
          ],
        },
      ],
    };
  },
};

import { evidenceLine, getPageSpeed, LAB_NOTE, validMetric } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'speed.performance-score',
    group: 'speed',
    title: 'Mobile speed score is low',
    why: 'Google\'s Lighthouse gives the page a 0-100 speed score for a simulated phone; a low score points to a page that loads slowly for some visitors.',
    fix: [
      'Start with the specific speed findings in this report (images, render-blocking files, caching), which drive most of the score.',
      'Remove plugins you do not use, and consider a caching plugin or a faster host.',
    ],
    effort: 'about 2 hours',
    canFix: true,
  },
  async run(ctx) {
    const r = await getPageSpeed(ctx);
    if (!r.ok) return { findings: [], couldntTell: [r.reason] };
    const score = validMetric(r.summary.score, 100);
    if (score === undefined) return { findings: [], couldntTell: ['Google PageSpeed returned a speed score that could not be read'] };
    if (score >= 90) return { findings: [] };
    const severity = score < 50 ? 'warning' : 'info';
    return { findings: [{ severity, evidence: [evidenceLine(`Lighthouse mobile performance score ${Math.round(score)} out of 100 ${LAB_NOTE}`)] }] };
  },
};

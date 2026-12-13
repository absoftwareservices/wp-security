import { evidenceLine, FIELD_NOTE, fmtSeconds, getPageSpeed, LAB_NOTE, MAX_MS, validMetric } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'speed.lcp',
    group: 'speed',
    title: 'The main content is slow to appear',
    why: 'Largest Contentful Paint is how long the biggest visible element (often a hero image or heading) takes to show; long waits feel slow to visitors.',
    fix: [
      'Compress and properly size the main image, and do not lazy-load it.',
      'Improve server response time (hosting, caching) and remove scripts that delay the first view.',
    ],
    effort: 'about 2 hours',
    canFix: true,
  },
  async run(ctx) {
    const r = await getPageSpeed(ctx);
    if (!r.ok) return { findings: [], couldntTell: [r.reason] };
    const field = validMetric(r.summary.field?.lcpMs, MAX_MS);
    const lab = validMetric(r.summary.lab?.lcpMs, MAX_MS);
    const value = field ?? lab;
    if (value === undefined) return { findings: [], couldntTell: ['Google PageSpeed returned no readable Largest Contentful Paint figure'] };
    if (value <= 2500) return { findings: [] };
    const where = field !== undefined ? FIELD_NOTE : LAB_NOTE;
    return {
      findings: [{ severity: value > 4000 ? 'warning' : 'info', evidence: [evidenceLine(`Largest Contentful Paint was ${fmtSeconds(value)} ${where} (good is 2.5 s or less)`)] }],
    };
  },
};

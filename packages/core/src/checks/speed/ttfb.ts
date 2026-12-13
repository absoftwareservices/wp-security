import { evidenceLine, getPageSpeed, LAB_NOTE, MAX_MS, validMetric } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'speed.ttfb',
    group: 'speed',
    title: 'The server is slow to start answering',
    why: 'The time before the server begins sending the page delays everything else, so a slow start slows every visit.',
    fix: [
      'Turn on page caching with a caching plugin or your host\'s cache.',
      'Check your hosting plan and PHP version, and remove heavy plugins that slow the page down on the server.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const r = await getPageSpeed(ctx);
    if (!r.ok) return { findings: [], couldntTell: [r.reason] };
    const v = validMetric(r.summary.lab?.ttfbMs, MAX_MS);
    if (v === undefined) return { findings: [], couldntTell: ['Google PageSpeed returned no readable server response time'] };
    if (v <= 600) return { findings: [] };
    return { findings: [{ severity: v > 800 ? 'warning' : 'info', evidence: [evidenceLine(`server response time was ${Math.round(v)} ms ${LAB_NOTE} (aim for under 600 ms)`)] }] };
  },
};

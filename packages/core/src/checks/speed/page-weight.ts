import { evidenceLine, fmtBytes, getPageSpeed, LAB_NOTE, MAX_BYTES, validMetric } from '../shared.js';
import type { Check } from '../types.js';

const MB = 1024 * 1024;

export const check: Check = {
  meta: {
    id: 'speed.page-weight',
    group: 'speed',
    title: 'The page is very large to download',
    why: 'A heavy page takes longer to load and uses more of a visitor\'s mobile data, especially on a slow connection.',
    fix: ['Compress and resize images, and remove large videos or sliders from the homepage.', 'Remove plugins that load many scripts and styles, and lazy-load content below the first screen.'],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const r = await getPageSpeed(ctx);
    if (!r.ok) return { findings: [], couldntTell: [r.reason] };
    const v = validMetric(r.summary.lab?.totalBytes, MAX_BYTES);
    if (v === undefined) return { findings: [], couldntTell: ['Google PageSpeed returned no readable page size'] };
    if (v <= 2.5 * MB) return { findings: [] };
    return { findings: [{ severity: v > 4 * MB ? 'warning' : 'info', evidence: [evidenceLine(`the page and everything it loads came to ${fmtBytes(v)} ${LAB_NOTE}`)] }] };
  },
};

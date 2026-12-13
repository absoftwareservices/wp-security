import { evidenceLine, FIELD_NOTE, getPageSpeed, LAB_NOTE, validMetric } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'speed.cls',
    group: 'speed',
    title: 'The page layout jumps while loading',
    why: 'Cumulative Layout Shift measures how much content moves around as the page loads, which makes visitors tap the wrong thing or lose their place.',
    fix: [
      'Set width and height on images, videos and embeds so space is reserved before they load.',
      'Avoid inserting banners or ads above content that has already appeared, and load web fonts carefully.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const r = await getPageSpeed(ctx);
    if (!r.ok) return { findings: [], couldntTell: [r.reason] };
    const field = validMetric(r.summary.field?.cls, 100);
    const lab = validMetric(r.summary.lab?.cls, 100);
    const value = field ?? lab;
    if (value === undefined) return { findings: [], couldntTell: ['Google PageSpeed returned no readable layout-shift figure'] };
    if (value <= 0.1) return { findings: [] };
    const where = field !== undefined ? FIELD_NOTE : LAB_NOTE;
    return {
      findings: [{ severity: value > 0.25 ? 'warning' : 'info', evidence: [evidenceLine(`Cumulative Layout Shift was ${Number(value.toFixed(3))} ${where} (good is 0.1 or less)`)] }],
    };
  },
};

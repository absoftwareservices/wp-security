import { evidenceLine, FIELD_NOTE, getPageSpeed, LAB_NOTE, MAX_MS, validMetric } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'speed.responsiveness',
    group: 'speed',
    title: 'The page is slow to respond to taps and clicks',
    why: 'When scripts keep the browser busy, taps, clicks and typing take longer to have any effect, which feels sluggish.',
    fix: [
      'Remove plugins and third-party scripts you do not need (chat widgets, trackers, sliders).',
      'Delay scripts that are not needed straight away, or load them only on the pages that use them.',
    ],
    effort: 'about 2 hours',
    canFix: true,
  },
  async run(ctx) {
    const r = await getPageSpeed(ctx);
    if (!r.ok) return { findings: [], couldntTell: [r.reason] };
    const inp = validMetric(r.summary.field?.inpMs, MAX_MS);
    if (inp !== undefined) {
      if (inp <= 200) return { findings: [] };
      return {
        findings: [{ severity: inp > 500 ? 'warning' : 'info', evidence: [evidenceLine(`Interaction to Next Paint was ${Math.round(inp)} ms ${FIELD_NOTE} (good is 200 ms or less)`)] }],
      };
    }
    const tbt = validMetric(r.summary.lab?.tbtMs, MAX_MS);
    if (tbt === undefined) return { findings: [], couldntTell: ['Google PageSpeed returned no readable responsiveness figure'] };
    if (tbt <= 200) return { findings: [] };
    return {
      findings: [
        {
          severity: tbt > 600 ? 'warning' : 'info',
          evidence: [evidenceLine(`no real-visitor responsiveness data was reported; Total Blocking Time, a lab stand-in, was ${Math.round(tbt)} ms ${LAB_NOTE}`)],
        },
      ],
    };
  },
};

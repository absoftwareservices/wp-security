import { detectCaching } from '../../detect/caching.js';
import { evidenceLine } from '../shared.js';
import type { Check } from '../types.js';
import { lighthouseOpportunityCheck } from './lighthouse-opportunity.js';

const base = lighthouseOpportunityCheck({
  id: 'speed.caching-headers',
  match: /cache|ttl/,
  unit: 'bytes',
  infoAt: 200 * 1024,
  meta: {
    title: 'Files are not kept in visitors\' browsers for long',
    why: 'When images, scripts and styles are not cached for long, returning visitors download them again on every visit.',
    fix: ['Set long cache lifetimes for static files (images, scripts, styles) at your host or with a caching plugin.', 'Use versioned file names so updates still reach visitors.'],
    effort: 'about 30 minutes',
    canFix: true,
  },
});

export const check: Check = {
  meta: base.meta,
  async run(ctx) {
    const out = await base.run(ctx);
    if (out.findings.length === 0) return out;
    const layers = detectCaching(ctx.snapshot.headers);
    if (layers.length === 0) return out;
    const note = evidenceLine(`the homepage's response headers suggest a caching layer is in place (${layers.join(', ')}); Google found files without long cache lifetimes`);
    return { ...out, findings: out.findings.map((f) => ({ ...f, evidence: [...f.evidence, note] })) };
  },
};

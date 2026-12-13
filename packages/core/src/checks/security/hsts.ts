import { evidenceLine, finalUrlOf, snapshotBlockNote, snapshotHeader } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'security.hsts',
    group: 'security',
    title: 'Browsers are not told to always use https',
    why: 'Without a Strict-Transport-Security header, a visitor who types the plain http address can be intercepted before the redirect to https happens.',
    fix: [
      'Once the whole site works over https, add a Strict-Transport-Security header at the host or with a security plugin.',
      'Start with a short max-age (a day) and raise it to a year after checking nothing breaks.',
    ],
    effort: 'about 15 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const final = finalUrlOf(ctx);
    if (!final) return { findings: [], couldntTell: ['the final address of the homepage could not be read'] };
    if (final.protocol !== 'https:') return { findings: [] };
    const v = snapshotHeader(ctx, 'strict-transport-security');
    if (v !== undefined && v.trim() !== '') return { findings: [] };
    return { findings: [{ severity: 'info', evidence: [evidenceLine('the homepage answers without a Strict-Transport-Security header')] }] };
  },
};

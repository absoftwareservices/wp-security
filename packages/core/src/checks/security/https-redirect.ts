import { cleanText, evidenceLine, finalUrlOf, snapshotBlockNote } from '../shared.js';
import { FetchError } from '../../net/safe-fetcher.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'security.https-redirect',
    group: 'security',
    title: 'Visitors are not always sent to the https version of the site',
    why: 'Pages served over plain http can be read or changed by anyone on the network between the visitor and the site. Browsers also label such pages "Not secure".',
    fix: [
      'Install an SSL certificate for the site (most hosts offer a free one).',
      'In WordPress, open Settings, then General, and set both addresses to start with https://.',
      'Redirect every http:// address to https:// at the host or with a plugin, then check the home page loads without warnings.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const final = finalUrlOf(ctx);
    if (!final) return { findings: [], couldntTell: ['the final address of the homepage could not be read'] };
    if (final.protocol === 'https:') return { findings: [] };

    const host = cleanText(final.host);
    const path = cleanText(final.pathname);
    if (ctx.target.url.protocol === 'https:') {
      return {
        findings: [{ severity: 'critical', evidence: [evidenceLine(`https://${host}${path} ends on http:// after redirects (${ctx.snapshot.redirects.length} hops)`)] }],
      };
    }

    // The address was typed as http:// and stays on http. Is there an https version at all?
    let httpsMissing = false;
    try {
      await ctx.fetcher.fetch(`https://${final.host}/`, { maxBytes: 4096 });
    } catch (e) {
      httpsMissing = !(e instanceof FetchError && e.kind === 'budget-exhausted');
    }
    if (httpsMissing) {
      return { findings: [{ severity: 'critical', evidence: [evidenceLine(`http://${host}${path} stays on http and https://${host}/ does not answer`)] }] };
    }
    return { findings: [{ severity: 'warning', evidence: [evidenceLine(`http://${host}${path} stays on http instead of moving to https`)] }] };
  },
};

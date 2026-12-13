import { siteUrl } from '../../target.js';
import { evidenceLine, probeUrl, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'security.xmlrpc',
    group: 'security',
    title: 'The old XML-RPC entry point is switched on',
    why: 'xmlrpc.php is an older way for apps to talk to WordPress, and automated password guessing often targets it. Most sites no longer need it.',
    fix: [
      'Check whether any app you use still needs XML-RPC (the Jetpack plugin and some mobile apps do).',
      'If nothing needs it, block /xmlrpc.php at the web server or with a security plugin setting.',
    ],
    effort: 'about 15 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const url = siteUrl(ctx.target, 'xmlrpc.php');
    const r = await probeUrl(ctx, url.href, 4096);
    if (r.kind === 'unknown') return { findings: [], couldntTell: [evidenceLine(`${url.pathname} could not be checked`)] };
    if (r.kind === 'absent') return { findings: [] };
    if (/XML-RPC server accepts POST requests only/i.test(r.res.body)) {
      return { findings: [{ severity: 'info', evidence: [evidenceLine(`${url.pathname} answers (HTTP ${r.res.status})`)] }] };
    }
    return { findings: [] };
  },
};

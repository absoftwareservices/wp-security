import { siteUrl } from '../../target.js';
import { LEFTOVER_PROBES } from '../../probes.js';
import { cleanText, evidenceLine, probeUrl, snapshotBlockNote } from '../shared.js';
import type { Check, FindingDraft } from '../types.js';

const PROBE_BYTES = 4096;

export const check: Check = {
  meta: {
    id: 'security.exposed-files',
    group: 'security',
    title: 'Private files are reachable from the internet',
    why: 'A leftover backup, settings file or log can hold passwords and other private details, and anyone who guesses the address can download it. The file contents were not read or kept.',
    fix: [
      'Remove the file from the web folder (or move it somewhere the web cannot reach).',
      'Treat any password or key that was in it as known to others: change it.',
      'Ask your host to block these file types and to turn off folder listings.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const findings: FindingDraft[] = [];
    let unchecked = 0;
    let budgetOut = false;

    for (const probe of LEFTOVER_PROBES) {
      if (budgetOut) {
        unchecked++;
        continue;
      }
      const url = siteUrl(ctx.target, probe.path);
      const r = await probeUrl(ctx, url.href, PROBE_BYTES);
      if (r.kind === 'unknown') {
        unchecked++;
        if (r.why === 'budget') budgetOut = true;
        continue;
      }
      if (r.kind === 'absent' || r.res.status !== 200) continue;
      // The body is classified in memory only; nothing derived from it besides the yes/no is kept.
      if (!probe.matches(r.res.body, r.res.headers)) continue;
      const size = r.res.truncated ? `over ${PROBE_BYTES} bytes` : `${r.res.bytes} bytes`;
      findings.push({
        severity: probe.severity,
        subject: probe.id,
        title: `Exposed ${probe.label}: ${cleanText(url.pathname, 120)}`,
        evidence: [evidenceLine(`found at ${url.pathname} (HTTP ${r.res.status}, ${size})`)],
      });
    }

    const couldntTell =
      unchecked > 0
        ? [
            budgetOut
              ? `some probes could not be checked (${unchecked} of ${LEFTOVER_PROBES.length} skipped: the request budget ran out)`
              : `some probes could not be checked (${unchecked} of ${LEFTOVER_PROBES.length}: a request failed, was rate-limited or left the site)`,
          ]
        : [];
    return { findings, couldntTell };
  },
};

import { cleanText, evidenceLine, MAX_EVIDENCE, fmtBytes, getPageSpeed, LAB_NOTE, MAX_BYTES, MAX_MS, validMetric } from '../shared.js';
import type { Check, CheckMeta } from '../types.js';

/**
 * A check over Lighthouse opportunities whose id matches. Severity and the headline figure use the LARGEST SINGLE
 * matching opportunity's savings (ruling R9: not a sum; related audits describe the same waste and overlap),
 * compared with the thresholds (at or above). One mobile lab run, shared through the memo.
 */
export function lighthouseOpportunityCheck(opts: {
  id: string;
  match: RegExp;
  unit: 'ms' | 'bytes';
  warningAt?: number;
  infoAt?: number;
  meta: Omit<CheckMeta, 'id' | 'group'>;
}): Check {
  const re = new RegExp(opts.match.source, opts.match.flags.replace(/[gy]/g, ''));
  const fmt = (n: number): string => (opts.unit === 'ms' ? `${Math.round(n)} ms` : fmtBytes(n));
  return {
    meta: { ...opts.meta, id: opts.id, group: 'speed' },
    async run(ctx) {
      const r = await getPageSpeed(ctx);
      if (!r.ok) return { findings: [], couldntTell: [r.reason] };
      const list = Array.isArray(r.summary.opportunities) ? r.summary.opportunities : [];
      let largest = 0;
      const hits: { title: string; amount: number }[] = [];
      for (const o of list) {
        if (!o || typeof o.id !== 'string' || !re.test(o.id)) continue;
        const amount = opts.unit === 'ms' ? validMetric(o.savingsMs, MAX_MS) : validMetric(o.savingsBytes, MAX_BYTES);
        if (!amount) continue;
        if (amount > largest) largest = amount;
        hits.push({ title: cleanText(o.title ?? o.id, 60) || cleanText(o.id, 60), amount });
      }
      const severity =
        opts.warningAt !== undefined && largest >= opts.warningAt ? 'warning' : opts.infoAt !== undefined && largest >= opts.infoAt ? 'info' : undefined;
      if (!severity) return { findings: [] };
      hits.sort((a, b) => b.amount - a.amount);
      // Headline and overlap clause come first, on their own line, so the cap can never cut them.
      const headline = evidenceLine(
        `the largest single audit saves ${fmt(largest)} ${LAB_NOTE}; related audits overlap and should not be added together`,
      );
      // Per-audit list: short titles, whole items only, and room always kept for the "N more" suffix.
      const prefix = 'audits: ';
      const items = hits.map((h) => `${cleanText(h.title, 40)} (${fmt(h.amount)})`);
      let auditList = prefix;
      let shown = 0;
      for (const item of items) {
        const next = shown === 0 ? `${auditList}${item}` : `${auditList}; ${item}`;
        const rest = items.length - shown - 1;
        const reserve = rest > 0 ? `; ${rest} more`.length : 0;
        if (next.length + reserve > MAX_EVIDENCE) break;
        auditList = next;
        shown++;
      }
      if (shown === 0) auditList = `${prefix}${items.length} found`;
      else if (shown < items.length) auditList += `; ${items.length - shown} more`;
      return { findings: [{ severity, evidence: [headline, evidenceLine(auditList)] }] };
    },
  };
}

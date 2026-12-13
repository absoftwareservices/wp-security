import type { Report, Severity } from '../types.js';
import { buildView, SEVERITY_LABELS, type RenderOptions } from './model.js';
import { safeUrl } from './sanitize.js';

const SGR: Record<Severity, string> = { critical: '31;1', warning: '33;1', info: '36' };

export function renderText(report: Report, opts: RenderOptions & { color?: boolean } = {}): string {
  const v = buildView(report, opts);
  const paint = (s: string, code: string): string => (opts.color ? `\u001b[${code}m${s}\u001b[0m` : s);
  const out: string[] = [];
  const h = (s: string): void => { out.push('', paint(s, '1'), paint('-'.repeat(s.length), '2')); };

  out.push(paint(`WordPress audit report`, '1'));
  out.push(`Target: ${v.target}`);
  if (v.finalUrl) out.push(`Final address: ${v.finalUrl}`);
  out.push(`Scanned: ${v.scannedAt}`);
  out.push(`Tool: ${v.tool}`);

  h('Score');
  out.push(v.scoreLine.startsWith('Not scored') ? v.scoreLine : `${v.scoreLine} (${v.counts})`);
  if (v.scoreNote) out.push(v.scoreNote);
  for (const n of v.notes) out.push(`Note: ${n}`);

  if (v.noFindingsNote) out.push('', v.noFindingsNote);
  for (const g of v.groups) {
    if (g.findings.length === 0) continue;
    h(`${g.title} (${g.findings.length})`);
    g.findings.forEach((f, i) => {
      if (i > 0) out.push('');
      out.push(`${paint(`[${SEVERITY_LABELS[f.severity].toUpperCase()}]`, SGR[f.severity])} ${f.title}`);
      if (f.evidence.length) {
        out.push('  Evidence:');
        for (const e of f.evidence) out.push(`    - ${e}`);
      }
      if (f.why) out.push(`  Why it matters: ${f.why}`);
      if (f.fix.length) {
        out.push('  How to fix:');
        f.fix.forEach((s, j) => out.push(`    ${j + 1}. ${s}`));
      }
      if (f.effort) out.push(`  Effort: ${f.effort}`);
      for (const r of f.references) {
        const u = safeUrl(r.url);
        out.push(u ? `  Reference: ${r.label}: ${u}` : `  Reference: ${r.label}`);
      }
    });
  }

  h("Couldn't tell (not checked; this is not a pass)");
  if (v.couldntTell.length === 0) out.push('Nothing was left unchecked.');
  for (const c of v.couldntTell) out.push(`- ${c.id} (${c.group}): ${c.reason}`);

  h('What an outside scan cannot see');
  out.push(v.limits);

  if (v.freshness) out.push('', v.freshness);

  if (v.notices.length || v.licenceLinks.length) {
    h('Data licences');
    for (const n of v.notices) out.push(`- ${n}`);
    for (const l of v.licenceLinks) {
      const u = safeUrl(l.url);
      out.push(u ? `- ${l.label}: ${u}` : `- ${l.label}`);
    }
  }

  out.push('', `How the score works: ${v.scoreDocUrl}`);
  if (v.cta) {
    const u = safeUrl(v.cta.url);
    out.push('', u ? `${v.cta.text} ${u}` : v.cta.text);
  }
  return out.join('\n') + '\n';
}

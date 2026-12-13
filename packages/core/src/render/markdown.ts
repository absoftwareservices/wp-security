import type { Report } from '../types.js';
import { buildView, SEVERITY_LABELS, type RenderOptions } from './model.js';
import { safeUrl } from './sanitize.js';

/** Escapes one already-cleaned line so it renders as plain text: no emphasis, links, images, HTML, autolinks or block markers. */
function md(s: string): string {
  let t = s
    .replace(/[\\`*_[\](){}<>|~&!#$]/g, (c) => '\\' + c)
    .replace(/:\/\//g, ':\\/\\/')
    .replace(/@/g, '\\@')
    .replace(/\b(www)\./gi, '$1\\.');
  t = t.replace(/^(\d+)([.)])/, '$1\\$2').replace(/^([-+=])/, '\\$1');
  return t;
}

/** A code span whose fence is longer than any backtick run inside. */
function code(s: string): string {
  const runs = s.match(/`+/g) ?? [];
  const n = runs.reduce((m, r) => Math.max(m, r.length), 0);
  const fence = '`'.repeat(n + 1);
  const pad = /^`|`$/.test(s) ? ' ' : '';
  return `${fence}${pad}${s}${pad}${fence}`;
}

function link(label: string, url: string): string {
  const u = safeUrl(url);
  if (!u) return md(label);
  const dest = u.replace(/[<>()\\\s]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'));
  return `[${md(label)}](<${dest}>)`;
}

export function renderMarkdown(report: Report, opts: RenderOptions = {}): string {
  const v = buildView(report, opts);
  const out: string[] = [];
  out.push('# WordPress audit report', '');
  out.push(`- **Target:** ${link(v.target, v.target)}`);
  if (v.finalUrl) out.push(`- **Final address:** ${link(v.finalUrl, v.finalUrl)}`);
  out.push(`- **Scanned:** ${md(v.scannedAt)}`);
  out.push(`- **Tool:** ${md(v.tool)}`, '');

  out.push('## Score', '');
  out.push(v.scoreLine.startsWith('Not scored') ? `**${md(v.scoreLine)}**` : `**${md(v.scoreLine)}** (${v.counts})`);
  if (v.scoreNote) out.push('', md(v.scoreNote));
  if (v.notes.length) out.push('');
  for (const n of v.notes) out.push(`- ${md(n)}`);
  out.push('');
  if (v.noFindingsNote) out.push(md(v.noFindingsNote), '');

  for (const g of v.groups) {
    if (g.findings.length === 0) continue;
    out.push(`## ${g.title} (${g.findings.length})`, '');
    for (const f of g.findings) {
      out.push(`### ${SEVERITY_LABELS[f.severity]}: ${md(f.title)}`, '');
      if (f.evidence.length) {
        out.push('**Evidence**', '');
        for (const e of f.evidence) out.push(`- ${code(e)}`);
        out.push('');
      }
      if (f.why) out.push(`**Why it matters:** ${md(f.why)}`, '');
      if (f.fix.length) {
        out.push('**How to fix**', '');
        f.fix.forEach((s, i) => out.push(`${i + 1}. ${md(s)}`));
        out.push('');
      }
      if (f.effort) out.push(`**Effort:** ${md(f.effort)}`, '');
      for (const r of f.references) out.push(`- Reference: ${link(r.label, r.url)}`);
      if (f.references.length) out.push('');
    }
  }

  out.push("## Couldn't tell (not checked; this is not a pass)", '');
  if (v.couldntTell.length === 0) out.push('Nothing was left unchecked.');
  for (const c of v.couldntTell) out.push(`- ${code(c.id)} (${md(c.group)}): ${md(c.reason)}`);
  out.push('');

  out.push('## What an outside scan cannot see', '', md(v.limits), '');
  if (v.freshness) out.push(md(v.freshness), '');

  if (v.notices.length || v.licenceLinks.length) {
    out.push('## Data licences', '');
    for (const n of v.notices) out.push(`- ${safeUrl(n) ? link(n, n) : md(n)}`);
    for (const l of v.licenceLinks) out.push(`- ${link(l.label, l.url)}`);
    out.push('');
  }

  out.push(`[How the score works](<${v.scoreDocUrl}>)`);
  if (v.cta) out.push('', link(v.cta.text, v.cta.url));
  return out.join('\n') + '\n';
}

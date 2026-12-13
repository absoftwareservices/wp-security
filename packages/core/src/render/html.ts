import type { Report } from '../types.js';
import { buildView, SEVERITY_LABELS, type RenderOptions } from './model.js';
import { escapeHtml as e, safeUrl } from './sanitize.js';

const CSS = `
:root{color-scheme:light}
body{font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1a1a1a;background:#fff;margin:0}
main{max-width:52rem;margin:0 auto;padding:1.5rem 1rem 3rem}
h1,h2,h3{line-height:1.25}
h2{margin-top:2rem;border-bottom:1px solid #767676;padding-bottom:.25rem}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}
dl.meta dt{font-weight:600}dl.meta dd{margin:0}
.score{font-size:2rem;font-weight:700;margin:.5rem 0}
article{border:1px solid #767676;border-left-width:.5rem;border-radius:.25rem;padding:.5rem 1rem;margin:1rem 0}
article.critical{border-left-color:#9b1c1c}article.warning{border-left-color:#8a5a00}article.info{border-left-color:#1d4e89}
.sev{display:inline-block;font-weight:700;border:1px solid currentColor;border-radius:.25rem;padding:0 .4rem;margin-right:.5rem;font-size:.875rem;text-transform:uppercase}
.sev.critical{color:#9b1c1c}.sev.warning{color:#7a4f00}.sev.info{color:#1d4e89}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #767676;padding:.25rem .5rem;text-align:left;vertical-align:top}
th{background:#f0f0f0}
a{color:#0b4fa8}
code,.val{overflow-wrap:anywhere;word-break:break-word}
li,p,td,th{overflow-wrap:anywhere}
.note{background:#f6f6f6;border:1px solid #767676;padding:.5rem 1rem;border-radius:.25rem}
@media print{a{color:inherit}article{break-inside:avoid}}
`;

function a(label: string, url: string): string {
  const u = safeUrl(url);
  return u ? `<a href="${e(u)}" rel="noopener noreferrer nofollow">${e(label)}</a>` : e(label);
}

export function renderHtml(report: Report, opts: RenderOptions = {}): string {
  const v = buildView(report, opts);
  const o: string[] = [];
  o.push('<!DOCTYPE html>', '<html lang="en">', '<head>', '<meta charset="utf-8">');
  o.push(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`);
  o.push('<meta name="viewport" content="width=device-width, initial-scale=1">', '<meta name="referrer" content="no-referrer">');
  o.push(`<title>${e(`WordPress audit report: ${v.target}`)}</title>`, `<style>${CSS}</style>`, '</head>', '<body>', '<main>');
  o.push('<h1>WordPress audit report</h1>', '<dl class="meta">');
  o.push(`<dt>Target</dt><dd class="val">${e(v.target)}</dd>`);
  if (v.finalUrl) o.push(`<dt>Final address</dt><dd class="val">${e(v.finalUrl)}</dd>`);
  o.push(`<dt>Scanned</dt><dd>${e(v.scannedAt)}</dd>`, `<dt>Tool</dt><dd>${e(v.tool)}</dd>`, '</dl>');

  o.push('<section aria-labelledby="score-h"><h2 id="score-h">Score</h2>');
  o.push(`<p class="score">${e(v.scoreLine)}</p>`);
  if (!v.scoreLine.startsWith('Not scored')) o.push(`<p>${e(v.counts)}</p>`);
  if (v.scoreNote) o.push(`<p class="note">${e(v.scoreNote)}</p>`);
  if (v.notes.length) o.push('<ul>', ...v.notes.map((n) => `<li>${e(n)}</li>`), '</ul>');
  if (v.noFindingsNote) o.push(`<p>${e(v.noFindingsNote)}</p>`);
  o.push('</section>');

  for (const g of v.groups) {
    if (g.findings.length === 0) continue;
    o.push(`<section aria-labelledby="g-${g.id}"><h2 id="g-${g.id}">${e(g.title)} (${g.findings.length})</h2>`);
    for (const f of g.findings) {
      o.push(`<article class="${f.severity}">`);
      o.push(`<h3><span class="sev ${f.severity}">${e(SEVERITY_LABELS[f.severity])}</span> ${e(f.title)}</h3>`);
      if (f.evidence.length) o.push('<p><strong>Evidence</strong></p>', '<ul>', ...f.evidence.map((x) => `<li><code>${e(x)}</code></li>`), '</ul>');
      if (f.why) o.push(`<p><strong>Why it matters:</strong> ${e(f.why)}</p>`);
      if (f.fix.length) o.push('<p><strong>How to fix</strong></p>', '<ol>', ...f.fix.map((x) => `<li>${e(x)}</li>`), '</ol>');
      if (f.effort) o.push(`<p><strong>Effort:</strong> ${e(f.effort)}</p>`);
      if (f.references.length) o.push('<p><strong>References</strong></p>', '<ul>', ...f.references.map((r) => `<li>${a(r.label, r.url)}</li>`), '</ul>');
      o.push('</article>');
    }
    o.push('</section>');
  }

  o.push(`<section aria-labelledby="ct-h"><h2 id="ct-h">Couldn't tell (not checked; this is not a pass)</h2>`);
  if (v.couldntTell.length === 0) o.push('<p>Nothing was left unchecked.</p>');
  else {
    o.push('<table>', '<thead><tr><th scope="col">Check</th><th scope="col">Area</th><th scope="col">Why it could not be checked</th></tr></thead>', '<tbody>');
    for (const c of v.couldntTell) o.push(`<tr><th scope="row">${e(c.id)}</th><td>${e(c.group)}</td><td>${e(c.reason)}</td></tr>`);
    o.push('</tbody>', '</table>');
  }
  o.push('</section>');

  o.push('<section aria-labelledby="lim-h"><h2 id="lim-h">What an outside scan cannot see</h2>', `<p>${e(v.limits)}</p>`);
  if (v.freshness) o.push(`<p>${e(v.freshness)}</p>`);
  o.push('</section>');

  if (v.notices.length || v.licenceLinks.length) {
    o.push('<section aria-labelledby="lic-h"><h2 id="lic-h">Data licences</h2>', '<ul>');
    for (const n of v.notices) o.push(`<li>${safeUrl(n) ? a(n, n) : e(n)}</li>`);
    for (const l of v.licenceLinks) o.push(`<li>${a(l.label, l.url)}</li>`);
    o.push('</ul>', '</section>');
  }

  o.push(`<p>${a('How the score works', v.scoreDocUrl)}</p>`);
  if (v.cta) o.push(`<p>${a(v.cta.text, v.cta.url)}</p>`);
  o.push('</main>', '</body>', '</html>');
  return o.join('\n') + '\n';
}

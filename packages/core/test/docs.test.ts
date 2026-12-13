import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { allChecks } from '../src/checks/registry.js';
import { LEFTOVER_PROBES } from '../src/probes.js';
import { renderChecksDoc, renderProbesDoc } from '../scripts/emit-docs.js';

const root = (p: string): string => fileURLToPath(new URL(`../../../${p}`, import.meta.url));
const read = (p: string): string => readFileSync(root(p), 'utf8');

describe('generated docs', () => {
  it('docs/checks.md matches the registry (run: pnpm --filter @absoftware/wp-audit-core run docs)', () => {
    expect(read('docs/checks.md')).toBe(renderChecksDoc());
  });
  it('docs/probes.md matches LEFTOVER_PROBES (run: pnpm --filter @absoftware/wp-audit-core run docs)', () => {
    expect(read('docs/probes.md')).toBe(renderProbesDoc());
  });
  it('every check id and every probe path appears in its doc', () => {
    expect(allChecks).toHaveLength(36);
    expect(LEFTOVER_PROBES).toHaveLength(13);
    const checks = read('docs/checks.md');
    for (const c of allChecks) expect(checks).toContain(`\`${c.meta.id}\``);
    const probes = read('docs/probes.md');
    for (const p of LEFTOVER_PROBES) expect(probes).toContain(`\`/${p.path}\``);
  });
});

describe('README and docs wording', () => {
  it('README has the score heading and the documented formula', () => {
    const readme = read('README.md');
    expect(readme).toContain('## How the score works');
    expect(readme).toContain('max(0, 100 - 8 x critical - 3 x warning)');
  });
  it.each(['README.md', 'CONTRIBUTING.md', 'docs/checks.md', 'docs/probes.md'])('%s makes no claim that a site is verified, secure, safe or hacked', (f) => {
    // The one allowed use is a browser's own label, quoted by the https check's explanation.
    expect(read(f).replaceAll('"Not secure"', '')).not.toMatch(/\b(verified|secure|safe|hacked)\b/i);
  });
  it('README states the Wordfence, Defiant and MITRE attribution', () => {
    const readme = read('README.md');
    for (const w of ['Wordfence Intelligence', 'Defiant', 'MITRE', 'WORDFENCE_API_KEY', 'PAGESPEED_API_KEY']) expect(readme).toContain(w);
  });
});

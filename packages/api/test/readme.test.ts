import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { baseEnv } from './helpers.js';

const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
const runtimeSrc = readFileSync(new URL('../src/runtime.ts', import.meta.url), 'utf8');
const mainSrc = readFileSync(new URL('../src/main.ts', import.meta.url), 'utf8');

/** Every variable name loadConfig asks for, found by handing it an environment that records reads. */
function configVariables(): string[] {
  const seen = new Set<string>();
  const env = new Proxy({} as Record<string, string | undefined>, {
    get(_t, name) {
      if (typeof name === 'string') seen.add(name);
      return (baseEnv as Record<string, string | undefined>)[name as string];
    },
  });
  loadConfig(env);
  return [...seen];
}

describe('packages/api/README.md', () => {
  it('lists every environment variable loadConfig reads', () => {
    const names = configVariables();
    expect(names.length).toBeGreaterThan(15);
    for (const n of names) expect(readme, n).toContain(`\`${n}\``);
  });

  it('lists the variables read directly in runtime.ts and main.ts', () => {
    const direct = new Set<string>();
    for (const src of [runtimeSrc, mainSrc]) for (const m of src.matchAll(/\benv\.([A-Z][A-Z0-9_]*)/g)) direct.add(m[1]!);
    expect(direct.has('NODE_ENV')).toBe(true);
    for (const n of direct) expect(readme, n).toContain(`\`${n}\``);
  });

  it('keeps the attribution, the data-handling facts and the pointers', () => {
    expect(readme).toContain('https://www.wordfence.com/threat-intel/');
    expect(readme).toContain('Wordfence Intelligence');
    expect(readme).toContain('THIRD-PARTY-NOTICES.md');
    expect(readme).toContain('30 days');
    expect(readme).toContain('delete-email');
    expect(readme).toContain('server/RUNBOOK.md');
    expect(readme).toContain('pnpm --filter @absoftware/wp-audit-api build && node packages/api/dist/main.js');
  });

  it('documents every route', () => {
    for (const r of ['/scan', '/scan/:id', '/scan/:id/email', '/report/:token', '/report/:token.html', '/lead', '/event', '/healthz', '/vuln-index.json']) {
      expect(readme, r).toContain(`\`${r}\``);
    }
  });

  it('makes no claim of safety or guarantees', () => {
    expect(readme).not.toMatch(/\b(guarantee[sd]?|unhackable|bulletproof)\b/i);
    expect(readme).not.toMatch(/\b(is|are|be|stays?|fully) (secure|safe)\b/i);
  });

  it('says the emailed link returns JSON unless REPORT_PAGE_URL is set, and the release checklist gates the launch on checking it in a real email', () => {
    expect(readme).toMatch(/emailed report link returns JSON unless `REPORT_PAGE_URL` is set/);
    expect(readme).toMatch(/`\.html` form returns the HTML/);
    const checklist = readFileSync(new URL('../../../docs/RELEASE-CHECKLIST.md', import.meta.url), 'utf8');
    expect(checklist).toMatch(/- \[ \] Set `REPORT_PAGE_URL=https:\/\/absoftwareservices\.com\/wordpress-check\/report`/);
    expect(checklist).toContain('check the link in a real email');
    expect(readme).toContain('`REPORT_PAGE_URL` | no |');
  });

  it('names the right header for the lead token and the current alert coverage', () => {
    expect(readme).toContain('`X-Inbound-Token`');
    expect(readme).not.toMatch(/Bearer token/);
    expect(readme).not.toMatch(/failed jobs/);
  });
});

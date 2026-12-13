import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { allChecks } from '../src/checks/registry.js';
import { LEFTOVER_PROBES } from '../src/probes.js';
import { GROUPS } from '../src/types.js';

const GROUP_TITLES: Record<string, string> = { security: 'Security', speed: 'Speed', search: 'Search visibility', upkeep: 'Upkeep' };
const cell = (s: string): string => s.replace(/\s+/g, ' ').replace(/\|/g, '\\|').trim();

/** docs/checks.md, generated from the check registry. Do not edit by hand. */
export function renderChecksDoc(): string {
  const out: string[] = [
    '# Checks',
    '',
    '<!-- Generated from the check registry by `pnpm --filter @absoftware/wp-audit-core run docs`. Do not edit by hand. -->',
    '',
    `wp-audit runs ${allChecks.length} checks. Each one is a small module with an id, a plain-language reason it matters, fix steps and a rough effort.`,
    'The severity of a finding (critical, warning or info) depends on what the check sees, so it is shown in the report, not here.',
    'A check that cannot tell reports "couldn\'t tell", which is never a pass.',
  ];
  for (const g of GROUPS) {
    const list = allChecks.filter((c) => c.meta.group === g);
    if (list.length === 0) continue;
    out.push('', `## ${GROUP_TITLES[g]} (${list.length})`, '', '| Id | Title | Why it matters | Effort |', '|---|---|---|---|');
    for (const c of list) out.push(`| \`${c.meta.id}\` | ${cell(c.meta.title)} | ${cell(c.meta.why)} | ${cell(c.meta.effort)} |`);
  }
  return out.join('\n') + '\n';
}

/** docs/probes.md, generated from LEFTOVER_PROBES. Do not edit by hand. */
export function renderProbesDoc(): string {
  const out: string[] = [
    '# Leftover-file probes',
    '',
    '<!-- Generated from LEFTOVER_PROBES by `pnpm --filter @absoftware/wp-audit-core run docs`. Do not edit by hand. -->',
    '',
    `The security.exposed-files check asks for these ${LEFTOVER_PROBES.length} fixed paths, one plain GET each (reading at most the first 4 KB), and nothing else.`,
    'A path counts only when the start of the response looks like the real file (for example a database dump or a PHP configuration file), not a catch-all page.',
    'The response is judged in memory and is never printed, stored or logged: the report says the file exists, not what is in it.',
    '',
    '| Path | What it is | Severity if found |',
    '|---|---|---|',
  ];
  for (const p of LEFTOVER_PROBES) out.push(`| \`/${p.path}\` | ${cell(p.label)} | ${p.severity} |`);
  return out.join('\n') + '\n';
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const dir = fileURLToPath(new URL('../../../docs/', import.meta.url));
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}checks.md`, renderChecksDoc());
  writeFileSync(`${dir}probes.md`, renderProbesDoc());
}

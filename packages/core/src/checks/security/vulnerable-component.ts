import { compareVersionsSafe } from '../../data/version.js';
import { matchVulnerabilitiesDetailed, noticesFor, type VulnIndex, type VulnMatch } from '../../data/vuln-index.js';
import type { Reference, Severity } from '../../types.js';
import { cleanText, describeVersionSource, evidenceLine, isPlaceholder, noun, placeholderNote } from '../shared.js';
import type { Check, FindingDraft } from '../types.js';

const MAX_RECORDS_SHOWN = 10;
const RANK: Record<Severity, number> = { info: 0, warning: 1, critical: 2 };

function ratingSeverity(rating: string | undefined): Severity {
  switch (rating) {
    case 'Critical':
    case 'High':
      return 'critical';
    case 'Low':
    case 'None':
      return 'info';
    default:
      return 'warning'; // Medium, or a record without a rating: not downgraded further than warning
  }
}

function fixText(matches: VulnMatch[]): string {
  const fixes = matches.map((m) => m.fixedIn);
  if (fixes.every((f) => f === undefined)) return 'no fix available yet';
  if (fixes.some((f) => f === undefined)) return 'some have no fix available yet';
  let best = fixes[0]!;
  for (const f of fixes) if (compareVersionsSafe(f!, best) === 1) best = f!;
  return `fixed in ${cleanText(best, 40)}`;
}

function references(index: VulnIndex, matches: VulnMatch[]): Reference[] {
  return matches.slice(0, MAX_RECORDS_SHOWN).map(({ record }) => ({
    label: cleanText(`Wordfence: ${record.title}`, 150),
    url: record.recordLink,
    // Defiant, plus MITRE for a CVE record: licence conditions of the data, kept with every link.
    notices: noticesFor(index, record).flatMap((n) => [n.notice, n.license, n.licenseUrl]),
  }));
}

export const check: Check = {
  meta: {
    id: 'security.vulnerable-component',
    group: 'security',
    title: 'A WordPress component has a known security hole',
    why: 'Wordfence has published a security problem that affects the version this site appears to run. Attackers read the same public lists.',
    fix: [
      'Take a full backup of the files and the database.',
      'Update the component named here to the fixed version, or to the latest one.',
      'If no fix exists yet, deactivate the component or replace it until one is released.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const index = ctx.data.vulnIndex;
    if (!index) return { findings: [], couldntTell: ['vulnerability data not available'] };

    const findings: FindingDraft[] = [];
    const couldntTell: string[] = [];
    const unchecked = { plugin: [] as string[], theme: [] as string[] };

    const items: { type: 'core' | 'plugin' | 'theme'; slug: string; version?: string; versionSource?: string; confidence?: string }[] = [];
    const core = ctx.detected.core;
    items.push({ type: 'core', slug: 'wordpress', version: core.version, versionSource: core.versionSource, confidence: core.confidence });
    for (const p of ctx.detected.plugins) if (!isPlaceholder(p)) items.push({ type: 'plugin', slug: p.slug, version: p.version, versionSource: p.versionSource, confidence: p.confidence });
    for (const t of ctx.detected.themes) if (!isPlaceholder(t)) items.push({ type: 'theme', slug: t.slug, version: t.version, versionSource: t.versionSource, confidence: t.confidence });

    for (const item of items) {
      if (item.version === undefined) {
        if (item.type === 'core') couldntTell.push('the WordPress version is hidden, so its known vulnerabilities could not be checked');
        else unchecked[item.type].push(item.slug);
        continue;
      }
      const result = matchVulnerabilitiesDetailed(index, { type: item.type, slug: item.slug, version: item.version });
      if (result.versionUnreadable) {
        if (item.type === 'core') couldntTell.push('the WordPress version could not be read, so its known vulnerabilities could not be checked');
        else unchecked[item.type].push(item.slug);
        continue;
      }
      const name = item.type === 'core' ? 'WordPress' : `${item.type === 'plugin' ? 'Plugin' : 'Theme'} "${cleanText(item.slug, 64)}"`;
      if (result.uncertain.length > 0) {
        couldntTell.push(
          evidenceLine(`${noun(result.uncertain.length, 'Wordfence record')} for ${name} could not be compared with version ${cleanText(item.version, 40)}`),
        );
      }
      if (result.matches.length === 0) continue;

      let severity = result.matches.map((m) => ratingSeverity(m.record.rating)).reduce((a, b) => (RANK[b] > RANK[a] ? b : a));
      const inferred = item.confidence === 'inferred';
      if (inferred && severity === 'critical') severity = 'warning'; // a version guessed from assets is not enough for critical

      const evidence: string[] = [
        evidenceLine(`${name} version ${cleanText(item.version, 40)} (${describeVersionSource(item)}) falls inside the affected range of ${noun(result.matches.length, 'Wordfence record')}.`),
      ];
      if (inferred) evidence.push('The version was inferred from page assets and may not be the installed one, so this is rated no higher than a warning.');
      for (const { record } of result.matches.slice(0, MAX_RECORDS_SHOWN)) {
        evidence.push(evidenceLine(`${record.rating ?? 'Unrated'}: ${cleanText(record.title, 150)}${record.cve ? ` (${record.cve})` : ''}`));
      }
      if (result.matches.length > MAX_RECORDS_SHOWN) evidence.push(`and ${result.matches.length - MAX_RECORDS_SHOWN} more records`);

      const holes = result.matches.length === 1 ? 'a known security hole' : `${result.matches.length} known security holes`;
      findings.push({
        severity,
        subject: item.type === 'core' ? 'core' : `${item.type}:${item.slug}`,
        title: `${name} ${item.type === 'core' ? '' : `${cleanText(item.version, 40)} `}has ${holes} (${fixText(result.matches)})`.replace('  ', ' '),
        evidence,
        references: references(index, result.matches),
      });
    }

    for (const type of ['plugin', 'theme'] as const) {
      const list = unchecked[type];
      if (list.length > 0) {
        couldntTell.push(
          evidenceLine(`${noun(list.length, type)} had no readable version and ${list.length === 1 ? 'was' : 'were'} not checked (${list.slice(0, 5).map((s) => cleanText(s, 40)).join(', ')})`),
        );
      }
      const ph = placeholderNote(type === 'plugin' ? ctx.detected.plugins : ctx.detected.themes, type);
      if (ph) couldntTell.push(ph);
    }
    return { findings, couldntTell };
  },
};

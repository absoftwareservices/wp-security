import type { Finding, Report } from '@absoftware/wp-audit-core';

export function finding(id: string, severity: Finding['severity'], extra: Partial<Finding> = {}): Finding {
  return {
    id,
    group: 'security',
    severity,
    title: `Title ${id}`,
    evidence: [`evidence for ${id}`],
    why: `why ${id}`,
    fix: [`fix ${id}`],
    effort: '10 minutes',
    canFix: true,
    references: [{ label: 'Ref', url: 'https://example.com/ref', notices: ['A notice'] }],
    ...extra,
  };
}

export function makeReport(findings: Finding[] = [], extra: Partial<Report> = {}): Report {
  const counts = { critical: 0, warning: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    schemaVersion: 1,
    tool: { name: 'wp-audit', version: '0.0.0-test' },
    target: { url: 'https://example.com/', finalUrl: 'https://example.com/' },
    scannedAt: '2026-12-13T10:00:00.000Z',
    wordpress: { detected: true, signals: ['meta generator'] },
    score: { value: 72, counts },
    findings,
    couldntTell: [],
    detected: [],
    caching: [],
    notes: [],
    dataFreshness: { vulnerabilityIndexUpdatedAt: '2026-12-12T00:00:00.000Z' },
    ...extra,
  };
}

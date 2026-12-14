import type { Finding, Report } from '@absoftware/wp-audit-core';

export interface ScanSummary {
  score: number | null;
  counts: { critical: number; warning: number; info: number };
  /** At most 3, critical first, then warning, then info; ties keep the report's order. Full finding objects. */
  top: Finding[];
  totalFindings: number;
  couldntTellCount: number;
  notes: string[];
  coverage?: NonNullable<Report['coverage']>;
  dataFreshness: Report['dataFreshness'];
  wordpress: { detected: boolean };
}

const RANK: Record<Finding['severity'], number> = { critical: 0, warning: 1, info: 2 };

export function summarize(report: Report): ScanSummary {
  const top = report.findings
    .map((f, i) => ({ f, i }))
    .sort((a, b) => RANK[a.f.severity] - RANK[b.f.severity] || a.i - b.i)
    .slice(0, 3)
    .map((x) => x.f);
  const summary: ScanSummary = {
    score: report.score.value,
    counts: { ...report.score.counts },
    top,
    totalFindings: report.findings.length,
    couldntTellCount: report.couldntTell.length,
    notes: [...report.notes],
    dataFreshness: { ...report.dataFreshness },
    wordpress: { detected: report.wordpress.detected },
  };
  if (report.coverage) summary.coverage = { ...report.coverage };
  return summary;
}

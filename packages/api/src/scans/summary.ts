import { OUTSIDE_LIMITS, type Finding, type Report } from '@absoftware/wp-audit-core';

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
  /** Plain-words note on what an outside scan cannot see (the engine's own text). */
  outsideLimits: string;
  /** Only when `score` is null: why nothing was scored, in the engine's own words. */
  notScored?: { reason: string; checkId: string };
}

const RANK: Record<Finding['severity'], number> = { critical: 0, warning: 1, info: 2 };

/** The engine's reason made web-friendly: no trailing CLI hint about `--force`, first letter capitalised. Nothing else changes. */
function webReason(reason: string): string {
  const r = reason.replace(/\s*\([^()]*--force[^()]*\)\s*$/, '');
  return r.charAt(0).toUpperCase() + r.slice(1);
}

/** The entry that best explains a missing score: access or WordPress first, then a scan budget or time entry, then the first one recorded. */
function notScoredReason(report: Report): { reason: string; checkId: string } | undefined {
  const entries = report.couldntTell;
  const e =
    entries.find((c) => c.checkId.startsWith('access.') || c.checkId === 'detect.wordpress') ??
    entries.find((c) => c.checkId.startsWith('scan.')) ??
    entries[0];
  return e ? { reason: webReason(e.reason), checkId: e.checkId } : undefined;
}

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
    outsideLimits: OUTSIDE_LIMITS,
  };
  if (report.score.value === null) {
    const ns = notScoredReason(report);
    if (ns) summary.notScored = ns;
  }
  if (report.coverage) summary.coverage = { ...report.coverage };
  return summary;
}

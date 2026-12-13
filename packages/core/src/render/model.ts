import { GROUPS, SEVERITIES, type Report, type Severity } from '../types.js';
import { SCORE_DOC_URL } from '../constants.js';
import { oneLine } from './sanitize.js';

export interface RenderOptions {
  cta?: { text: string; url: string };
}

/** What an outside scan cannot see. */
export const OUTSIDE_LIMITS =
  'An outside scan cannot see backups, database health, who has admin access, whether two-factor sign-in is on, or whether files have been changed. Nothing in this report covers those.';

export const GROUP_TITLES: Record<string, string> = {
  security: 'Security',
  speed: 'Speed',
  search: 'Search visibility',
  upkeep: 'Upkeep',
  general: 'General',
};

export const SEVERITY_LABELS: Record<Severity, string> = { critical: 'Critical', warning: 'Warning', info: 'Info' };

export interface ViewLink { label: string; url: string }
export interface ViewFinding {
  severity: Severity;
  title: string;
  evidence: string[];
  why: string;
  fix: string[];
  effort: string;
  references: ViewLink[];
}
export interface View {
  tool: string;
  target: string;
  finalUrl: string | null;
  scannedAt: string;
  scoreLine: string;
  scoreNote: string | null;
  counts: string;
  notes: string[];
  groups: { id: string; title: string; findings: ViewFinding[] }[];
  noFindingsNote: string | null;
  couldntTell: { id: string; group: string; reason: string }[];
  limits: string;
  freshness: string | null;
  notices: string[];
  licenceLinks: ViewLink[];
  scoreDocUrl: string;
  cta: { text: string; url: string } | null;
}

/** A severity from a Report is data: anything outside the known list is shown as info (never used raw in markup). */
function knownSeverity(s: unknown): Severity {
  return typeof s === 'string' && (SEVERITIES as readonly string[]).includes(s) ? (s as Severity) : 'info';
}

/** All hostile-text cleaning happens here; the emitters only add format-specific escaping. */
export function buildView(report: Report, opts: RenderOptions = {}): View {
  const wp = report.wordpress.detected;
  const general = report.couldntTell.filter((c) => c.group === 'general').map((c) => oneLine(c.reason)).filter((r) => r);
  let scoreLine: string;
  let scoreNote: string | null = null;
  if (report.score.value === null) {
    const reason = general.length > 0 ? general.join('; ') : report.couldntTell.length > 0 ? oneLine(report.couldntTell[0]!.reason) : 'no reason was recorded';
    scoreLine = `Not scored: ${reason}`;
    if (!wp) scoreNote = "This address doesn't look like WordPress, so no WordPress score was given.";
  } else {
    scoreLine = `${Math.round(report.score.value)}/100`;
    if (!wp) scoreNote = "Forced scan: this address doesn't look like WordPress, so this score may not apply.";
    const incomplete = report.couldntTell.some((x) => x.checkId === 'scan.budget' || x.checkId === 'scan.time');
    const cov = report.coverage;
    const parts: string[] = [];
    // Groups switched off on purpose are named on their own line; they are not failures.
    const EXCLUDED = /^(\w+) checks were not run in this scan$/;
    const excludedEntries = report.couldntTell.filter((x) => x.checkId === `${x.group}.*` && EXCLUDED.test(x.reason));
    if (cov && cov.checksSkipped > 0) {
      const names = excludedEntries.map((x) => GROUP_TITLES[x.group]?.toLowerCase() ?? oneLine(x.group, 20));
      const list = names.length === 0 ? 'some' : names.length === 1 ? names[0]! : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
      const n = cov.checksSkipped;
      parts.push(`${n} check${n === 1 ? ' was' : 's were'} not run (${list} checks excluded).`);
    }
    if (cov && cov.checksNotRun > 0) {
      parts.push(`${cov.checksNotRun} of ${cov.checksRun + cov.checksNotRun} checks could not be run and are not counted in this score.`);
    } else {
      const n = report.couldntTell.length - (cov ? excludedEntries.length : 0);
      if (n > 0) parts.push(`${n === 1 ? '1 item could not be checked and is not counted in this score' : `${n} items could not be checked and are not counted in this score`}.`);
    }
    if (parts.length > 0) {
      let caveat = parts.join(' ');
      if (incomplete) caveat = `This scan was incomplete: ${caveat}`;
      scoreNote = scoreNote ? `${scoreNote} ${caveat}` : caveat;
    }
  }
  const c = report.score.counts;
  const counts = `${c.critical} critical, ${c.warning} warning, ${c.info} info`;

  const seenUrls = new Set<string>();
  const seenNotices = new Set<string>();
  const notices: string[] = [];
  const licenceLinks: ViewLink[] = [];
  const groups = GROUPS.map((g) => ({
    id: g as string,
    title: GROUP_TITLES[g]!,
    findings: report.findings
      .filter((f) => f.group === g)
      .map((f): ViewFinding => {
        const references = f.references.map((r) => ({ label: oneLine(r.label, 300), url: oneLine(r.url, 2000) }));
        for (const r of f.references) {
          for (const n of r.notices) {
            const t = oneLine(n, 2500);
            if (t && !seenNotices.has(t)) { seenNotices.add(t); notices.push(t); }
          }
        }
        for (const r of references) {
          if (!seenUrls.has(r.url)) { seenUrls.add(r.url); licenceLinks.push(r); }
        }
        return {
          severity: knownSeverity(f.severity),
          title: oneLine(f.title, 300),
          evidence: f.evidence.map((e) => oneLine(e, 600)).filter((e) => e),
          why: oneLine(f.why, 1000),
          fix: f.fix.map((s) => oneLine(s, 600)).filter((s) => s),
          effort: oneLine(f.effort, 100),
          references,
        };
      }),
  }));

  const hasFindings = report.findings.length > 0;
  let noFindingsNote: string | null = null;
  if (!hasFindings && report.score.value !== null && report.coverage?.checksRun !== 0) {
    noFindingsNote =
      report.couldntTell.length === 0
        ? 'The checks that ran found nothing to report.'
        : "The checks that could run found nothing to report. Items listed under \"Couldn't tell\" were not checked.";
  }

  const fresh = report.dataFreshness.vulnerabilityIndexUpdatedAt;
  return {
    tool: oneLine(`${report.tool.name} ${report.tool.version}`, 100),
    target: oneLine(report.target.url, 500),
    finalUrl: report.target.finalUrl && report.target.finalUrl !== report.target.url ? oneLine(report.target.finalUrl, 500) : null,
    scannedAt: oneLine(report.scannedAt, 100),
    scoreLine,
    scoreNote,
    counts,
    notes: report.notes.map((n) => oneLine(n, 600)).filter((n) => n),
    groups,
    noFindingsNote,
    couldntTell: report.couldntTell.map((x) => ({ id: oneLine(x.checkId, 100), group: GROUP_TITLES[x.group] ?? oneLine(x.group, 40), reason: oneLine(x.reason, 600) })),
    limits: OUTSIDE_LIMITS,
    freshness: fresh ? `Vulnerability data last updated ${oneLine(fresh, 100)}` : null,
    notices,
    licenceLinks,
    scoreDocUrl: SCORE_DOC_URL,
    cta: opts.cta ? { text: oneLine(opts.cta.text, 300), url: oneLine(opts.cta.url, 2000) } : null,
  };
}

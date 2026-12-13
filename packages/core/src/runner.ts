import { TOOL_NAME, TOOL_VERSION } from './constants.js';
import { computeScore } from './scoring.js';
import { normalizeTarget, type Target } from './target.js';
import { buildSnapshot, type SiteSnapshot } from './snapshot.js';
import { createMemo } from './memo.js';
import { createFetcher, FetchError, type FetchOptions, type FetchResult, type SafeFetcher } from './net/safe-fetcher.js';
import { createTlsProbe } from './net/tls-probe.js';
import { detectWordPress } from './detect/wordpress.js';
import { detectCoreVersion, type DetectedVersion } from './detect/core-version.js';
import { findExtensions, resolveExtensionVersions, type DetectedExtension } from './detect/extensions.js';
import { detectCaching } from './detect/caching.js';
import { createWpOrgClient, type DirectoryEntry, type WpOrgClient } from './data/wporg.js';
import type { VulnIndex } from './data/vuln-index.js';
import type { PageSpeedClient } from './data/pagespeed.js';
import { allChecks } from './checks/registry.js';
import { cleanText, evidenceLine, isPlaceholder, placeholderCount } from './checks/shared.js';
import type { Check, CheckContext, FindingDraft, TlsProbe } from './checks/types.js';
import { GROUPS, ReferenceSchema, SEVERITIES, type CheckGroup, type CouldntTell, type DetectedItem, type Finding, type Report } from './types.js';
import { mapLimit } from './util/map-limit.js';

export interface AuditData {
  wporg: WpOrgClient;
  vulnIndex?: VulnIndex;
  pageSpeed?: PageSpeedClient;
}

export type ProgressEvent =
  | { type: 'stage'; stage: 'fetching' | 'detecting' | 'checking' | 'scoring' }
  | { type: 'check-done'; checkId: string; findings: number };

export interface AuditOptions {
  fetcher?: SafeFetcher;
  data?: Partial<AuditData>;
  tls?: TlsProbe;
  groups?: CheckGroup[];
  /** Run the WordPress checks even when the address does not look like WordPress. */
  force?: boolean;
  now?: Date;
  onProgress?: (e: ProgressEvent) => void;
  checks?: Check[];
  /** 'host:port' entries exempt from the address and port guards (see FetcherConfig). TESTS ONLY; never from user input. */
  unsafeTestAllowlist?: string[];
  /** Time limits in milliseconds. Defaults: 30 s per check, 70 s for speed checks, 120 s for all checks together. Tests only. */
  timeouts?: Partial<{ checkMs: number; speedMs: number; totalMs: number }>;
}

const CHECK_MS = 30_000;
const SPEED_MS = 70_000;
const TOTAL_MS = 120_000;
const MAX_EVIDENCE_LINES = 20;
const MAX_FINDINGS_PER_CHECK = 100;
const REGULAR_LANE = 4;
const SPEED_LANE = 3;

// Fixed wording only: nothing from an error, a stack, a URL or an address ever reaches the report.
const R_FAILED = 'this check failed unexpectedly';
const R_BUDGET = 'the request budget for this scan was used up';
const R_TIMEOUT = 'this check did not finish in time';
const R_NO_TIME = 'the scan ran out of time before this check could run';

const GROUP_ORDER = new Map<string, number>(GROUPS.map((g, i) => [g, i]));
const SEVERITY_ORDER = new Map<string, number>(SEVERITIES.map((s, i) => [s, i]));

/** The same site: equal host names once case, a trailing dot and one leading "www." are ignored (plain apex <-> www). */
function siteKey(hostname: string): string {
  return hostname.toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
}

/** Counts a budget-exhausted failure so the report can say the scan was cut short, even when a check swallowed it. */
function trackFetcher(inner: SafeFetcher): { fetcher: SafeFetcher; budgetHit: () => boolean } {
  let hit = false;
  return {
    budgetHit: () => hit,
    fetcher: {
      get requestsMade() {
        return inner.requestsMade;
      },
      async fetch(url: string, opts?: FetchOptions): Promise<FetchResult> {
        try {
          return await inner.fetch(url, opts);
        } catch (e) {
          if (e instanceof FetchError && e.kind === 'budget-exhausted') hit = true;
          throw e;
        }
      },
    },
  };
}

/** A wordpress.org client that cannot throw or return junk: failures become "error" entries, so memoised lookups never reject. */
function guardWpOrg(inner: WpOrgClient): WpOrgClient {
  const fail = (slug: string): DirectoryEntry => ({ status: 'error', slug, reason: 'wordpress.org lookup failed' });
  const entry = async (get: () => Promise<DirectoryEntry>, slug: string): Promise<DirectoryEntry> => {
    try {
      const e = await get();
      return typeof e === 'object' && e !== null && typeof (e as { status?: unknown }).status === 'string' ? e : fail(slug);
    } catch {
      return fail(slug);
    }
  };
  return {
    latestCoreVersion: async () => {
      try {
        const v = await inner.latestCoreVersion();
        return typeof v === 'string' ? v : undefined;
      } catch {
        return undefined;
      }
    },
    plugin: (slug) => entry(() => inner.plugin(slug), slug),
    theme: (slug) => entry(() => inner.theme(slug), slug),
  };
}

interface Validated {
  findings: Finding[];
  couldntTell: string[];
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null;
}

/** Turns one check's raw outcome into findings; anything malformed returns undefined (the check becomes "couldn't tell"). */
function validateOutcome(check: Check, raw: unknown): Validated | undefined {
  if (!isObject(raw) || !Array.isArray(raw.findings)) return undefined;
  if (raw.findings.length > MAX_FINDINGS_PER_CHECK) return undefined;
  const couldnt = raw.couldntTell === undefined ? [] : raw.couldntTell;
  if (!Array.isArray(couldnt) || couldnt.length > MAX_FINDINGS_PER_CHECK || !couldnt.every((c) => typeof c === 'string')) return undefined;
  const findings: Finding[] = [];
  for (const d of raw.findings as unknown[]) {
    if (!isObject(d)) return undefined;
    const draft = d as Partial<FindingDraft> & Record<string, unknown>;
    if (typeof draft.severity !== 'string' || !SEVERITY_ORDER.has(draft.severity)) return undefined;
    if (!Array.isArray(draft.evidence) || !draft.evidence.every((e) => typeof e === 'string')) return undefined;
    if (draft.subject !== undefined && typeof draft.subject !== 'string') return undefined;
    if (draft.title !== undefined && typeof draft.title !== 'string') return undefined;
    let references: Finding['references'] = [];
    if (draft.references !== undefined) {
      if (!Array.isArray(draft.references)) return undefined;
      const parsed = draft.references.map((r) => ReferenceSchema.safeParse(r));
      if (!parsed.every((p) => p.success)) return undefined;
      references = parsed.map((p) => (p as { data: Finding['references'][number] }).data);
    }
    const lines = (draft.evidence as string[]).map((e) => evidenceLine(e)).filter((e) => e !== '');
    if (lines.length === 0) return undefined; // every finding must show evidence
    const evidence = lines.slice(0, MAX_EVIDENCE_LINES);
    if (lines.length > MAX_EVIDENCE_LINES) evidence.push(`...and ${lines.length - MAX_EVIDENCE_LINES} more`);
    const subject = draft.subject === undefined ? '' : cleanText(draft.subject, 80);
    const title = draft.title === undefined ? '' : cleanText(draft.title, 200);
    findings.push({
      id: subject === '' ? check.meta.id : `${check.meta.id}:${subject}`,
      group: check.meta.group,
      severity: draft.severity as Finding['severity'],
      title: title === '' ? check.meta.title : title,
      evidence,
      why: check.meta.why,
      fix: check.meta.fix,
      effort: check.meta.effort,
      canFix: check.meta.canFix,
      references,
    });
  }
  const reasons = (couldnt as string[]).map((c) => evidenceLine(c)).filter((c) => c !== '');
  return { findings, couldntTell: reasons };
}

type Settled<T> = { kind: 'value'; value: T } | { kind: 'error'; error: unknown } | { kind: 'timeout' };

/** Resolves with the call's result, its error, or a timeout, whichever comes first. A late result or error is ignored. */
function settle<T>(run: () => Promise<T>, ms: number): Promise<Settled<T>> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve({ kind: 'timeout' }), ms);
    timer.unref?.();
    Promise.resolve()
      .then(run)
      .then(
        (value) => {
          clearTimeout(timer);
          resolve({ kind: 'value', value });
        },
        (error: unknown) => {
          clearTimeout(timer);
          resolve({ kind: 'error', error });
        },
      );
  });
}

interface CheckResult {
  check: Check;
  findings: Finding[];
  couldntTell: CouldntTell[];
}

/** One entry per group and reason: several checks with the same reason become `<group>.*`. */
function collapse(entries: CouldntTell[]): CouldntTell[] {
  const order: string[] = [];
  const buckets = new Map<string, { group: CouldntTell['group']; reason: string; ids: Set<string> }>();
  for (const e of entries) {
    const key = `${e.group}\u0000${e.reason}`;
    let b = buckets.get(key);
    if (!b) {
      b = { group: e.group, reason: e.reason, ids: new Set() };
      buckets.set(key, b);
      order.push(key);
    }
    b.ids.add(e.checkId);
  }
  return order.map((key) => {
    const b = buckets.get(key)!;
    const checkId = b.ids.size === 1 ? [...b.ids][0]! : `${b.group}.*`;
    return { checkId, group: b.group, reason: b.reason };
  });
}

function baseReport(target: Target, snapshot: SiteSnapshot | undefined, now: Date, vuln: VulnIndex | undefined): Report {
  const freshness = typeof vuln?.generatedAt === 'string' ? cleanText(vuln.generatedAt, 40) : '';
  return {
    schemaVersion: 1,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    target: { url: target.url.href, finalUrl: cleanText(snapshot?.finalUrl ?? target.url.href, 2000) },
    scannedAt: now.toISOString(),
    wordpress: { detected: false, signals: [] },
    score: { value: null, counts: { critical: 0, warning: 0, info: 0 } },
    findings: [],
    couldntTell: [],
    detected: [],
    caching: [],
    notes: [],
    dataFreshness: freshness === '' ? {} : { vulnerabilityIndexUpdatedAt: freshness },
  };
}

function coverageNote(label: 'plugin' | 'theme', list: DetectedExtension[]): string | undefined {
  const placeholders = list.filter((e) => e.type === label && isPlaceholder(e));
  const real = list.filter((e) => e.type === label && !isPlaceholder(e));
  const hidden = placeholders.reduce((n, e) => n + placeholderCount(e), 0);
  const total = real.length + hidden;
  if (total === 0) return undefined;
  const exact = real.filter((e) => e.version !== undefined && e.confidence === 'exact').length;
  const inferred = real.filter((e) => e.version !== undefined && e.confidence !== 'exact').length;
  const unchecked = total - exact - inferred;
  const parts = [`${exact} with a version read from the site`];
  if (inferred > 0) parts.push(`${inferred} with a version only inferred from page assets (low confidence)`);
  parts.push(`${unchecked} not checked`);
  return `${total} ${label}${total === 1 ? '' : 's'} seen: ${parts.join(', ')}.`;
}

export async function runAudit(input: string, options: AuditOptions = {}): Promise<Report> {
  const target = normalizeTarget(input, { unsafeTestAllowlist: options.unsafeTestAllowlist }); // TargetError propagates: nothing was requested
  const now = options.now ?? new Date();
  try {
    return await audit(target, now, options);
  } catch {
    // Never throws past this point: an unexpected failure is one honest "couldn't tell", never a score.
    const r = baseReport(target, undefined, now, options.data?.vulnIndex);
    r.couldntTell = [{ checkId: 'scan.failed', group: 'general', reason: 'the scan failed unexpectedly, so nothing could be checked' }];
    return r;
  }
}

async function audit(target: Target, now: Date, options: AuditOptions): Promise<Report> {
  const emit = (e: ProgressEvent): void => {
    try {
      options.onProgress?.(e);
    } catch {
      /* a broken progress listener never stops the scan */
    }
  };
  const base = options.fetcher ?? createFetcher({ unsafeTestAllowlist: options.unsafeTestAllowlist });
  const startRequests = base.requestsMade;
  const tracked = trackFetcher(base);
  const fetcher = tracked.fetcher;
  const requestsMade = (): number => Math.max(0, base.requestsMade - startRequests);

  emit({ type: 'stage', stage: 'fetching' });
  const snapshot = await buildSnapshot(fetcher, target);

  const stop = (checkId: string, reason: string, extraNotes: string[] = []): Report => {
    const r = baseReport(target, snapshot, now, options.data?.vulnIndex);
    r.couldntTell = [{ checkId, group: 'general', reason: evidenceLine(reason) }];
    r.notes = [...extraNotes.map((n) => evidenceLine(n)), `Made ${requestsMade()} request${requestsMade() === 1 ? '' : 's'} to the site.`];
    return r;
  };

  let final: URL | undefined;
  try {
    final = new URL(snapshot.finalUrl);
  } catch {
    return stop('access.unreachable', 'the final address of the homepage could not be read, so nothing could be checked');
  }

  // A redirect to another site: what answered is not the audited site, so none of its content is judged as if it were.
  if (siteKey(final.hostname) !== siteKey(target.host)) {
    return stop(
      'access.unreachable',
      `the site redirects to a different address (host ${cleanText(final.hostname, 80)}), so that address was not audited and nothing was checked`,
      ['Ruling: a redirect to a different site (not just www or non-www) is reported as not reachable; the other address is not audited.'],
    );
  }
  if (snapshot.unreachable) return stop('access.unreachable', `the homepage could not be read (${cleanText(snapshot.unreachable, 150)}), so nothing could be checked`);
  if (snapshot.blocked) return stop('access.blocked', `the site did not show its pages to this scan (${cleanText(snapshot.blocked, 150)}), so nothing could be checked`);
  if (snapshot.notHtml) return stop('access.not-html', 'the address did not return a web page (HTML), so nothing could be checked');

  const detection = detectWordPress(snapshot);
  const force = options.force === true;
  if (!detection.detected && !force) {
    return stop('detect.wordpress', "this address doesn't look like a WordPress site, so no WordPress checks were run (use --force to run them anyway)");
  }

  // Checks use the final same-site address (apex <-> www, http -> https) so host-root files are asked of the host that answers.
  let checkTarget = target;
  if (snapshot.finalUrl !== snapshot.requestedUrl) {
    const proto = target.url.protocol === 'https:' && final.protocol === 'http:' ? 'https:' : final.protocol;
    try {
      checkTarget = normalizeTarget(`${proto}//${final.hostname}${final.port ? `:${final.port}` : ''}${target.url.pathname}`, { unsafeTestAllowlist: options.unsafeTestAllowlist });
    } catch {
      checkTarget = target;
    }
  }

  const memo = createMemo();
  emit({ type: 'stage', stage: 'detecting' });
  let core: DetectedVersion = { tried: [] };
  let found: DetectedExtension[] = [];
  const general: CouldntTell[] = [];
  try {
    core = await detectCoreVersion({ snapshot, fetcher, target: checkTarget, memo });
  } catch {
    general.push({ checkId: 'detect.core-version', group: 'general', reason: 'the WordPress version could not be read (detection failed unexpectedly)' });
  }
  try {
    found = await resolveExtensionVersions(findExtensions(snapshot, core.version), fetcher, checkTarget);
  } catch {
    general.push({ checkId: 'detect.extensions', group: 'general', reason: 'plugins and themes could not be listed (detection failed unexpectedly), so none were checked' });
  }
  const plugins = found.filter((e) => e.type === 'plugin');
  const themes = found.filter((e) => e.type === 'theme');

  const data = options.data ?? {};
  const ctx: CheckContext = {
    target: checkTarget,
    snapshot,
    fetcher,
    memo,
    now,
    tls: options.tls ?? createTlsProbe(),
    detected: { core, plugins, themes },
    data: { wporg: guardWpOrg(data.wporg ?? createWpOrgClient()), vulnIndex: data.vulnIndex, pageSpeed: data.pageSpeed },
  };

  emit({ type: 'stage', stage: 'checking' });
  const groups = options.groups;
  const selected = (options.checks ?? allChecks).filter((c) => groups === undefined || groups.includes(c.meta.group));
  const limits = { checkMs: CHECK_MS, speedMs: SPEED_MS, totalMs: TOTAL_MS, ...options.timeouts };
  const deadline = Date.now() + limits.totalMs;

  const runOne = async (check: Check): Promise<CheckResult> => {
    const { group, id } = check.meta;
    const failed = (reason: string): CheckResult => ({ check, findings: [], couldntTell: [{ checkId: id, group, reason }] });
    const ms = Math.min(group === 'speed' ? limits.speedMs : limits.checkMs, deadline - Date.now());
    let result: CheckResult;
    if (ms <= 0) {
      result = failed(R_NO_TIME);
    } else {
      const s = await settle(() => check.run(ctx), ms);
      if (s.kind === 'timeout') result = failed(R_TIMEOUT);
      else if (s.kind === 'error') result = failed(s.error instanceof FetchError && s.error.kind === 'budget-exhausted' ? R_BUDGET : R_FAILED);
      else {
        let v: Validated | undefined;
        try {
          v = validateOutcome(check, s.value);
        } catch {
          v = undefined;
        }
        result = v
          ? { check, findings: v.findings, couldntTell: v.couldntTell.map((reason) => ({ checkId: id, group, reason })) }
          : failed(R_FAILED);
      }
    }
    emit({ type: 'check-done', checkId: id, findings: result.findings.length });
    return result;
  };

  // The speed group runs beside the rest; each lane is bounded. The fetcher itself spaces request starts.
  const speed = selected.filter((c) => c.meta.group === 'speed');
  const rest = selected.filter((c) => c.meta.group !== 'speed');
  const [speedResults, restResults] = await Promise.all([mapLimit(speed, SPEED_LANE, runOne), mapLimit(rest, REGULAR_LANE, runOne)]);
  const bySelection = new Map<Check, CheckResult>([...speedResults, ...restResults].map((r) => [r.check, r]));
  const results = selected.map((c) => bySelection.get(c)!);

  emit({ type: 'stage', stage: 'scoring' });
  const findings = results.flatMap((r) => r.findings).sort(
    (a, b) =>
      (SEVERITY_ORDER.get(a.severity) ?? 9) - (SEVERITY_ORDER.get(b.severity) ?? 9) ||
      (GROUP_ORDER.get(a.group) ?? 9) - (GROUP_ORDER.get(b.group) ?? 9) ||
      (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );
  const couldntTell = [...general, ...results.flatMap((r) => r.couldntTell)];
  if (tracked.budgetHit()) {
    couldntTell.push({ checkId: 'scan.budget', group: 'general', reason: `${R_BUDGET}, so some checks could not be completed` });
  }

  const score = computeScore(findings);
  const report = baseReport(target, snapshot, now, data.vulnIndex);
  report.wordpress = { detected: detection.detected, signals: detection.signals.map((s) => evidenceLine(s)) };
  report.score = { value: score.value, counts: score.counts };
  report.findings = findings;
  report.couldntTell = collapse(couldntTell);

  const items: DetectedItem[] = [];
  if (detection.detected) {
    const item: DetectedItem = { type: 'core', slug: 'wordpress' };
    if (core.version !== undefined) {
      item.version = cleanText(core.version, 40);
      if (core.source) item.versionSource = core.source;
      if (core.confidence) item.confidence = core.confidence;
    }
    items.push(item);
  }
  for (const e of found) {
    if (isPlaceholder(e)) continue; // seen but never looked up: counted as "not checked" in the notes, never listed as clean
    const item: DetectedItem = { type: e.type, slug: cleanText(e.slug, 64) };
    if (e.version !== undefined) {
      item.version = cleanText(e.version, 40);
      if (e.versionSource) item.versionSource = e.versionSource;
      if (e.confidence) item.confidence = e.confidence;
    }
    items.push(item);
  }
  report.detected = items;
  report.caching = detectCaching(snapshot.headers).map((c) => cleanText(c, 60));

  const notes: string[] = [];
  if (snapshot.finalUrl !== snapshot.requestedUrl) {
    notes.push(evidenceLine(`Audited ${snapshot.finalUrl} (${snapshot.requestedUrl} redirected there)`));
  }
  if (!detection.detected) {
    notes.push("This address doesn't look like WordPress; the checks were run because they were forced, so some results may not apply.");
  }
  for (const label of ['plugin', 'theme'] as const) {
    const n = coverageNote(label, found);
    if (n) notes.push(evidenceLine(n));
  }
  const used = requestsMade();
  notes.push(`Made ${used} request${used === 1 ? '' : 's'} to the site.`);
  report.notes = notes;
  return report;
}

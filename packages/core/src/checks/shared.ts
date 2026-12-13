import type { DetectedExtension } from '../detect/extensions.js';
import type { DirectoryEntry } from '../data/wporg.js';
import { mapLimit } from '../util/map-limit.js';
import type { CheckContext } from './types.js';
import { siteUrl } from '../target.js';
import { FetchError, type FetchResult } from '../net/safe-fetcher.js';
import { INVISIBLE } from '../render/sanitize.js';
import { PageSpeedError, type PageSpeedSummary } from '../data/pagespeed.js';

/** Text that came from the scanned site or a feed is data: control characters become spaces and the length is capped. */
export function cleanText(s: unknown, max = 100): string {
  let str: string;
  try {
    str = String(s);
  } catch {
    str = ''; // a null-prototype object or a throwing toString: nothing usable
  }
  const t = str
    // Bidi overrides/isolates and zero-width characters must not reach the JSON Report (same set the renderers strip).
    .replace(INVISIBLE, '')
    // Lone surrogates (unpaired halves of an astral character) are dropped; whole pairs are kept.
    .replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (t.length <= max) return t;
  // The cap is in UTF-16 units; never cut between the two halves of a pair.
  let cut = max;
  const last = t.charCodeAt(cut - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut--;
  return t.slice(0, Math.max(cut, 0)).trim();
}

export const MAX_EVIDENCE = 300;
/** One evidence line: cleaned and capped at 300 characters. */
export const evidenceLine = (s: unknown): string => cleanText(s, MAX_EVIDENCE);

export const noun = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`;

/** Placeholder entries (slug starts with "(") stand for extensions seen but never looked up. */
export const isPlaceholder = (e: DetectedExtension): boolean => e.slug.startsWith('(');

/** How many extensions a placeholder stands for: its reason starts with a count ("3 plugin folders ...", "5 more plugins ..."), else 1. */
export function placeholderCount(e: DetectedExtension): number {
  const m = /^(\d{1,6})\s/.exec(e.unresolvedReason ?? '');
  return m ? Number(m[1]) : 1;
}

/** "couldn't tell" text for placeholder entries of one type, or undefined when there are none. Never looks anything up. */
export function placeholderNote(list: DetectedExtension[], type: 'plugin' | 'theme'): string | undefined {
  const ph = list.filter((e) => e.type === type && isPlaceholder(e));
  if (ph.length === 0) return undefined;
  const n = ph.reduce((sum, e) => sum + placeholderCount(e), 0);
  const reasons = [...new Set(ph.map((e) => cleanText(e.unresolvedReason ?? 'not checked', 80)))];
  return evidenceLine(`${noun(n, type)} could not be checked (${reasons.join('; ')})`);
}

export function describeVersionSource(item: { versionSource?: string; confidence?: string }): string {
  const how =
    item.versionSource === 'readme'
      ? "readme.txt stable tag, the author's stable tag"
      : item.versionSource === 'style'
        ? 'style.css header'
        : item.versionSource === 'asset'
          ? 'inferred from page asset versions'
          : item.versionSource === 'generator'
            ? 'generator tag'
            : item.versionSource === 'feed'
              ? 'site feed'
              : item.versionSource === 'opml'
                ? 'links file'
                : 'detected';
  return item.confidence === 'inferred' ? `${how}; low confidence` : how;
}

export interface PluginLookup {
  ext: DetectedExtension;
  entry: DirectoryEntry;
}

/** One wordpress.org directory lookup per real plugin (never placeholders), shared between checks through the memo. */
export function lookupPlugins(ctx: CheckContext): Promise<PluginLookup[]> {
  return ctx.memo('wporg:plugins', async () => {
    const real = ctx.detected.plugins.filter((p) => !isPlaceholder(p));
    return mapLimit(real, 5, async (ext) => ({ ext, entry: await ctx.data.wporg.plugin(ext.slug) }));
  });
}

/** "couldn't tell" text for directory lookups that failed, or undefined when none did. */
export function lookupFailureNote(lookups: PluginLookup[]): string | undefined {
  const failed = lookups.flatMap((l) => (l.entry.status === 'error' ? [l.entry.reason] : []));
  if (failed.length === 0) return undefined;
  const reasons = [...new Set(failed.map((r) => cleanText(r, 60)))].slice(0, 3);
  return evidenceLine(`wordpress.org could not be reached for ${noun(failed.length, 'plugin')} (${reasons.join('; ')})`);
}

export type ProbeOutcome =
  | { kind: 'answer'; res: FetchResult }
  | { kind: 'absent' }
  | { kind: 'unknown'; why: 'budget' | 'error' | 'rate-limited' | 'server-error' | 'left-site' };

/**
 * One request to a path on the audited site, classified for exposure probes. Anything that is not a real answer
 * from the audited origin (fetch error, 429, 5xx, request budget used up, redirect to another host) is 'unknown',
 * which callers report as "couldn't tell", never as "not exposed". Callers must not keep or print `res.body`.
 */
export async function probeUrl(
  ctx: CheckContext,
  url: string,
  maxBytes: number,
  opts: { allowRedirect?: boolean } = {},
): Promise<ProbeOutcome> {
  let res: FetchResult;
  try {
    res = await ctx.fetcher.fetch(url, { maxBytes });
  } catch (e) {
    return { kind: 'unknown', why: e instanceof FetchError && e.kind === 'budget-exhausted' ? 'budget' : 'error' };
  }
  try {
    if (new URL(res.finalUrl).origin !== ctx.target.url.origin) return { kind: 'unknown', why: 'left-site' };
  } catch {
    return { kind: 'unknown', why: 'error' };
  }
  if (res.status === 429) return { kind: 'unknown', why: 'rate-limited' };
  if (res.status >= 500) return { kind: 'unknown', why: 'server-error' };
  // An answer reached through a redirect is not the probed file (a login page, the homepage): never evidence of exposure.
  if (!opts.allowRedirect && res.redirects.length > 0) return { kind: 'absent' };
  return { kind: 'answer', res };
}

/** Reason text when the homepage snapshot shows the site could not be read, so probes would prove nothing. */
export function snapshotBlockNote(ctx: CheckContext): string | undefined {
  const s = ctx.snapshot;
  if (s.blocked) return evidenceLine(`the site did not answer normally (${cleanText(s.blocked, 120)}), so nothing could be checked`);
  if (s.unreachable) return evidenceLine(`the homepage could not be read (${cleanText(s.unreachable, 120)}), so nothing could be checked`);
  return undefined;
}

/** The homepage's final URL when it parses, else undefined (callers treat that as "couldn't tell"). */
export function finalUrlOf(ctx: CheckContext): URL | undefined {
  try {
    return new URL(ctx.snapshot.finalUrl);
  } catch {
    return undefined;
  }
}

/** Response header by lowercase name from the homepage snapshot. Values are hostile text: clean before printing. */
export function snapshotHeader(ctx: CheckContext, name: string): string | undefined {
  const v = ctx.snapshot.headers[name.toLowerCase()];
  return typeof v === 'string' ? v : undefined;
}

export type PageSpeedResult = { ok: true; summary: PageSpeedSummary } | { ok: false; reason: string };

/**
 * The one PageSpeed run for this scan (memo key 'psi'), asked for the address that was requested. Never throws.
 * No client, a rate limit, a timeout or any failure is "couldn't tell" with a plain reason: never a score, never fine.
 */
export function getPageSpeed(ctx: CheckContext): Promise<PageSpeedResult> {
  return ctx.memo<PageSpeedResult>('psi', async () => {
    const client = ctx.data.pageSpeed;
    if (!client) return { ok: false, reason: 'speed checks were skipped (no PageSpeed key or client was set up)' };
    try {
      const summary = await client.run(ctx.target.url.href);
      if (typeof summary !== 'object' || summary === null) return { ok: false, reason: 'Google PageSpeed could not test this site' };
      return { ok: true, summary };
    } catch (e) {
      if (e instanceof PageSpeedError && e.kind === 'rate-limited') {
        return { ok: false, reason: 'Google PageSpeed was rate-limited; set a PageSpeed API key' };
      }
      return { ok: false, reason: 'Google PageSpeed could not test this site' };
    }
  });
}

/** A usable measurement: a finite number from 0 up to `max`. NaN, negative, infinite, huge or non-numbers are undefined. */
export function validMetric(v: unknown, max: number): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max ? v : undefined;
}
export const MAX_MS = 1e7;
export const MAX_BYTES = 1e10;

export const fmtSeconds = (ms: number): string => `${(ms / 1000).toFixed(ms >= 10_000 ? 0 : 1)} s`;
export const fmtBytes = (b: number): string => (b >= 1024 * 1024 ? `${(b / (1024 * 1024)).toFixed(1)} MB` : `${Math.round(b / 1024)} KB`);

export const LAB_NOTE = 'in a lab test (one simulated mobile run by Google PageSpeed, not what every visitor sees)';
/** Field data may be origin-level (Google falls back to the whole site when a page has too little data). */
export const FIELD_NOTE = 'in real-visitor data reported by Google, which may describe this site overall (origin) rather than only this page';

// ---- Search helpers ---------------------------------------------------------------------------

/** robots.txt answer: status 0 means no usable answer (failure, 429, 5xx, budget, left the site): "couldn't tell". */
export interface RobotsAnswer {
  status: number;
  body: string;
}
const ROBOTS_BYTES = 200_000;

/** robots.txt from the HOST ROOT (not the install folder), fetched once per scan (memo key 'robots'). Never throws. */
export function getRobots(ctx: CheckContext): Promise<RobotsAnswer> {
  return ctx.memo<RobotsAnswer>('robots', async () => {
    const r = await probeUrl(ctx, new URL('/robots.txt', ctx.target.url).href, ROBOTS_BYTES);
    if (r.kind === 'unknown') return { status: 0, body: '' };
    // A same-origin redirect is not the robots file.
    if (r.kind === 'absent') return { status: 404, body: '' };
    return { status: r.res.status, body: r.res.body.slice(0, ROBOTS_BYTES) };
  });
}

/** A made-up path inside the install folder that no real page should have. */
export const NOT_FOUND_PATH = 'wp-audit-not-found-probe-7f3a9c';

/** Status for a path that should not exist (memo key 'not-found'). 0 = no usable answer (failure, 429, 5xx, redirect, budget). Callers treat only 404/410 as clean. */
export function getNotFound(ctx: CheckContext): Promise<{ status: number }> {
  return ctx.memo<{ status: number }>('not-found', async () => {
    const r = await probeUrl(ctx, siteUrl(ctx.target, NOT_FOUND_PATH).href, 4096, { allowRedirect: true });
    if (r.kind !== 'answer' || r.res.redirects.length > 0) return { status: 0 };
    return { status: r.res.status };
  });
}

import { Transform, pipeline, type Readable } from 'node:stream';
import { z } from 'zod';
import parser from 'stream-json/parser.js';
import streamObject from 'stream-json/streamers/stream-object.js';
import { FeedError } from './wordfence-feed.js';
import { RANGE_BOUND_RE, compareVersionsSafe, rangeContains, type VersionRange } from './version.js';

export type { VersionRange } from './version.js';

export interface Notice {
  holder: 'defiant' | 'mitre';
  notice: string;
  license: string;
  licenseUrl: string;
}
export type Rating = 'None' | 'Low' | 'Medium' | 'High' | 'Critical';
export interface VulnRecord {
  id: string;
  title: string;
  ranges: VersionRange[];
  patchedVersions: string[];
  rating?: Rating;
  score?: number;
  cve?: string;
  recordLink: string;
  remediation?: string;
  noticeRefs: number[];
}
export interface VulnIndex {
  schemaVersion: 1;
  generatedAt: string;
  notices: Notice[];
  /** Keyed `${type}:${slug}`; WordPress core is 'core:wordpress'. */
  records: Record<string, VulnRecord[]>;
}
export interface VulnMatch {
  record: VulnRecord;
  /** Lowest patched version above the item's version. */
  fixedIn?: string;
}

// ---- Named limits (the feed is untrusted and large) -------------------------------------------
export const MAX_FEED_BYTES = 512 * 1024 * 1024; // reported size ~117 MB; fail rather than truncate
export const MAX_FEED_RECORDS = 250_000;
export const MAX_INDEX_ENTRIES = 500_000; // component entries across all keys
export const MAX_SOFTWARE_PER_RECORD = 5000; // beyond this the build FAILS (never skips the record)
export const MAX_RANGES_PER_SOFTWARE = 50;
export const MAX_PATCHED_VERSIONS = 50;
export const MAX_NOTICES = 200; // distinct notice texts; beyond this the build FAILS (never skips records)
export const MAX_RECORDS_PER_KEY = 10_000; // same limit parseIndex enforces
export const MAX_INVALID_FRACTION = 0.01;
export const MAX_INVALID_ABSOLUTE = 500;
const MAX_TITLE = 300;
const MAX_REMEDIATION = 500;

const LINK_BASE = 'https://www.wordfence.com/threat-intel/vulnerabilities';
const SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,10}$/;

const clean = (s: string, max: number): string =>
  s.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

// ---- The slim index (what is stored and shipped): strict, so nothing extra can ride along ------
const bound = z.string().regex(RANGE_BOUND_RE);
const rangeSchema = z.strictObject({ from: bound, fromInclusive: z.boolean(), to: bound, toInclusive: z.boolean() });
const noticeSchema = z.strictObject({
  holder: z.enum(['defiant', 'mitre']),
  notice: z.string().min(1).max(300),
  license: z.string().min(1).max(2000),
  licenseUrl: z.string().max(300).regex(/^https:\/\/[^\s]+$/),
});
const recordSchema = z.strictObject({
  id: z.string().regex(ID_RE),
  title: z.string().max(MAX_TITLE),
  ranges: z.array(rangeSchema).min(1).max(MAX_RANGES_PER_SOFTWARE),
  patchedVersions: z.array(z.string().max(64)).max(MAX_PATCHED_VERSIONS),
  rating: z.enum(['None', 'Low', 'Medium', 'High', 'Critical']).optional(),
  score: z.number().min(0).max(10).optional(),
  cve: z.string().regex(CVE_RE).optional(),
  recordLink: z.string().max(300).startsWith(`${LINK_BASE}/`),
  remediation: z.string().max(MAX_REMEDIATION).optional(),
  noticeRefs: z.array(z.number().int().nonnegative()).max(MAX_NOTICES),
});
const indexSchema = z
  .strictObject({
    schemaVersion: z.literal(1),
    generatedAt: z.string().max(40),
    notices: z.array(noticeSchema).max(MAX_NOTICES),
    records: z.record(z.string().regex(/^(?:core|plugin|theme):[a-z0-9][a-z0-9._-]{0,99}$/), z.array(recordSchema).max(MAX_RECORDS_PER_KEY)),
  })
  .superRefine((idx, ctx) => {
    for (const [key, recs] of Object.entries(idx.records)) {
      for (const r of recs) {
        if (r.noticeRefs.some((n) => n >= idx.notices.length)) {
          ctx.addIssue({ code: 'custom', message: `dangling notice ref in ${key}` });
          continue;
        }
        // Attribution is a licence condition: Defiant on every record, MITRE whenever CVE data is shown.
        const holders = new Set(r.noticeRefs.map((n) => idx.notices[n]!.holder));
        if (!holders.has('defiant')) ctx.addIssue({ code: 'custom', message: `record in ${key} has no Defiant notice` });
        if (r.cve !== undefined && !holders.has('mitre')) ctx.addIssue({ code: 'custom', message: `CVE record in ${key} has no MITRE notice` });
      }
    }
  });

/** Zod-validated; throws on a wrong shape (extra fields included). */
export function parseIndex(json: unknown): VulnIndex {
  return indexSchema.parse(json) as VulnIndex;
}

// ---- Feed records (untrusted input, validated field by field) ----------------------------------
const optional = <T extends z.ZodType>(s: T) => s.optional().catch(undefined);
const copyright = z.object({ notice: z.string().min(1).max(1000), license: z.string().min(1).max(5000), license_url: z.string().max(500) }).loose();
const feedRecordSchema = z
  .object({
    id: z.string(),
    title: z.string(),
    software: z.array(z.unknown()),
    informational: optional(z.boolean()),
    published: z.unknown(),
    references: optional(z.array(z.unknown()).max(200)),
    cvss: optional(z.object({ score: optional(z.number()), rating: optional(z.string().max(40)) }).loose()),
    cve: optional(z.string().max(40).nullable()),
    remediation: optional(z.string().max(5000).nullable()),
    copyrights: optional(z.object({ defiant: optional(copyright), mitre: optional(copyright) }).loose()),
  })
  .loose();
const softwareSchema = z
  .object({
    type: z.string().max(30),
    slug: z.string().max(200),
    affected_versions: z.unknown(),
    patched_versions: optional(z.array(z.unknown()).max(500)),
  })
  .loose();
const rangeInSchema = z
  .object({
    from_version: z.unknown(),
    from_inclusive: optional(z.boolean()),
    to_version: z.unknown(),
    to_inclusive: optional(z.boolean()),
  })
  .loose();

export interface BuildStats {
  recordsSeen: number;
  recordsIndexed: number;
  /** Records skipped, by reason. */
  skipped: Record<string, number>;
  /** Software entries inside otherwise good records that were dropped. */
  skippedSoftware?: number;
  /** Range bounds that could not be read and were stored as '?' (matches there become "couldn't tell"). */
  unparseableRanges?: number;
}
export interface BuildLimits {
  maxFeedBytes?: number;
  maxRecords?: number;
  maxInvalidFraction?: number;
  maxInvalidAbsolute?: number;
}

function normBound(v: unknown, stats: BuildStats): string {
  if (typeof v === 'string') {
    const t = v.trim();
    if (t === '*') return '*';
    if (RANGE_BOUND_RE.test(t) && t !== '?' && compareVersionsSafe(t, '0') !== 'unknown') return t;
  }
  stats.unparseableRanges = (stats.unparseableRanges ?? 0) + 1;
  return '?';
}

/** Catch-all "can't tell" range: every version of the component becomes 'uncertain'. */
const SENTINEL_RANGE: VersionRange = { from: '?', fromInclusive: true, to: '?', toInclusive: true };

/**
 * Never drops information silently: an unreadable entry, an overflow past the cap, or no entries at
 * all ends with the sentinel as the last kept range, so the component reads "couldn't tell".
 */
function rangesOf(av: unknown, stats: BuildStats): VersionRange[] {
  const entries = Array.isArray(av) ? av : av && typeof av === 'object' ? Object.values(av) : [];
  const out: VersionRange[] = [];
  let lossy = entries.length === 0;
  for (const e of entries) {
    const p = rangeInSchema.safeParse(e);
    if (!p.success) {
      lossy = true;
      continue;
    }
    out.push({
      from: normBound(p.data.from_version, stats),
      fromInclusive: p.data.from_inclusive ?? true, // wider is the safe side
      to: normBound(p.data.to_version, stats),
      toInclusive: p.data.to_inclusive ?? true,
    });
  }
  if (out.length > MAX_RANGES_PER_SOFTWARE) lossy = true;
  if (!lossy) return out;
  stats.unparseableRanges = (stats.unparseableRanges ?? 0) + 1;
  return [...out.slice(0, MAX_RANGES_PER_SOFTWARE - 1), SENTINEL_RANGE];
}

function recordLinkOf(references: unknown[] | undefined, id: string): string {
  for (const r of references ?? []) {
    if (typeof r !== 'string' || r.length > 300) continue;
    if (!r.includes('wordfence.com/threat-intel/vulnerabilities')) continue;
    try {
      const u = new URL(r);
      // Validate as a URL, not a substring: right scheme, host and path, no credentials.
      if (u.protocol !== 'https:' || u.hostname !== 'www.wordfence.com' || u.username || u.password || u.port) continue;
      if (!u.pathname.startsWith('/threat-intel/vulnerabilities/')) continue;
      if (!/^[\x21-\x7e]+$/.test(r)) continue;
      return u.href;
    } catch {
      /* next */
    }
  }
  return `${LINK_BASE}/id/${id}`;
}

const RATINGS = new Map<string, Rating>([
  ['none', 'None'],
  ['low', 'Low'],
  ['medium', 'Medium'],
  ['high', 'High'],
  ['critical', 'Critical'],
]);

class Builder {
  readonly notices: Notice[] = [];
  readonly records = new Map<string, VulnRecord[]>();
  entries = 0;
  constructor(readonly stats: BuildStats) {}

  skip(reason: string): void {
    this.stats.skipped[reason] = (this.stats.skipped[reason] ?? 0) + 1;
  }

  private noticeIndex(holder: Notice['holder'], c: z.infer<typeof copyright>): number | undefined {
    const n: Notice = { holder, notice: clean(c.notice, 300), license: clean(c.license, 2000), licenseUrl: c.license_url.trim() };
    if (!n.notice || !n.license || !noticeSchema.safeParse(n).success) return undefined;
    const i = this.notices.findIndex((x) => x.holder === holder && x.notice === n.notice && x.license === n.license);
    if (i >= 0) return i;
    if (this.notices.length >= MAX_NOTICES) throw new FeedError('too-large');
    this.notices.push(n);
    return this.notices.length - 1;
  }

  add(raw: unknown): void {
    this.stats.recordsSeen++;
    const p = feedRecordSchema.safeParse(raw);
    if (!p.success) return this.skip('invalid-record');
    const r = p.data;
    if (r.informational === true) return this.skip('informational');
    if (r.published === null) return this.skip('unpublished');
    if (!ID_RE.test(r.id)) return this.skip('invalid-id');
    if (r.software.length > MAX_SOFTWARE_PER_RECORD) throw new FeedError('too-large');

    // Attribution is part of the licence: a record we cannot attribute is not republished.
    const defiant = r.copyrights?.defiant ? this.noticeIndex('defiant', r.copyrights.defiant) : undefined;
    if (defiant === undefined) return this.skip('no-notice');
    const noticeRefs = [defiant];
    let cve = typeof r.cve === 'string' && CVE_RE.test(r.cve.trim()) ? r.cve.trim() : undefined;
    if (cve) {
      const mitre = r.copyrights?.mitre ? this.noticeIndex('mitre', r.copyrights.mitre) : undefined;
      if (mitre === undefined) cve = undefined; // no CVE data without its MITRE notice
      else noticeRefs.push(mitre);
    }

    const rating = RATINGS.get((r.cvss?.rating ?? '').toLowerCase());
    const score = typeof r.cvss?.score === 'number' && r.cvss.score >= 0 && r.cvss.score <= 10 ? r.cvss.score : undefined;
    const remediation = typeof r.remediation === 'string' && clean(r.remediation, MAX_REMEDIATION) ? clean(r.remediation, MAX_REMEDIATION) : undefined;
    const base = {
      id: r.id,
      title: clean(r.title, MAX_TITLE),
      ...(rating ? { rating } : {}),
      ...(score !== undefined ? { score } : {}),
      ...(cve ? { cve } : {}),
      recordLink: recordLinkOf(r.references, r.id),
      ...(remediation ? { remediation } : {}),
      noticeRefs,
    };

    const staged: [string, VulnRecord][] = [];
    for (const sw of r.software) {
      const s = softwareSchema.safeParse(sw);
      const type = s.success ? s.data.type.trim().toLowerCase() : '';
      const slug = s.success ? s.data.slug.trim().toLowerCase() : '';
      if (!s.success || (type !== 'plugin' && type !== 'theme' && type !== 'core') || (type !== 'core' && !SLUG_RE.test(slug))) {
        this.stats.skippedSoftware = (this.stats.skippedSoftware ?? 0) + 1;
        continue;
      }
      const ranges = rangesOf(s.data.affected_versions, this.stats);
      const patched = (s.data.patched_versions ?? [])
        .filter((v): v is string => typeof v === 'string' && v.length <= 64 && compareVersionsSafe(v, '0') !== 'unknown')
        .slice(0, MAX_PATCHED_VERSIONS);
      staged.push([type === 'core' ? 'core:wordpress' : `${type}:${slug}`, { ...base, ranges, patchedVersions: patched }]);
    }
    if (staged.length === 0) return this.skip('no-valid-software');
    if (this.entries + staged.length > MAX_INDEX_ENTRIES) throw new FeedError('too-large');
    for (const [key, rec] of staged) {
      const list = this.records.get(key);
      if (list && list.length >= MAX_RECORDS_PER_KEY) throw new FeedError('too-large');
      if (list) list.push(rec);
      else this.records.set(key, [rec]);
    }
    this.entries += staged.length;
    this.stats.recordsIndexed++;
  }
}

/** Fails when too many records/software entries could not be read: partial schema drift must be loud. */
function checkDrift(stats: BuildStats, limits: BuildLimits): void {
  const maxFraction = limits.maxInvalidFraction ?? MAX_INVALID_FRACTION;
  const maxAbsolute = limits.maxInvalidAbsolute ?? MAX_INVALID_ABSOLUTE;
  const k = stats.skipped;
  const invalid = (k['invalid-record'] ?? 0) + (k['invalid-id'] ?? 0) + (k['no-valid-software'] ?? 0) + (k['no-notice'] ?? 0) + (stats.skippedSoftware ?? 0);
  const considered = stats.recordsSeen - (k['informational'] ?? 0) - (k['unpublished'] ?? 0);
  if (invalid > 0 && (invalid > maxAbsolute || invalid / Math.max(considered, 1) > maxFraction)) {
    throw new FeedError('schema-drift', `${invalid} of ${considered} records could not be read`);
  }
}

function toFeedError(e: unknown): FeedError {
  if (e instanceof FeedError) return e;
  const x = e as { name?: unknown; code?: unknown; cause?: { name?: unknown } } | null;
  const names = [x?.name, x?.cause?.name];
  if (names.includes('TimeoutError') || names.includes('AbortError') || x?.code === 'ABORT_ERR') return new FeedError('timeout');
  return new FeedError('malformed');
}

/**
 * Streams the Production feed (an object keyed by record id) through stream-json one record at a
 * time, so memory stays flat whatever the feed size. Fails (FeedError) rather than truncating when a
 * limit is hit: a partial index would read as "not affected".
 */
export async function buildIndex(
  feed: NodeJS.ReadableStream,
  now: Date = new Date(),
  stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} },
  limits: BuildLimits = {},
): Promise<VulnIndex> {
  const maxBytes = limits.maxFeedBytes ?? MAX_FEED_BYTES;
  const maxRecords = limits.maxRecords ?? MAX_FEED_RECORDS;
  let bytes = 0;
  const counter = new Transform({
    transform(chunk: Buffer | string, _enc, cb) {
      bytes += typeof chunk === 'string' ? Buffer.byteLength(chunk) : chunk.length;
      if (bytes > maxBytes) cb(new FeedError('too-large'));
      else cb(null, chunk);
    },
  });
  const objects = streamObject.asStream();
  const parsed = parser.asStream();
  const builder = new Builder(stats);
  let pipeError: unknown;
  pipeline(feed as Readable, counter, parsed, objects, (err) => {
    pipeError = err;
  });
  try {
    for await (const item of objects as AsyncIterable<{ key: string; value: unknown }>) {
      if (stats.recordsSeen >= maxRecords) throw new FeedError('too-large');
      builder.add(item.value);
    }
  } catch (e) {
    throw toFeedError(e);
  } finally {
    for (const s of [feed as Readable, counter, parsed, objects]) s.destroy?.();
  }
  if (pipeError) throw toFeedError(pipeError);
  checkDrift(stats, limits);
  if (builder.stats.recordsIndexed === 0) throw new FeedError('empty');
  return {
    schemaVersion: 1,
    generatedAt: now.toISOString(),
    notices: builder.notices,
    records: Object.fromEntries(builder.records),
  };
}

// ---- Matching -----------------------------------------------------------------------------------
export interface DetailedMatch {
  matches: VulnMatch[];
  /** Records whose range could not be decided (an unreadable bound): "couldn't tell", not "not affected". */
  uncertain: VulnRecord[];
  /** The item's own version is unreadable, so nothing could be decided. */
  versionUnreadable: boolean;
}

export function matchVulnerabilitiesDetailed(
  index: VulnIndex,
  item: { type: 'core' | 'plugin' | 'theme'; slug: string; version: string },
): DetailedMatch {
  const result: DetailedMatch = { matches: [], uncertain: [], versionUnreadable: false };
  if (compareVersionsSafe(item.version, '0') === 'unknown') {
    result.versionUnreadable = true;
    return result;
  }
  const key = item.type === 'core' ? 'core:wordpress' : `${item.type}:${String(item.slug).trim().toLowerCase()}`;
  const list = Object.hasOwn(index.records, key) ? index.records[key]! : [];
  for (const record of list) {
    let any: boolean | 'unknown' = false;
    for (const range of record.ranges) {
      const c = rangeContains(item.version, range);
      if (c === true) {
        any = true;
        break;
      }
      if (c === 'unknown') any = 'unknown';
    }
    if (any === true) result.matches.push({ record, fixedIn: fixedIn(record, item.version) });
    else if (any === 'unknown') result.uncertain.push(record);
  }
  return result;
}

function fixedIn(record: VulnRecord, version: string): string | undefined {
  let best: string | undefined;
  for (const p of record.patchedVersions) {
    if (compareVersionsSafe(p, version) !== 1) continue;
    if (best === undefined || compareVersionsSafe(p, best) === -1) best = p;
  }
  return best;
}

/**
 * WARNING: returns [] when the answer is unknown (unreadable installed version, or only records with
 * an unreadable range). Checks MUST use matchVulnerabilitiesDetailed and map `uncertain` and
 * `versionUnreadable` to "couldn't tell"; this is the plain brief signature only.
 */
export function matchVulnerabilities(
  index: VulnIndex,
  item: { type: 'core' | 'plugin' | 'theme'; slug: string; version: string },
): VulnMatch[] {
  return matchVulnerabilitiesDetailed(index, item).matches.map((m) => (m.fixedIn === undefined ? { record: m.record } : m));
}

/** Defiant, plus MITRE when the record has a CVE. Renderers must show these with the record link. */
export function noticesFor(index: VulnIndex, record: VulnRecord): Notice[] {
  return record.noticeRefs.map((i) => index.notices[i]).filter((n): n is Notice => n !== undefined);
}

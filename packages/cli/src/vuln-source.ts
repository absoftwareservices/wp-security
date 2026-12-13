import { randomBytes } from 'node:crypto';
import { chmod, lstat, mkdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import {
  buildIndex,
  FEED_TIMEOUT_MS,
  FeedError,
  FeedRateLimitedError,
  fetchWordfenceFeed,
  parseIndex,
  USER_AGENT,
  type BuildStats,
  type VulnIndex,
} from '@absoftware/wp-audit-core';
import { UsageError } from './options.js';

const CACHE_FILE = 'vuln-index.json';
const CACHE_MAX_AGE_MS = 24 * 3600_000;
const FUTURE_SLACK_MS = 5 * 60_000;
const MAX_REDIRECTS = 3;
/** Cap for a built index read from disk or downloaded (the feed it is built from is capped separately in core). */
export const MAX_INDEX_BYTES = 256 * 1024 * 1024;

const NOTE_NONE =
  'No vulnerability data: pass --vuln-index <file-or-https-url> or set WORDFENCE_API_KEY. Vulnerability checks will be reported as "couldn\'t tell".';

export interface ResolveOptions {
  vulnIndex?: string;
  env: Record<string, string | undefined>;
  cacheDir: string;
  now: Date;
  http?: typeof fetch;
  /** Tests only. */
  maxIndexBytes?: number;
  feedTimeoutMs?: number;
}

export interface Resolved {
  index?: VulnIndex;
  note?: string;
}

function validate(json: unknown, what: string): VulnIndex {
  try {
    return parseIndex(json);
  } catch {
    throw new UsageError(`${what} is not a valid vulnerability index`);
  }
}

function parseJson(text: string, what: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new UsageError(`${what} is not valid JSON`);
  }
}

async function loadFile(path: string, max: number): Promise<VulnIndex> {
  let text: string;
  try {
    const s = await stat(path);
    if (!s.isFile()) throw new Error('not a file');
    if (s.size > max) throw new UsageError('the --vuln-index file is larger than the size limit');
    text = await readFile(path, 'utf8');
  } catch (e) {
    if (e instanceof UsageError) throw e;
    throw new UsageError('the --vuln-index file could not be read');
  }
  return validate(parseJson(text, 'the --vuln-index file'), 'the --vuln-index file');
}

/** https only; redirects are followed by hand and must stay on https. Sends no credentials of any kind (and never the Wordfence key). */
async function loadUrl(start: string, http: typeof fetch, max: number, timeoutMs: number): Promise<VulnIndex> {
  const fail = (m: string): UsageError => new UsageError(`could not download the --vuln-index address: ${m}`);
  const signal = AbortSignal.timeout(timeoutMs);
  let url = start;
  try {
    for (let hop = 0; ; hop++) {
      const res = await http(url, { method: 'GET', redirect: 'manual', credentials: 'omit', headers: { accept: 'application/json', 'user-agent': USER_AGENT }, signal });
      if (res.status >= 300 && res.status < 400) {
        void res.body?.cancel().catch(() => {});
        const loc = res.headers.get('location');
        if (!loc || hop >= MAX_REDIRECTS) throw fail('too many redirects');
        const next = new URL(loc, url);
        if (next.protocol !== 'https:') throw fail('a redirect to a non-https address was refused');
        url = next.href;
        continue;
      }
      if (res.status !== 200) {
        void res.body?.cancel().catch(() => {});
        throw fail(`the server answered ${res.status}`);
      }
      if (!res.body) throw fail('empty response');
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > max) {
          void reader.cancel().catch(() => {});
          throw fail('the response is larger than the size limit');
        }
        chunks.push(value);
      }
      const text = Buffer.concat(chunks).toString('utf8');
      return validate(parseJson(text, 'the downloaded index'), 'the downloaded index');
    }
  } catch (e) {
    if (e instanceof UsageError) throw e;
    throw fail('the request failed or timed out');
  }
}

/** Group- or world-writable: anyone else could have replaced what is in it. (Not meaningful on Windows.) */
const othersCanWrite = (mode: number): boolean => process.platform !== 'win32' && (mode & 0o022) !== 0;

async function readCache(file: string, now: Date, max: number): Promise<VulnIndex | undefined> {
  try {
    const d = await lstat(dirname(file));
    if (!d.isDirectory() || othersCanWrite(d.mode)) return undefined; // a symbolic link, or a folder others can write to: not trusted
    const l = await lstat(file);
    if (!l.isFile() || l.size > max || othersCanWrite(l.mode)) return undefined; // symbolic links, oversized and others-writable files are never trusted
    const index = parseIndex(JSON.parse(await readFile(file, 'utf8')));
    const at = Date.parse(index.generatedAt);
    if (!Number.isFinite(at)) return undefined;
    const age = now.getTime() - at;
    return age >= -FUTURE_SLACK_MS && age < CACHE_MAX_AGE_MS ? index : undefined;
  } catch {
    return undefined; // missing, corrupt, old schema: rebuild
  }
}

/**
 * Makes the cache folder private. A symbolic link is refused (the folder itself is never followed). A folder we created is
 * set to 0700, and so is an existing one that belongs to the current user (mkdir's mode does not touch an existing folder);
 * a failure to chmod is ignored, but a folder others can still write to is refused.
 */
async function prepareCacheDir(dir: string): Promise<void> {
  let created = false;
  try {
    const l = await lstat(dir);
    if (l.isSymbolicLink() || !l.isDirectory()) throw new Error('unsafe cache folder');
  } catch (e) {
    if ((e as { code?: unknown })?.code !== 'ENOENT') throw e;
    await mkdir(dir, { recursive: true, mode: 0o700 });
    created = true;
  }
  const l = await lstat(dir);
  if (l.isSymbolicLink() || !l.isDirectory()) throw new Error('unsafe cache folder');
  if (process.platform === 'win32') return;
  const mine = typeof process.getuid === 'function' && l.uid === process.getuid();
  if ((created || mine) && (l.mode & 0o777) !== 0o700) await chmod(dir, 0o700).catch(() => {});
  if (othersCanWrite((await lstat(dir)).mode)) throw new Error('cache folder is writable by others');
}

/** Atomic: a private temp file in the same directory, then rename. Directory 0700, file 0600. */
async function writeCache(dir: string, file: string, index: VulnIndex): Promise<void> {
  await prepareCacheDir(dir);
  const tmp = `${file}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    await writeFile(tmp, JSON.stringify(index), { flag: 'wx', mode: 0o600 });
    await rename(tmp, file);
  } catch (e) {
    await unlink(tmp).catch(() => {});
    throw e;
  }
}

function gapsNote(stats: BuildStats): string | undefined {
  const records = Object.values(stats.skipped).reduce((a, b) => a + b, 0);
  const software = stats.skippedSoftware ?? 0;
  const ranges = stats.unparseableRanges ?? 0;
  if (records + software + ranges === 0) return undefined;
  const parts: string[] = [];
  if (records > 0) parts.push(`${records} record${records === 1 ? '' : 's'} skipped`);
  if (software > 0) parts.push(`${software} software entr${software === 1 ? 'y' : 'ies'} skipped`);
  if (ranges > 0) parts.push(`${ranges} version range${ranges === 1 ? '' : 's'} unreadable (matches there become "couldn't tell")`);
  return `Wordfence data has gaps: ${parts.join(', ')}.`;
}

/**
 * Where the vulnerability index comes from: `--vuln-index` (a user error if it fails: the person asked for it),
 * else the user's WORDFENCE_API_KEY (24 h cache; any failure is a plain note and the audit continues without),
 * else none. The key goes only to the fixed Wordfence feed address, and nothing here ever prints or stores it.
 */
export async function resolveVulnIndex(opts: ResolveOptions): Promise<Resolved> {
  const http = opts.http ?? fetch;
  const max = opts.maxIndexBytes ?? MAX_INDEX_BYTES;

  if (opts.vulnIndex !== undefined) {
    const v = opts.vulnIndex;
    if (/^https:\/\//i.test(v)) return { index: await loadUrl(v, http, max, opts.feedTimeoutMs ?? FEED_TIMEOUT_MS) };
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) throw new UsageError('--vuln-index accepts a file path or an https address only');
    return { index: await loadFile(v, max) };
  }

  const key = (opts.env.WORDFENCE_API_KEY ?? '').trim();
  if (key === '') return { note: NOTE_NONE };

  const file = join(opts.cacheDir, CACHE_FILE);
  const cached = await readCache(file, opts.now, max);
  if (cached) return { index: cached };

  const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
  let index: VulnIndex;
  try {
    const stream = await fetchWordfenceFeed(key, http, opts.feedTimeoutMs);
    index = await buildIndex(stream, opts.now, stats);
  } catch (e) {
    // Only fixed texts: a FeedError message is fixed in core; nothing from the response, the URL or the key is passed on.
    if (e instanceof FeedRateLimitedError) return { note: 'Wordfence rate limit reached (HTTP 429); continuing without vulnerability data.' };
    if (e instanceof FeedError) return { note: `${e.message}; continuing without vulnerability data.` };
    return { note: 'The Wordfence feed could not be processed; continuing without vulnerability data.' };
  }

  const notes: string[] = [];
  const gaps = gapsNote(stats);
  if (gaps) notes.push(gaps);
  try {
    await writeCache(opts.cacheDir, file, index);
  } catch {
    notes.push('The vulnerability data could not be saved to the cache, so it will be downloaded again next time.');
  }
  return notes.length > 0 ? { index, note: notes.join(' ') } : { index };
}

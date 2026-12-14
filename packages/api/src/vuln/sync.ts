import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  buildIndex,
  FeedError,
  FeedRateLimitedError,
  fetchWordfenceFeed,
  parseIndex,
  type VulnIndex,
} from '@absoftware/wp-audit-core';
import type { Store } from '../db/store.js';
import type { VulnSource } from '../scans/service.js';

const FILE = 'vuln-index.json';
const NEXT_KEY = 'vuln.nextAttemptAt';
const COUNT_KEY = 'vuln.rateLimitCount';
const HOUR_MS = 3600_000;
const MAX_BACKOFF_MS = 12 * HOUR_MS;

export interface SnapshotHolder extends VulnSource {
  current(): VulnIndex | undefined;
  load(): Promise<void>;
  /** Stores the index and its serialised JSON (made once here, so the public route never parses or stringifies). */
  replace(index: VulnIndex, json?: string): void;
  /** The validated serialised snapshot, as served by the public index route. */
  json(): string | undefined;
  updatedAt(): string | undefined;
}

/** Holds the in-memory snapshot. A scan reads `current()` once at job start, so a swap never touches a running scan. */
export function createSnapshotHolder(dir: string): SnapshotHolder {
  let index: VulnIndex | undefined;
  let serialised: string | undefined;
  return {
    current: () => index,
    async load() {
      try {
        // Only the final file is read: a leftover `.tmp` from a crash is never trusted.
        const text = await readFile(join(dir, FILE), 'utf8');
        index = parseIndex(JSON.parse(text));
        serialised = text;
      } catch {
        index = undefined; // missing or invalid: stay empty
        serialised = undefined;
      }
    },
    replace(next, json) {
      serialised = json ?? JSON.stringify(next);
      index = next;
    },
    json: () => serialised,
    updatedAt: () => index?.generatedAt,
  };
}

export function snapshotAgeDays(holder: Pick<SnapshotHolder, 'updatedAt'>, now: Date): number | undefined {
  const at = holder.updatedAt();
  if (at === undefined) return undefined;
  const ms = Date.parse(at);
  if (!Number.isFinite(ms)) return undefined;
  return Math.max(0, (now.getTime() - ms) / 86_400_000);
}

export type VulnSyncResult = { status: 'updated' | 'skipped_no_key' | 'rate_limited' | 'failed'; retryAfterSec?: number };

export interface VulnSyncDeps {
  key: string | undefined;
  dir: string;
  holder: SnapshotHolder;
  store: Store;
  feed?: typeof fetchWordfenceFeed;
  now?: () => Date;
  alert: (msg: string) => void;
}

/**
 * Downloads the Production feed through core, builds the index, validates it, then renames it over the live file
 * and swaps the holder. Any failure leaves the previous file and in-memory snapshot untouched. The key goes only
 * to core's fetch; nothing here returns, throws, logs or alerts anything derived from it (alert texts are fixed).
 */
export async function runVulnSync(deps: VulnSyncDeps): Promise<VulnSyncResult> {
  const now = deps.now ?? (() => new Date());
  const alert = (msg: string): void => {
    try {
      deps.alert(msg);
    } catch {
      // a broken alert channel must not break the sync
    }
  };
  const final = join(deps.dir, FILE);
  const tmp = `${final}.tmp`;
  let t = 0;
  let swapped = false;
  try {
    const key = deps.key?.trim() ?? '';
    if (key === '') return { status: 'skipped_no_key' };

    t = now().getTime();
    const next = Date.parse(deps.store.getMeta(NEXT_KEY) ?? '');
    if (Number.isFinite(next) && next > t) return { status: 'rate_limited', retryAfterSec: Math.ceil((next - t) / 1000) };

    const stream = await (deps.feed ?? fetchWordfenceFeed)(key);
    const index = await buildIndex(stream, now());
    await mkdir(deps.dir, { recursive: true });
    const text = JSON.stringify(index);
    await writeFile(tmp, text, { mode: 0o600 }); // overwrites any leftover tmp
    const validated = parseIndex(JSON.parse(await readFile(tmp, 'utf8')));
    await rename(tmp, final);
    deps.holder.replace(validated, text);
    swapped = true;
    try {
      deps.store.setMeta(COUNT_KEY, '0');
      deps.store.setMeta(NEXT_KEY, '');
    } catch {
      // the swap is done and wins; a stale backoff record only delays the next attempt
    }
    return { status: 'updated' };
  } catch (e) {
    if (swapped) return { status: 'updated' };
    await unlink(tmp).catch(() => {});
    if (e instanceof FeedRateLimitedError) {
      let backoff = HOUR_MS;
      try {
        const n = Number(deps.store.getMeta(COUNT_KEY) ?? '0') + 1;
        backoff = Math.min(HOUR_MS * 2 ** (n - 1), MAX_BACKOFF_MS);
        deps.store.setMeta(COUNT_KEY, String(n));
        deps.store.setMeta(NEXT_KEY, new Date(t + backoff).toISOString());
      } catch {
        // could not record the backoff; still report it
      }
      return { status: 'rate_limited', retryAfterSec: backoff / 1000 };
    }
    // FeedError.kind is a fixed enum; anything else is reported as 'unknown'. No error text is forwarded.
    const kind = e instanceof FeedError ? e.kind : 'unknown';
    alert(`Wordfence vulnerability sync failed (${kind}); the last good snapshot is still in use.`);
    return { status: 'failed' };
  }
}

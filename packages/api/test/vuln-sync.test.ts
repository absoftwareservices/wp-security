import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { FeedError, FeedRateLimitedError, parseIndex, type fetchWordfenceFeed } from '@absoftware/wp-audit-core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { openStore } from '../src/db/store.js';
import { createSnapshotHolder, runVulnSync, snapshotAgeDays } from '../src/vuln/sync.js';

const KEY = 'wf-test-key-SECRET-123';
const sample = readFileSync(new URL('../../core/test/fixtures/wordfence-feed.sample.json', import.meta.url), 'utf8');
const feedOf = (text: string): typeof fetchWordfenceFeed => async () => Readable.from([Buffer.from(text)]);

let dir: string;
let clock: Date;
const now = () => clock;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'wpa-vuln-'));
  clock = new Date('2026-12-13T10:00:00.000Z');
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function setup() {
  const holder = createSnapshotHolder(dir);
  const store = openStore(':memory:', now);
  const alerts: string[] = [];
  const run = (feed: typeof fetchWordfenceFeed, ...k: Array<string | undefined>) =>
    runVulnSync({ key: k.length > 0 ? k[0] : KEY, dir, holder, store, feed, now, alert: (m) => alerts.push(m) });
  return { holder, store, alerts, run };
}

describe('runVulnSync', () => {
  it('writes the file, swaps the holder and records updatedAt', async () => {
    const { holder, run } = setup();
    expect(holder.current()).toBeUndefined();
    const r = await run(feedOf(sample));
    expect(r.status).toBe('updated');
    expect(holder.current()).toBeDefined();
    expect(holder.updatedAt()).toBe(clock.toISOString());
    parseIndex(JSON.parse(readFileSync(join(dir, 'vuln-index.json'), 'utf8')));
    expect(existsSync(join(dir, 'vuln-index.json.tmp'))).toBe(false);
    // a fresh holder loads it
    const h2 = createSnapshotHolder(dir);
    await h2.load();
    expect(h2.updatedAt()).toBe(clock.toISOString());
  });

  it.each([
    ['malformed', '{"a": {'],
    ['schema-drift', JSON.stringify(Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`r${i}`, { id: i }])))],
  ])('keeps the old snapshot on %s', async (_n, bad) => {
    const { holder, run } = setup();
    await run(feedOf(sample));
    const before = readFileSync(join(dir, 'vuln-index.json'), 'utf8');
    const prev = holder.current();
    clock = new Date(clock.getTime() + 86_400_000);
    const r = await run(feedOf(bad));
    expect(r.status).toBe('failed');
    expect(holder.current()).toBe(prev);
    expect(readFileSync(join(dir, 'vuln-index.json'), 'utf8')).toBe(before);
    expect(existsSync(join(dir, 'vuln-index.json.tmp'))).toBe(false);
  });

  it('keeps the old snapshot when the feed throws too-large', async () => {
    const { holder, run, alerts } = setup();
    await run(feedOf(sample));
    const prev = holder.current();
    const r = await run((async () => {
      throw new FeedError('too-large');
    }) as typeof fetchWordfenceFeed);
    expect(r.status).toBe('failed');
    expect(holder.current()).toBe(prev);
    expect(alerts).toHaveLength(1);
  });

  it('429 backs off 1h, 2h, 4h, capped at 12h, and refuses early calls', async () => {
    const { run, store } = setup();
    let calls = 0;
    const feed = (async () => {
      calls++;
      throw new FeedRateLimitedError();
    }) as typeof fetchWordfenceFeed;
    const got: number[] = [];
    for (let i = 0; i < 3; i++) {
      const r = await run(feed);
      expect(r.status).toBe('rate_limited');
      got.push(r.retryAfterSec!);
      clock = new Date(clock.getTime() + r.retryAfterSec! * 1000);
    }
    expect(got).toEqual([3600, 7200, 14400]);
    expect(calls).toBe(3);
    // early call: no request, remaining time reported
    const again = await run(feed); // 4th 429 -> 8h
    expect(again.retryAfterSec).toBe(28800);
    clock = new Date(clock.getTime() + 3600_000);
    const early = await run(feed);
    expect(early).toEqual({ status: 'rate_limited', retryAfterSec: 28800 - 3600 });
    expect(calls).toBe(4);
    clock = new Date(clock.getTime() + 28800_000);
    expect((await run(feed)).retryAfterSec).toBe(43200); // 16h capped to 12h
    clock = new Date(clock.getTime() + 43200_000);
    expect((await run(feed)).retryAfterSec).toBe(43200);
    // success resets
    clock = new Date(clock.getTime() + 43200_000);
    expect((await run(feedOf(sample))).status).toBe('updated');
    expect(store.getMeta('vuln.rateLimitCount')).toBe('0');
    expect((await run(feed)).retryAfterSec).toBe(3600);
  });

  it('no key: skipped and no request', async () => {
    const { run } = setup();
    let calls = 0;
    const r = await run((async () => {
      calls++;
      return Readable.from([]);
    }) as typeof fetchWordfenceFeed, undefined);
    expect(r.status).toBe('skipped_no_key');
    expect(calls).toBe(0);
  });

  it('ignores a half-written tmp file on load and replaces it on sync', async () => {
    const { holder, run } = setup();
    writeFileSync(join(dir, 'vuln-index.json.tmp'), '{"half":');
    await holder.load();
    expect(holder.current()).toBeUndefined();
    expect((await run(feedOf(sample))).status).toBe('updated');
    expect(existsSync(join(dir, 'vuln-index.json.tmp'))).toBe(false);
    expect(holder.current()).toBeDefined();
  });

  it('an invalid file on disk leaves the holder empty', async () => {
    writeFileSync(join(dir, 'vuln-index.json'), '{"nope":1}');
    const h = createSnapshotHolder(dir);
    await h.load();
    expect(h.current()).toBeUndefined();
    expect(h.updatedAt()).toBeUndefined();
  });

  it('never leaks the key into alerts, results or errors', async () => {
    const { run, alerts } = setup();
    const out: string[] = [];
    const leaky = (async () => {
      throw new Error(`boom ${KEY}`);
    }) as typeof fetchWordfenceFeed;
    out.push(JSON.stringify(await run(leaky)));
    out.push(JSON.stringify(await run(feedOf('{"a": {'))));
    out.push(JSON.stringify(await run((async () => { throw new FeedRateLimitedError(); }) as typeof fetchWordfenceFeed)));
    expect(alerts.length).toBeGreaterThan(0);
    expect([...out, ...alerts].join('\n')).not.toContain(KEY);
  });
});

describe('runVulnSync containment', () => {
  const boom = (async () => {
    throw new Error('x');
  }) as typeof fetchWordfenceFeed;

  it('a non-429 failure leaves the backoff meta untouched', async () => {
    const { run, store } = setup();
    expect((await run(boom)).status).toBe('failed');
    expect(store.getMeta('vuln.nextAttemptAt')).toBeUndefined();
    expect(store.getMeta('vuln.rateLimitCount')).toBeUndefined();
    store.setMeta('vuln.nextAttemptAt', '2000-01-01T00:00:00.000Z');
    store.setMeta('vuln.rateLimitCount', '2');
    expect((await run(boom)).status).toBe('failed');
    expect(store.getMeta('vuln.nextAttemptAt')).toBe('2000-01-01T00:00:00.000Z');
    expect(store.getMeta('vuln.rateLimitCount')).toBe('2');
  });

  it('a write failure (data dir is a file) returns failed and keeps the old snapshot', async () => {
    const { holder, run } = setup();
    await run(feedOf(sample));
    const prev = holder.current();
    const before = readFileSync(join(dir, 'vuln-index.json'), 'utf8');
    const holder2 = createSnapshotHolder(dir);
    holder2.replace(prev!);
    const store = openStore(':memory:', now);
    const blocker = join(dir, 'blocker');
    writeFileSync(blocker, 'x');
    const r = await runVulnSync({ key: KEY, dir: blocker, holder: holder2, store, feed: feedOf(sample), now, alert: () => {} });
    expect(r.status).toBe('failed');
    expect(holder2.current()).toBe(prev);
    expect(readFileSync(join(dir, 'vuln-index.json'), 'utf8')).toBe(before);
  });

  it('a rename failure (a directory holds the target name) removes tmp and keeps memory', async () => {
    const holder = createSnapshotHolder(dir);
    const store = openStore(':memory:', now);
    mkdirSync(join(dir, 'vuln-index.json'));
    const r = await runVulnSync({ key: KEY, dir, holder, store, feed: feedOf(sample), now, alert: () => {} });
    expect(r.status).toBe('failed');
    expect(existsSync(join(dir, 'vuln-index.json.tmp'))).toBe(false);
    expect(statSync(join(dir, 'vuln-index.json')).isDirectory()).toBe(true);
    expect(holder.current()).toBeUndefined();
  });

  it('a throwing alert is harmless', async () => {
    const holder = createSnapshotHolder(dir);
    const store = openStore(':memory:', now);
    const r = await runVulnSync({ key: KEY, dir, holder, store, feed: boom, now, alert: () => { throw new Error('down'); } });
    expect(r.status).toBe('failed');
  });

  it('a throwing setMeta after a good swap still returns updated', async () => {
    const holder = createSnapshotHolder(dir);
    const real = openStore(':memory:', now);
    const store = { ...real, setMeta: () => { throw new Error('db'); } };
    const alerts: string[] = [];
    const r = await runVulnSync({ key: KEY, dir, holder, store, feed: feedOf(sample), now, alert: (m) => alerts.push(m) });
    expect(r.status).toBe('updated');
    expect(holder.current()).toBeDefined();
    expect(alerts).toEqual([]);
  });

  it('a throwing getMeta is contained as failed', async () => {
    const holder = createSnapshotHolder(dir);
    const real = openStore(':memory:', now);
    const store = { ...real, getMeta: () => { throw new Error('db'); } };
    const r = await runVulnSync({ key: KEY, dir, holder, store, feed: feedOf(sample), now, alert: () => {} });
    expect(r.status).toBe('failed');
  });
});

describe('snapshotAgeDays', () => {
  it('is undefined without a snapshot and fractional days otherwise', async () => {
    const { holder, run } = setup();
    expect(snapshotAgeDays(holder, clock)).toBeUndefined();
    await run(feedOf(sample));
    expect(snapshotAgeDays(holder, new Date(clock.getTime() + 36 * 3600_000))).toBeCloseTo(1.5);
  });
});

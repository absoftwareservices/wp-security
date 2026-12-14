import { existsSync } from 'node:fs';
import { chmod, mkdir, readdir, rename, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import type { Config } from '../config.js';
import type { Store } from '../db/store.js';
import type { LeadSink } from '../leads/sink.js';
import { retryPendingLeads } from '../leads/sink.js';
import type { Logger } from '../logger.js';
import { retryPendingEmails, type Mailer } from '../mail/mailer.js';
import { runVulnSync, snapshotAgeDays, type SnapshotHolder, type VulnSyncDeps } from '../vuln/sync.js';

/** A job may ask for one follow-up run sooner than its next tick (for example after a failure). */
export interface JobResult {
  retryInMs: number;
}

export interface Job {
  name: string;
  everyMs: number;
  runAtStart?: boolean;
  run: () => Promise<void | JobResult>;
}

/** Starts a repeating timer and returns its cancel function. */
export type SetTimer = (fn: () => void, ms: number) => () => void;

export interface Scheduler {
  start(): void;
  stop(): Promise<void>;
  /** Runs one named job now (same no-overlap rule). Rejects for an unknown name. Used by tests and operators. */
  runNow(name: string): Promise<void>;
}

const defaultSetTimer: SetTimer = (fn, ms) => {
  const t = setInterval(fn, ms);
  t.unref();
  return () => clearInterval(t);
};

/**
 * Runs each job on its own interval. A job that throws is logged by name with fixed text only
 * (the error message can carry secrets) and tried again on its next tick. A job never overlaps
 * itself. `stop()` cancels the timers and waits for jobs still running.
 */
export function createScheduler(
  jobs: Job[],
  opts: { now?: () => Date; setTimer?: SetTimer; logger?: Logger } = {},
): Scheduler {
  const setTimer = opts.setTimer ?? defaultSetTimer;
  const running = new Map<string, Promise<void>>();
  const cancels: Array<() => void> = [];
  const retries = new Map<string, () => void>();
  let stopped = false;

  function cancelRetry(name: string): void {
    retries.get(name)?.();
    retries.delete(name);
  }

  function scheduleRetry(job: Job, ms: number): void {
    if (stopped) return;
    cancelRetry(job.name);
    // A one-off: the repeating timer is cancelled the first time it fires.
    const cancel = setTimer(() => {
      cancelRetry(job.name);
      void tick(job);
    }, ms);
    retries.set(job.name, cancel);
  }

  function tick(job: Job): Promise<void> {
    const existing = running.get(job.name);
    if (existing) return existing;
    // Any run (scheduled or by hand) replaces a pending follow-up.
    cancelRetry(job.name);
    const p = (async () => {
      try {
        const result = await job.run();
        if (result && typeof result.retryInMs === 'number' && result.retryInMs > 0) scheduleRetry(job, result.retryInMs);
      } catch {
        try {
          opts.logger?.error('job_failed', { job: job.name });
        } catch {
          // logging must not break the scheduler
        }
      }
    })().finally(() => running.delete(job.name));
    running.set(job.name, p);
    return p;
  }

  return {
    start() {
      if (stopped || cancels.length > 0) return;
      for (const job of jobs) {
        cancels.push(setTimer(() => void tick(job), job.everyMs));
        if (job.runAtStart) void tick(job);
      }
    },
    async stop() {
      stopped = true;
      for (const c of cancels.splice(0)) c();
      for (const name of [...retries.keys()]) cancelRetry(name);
      while (running.size > 0) await Promise.allSettled([...running.values()]);
    },
    async runNow(name) {
      const job = jobs.find((j) => j.name === name);
      if (!job) throw new Error('unknown job');
      await tick(job);
    },
  };
}

/**
 * Creates the directory if needed and forces mode 0700 (mkdir's mode only applies to a new
 * directory, not to an existing one such as a volume mounted 0755). A chmod failure logs a fixed
 * warning naming only the kind of directory, never the path.
 */
export async function ensurePrivateDir(dir: string, kind: string, logger: Logger): Promise<void> {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  try {
    await chmod(dir, 0o700);
  } catch {
    logger.warn('dir_chmod_failed', { dir: kind });
  }
}

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const BACKUP_KEEP = 7;
const STALE_DAYS = 3;
const ALERT_KEY = 'alert.stale.lastAt';
const BACKUP_ALERT_KEY = 'alert.backup.lastAt';
const LEAD_ALERT_KEY = 'alert.lead.lastAt';
const SYNC_ALERT_KEY = 'alert.vulnsync.lastAt';
const BACKUP_STALE_MS = 36 * HOUR;
const LEAD_STALE_MS = HOUR;
const MAX_SYNC_RETRY_MS = 12 * HOUR;
const BACKUP_NAME = /^\d{4}-\d{2}-\d{2}\.sqlite$/;

/**
 * Alerts are always logged at `error`; with a webhook URL they are also POSTed as `{ text }`.
 * 10 s timeout, no redirects, never throws. The text is fixed by callers and never carries a key.
 */
export function createAlerter(opts: { logger: Logger; url?: string; http?: typeof fetch }): (text: string) => Promise<void> {
  const http = opts.http ?? fetch;
  return async (text) => {
    try {
      opts.logger.error('alert', { text });
    } catch {
      // never throw
    }
    if (opts.url === undefined) return;
    try {
      await http(opts.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text }),
        signal: AbortSignal.timeout(10_000),
        redirect: 'error',
      });
    } catch {
      // the alert channel is best effort
    }
  };
}

export interface JobDeps {
  config: Config;
  logger: Logger;
  store: Store;
  holder: SnapshotHolder;
  mailer: Mailer;
  leadSink: LeadSink;
  /** Directory of the vulnerability snapshot. */
  vulnDir: string;
  now: () => Date;
  alert: (text: string) => Promise<void>;
  feed?: VulnSyncDeps['feed'];
}

export function createProductionJobs(d: JobDeps): Job[] {
  const { config, store, holder, now } = d;
  const hasKey = config.secrets.wordfenceApiKey !== undefined;
  const initialAge = snapshotAgeDays(holder, now());
  const startedAt = now().getTime();
  const backupDir = join(config.dataDir, 'backups');
  const backupName = (t: Date) => `${t.toISOString().slice(0, 10)}.sqlite`;

  /** One alert per 24 hours per key. Recorded before sending: a failing channel must not cause an alert storm. */
  async function alertOnce(key: string, text: string): Promise<void> {
    const t = now();
    const last = Date.parse(store.getMeta(key) ?? '');
    if (Number.isFinite(last) && t.getTime() - last < DAY) return;
    store.setMeta(key, t.toISOString());
    await d.alert(text);
  }

  /** Consecutive plain failures of the sync (not rate limits, which carry their own backoff). */
  let syncFailures = 0;

  return [
    {
      name: 'vuln-sync',
      everyMs: DAY,
      runAtStart: hasKey && (initialAge === undefined || initialAge >= 1),
      async run() {
        // runVulnSync skips without a key and honours the recorded backoff itself.
        const r = await runVulnSync({
          key: config.secrets.wordfenceApiKey,
          dir: d.vulnDir,
          holder,
          store,
          now,
          alert: (m) => void alertOnce(SYNC_ALERT_KEY, m).catch(() => {}),
          ...(d.feed ? { feed: d.feed } : {}),
        });
        // After a failed or rate-limited run, try again sooner than the next daily tick: a lasting
        // failure backs off 1, 2, 4, 8 then 12 hours and resets after a success.
        if (r.status === 'failed') {
          const retryInMs = Math.min(MAX_SYNC_RETRY_MS, HOUR * 2 ** Math.min(syncFailures, 4));
          syncFailures++;
          return { retryInMs };
        }
        if (r.status === 'updated') syncFailures = 0;
        if (r.status === 'rate_limited') {
          return { retryInMs: Math.min(MAX_SYNC_RETRY_MS, Math.max(HOUR, (r.retryAfterSec ?? 0) * 1000)) };
        }
      },
    },
    {
      name: 'expiry',
      everyMs: HOUR,
      async run() {
        const t = now();
        store.expire(t.toISOString(), config.retentionDays);
        store.purgeHits(new Date(t.getTime() - 2 * DAY).toISOString());
      },
    },
    {
      name: 'mail-retry',
      everyMs: 15 * MIN,
      async run() {
        await retryPendingEmails({ store, config, mailer: d.mailer, now });
      },
    },
    {
      name: 'lead-retry',
      everyMs: 15 * MIN,
      async run() {
        const pending = store.pendingLeads().length;
        const forwarded = pending === 0 ? 0 : await retryPendingLeads(store, d.leadSink);
        const status = d.leadSink.lastStatus?.();
        if (forwarded < pending) {
          d.logger.warn('lead_forward_failed', { pending, failed: pending - forwarded, ...(status !== undefined ? { status } : {}) });
        }
        // A lead the receiver refused for good (including at submit time): one alert per lead, fixed
        // text, no lead data. It is no longer pending, so the stuck-lead alert below never counts it.
        for (const f of store.failedLeadsToAlert()) {
          store.markLeadFailureAlerted(f.id);
          await d.alert(`a lead was refused by the receiver and will not be retried (status ${f.status})`);
        }
        // A lead stuck for over an hour means forwarding is failing for good (wrong token, URL, receiver down).
        const left = store.pendingLeads();
        const cutoff = now().getTime() - LEAD_STALE_MS;
        if (left.some((l) => Date.parse(l.createdAt) < cutoff)) {
          await alertOnce(LEAD_ALERT_KEY, `lead forwarding is failing: ${left.length} pending${status !== undefined ? ` (last status ${status})` : ''}`);
        }
      },
    },
    {
      name: 'backup',
      everyMs: DAY,
      // A service restarted more often than daily must still write a backup: decided here, once.
      runAtStart: !existsSync(join(backupDir, backupName(now()))),
      async run() {
        try {
          const dir = backupDir;
          await ensurePrivateDir(dir, 'backups', d.logger);
          const final = join(dir, backupName(now()));
          const partial = `${final}.partial`;
          try {
            await store.backupTo(partial);
            await chmod(partial, 0o600);
            await rename(partial, final);
          } catch (e) {
            await unlink(partial).catch(() => {});
            throw e;
          }
          const files = (await readdir(dir)).filter((f) => BACKUP_NAME.test(f)).sort();
          for (const old of files.slice(0, Math.max(0, files.length - BACKUP_KEEP))) await unlink(join(dir, old));
        } catch (e) {
          // Fixed text: the error can carry paths. The scheduler also logs job_failed.
          await alertOnce(BACKUP_ALERT_KEY, 'backup failed').catch(() => {});
          throw e;
        }
      },
    },
    {
      name: 'backup-staleness',
      everyMs: HOUR,
      async run() {
        const t = now().getTime();
        let newest: number | undefined;
        try {
          for (const f of (await readdir(backupDir)).filter((n) => BACKUP_NAME.test(n))) {
            const m = (await stat(join(backupDir, f))).mtimeMs;
            if (newest === undefined || m > newest) newest = m;
          }
        } catch {
          // no backups directory yet
        }
        // With no backup at all, give a young process the time to make its first one.
        const age = t - (newest ?? startedAt);
        if (age > BACKUP_STALE_MS) await alertOnce(BACKUP_ALERT_KEY, 'backup failed');
      },
    },
    {
      name: 'staleness-alert',
      everyMs: HOUR,
      async run() {
        if (!hasKey) return;
        const t = now();
        const age = snapshotAgeDays(holder, t);
        if (age !== undefined && age <= STALE_DAYS) return;
        await alertOnce(ALERT_KEY, age === undefined ? 'vulnerability data is stale: no snapshot' : `vulnerability data is stale: ${Math.floor(age)} days old`);
      },
    },
  ];
}

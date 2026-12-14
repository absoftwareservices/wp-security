import { chmod, mkdir, readdir, rename, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import type { Config } from '../config.js';
import type { Store } from '../db/store.js';
import type { LeadSink } from '../leads/sink.js';
import { retryPendingLeads } from '../leads/sink.js';
import type { Logger } from '../logger.js';
import { retryPendingEmails, type Mailer } from '../mail/mailer.js';
import { runVulnSync, snapshotAgeDays, type SnapshotHolder, type VulnSyncDeps } from '../vuln/sync.js';

export interface Job {
  name: string;
  everyMs: number;
  runAtStart?: boolean;
  run: () => Promise<void>;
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
  let stopped = false;

  function tick(job: Job): Promise<void> {
    const existing = running.get(job.name);
    if (existing) return existing;
    const p = (async () => {
      try {
        await job.run();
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

  return [
    {
      name: 'vuln-sync',
      everyMs: DAY,
      runAtStart: hasKey && (initialAge === undefined || initialAge >= 1),
      async run() {
        // runVulnSync skips without a key and honours the recorded backoff itself.
        await runVulnSync({
          key: config.secrets.wordfenceApiKey,
          dir: d.vulnDir,
          holder,
          store,
          now,
          alert: (m) => void d.alert(m),
          ...(d.feed ? { feed: d.feed } : {}),
        });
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
        if (pending === 0) return;
        const forwarded = await retryPendingLeads(store, d.leadSink);
        if (forwarded < pending) d.logger.warn('lead_forward_failed', { pending, failed: pending - forwarded });
      },
    },
    {
      name: 'backup',
      everyMs: DAY,
      async run() {
        const dir = join(config.dataDir, 'backups');
        await ensurePrivateDir(dir, 'backups', d.logger);
        const final = join(dir, `${now().toISOString().slice(0, 10)}.sqlite`);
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
        const last = Date.parse(store.getMeta(ALERT_KEY) ?? '');
        if (Number.isFinite(last) && t.getTime() - last < DAY) return;
        // Recorded before sending: a failing channel must not cause an hourly alert storm.
        store.setMeta(ALERT_KEY, t.toISOString());
        await d.alert(age === undefined ? 'vulnerability data is stale: no snapshot' : `vulnerability data is stale: ${Math.floor(age)} days old`);
      },
    },
  ];
}

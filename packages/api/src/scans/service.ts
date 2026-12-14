import {
  TOOL_VERSION,
  createFetcher as coreCreateFetcher,
  createPageSpeedClient,
  createWpOrgClient,
  runAudit as coreRunAudit,
  type ProgressEvent,
  type Report,
  type VulnIndex,
} from '@absoftware/wp-audit-core';
import type { Config } from '../config.js';
import type { Logger } from '../logger.js';
import type { Store } from '../db/store.js';
import { noopEventSink, type EventSink } from '../events.js';
import type { BotCheck } from '../security/botcheck.js';
import { keyedHash, randomId } from '../security/hash.js';
import type { Limits } from '../security/limits.js';
import type { QueuedJob, ScanQueue } from './queue.js';
import { summarize, type ScanSummary } from './summary.js';

export interface VulnSource {
  current(): VulnIndex | undefined;
}

export type ScanRunnerFactory = () => { run(url: string, onProgress: (e: ProgressEvent) => void): Promise<Report> };

export type CreateScanResult =
  | { ok: true; id: string; cached: boolean }
  | { ok: false; code: 'bad_request' | 'consent_required' | 'bot_check_failed' | 'rate_limited' | 'busy'; retryAfterSec?: number };

export interface ScanStatus {
  id: string;
  status: 'queued' | 'running' | 'done' | 'failed';
  position?: number;
  stage?: string;
  checksDone?: number;
  summary?: ScanSummary;
  error?: 'scan_failed' | 'restarted' | 'not_auditable';
  scannedAt?: string;
}

export interface ScanService {
  create(args: { url: unknown; consent: unknown; botToken: unknown; ip: string }): Promise<CreateScanResult>;
  get(id: string): ScanStatus | undefined;
  /** The queue's run callback: runs one stored scan to done or failed. Never throws. */
  runJob(job: QueuedJob): Promise<void>;
}

/** Seconds a refused client should wait when the server is busy. */
const BUSY_RETRY_SEC = 120;

/**
 * The only place a scan's fetcher is built. It takes no allowlist and no options from config
 * or requests: `createFetcher()` gets no arguments. The `createFetcher` and `runAudit`
 * parameters exist so a test can spy on exactly that.
 */
export function createProductionRunnerFactory(deps: {
  vulnSource: VulnSource;
  pagespeedApiKey?: string;
  createFetcher?: typeof coreCreateFetcher;
  runAudit?: typeof coreRunAudit;
}): ScanRunnerFactory {
  const makeFetcher = deps.createFetcher ?? coreCreateFetcher;
  const audit = deps.runAudit ?? coreRunAudit;
  return () => ({
    run: (url, onProgress) =>
      audit(url, {
        fetcher: makeFetcher(),
        data: {
          wporg: createWpOrgClient(),
          vulnIndex: deps.vulnSource.current(),
          pageSpeed: createPageSpeedClient({ apiKey: deps.pagespeedApiKey }),
        },
        onProgress,
      }),
  });
}

/** Start-up: scans left queued or running by a crash are marked failed ('restarted'). Returns how many. */
export function recoverStaleScans(store: Store): number {
  return store.failStaleRunning();
}

export function createScanService(deps: {
  store: Store;
  limits: Limits;
  botCheck: BotCheck;
  queue: ScanQueue;
  makeRunner: ScanRunnerFactory;
  cfg: Config;
  events?: EventSink;
  logger?: Logger;
  now?: () => Date;
}): ScanService {
  const { store, limits, botCheck, queue, makeRunner, cfg } = deps;
  const events = deps.events ?? noopEventSink;
  const now = deps.now ?? (() => new Date());

  function emit(name: 'scan_started' | 'scan_finished', props?: Record<string, number>): void {
    try {
      events.emit(name, props);
    } catch {
      // analytics must never break a scan
    }
  }

  return {
    async create({ url, consent, botToken, ip }) {
      if (consent !== true) return { ok: false, code: 'consent_required' };

      const target = limits.parseTarget(url);
      if (!target.ok) return { ok: false, code: 'bad_request' };

      const cached = (): string | undefined => {
        if (cfg.cacheMinutes <= 0) return undefined;
        const since = new Date(now().getTime() - cfg.cacheMinutes * 60_000).toISOString();
        const hit = store.findCachedScan(target.url, since);
        // A done scan with an unreadable report has no `report` and is not a cache hit.
        return hit && (hit.status !== 'done' || hit.report !== undefined) ? hit.id : undefined;
      };
      const first = cached();
      if (first !== undefined) return { ok: true, id: first, cached: true };

      const human = await botCheck.verify(typeof botToken === 'string' ? botToken : undefined, ip);
      if (!human) return { ok: false, code: 'bot_check_failed' };

      // The bot check awaited a network call: a concurrent request for this URL may have stored a
      // scan meanwhile. Re-check synchronously, with no await before createScan below.
      const raced = cached();
      if (raced !== undefined) return { ok: true, id: raced, cached: true };

      // A refusal for lack of room must not charge the limits: check the queue first. Everything
      // from here to enqueue is synchronous, so the answer cannot change in between. (The bot
      // check above is still spent, which is deliberate.)
      if (!queue.canAccept(target.hostKey)) return { ok: false, code: 'busy', retryAfterSec: BUSY_RETRY_SEC };

      const limit = limits.checkScanRequest({ ip, hostKey: target.hostKey });
      if (!limit.ok) return { ok: false, code: 'rate_limited', retryAfterSec: limit.retryAfterSec };

      const id = randomId();
      store.createScan({
        id,
        url: target.url,
        hostKey: target.hostKey,
        ipHash: keyedHash(cfg.secrets.hashSecret, `scan:ipstore:${ip}`),
        toolVersion: TOOL_VERSION,
        status: 'queued',
      });
      if (queue.enqueue({ id, hostKey: target.hostKey, url: target.url }) === 'full') {
        store.failScan(id, 'scan_failed');
        return { ok: false, code: 'busy', retryAfterSec: BUSY_RETRY_SEC };
      }
      emit('scan_started');
      return { ok: true, id, cached: false };
    },

    get(id) {
      const row = store.getScan(id);
      if (!row) return undefined;
      const out: ScanStatus = { id: row.id, status: row.status };
      switch (row.status) {
        case 'queued': {
          const position = queue.position(id);
          if (position !== undefined) out.position = position;
          break;
        }
        case 'running':
          if (row.stage !== undefined) out.stage = row.stage;
          if (row.checksDone !== undefined) out.checksDone = row.checksDone;
          break;
        case 'done':
          if (row.report) {
            out.summary = summarize(row.report);
            out.scannedAt = row.report.scannedAt;
          } else {
            // The stored report cannot be read: say so as a failure.
            out.status = 'failed';
            out.error = 'scan_failed';
          }
          break;
        case 'failed':
          out.error = row.errorCode === 'restarted' || row.errorCode === 'not_auditable' ? row.errorCode : 'scan_failed';
          break;
      }
      return out;
    },

    async runJob(job) {
      let report: Report;
      try {
        store.setScanRunning(job.id);
        let stage = 'fetching';
        let checksDone = 0;
        report = await makeRunner().run(job.url, (e) => {
          if (e.type === 'stage') stage = e.stage;
          else checksDone++;
          try {
            store.setScanProgress(job.id, { stage, checksDone });
          } catch {
            // A progress write must never fail a good scan; fixed text only.
            deps.logger?.warn('scan_progress_write_failed');
          }
        });
        store.finishScan(job.id, report);
      } catch {
        // Fixed code only: the error text can carry target content.
        try {
          store.failScan(job.id, 'scan_failed');
        } catch {
          // the database itself failed; start-up recovery marks it
        }
        return;
      }
      const { counts, value } = report.score;
      emit('scan_finished', { ...counts, ...(value === null ? {} : { score: value }) });
    },
  };
}

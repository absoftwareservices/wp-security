import { chmodSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { TOOL_VERSION, type createFetcher, type runAudit } from '@absoftware/wp-audit-core';
import type { FastifyInstance } from 'fastify';
import { buildApp } from './app.js';
import { ConfigError, loadConfig, type Config } from './config.js';
import { openStore, type Store } from './db/store.js';
import { createLogEventSink } from './events.js';
import { createAlerter, createProductionJobs, createScheduler, type Scheduler, type SetTimer } from './jobs/scheduler.js';
import { createWebhookLeadSink, type LeadSink } from './leads/sink.js';
import { createLogger, type Logger } from './logger.js';
import { createResendMailer, type Mailer } from './mail/mailer.js';
import { createScanQueue } from './scans/queue.js';
import { createProductionRunnerFactory, createScanService, recoverStaleScans, type ScanRunnerFactory, type ScanService } from './scans/service.js';
import { createTurnstileBotCheck, type BotCheck } from './security/botcheck.js';
import { createLimits } from './security/limits.js';
import { createSnapshotHolder, type VulnSyncDeps } from './vuln/sync.js';

/** Thrown when a required secret is missing. The message names only the variable. */
export class MissingSecretError extends Error {
  constructor(public readonly variable: string) {
    super(`Missing required environment variable: ${variable}`);
    this.name = 'MissingSecretError';
  }
}

/**
 * The one line printed when start-up fails. Fixed text only: a variable name for a configuration
 * problem, otherwise the error's name and code (never its message, which can carry values or paths).
 */
export function describeStartupFailure(e: unknown): string {
  if (e instanceof MissingSecretError || e instanceof ConfigError) return e.message;
  const safe = (v: unknown) => (typeof v === 'string' && /^[A-Za-z0-9_.-]{1,60}$/.test(v) ? v : 'unknown');
  const o = typeof e === 'object' && e !== null ? (e as { name?: unknown; code?: unknown }) : {};
  return `Failed to start (${safe(o.name)}, ${safe(o.code)})`;
}

/**
 * Everything a test may replace. None of it comes from the environment: the fetcher and the
 * limits are always built without an allowlist, and no override can add one (createFetcher and
 * createLimits are spy seams that receive exactly the production arguments).
 */
export interface RuntimeOverrides {
  now: () => Date;
  logger: Logger;
  botCheck: BotCheck;
  mailer: Mailer;
  leadSink: LeadSink;
  makeRunner: ScanRunnerFactory;
  createFetcher: typeof createFetcher;
  runAudit: typeof runAudit;
  createLimits: typeof createLimits;
  /** The vulnerability feed download. */
  feed: VulnSyncDeps['feed'];
  setTimer: SetTimer;
  /** Replaces `app.listen`. */
  listen: (app: FastifyInstance, config: Config) => Promise<void>;
  /** Replaces the alert webhook's fetch. */
  alertHttp: typeof fetch;
}

export interface Runtime {
  app: FastifyInstance;
  store: Store;
  scheduler: Scheduler;
  config: Config;
  start(): Promise<void>;
  stop(): Promise<void>;
}

type Env = Record<string, string | undefined>;

export async function createRuntime(env: Env, overrides: Partial<RuntimeOverrides> = {}): Promise<Runtime> {
  const config = loadConfig(env);
  const production = env.NODE_ENV === 'production';
  if (production) {
    if (config.secrets.turnstileSecret === undefined) throw new MissingSecretError('TURNSTILE_SECRET');
    if (config.secrets.resendApiKey === undefined) throw new MissingSecretError('RESEND_API_KEY');
    // Without these a lead would wait in the database forever and nobody would see it.
    if (config.leadWebhookUrl === undefined) throw new MissingSecretError('LEAD_WEBHOOK_URL');
    if (config.secrets.leadWebhookToken === undefined) throw new MissingSecretError('LEAD_WEBHOOK_TOKEN');
  }
  const now = overrides.now ?? (() => new Date());
  const logger = overrides.logger ?? createLogger();

  mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(config.dataDir, 0o700); // mkdir's mode does not apply to an existing directory
  } catch {
    logger.warn('dir_chmod_failed', { dir: 'data' });
  }
  const store = openStore(join(config.dataDir, 'wp-audit.db'), now);
  try {
    const vulnDir = join(config.dataDir, 'vuln');
    const holder = createSnapshotHolder(vulnDir);
    await holder.load();
    // Before the server listens: scans a crash left queued or running are marked failed.
    const stale = recoverStaleScans(store);
    if (stale > 0) logger.warn('stale_scans_failed', { count: stale });

    // Never allow-all: without a secret (development only) nobody passes the check.
    let botCheck: BotCheck;
    if (overrides.botCheck) botCheck = overrides.botCheck;
    else if (config.secrets.turnstileSecret !== undefined) botCheck = createTurnstileBotCheck(config.secrets.turnstileSecret);
    else {
      botCheck = { verify: async () => false };
      logger.warn('bot_check_refuses_all');
    }

    let mailer: Mailer;
    if (overrides.mailer) mailer = overrides.mailer;
    else if (config.secrets.resendApiKey !== undefined) mailer = createResendMailer({ apiKey: config.secrets.resendApiKey, from: config.mailFrom });
    else {
      mailer = { send: async () => 'failed' };
      logger.warn('mail_disabled');
    }

    const leadSink = overrides.leadSink ?? createWebhookLeadSink({ url: config.leadWebhookUrl, token: config.secrets.leadWebhookToken, format: config.leadWebhookFormat });
    const events = createLogEventSink(logger);
    // No allowlist argument, ever: the test-only allowlist is not reachable from here.
    const limits = (overrides.createLimits ?? createLimits)(store, config, now);

    const makeRunner =
      overrides.makeRunner ??
      createProductionRunnerFactory({
        vulnSource: holder,
        pagespeedApiKey: config.secrets.pagespeedApiKey,
        ...(overrides.createFetcher ? { createFetcher: overrides.createFetcher } : {}),
        ...(overrides.runAudit ? { runAudit: overrides.runAudit } : {}),
      });

    // The queue is built first and calls the service lazily, since the service needs the queue.
    // eslint-disable-next-line prefer-const
    let scanService: ScanService | undefined;
    const queue = createScanQueue({
      concurrency: config.concurrency,
      maxQueue: config.maxQueue,
      run: async (job) => {
        await scanService?.runJob(job);
      },
    });
    scanService = createScanService({ store, limits, botCheck, queue, makeRunner, cfg: config, events, logger, now });

    const app = buildApp({ config, logger, version: TOOL_VERSION, store, limits, botCheck, scanService, events, vulnHolder: holder, mailer, leadSink, now });

    const alert = createAlerter({ logger, ...(config.alertWebhookUrl ? { url: config.alertWebhookUrl } : {}), ...(overrides.alertHttp ? { http: overrides.alertHttp } : {}) });
    const scheduler = createScheduler(
      createProductionJobs({ config, logger, store, holder, mailer, leadSink, vulnDir, now, alert, ...(overrides.feed ? { feed: overrides.feed } : {}) }),
      { now, logger, ...(overrides.setTimer ? { setTimer: overrides.setTimer } : {}) },
    );

    let stopped = false;
    return {
      app,
      store,
      scheduler,
      config,
      async start() {
        await app.ready();
        await (overrides.listen ?? ((a, c) => a.listen({ port: c.port, host: c.host }).then(() => undefined)))(app, config);
        scheduler.start();
      },
      async stop() {
        if (stopped) return;
        stopped = true;
        await app.close(); // stop accepting
        await queue.stop();
        await scheduler.stop();
        store.close();
      },
    };
  } catch (e) {
    store.close();
    throw e;
  }
}

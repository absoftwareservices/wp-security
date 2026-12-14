import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import type { Report } from '@absoftware/wp-audit-core';
import { buildApp, type AppDeps } from '../src/app.js';
import { loadConfig, type Config } from '../src/config.js';
import { openStore, type Store } from '../src/db/store.js';
import { createLogger } from '../src/logger.js';
import { createScanQueue } from '../src/scans/queue.js';
import { createScanService, type ScanRunnerFactory, type ScanService } from '../src/scans/service.js';
import { createFakeBotCheck, type BotCheck } from '../src/security/botcheck.js';
import { createLimits, type Limits } from '../src/security/limits.js';
import { noopEventSink, type EventSink } from '../src/events.js';
import { createMemoryLeadSink } from '../src/leads/sink.js';
import { createMemoryMailer } from '../src/mail/mailer.js';
import { createSnapshotHolder, type SnapshotHolder } from '../src/vuln/sync.js';
import { makeReport } from './report-fixture.js';

export const baseEnv = {
  PUBLIC_BASE_URL: 'https://audit.example.com',
  WEBSITE_ORIGIN: 'https://www.example.com',
  DATA_DIR: '/data',
  MAIL_FROM: 'reports@example.com',
  HASH_SECRET: 'h'.repeat(40),
};

export interface TestHarness {
  deps: AppDeps;
  app: ReturnType<typeof buildApp>;
  config: Config;
  store: Store;
  /** A second connection to the same database file, for tests that count or corrupt rows. */
  rawDb: Database.Database;
  limits: Limits;
  scanService: ScanService;
  vulnHolder: SnapshotHolder;
  mailer: ReturnType<typeof createMemoryMailer>;
  leadSink: ReturnType<typeof createMemoryLeadSink>;
  queue: ReturnType<typeof createScanQueue>;
  lines: string[];
  advance(ms: number): void;
}

export function makeHarness(
  opts: {
    env?: Record<string, string>;
    botCheck?: BotCheck;
    makeRunner?: ScanRunnerFactory;
    events?: EventSink;
    report?: Report;
    mailer?: ReturnType<typeof createMemoryMailer>;
    leadSink?: ReturnType<typeof createMemoryLeadSink>;
  } = {},
): TestHarness {
  let clock = new Date('2026-12-13T10:00:00.000Z');
  const now = () => clock;
  const config = loadConfig({ ...baseEnv, ...opts.env });
  const dbFile = join(mkdtempSync(join(tmpdir(), 'wpa-api-')), 'test.db');
  const store = openStore(dbFile, now);
  const rawDb = new Database(dbFile);
  const limits = createLimits(store, config, now);
  const botCheck = opts.botCheck ?? createFakeBotCheck(true);
  const events = opts.events ?? noopEventSink;
  const makeRunner: ScanRunnerFactory = opts.makeRunner ?? (() => ({ run: async () => opts.report ?? makeReport() }));
  const queue = createScanQueue({
    concurrency: config.concurrency,
    maxQueue: config.maxQueue,
    run: async (job) => service.runJob(job),
  });
  const service = createScanService({ store, limits, botCheck, queue, makeRunner, cfg: config, events, now });
  const vulnHolder = createSnapshotHolder(mkdtempSync(join(tmpdir(), 'wpa-vuln-h-')));
  const lines: string[] = [];
  const logger = createLogger({ sink: (l) => lines.push(l) });
  const mailer = opts.mailer ?? createMemoryMailer();
  const leadSink = opts.leadSink ?? createMemoryLeadSink();
  const deps: AppDeps = { config, logger, version: '9.9.9', store, limits, botCheck, scanService: service, events, vulnHolder, mailer, leadSink, now };
  return { deps, app: buildApp(deps), config, store, rawDb, limits, scanService: service, vulnHolder, mailer, leadSink, queue, lines, advance: (ms) => (clock = new Date(clock.getTime() + ms)) };
}

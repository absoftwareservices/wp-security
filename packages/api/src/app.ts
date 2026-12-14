import Fastify, { type FastifyInstance, type FastifyReply } from 'fastify';
import cors from '@fastify/cors';
import type { Config } from './config.js';
import type { Logger } from './logger.js';
import type { Store } from './db/store.js';
import type { EventSink } from './events.js';
import { healthRoutes } from './routes/health.js';
import { vulnIndexRoutes } from './routes/vuln-index.js';
import type { SnapshotHolder } from './vuln/sync.js';
import { scanRoutes } from './routes/scan.js';
import type { ScanService } from './scans/service.js';
import type { BotCheck } from './security/botcheck.js';
import type { Limits } from './security/limits.js';
import type { Mailer } from './mail/mailer.js';
import { reportRoutes } from './routes/report.js';
import type { LeadSink } from './leads/sink.js';
import { leadRoutes } from './routes/lead.js';
import { eventRoutes } from './routes/event.js';

export interface AppDeps {
  config: Config;
  logger: Logger;
  version: string;
  store: Store;
  limits: Limits;
  botCheck: BotCheck;
  scanService: ScanService;
  events: EventSink;
  vulnHolder: SnapshotHolder;
  mailer: Mailer;
  leadSink: LeadSink;
  /** Tests only: the clock the health check uses. */
  now?: () => Date;
}

/** Headers for responses that may sit next to a secret path: never cached, never indexed, no referrer. */
function privacyHeaders(reply: FastifyReply): void {
  reply.header('cache-control', 'no-store');
  reply.header('x-robots-tag', 'noindex');
  reply.header('referrer-policy', 'no-referrer');
}

export function buildApp(deps: AppDeps): FastifyInstance {
  const { config, logger } = deps;
  // Fastify's own request logging is off: it could print URLs with tokens,
  // headers or bodies. Only our redacting logger writes anything.
  const app = Fastify({
    logger: false,
    trustProxy: config.trustedProxyCidrs.length > 0 ? config.trustedProxyCidrs : false,
    bodyLimit: 16_384,
    // Long ids and tokens reach the handlers (which answer 404) instead of a router-level 414.
    routerOptions: { maxParamLength: 2048 },
    connectionTimeout: 30_000,
    requestTimeout: 30_000,
    // Router-level failures (a URL the router rejects, a malformed path) never reach a route, so
    // they get the same fixed body and privacy headers here; the path is never echoed.
    frameworkErrors: (err, _req, reply) => {
      const r = reply as unknown as FastifyReply;
      privacyHeaders(r);
      if (err.code === 'FST_ERR_BAD_URL') void r.code(400).send({ error: 'bad_request' });
      else void r.code(404).send({ error: 'not_found' });
    },
  });

  // Registered before any route, so it applies to every response.
  // DELETE is listed because the report page deletes a report from the website's origin.
  void app.register(cors, {
    origin: [config.websiteOrigin],
    methods: ['GET', 'HEAD', 'POST', 'DELETE'],
    // The page reads Retry-After from 429 and 503 answers; without this the browser hides it.
    exposedHeaders: ['Retry-After'],
  });

  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('referrer-policy', 'no-referrer');
    return payload;
  });

  app.setNotFoundHandler((_req, reply) => {
    privacyHeaders(reply);
    void reply.code(404).send({ error: 'not_found' });
  });

  app.setErrorHandler((err: { statusCode?: number; code?: string; name?: string }, req, reply) => {
    const status = err.statusCode;
    if (status === 413) {
      void reply.code(413).send({ error: 'payload_too_large' });
      return;
    }
    if (status !== undefined && status >= 400 && status < 500) {
      void reply.code(400).send({ error: 'bad_request' });
      return;
    }
    // Never log the message or stack: they can carry target or secret text.
    // The route pattern (for example /report/:token), never the URL: the URL can hold a token.
    logger.error('unhandled_error', {
      code: typeof err.code === 'string' ? err.code : 'unknown',
      name: typeof err.name === 'string' ? err.name.slice(0, 60) : 'unknown',
      route: req.routeOptions?.url ?? 'unmatched',
    });
    void reply.code(500).send({ error: 'internal' });
  });

  healthRoutes(app, {
    version: deps.version,
    holder: deps.vulnHolder,
    keyConfigured: config.secrets.wordfenceApiKey !== undefined,
    ...(deps.now ? { now: deps.now } : {}),
  });
  vulnIndexRoutes(app, { enabled: config.publicVulnIndex, holder: deps.vulnHolder });
  scanRoutes(app, deps.scanService);
  reportRoutes(app, deps);
  leadRoutes(app, deps);
  eventRoutes(app, deps);
  return app;
}

import type { FastifyInstance } from 'fastify';
import type { ScanService } from '../scans/service.js';

const ID_SHAPE = /^[A-Za-z0-9_-]{22}$/;

export function scanRoutes(app: FastifyInstance, service: ScanService): void {
  app.post('/scan', async (req, reply) => {
    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const res = await service.create({ url: body.url, consent: body.consent, botToken: body.botToken, ip: req.ip });
    if (res.ok) {
      return reply.code(res.cached ? 200 : 202).send(res.cached ? { id: res.id, cached: true } : { id: res.id });
    }
    reply.header('cache-control', 'no-store');
    switch (res.code) {
      case 'bad_request':
        return reply.code(400).send({ error: 'bad_request', message: "That address can't be scanned" });
      case 'consent_required':
        return reply.code(400).send({ error: 'consent_required', message: 'Please confirm you have permission to scan this site' });
      case 'bot_check_failed':
        return reply.code(403).send({ error: 'bot_check_failed', message: 'The bot check did not pass' });
      case 'rate_limited': {
        const retryAfterSec = res.retryAfterSec ?? 60;
        return reply.code(429).header('retry-after', String(retryAfterSec)).send({ error: 'rate_limited', message: 'Too many requests, try again later', retryAfterSeconds: retryAfterSec });
      }
      case 'busy': {
        const retryAfterSec = res.retryAfterSec ?? 120;
        return reply.code(503).header('retry-after', String(retryAfterSec)).send({ error: 'busy', message: 'busy, try again in a few minutes', retryAfterSeconds: retryAfterSec });
      }
    }
  });

  app.get('/scan/:id', async (req, reply) => {
    const { id } = req.params as { id: string };
    const status = ID_SHAPE.test(id) ? service.get(id) : undefined;
    reply.header('cache-control', 'no-store');
    if (!status) return reply.code(404).send({ error: 'not_found' });
    return status;
  });
}

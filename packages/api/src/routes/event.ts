import type { FastifyInstance } from 'fastify';
import type { AppDeps } from '../app.js';

export function eventRoutes(app: FastifyInstance, deps: AppDeps): void {
  const { limits, events } = deps;

  app.post('/event', async (req, reply) => {
    const b = req.body;
    if (typeof b !== 'object' || b === null || Array.isArray(b)) return reply.code(400).send({ error: 'bad_request' });
    const { name, scanId } = b as Record<string, unknown>;
    if (name !== 'fix_clicked') return reply.code(400).send({ error: 'bad_request' });
    if (scanId !== undefined && (typeof scanId !== 'string' || scanId.length > 64)) return reply.code(400).send({ error: 'bad_request' });

    const limit = limits.checkEvent({ ip: req.ip });
    if (!limit.ok) {
      return reply
        .code(429)
        .header('retry-after', String(limit.retryAfterSec))
        .send({ error: 'rate_limited', message: 'Too many requests, try again later', retryAfterSeconds: limit.retryAfterSec });
    }
    events.emit('fix_clicked');
    return reply.code(204).send();
  });
}

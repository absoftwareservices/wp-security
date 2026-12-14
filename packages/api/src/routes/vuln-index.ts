import type { FastifyInstance } from 'fastify';
import { parseIndex } from '@absoftware/wp-audit-core';
import type { SnapshotHolder } from '../vuln/sync.js';

/** Off by default: unknown-route 404 (the not-found handler) unless the owner turned the public index on. */
export function vulnIndexRoutes(app: FastifyInstance, opts: { enabled: boolean; holder: SnapshotHolder }): void {
  if (!opts.enabled) return;
  app.get('/vuln-index.json', async (_req, reply) => {
    const index = opts.holder.current();
    if (!index) return reply.code(404).send({ error: 'not_found' });
    return reply
      .header('cache-control', 'public, max-age=3600')
      .type('application/json')
      .send(JSON.stringify(parseIndex(index)));
  });
}

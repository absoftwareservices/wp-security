import type { FastifyInstance } from 'fastify';

export function healthRoutes(app: FastifyInstance, version: string): void {
  app.get('/healthz', async () => ({ ok: true, version }));
}

import type { FastifyInstance } from 'fastify';
import { snapshotAgeDays, type SnapshotHolder } from '../vuln/sync.js';

const STALE_DAYS = 3;

export interface VulnData {
  configured: boolean;
  updatedAt?: string;
  ageDays?: number;
  stale: boolean;
}

/** Read-only: the once-a-day staleness alert belongs to the scheduler. */
export function healthRoutes(
  app: FastifyInstance,
  opts: { version: string; holder: SnapshotHolder; keyConfigured: boolean; now?: () => Date },
): void {
  app.get('/healthz', async (_req, reply) => {
    const updatedAt = opts.holder.updatedAt();
    const age = snapshotAgeDays(opts.holder, (opts.now ?? (() => new Date()))());
    const vulnData: VulnData = { configured: opts.keyConfigured, stale: false };
    if (updatedAt !== undefined && age !== undefined) {
      vulnData.updatedAt = updatedAt;
      vulnData.ageDays = Math.round(age * 10) / 10;
    }
    vulnData.stale = opts.keyConfigured && (age === undefined || age > STALE_DAYS);
    if (vulnData.stale) return reply.code(503).send({ ok: false, version: opts.version, vulnData });
    return { ok: true, version: opts.version, vulnData };
  });
}

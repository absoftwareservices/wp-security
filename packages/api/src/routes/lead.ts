import type { FastifyInstance } from 'fastify';
import type { AppDeps } from '../app.js';
import { emailHash, randomId } from '../security/hash.js';
import { parseEmail } from './report.js';
import { forwardStoredLead } from '../leads/sink.js';
import { hqAcceptsEmail } from '../leads/hq-email.js';

const MAX_NAME = 100;
const MAX_NOTE = 1000;
const MAX_ID = 64;

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;
// eslint-disable-next-line no-control-regex
const CONTROL_KEEP_NEWLINE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/g;

// Bidi controls, zero-width characters and line/paragraph separators: invisible, so they could
// make an empty-looking name or reorder displayed text.
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u2028\u2029]/g;

const bad = { error: 'bad_request' };

export function leadRoutes(app: FastifyInstance, deps: AppDeps): void {
  const { store, limits, config, leadSink } = deps;

  app.post('/lead', async (req, reply) => {
    // 1. Body shape.
    const b = req.body;
    if (typeof b !== 'object' || b === null || Array.isArray(b)) return reply.code(400).send(bad);
    const body = b as Record<string, unknown>;
    const { scanId, findingId, name, email, note, website } = body;
    if (typeof scanId !== 'string' || typeof findingId !== 'string' || typeof name !== 'string' || typeof email !== 'string') {
      return reply.code(400).send(bad);
    }
    if ((note !== undefined && note !== null && typeof note !== 'string') || (website !== undefined && website !== null && typeof website !== 'string')) {
      return reply.code(400).send(bad);
    }

    // 2. Honeypot: look like success, do nothing.
    if (typeof website === 'string' && website.trim() !== '') return reply.code(201).send({ ok: true });

    // 3. Field validation.
    const cleanName = name.replace(CONTROL, '').replace(INVISIBLE, '').trim();
    const cleanNote = typeof note === 'string' ? note.replace(CONTROL_KEEP_NEWLINE, '').replace(INVISIBLE, '').trim() : '';
    const address = parseEmail(email);
    if (cleanName.length < 1 || cleanName.length > MAX_NAME || cleanNote.length > MAX_NOTE || address === undefined || !hqAcceptsEmail(address)) {
      return reply.code(400).send(bad);
    }
    if (scanId.length === 0 || scanId.length > MAX_ID || findingId.length === 0 || findingId.length > MAX_ID * 4) {
      return reply.code(400).send(bad);
    }

    // 4. The scan must be finished and the finding must be one that report holds.
    const scan = store.getScan(scanId);
    const report = scan && scan.status === 'done' ? scan.report : undefined;
    const found = report?.findings.find((f) => f.id === findingId);
    if (!scan || !report || !found) return reply.code(400).send(bad);

    // 5. Limit (a refused request records nothing).
    const limit = limits.checkLead({ ip: req.ip });
    if (!limit.ok) {
      return reply
        .code(429)
        .header('retry-after', String(limit.retryAfterSec))
        .send({ error: 'rate_limited', message: 'Too many requests, try again later', retryAfterSeconds: limit.retryAfterSec });
    }

    // 6. Store first, then forward. A failed forward stays pending for the scheduler.
    const id = randomId();
    store.addLead({
      id,
      scanId: scan.id,
      findingId: found.id,
      name: cleanName,
      email: address,
      emailHash: emailHash(config.secrets.hashSecret, address),
      ...(cleanNote !== '' ? { note: cleanNote } : {}),
      scanUrl: report.target.url,
      scanScore: report.score.value,
      findingTitle: found.title,
      findingSeverity: found.severity,
      status: 'pending',
    });
    // The same path the scheduler uses, so the payload is always built from the stored row.
    const row = store.pendingLeads().find((r) => r.id === id);
    if (row) await forwardStoredLead(store, leadSink, row);
    return reply.code(201).send({ ok: true });
  });
}

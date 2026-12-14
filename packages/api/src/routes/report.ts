import type { FastifyInstance, FastifyReply } from 'fastify';
import { renderHtml } from '@absoftware/wp-audit-core';
import type { AppDeps } from '../app.js';
import { emailHash as hashEmail, randomId } from '../security/hash.js';
import { attemptEmail } from '../mail/mailer.js';

const SCAN_ID_SHAPE = /^[A-Za-z0-9_-]{22}$/;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const EMAIL_SHAPE = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const MAX_EMAIL = 254;
const HTML_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** Trim, lower-case and check one plain address. Returns undefined for anything else. */
export function parseEmail(input: unknown): string | undefined {
  if (typeof input !== 'string' || input.length > 1024) return undefined;
  const v = input.trim().toLowerCase();
  if (v.length === 0 || v.length > MAX_EMAIL) return undefined;
  return EMAIL_SHAPE.test(v) ? v : undefined;
}

function privacyHeaders(reply: FastifyReply): void {
  reply.header('cache-control', 'no-store');
  reply.header('x-robots-tag', 'noindex');
  reply.header('referrer-policy', 'no-referrer');
}

/** `:token` or `:token.html`. Tokens are URL-safe base64 (no dot), so split on the first dot. */
function splitToken(param: string): { token: string; html: boolean } | undefined {
  const dot = param.indexOf('.');
  const token = dot === -1 ? param : param.slice(0, dot);
  const suffix = dot === -1 ? '' : param.slice(dot);
  if (!TOKEN_SHAPE.test(token)) return undefined;
  if (suffix !== '' && suffix !== '.html') return undefined;
  return { token, html: suffix === '.html' };
}

export function reportRoutes(app: FastifyInstance, deps: AppDeps): void {
  const { store, limits, config, events } = deps;

  app.post('/scan/:id/email', async (req, reply) => {
    privacyHeaders(reply);
    const { id } = req.params as { id: string };
    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const email = parseEmail(body.email);
    if (email === undefined) return reply.code(400).send({ error: 'bad_request' });

    const scan = SCAN_ID_SHAPE.test(id) ? store.getScan(id) : undefined;
    if (!scan || scan.status !== 'done' || !scan.report) return reply.code(404).send({ error: 'not_found' });

    const emailHash = hashEmail(config.secrets.hashSecret, email);
    const limit = limits.checkEmailRequest({ ip: req.ip, emailHash });
    if (!limit.ok) {
      return reply
        .code(429)
        .header('retry-after', String(limit.retryAfterSec))
        .send({ error: 'rate_limited', message: 'Too many requests, try again later', retryAfterSeconds: limit.retryAfterSec });
    }

    const requestId = randomId();
    store.addEmailRequest({ id: requestId, scanId: scan.id, email, emailHash });
    events.emit('email_captured');
    const row = store.pendingEmails().find((r) => r.id === requestId);
    // First attempt now; a failure leaves the request pending for the retry job.
    if (row) await attemptEmail(deps, row);
    return reply.code(202).send({ ok: true });
  });

  app.get('/report/:token', async (req, reply) => {
    privacyHeaders(reply);
    const parsed = splitToken((req.params as { token: string }).token);
    const found = parsed ? store.getReportByToken(parsed.token) : undefined;
    if (!parsed || !found) return reply.code(404).send({ error: 'not_found' });
    if (parsed.html) {
      return reply
        .code(200)
        .header('content-type', 'text/html; charset=utf-8')
        .header('content-security-policy', HTML_CSP)
        .send(renderHtml(found.report));
    }
    return reply.code(200).send(found.report);
  });

  app.delete('/report/:token', async (req, reply) => {
    privacyHeaders(reply);
    const raw = (req.params as { token: string }).token;
    // A `.html` suffix is not a valid form for DELETE.
    const parsed = TOKEN_SHAPE.test(raw) ? { token: raw } : undefined;
    if (!parsed || !store.deleteByToken(parsed.token)) return reply.code(404).send({ error: 'not_found' });
    return reply.code(204).send();
  });
}

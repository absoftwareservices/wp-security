import { describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { createLogger } from '../src/logger.js';
import { makeHarness } from './helpers.js';

function make(extra?: (app: ReturnType<typeof buildApp>) => void) {
  const lines: string[] = [];
  const app = buildApp({ ...makeHarness().deps, logger: createLogger({ sink: (l) => lines.push(l) }) });
  extra?.(app);
  return { app, lines };
}

describe('buildApp', () => {
  it('GET /healthz returns ok and version', async () => {
    const { app } = make();
    const res = await app.inject({ method: 'GET', url: '/healthz' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true, version: '9.9.9', vulnData: { configured: false, stale: false } });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
  });

  it('unknown route gives fixed 404', async () => {
    const { app } = make();
    const res = await app.inject({ method: 'GET', url: '/nope?token=secret' });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: 'not_found' });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  it('thrown errors give fixed 500 with no message or stack', async () => {
    const { app, lines } = make((a) => {
      a.get('/boom', async () => {
        throw new Error('db password hunter2 at /srv/secret.ts');
      });
    });
    const res = await app.inject({ method: 'GET', url: '/boom' });
    expect(res.statusCode).toBe(500);
    expect(res.json()).toEqual({ error: 'internal' });
    expect(res.body).not.toContain('hunter2');
    expect(lines.join('\n')).not.toContain('hunter2');
  });

  it('rejects bodies over 16 KB with 413', async () => {
    const { app } = make((a) => {
      a.post('/echo', async () => ({ ok: true }));
    });
    const res = await app.inject({
      method: 'POST',
      url: '/echo',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ pad: 'x'.repeat(17_000) }),
    });
    expect(res.statusCode).toBe(413);
    expect(res.json()).toEqual({ error: 'payload_too_large' });
  });

  it('CORS allows only the website origin', async () => {
    const { app } = make();
    const ok = await app.inject({
      method: 'OPTIONS',
      url: '/healthz',
      headers: { origin: 'https://www.example.com', 'access-control-request-method': 'GET' },
    });
    expect(ok.headers['access-control-allow-origin']).toBe('https://www.example.com');
    const other = await app.inject({
      method: 'OPTIONS',
      url: '/healthz',
      headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' },
    });
    expect(other.headers['access-control-allow-origin']).toBeUndefined();
    const simple = await app.inject({
      method: 'GET',
      url: '/healthz',
      headers: { origin: 'https://evil.example' },
    });
    expect(simple.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('exposes Retry-After to the website origin only', async () => {
    const { app } = make();
    const ok = await app.inject({ method: 'GET', url: '/healthz', headers: { origin: 'https://www.example.com' } });
    expect(ok.headers['access-control-allow-origin']).toBe('https://www.example.com');
    expect(String(ok.headers['access-control-expose-headers']).toLowerCase()).toContain('retry-after');
    const other = await app.inject({ method: 'GET', url: '/healthz', headers: { origin: 'https://evil.example' } });
    expect(other.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('answers a CORS preflight for DELETE /report/:token from the website origin only', async () => {
    const { app } = make();
    const token = 'A'.repeat(43);
    const ok = await app.inject({
      method: 'OPTIONS',
      url: `/report/${token}`,
      headers: { origin: 'https://www.example.com', 'access-control-request-method': 'DELETE' },
    });
    expect(ok.statusCode).toBeLessThan(300);
    expect(ok.headers['access-control-allow-origin']).toBe('https://www.example.com');
    const methods = String(ok.headers['access-control-allow-methods']).split(',').map((m) => m.trim());
    expect(methods).toEqual(expect.arrayContaining(['GET', 'HEAD', 'POST', 'DELETE']));
    expect(methods).not.toContain('PUT');
    const other = await app.inject({
      method: 'OPTIONS',
      url: `/report/${token}`,
      headers: { origin: 'https://evil.example.net', 'access-control-request-method': 'DELETE' },
    });
    expect(other.headers['access-control-allow-origin']).toBeUndefined();
  });

  describe('router-level errors', () => {
    const PRIVACY = { 'cache-control': 'no-store', 'x-robots-tag': 'noindex', 'referrer-policy': 'no-referrer' };

    it.each([
      ['a 3000-character token', `/report/${'A'.repeat(3000)}`],
      ['an empty token', '/report/'],
      ['a 3000-character scan id', `/scan/${'B'.repeat(3000)}`],
      ['an unknown path', `/nothing/${'C'.repeat(50)}`],
    ])('%s gets a fixed body and the privacy headers, without echoing the path', async (_n, url) => {
      const { app, lines } = make();
      const res = await app.inject({ method: 'GET', url });
      expect([404, 414]).toContain(res.statusCode);
      expect(res.json()).toEqual({ error: 'not_found' });
      for (const [k, v] of Object.entries(PRIVACY)) expect(res.headers[k], k).toBe(v);
      expect(res.body).not.toMatch(/AAAA|BBBB|CCCC/);
      expect(lines.join('')).not.toMatch(/AAAA|BBBB|CCCC/);
    });

    it('a malformed URL gets the same fixed body and headers', async () => {
      const { app } = make();
      const res = await app.inject({ method: 'GET', url: '/report/%E0%A4%A' });
      expect(res.statusCode).toBe(400);
      expect(res.json()).toEqual({ error: 'bad_request' });
      for (const [k, v] of Object.entries(PRIVACY)) expect(res.headers[k], k).toBe(v);
    });
  });

  it('a 500 logs the error name and the route pattern, never the message or the token in the path', async () => {
    const { app, lines } = make((a) => {
      a.get('/boom/:token', async () => {
        throw new TypeError('db password hunter2');
      });
    });
    const token = 'TOKENVALUE'.repeat(4);
    const res = await app.inject({ method: 'GET', url: `/boom/${token}` });
    expect(res.statusCode).toBe(500);
    const line = lines.find((l) => l.includes('unhandled_error'))!;
    const out = JSON.parse(line) as Record<string, unknown>;
    expect(out.name).toBe('TypeError');
    expect(out.route).toBe('/boom/:token');
    expect(line).not.toContain('hunter2');
    expect(line).not.toContain(token);
  });
});

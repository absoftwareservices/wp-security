import { describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { createLogger } from '../src/logger.js';
import { loadConfig } from '../src/config.js';

const config = loadConfig({
  PUBLIC_BASE_URL: 'https://audit.example.com',
  WEBSITE_ORIGIN: 'https://www.example.com',
  DATA_DIR: '/data',
  MAIL_FROM: 'reports@example.com',
  HASH_SECRET: 'h'.repeat(40),
});

function make(extra?: (app: ReturnType<typeof buildApp>) => void) {
  const lines: string[] = [];
  const app = buildApp({ config, logger: createLogger({ sink: (l) => lines.push(l) }), version: '9.9.9' });
  extra?.(app);
  return { app, lines };
}

describe('buildApp', () => {
  it('GET /healthz returns ok and version', async () => {
    const { app } = make();
    const res = await app.inject({ method: 'GET', url: '/healthz' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true, version: '9.9.9' });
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
});

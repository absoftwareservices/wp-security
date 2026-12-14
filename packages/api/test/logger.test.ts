import { describe, expect, it } from 'vitest';
import { createLogger } from '../src/logger.js';

describe('createLogger', () => {
  it('redacts secret-like keys and summarises long strings', () => {
    const lines: string[] = [];
    const log = createLogger({ sink: (l) => lines.push(l) });
    log.info('evt', { wordfenceApiKey: 'abc', email: 'a@b.co', note: 'x'.repeat(500), n: 3, ok: true });
    const out = JSON.parse(lines[0]!);
    expect(out.event).toBe('evt');
    expect(out.level).toBe('info');
    expect(out.wordfenceApiKey).toBe('[redacted]');
    expect(out.email).toBe('[redacted]');
    expect(out.note).toBe(500);
    expect(out.n).toBe(3);
    expect(out.ok).toBe(true);
    expect(lines[0]).not.toContain('abc');
    expect(lines[0]).not.toContain('a@b.co');
  });

  it('matches key names case-insensitively', () => {
    const lines: string[] = [];
    const log = createLogger({ sink: (l) => lines.push(l) });
    log.warn('w', { Authorization: 'Bearer z', COOKIE: 'c', ReportToken: 't', Password: 'p', TURNSTILE_SECRET: 's' });
    const out = JSON.parse(lines[0]!);
    for (const k of ['Authorization', 'COOKIE', 'ReportToken', 'Password', 'TURNSTILE_SECRET']) {
      expect(out[k]).toBe('[redacted]');
    }
  });

  it('does not let fields overwrite level or event', () => {
    const lines: string[] = [];
    const log = createLogger({ sink: (l) => lines.push(l) });
    log.error('real', { level: 'x', event: 'y' });
    const out = JSON.parse(lines[0]!);
    expect(out.level).toBe('error');
    expect(out.event).toBe('real');
  });

  it('redacts keys containing auth, pass, session, cookie, token, secret or key, at any depth', () => {
    const lines: string[] = [];
    const log = createLogger({ sink: (l) => lines.push(l) });
    log.info('evt', {
      userAuth: 'a1',
      Passphrase: 'a2',
      sessionId: 'a3',
      Set_Cookie: 'a4',
      csrfToken: 'a5',
      clientSecret: 'a6',
      apiKEY: 'a7',
      nested: { inner: { Authorization: 'a8', fine: 'visible' }, list: [{ password: 'a9' }, { ok: 1 }] },
      route: '/x',
    });
    const text = lines[0]!;
    for (const v of ['a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7', 'a8', 'a9']) expect(text, v).not.toContain(`"${v}"`);
    const out = JSON.parse(text);
    expect(out.nested.inner.fine).toBe('visible');
    expect(out.nested.list[1]).toEqual({ ok: 1 });
    expect(out.route).toBe('/x');
  });
});

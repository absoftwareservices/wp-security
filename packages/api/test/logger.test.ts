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
});

import { describe, expect, it } from 'vitest';
import { createLogEventSink } from '../src/events.js';
import { createLogger } from '../src/logger.js';
import { makeHarness } from './helpers.js';

describe('POST /event', () => {
  it('accepts fix_clicked (with or without scanId) and emits it', async () => {
    const emitted: unknown[][] = [];
    const h = makeHarness({ events: { emit: (...a) => void emitted.push(a) } });
    const a = await h.app.inject({ method: 'POST', url: '/event', payload: { name: 'fix_clicked' } });
    expect(a.statusCode).toBe(204);
    expect(a.body).toBe('');
    const b = await h.app.inject({ method: 'POST', url: '/event', payload: { name: 'fix_clicked', scanId: 'x'.repeat(22) } });
    expect(b.statusCode).toBe(204);
    expect(emitted.map((e) => e[0])).toEqual(['fix_clicked', 'fix_clicked']);
  });

  it('rejects every other name and bad shapes with 400', async () => {
    const emitted: unknown[] = [];
    const h = makeHarness({ events: { emit: (n) => void emitted.push(n) } });
    const bodies: unknown[] = [{ name: 'scan_started' }, { name: 'scan_finished' }, { name: 'email_captured' }, { name: 'other' }, { name: 5 }, {}, 'x', [], { name: 'fix_clicked', scanId: 5 }, { name: 'fix_clicked', scanId: 'a'.repeat(300) }];
    for (const b of bodies) {
      const res = await h.app.inject({ method: 'POST', url: '/event', payload: b as object });
      expect(res.statusCode, JSON.stringify(b)).toBe(400);
    }
    expect(emitted).toEqual([]);
  });

  it('is rate limited per IP: 61st in an hour gives 429 with Retry-After', async () => {
    const h = makeHarness();
    for (let i = 0; i < 60; i++) expect((await h.app.inject({ method: 'POST', url: '/event', payload: { name: 'fix_clicked' }, remoteAddress: '203.0.113.5' })).statusCode).toBe(204);
    const res = await h.app.inject({ method: 'POST', url: '/event', payload: { name: 'fix_clicked' }, remoteAddress: '203.0.113.5' });
    expect(res.statusCode).toBe(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect(res.json().retryAfterSeconds).toBe(Number(res.headers['retry-after']));
    expect(res.json().error).toBe('rate_limited');
  });
});

describe('createLogEventSink', () => {
  it('writes one info line with the name and only boolean and number props', () => {
    const lines: string[] = [];
    const sink = createLogEventSink(createLogger({ sink: (l) => lines.push(l) }));
    sink.emit('fix_clicked', {
      count: 3,
      ok: true,
      url: 'https://victim.example/secret?token=abc',
      email: 'a@example.org',
      token: 'tok',
      word: 'hello',
    });
    expect(lines).toHaveLength(1);
    const o = JSON.parse(lines[0]!);
    expect(o).toMatchObject({ level: 'info', event: 'event', name: 'fix_clicked', count: 3, ok: true });
    expect(lines[0]).not.toMatch(/victim|example\.org|tok|hello|http/);
  });

  it('works without props', () => {
    const lines: string[] = [];
    createLogEventSink(createLogger({ sink: (l) => lines.push(l) })).emit('scan_started');
    expect(JSON.parse(lines[0]!)).toMatchObject({ event: 'event', name: 'scan_started' });
  });
});

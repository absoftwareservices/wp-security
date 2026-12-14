import { describe, expect, it, vi } from 'vitest';
import { createFakeBotCheck, createTurnstileBotCheck } from '../src/security/botcheck.js';

const URL_ = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe('turnstile bot check', () => {
  it('returns true on success and posts the secret only in the body to the fixed URL', async () => {
    const http = vi.fn(async () => json({ success: true }));
    const spies = [vi.spyOn(console, 'log'), vi.spyOn(console, 'error'), vi.spyOn(console, 'warn')];
    const ok = await createTurnstileBotCheck('s3cret-value', http as unknown as typeof fetch).verify('tok', '203.0.113.9');
    expect(ok).toBe(true);
    const [url, init] = http.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(URL_);
    expect(url).not.toContain('s3cret-value');
    expect(init.method).toBe('POST');
    expect(init.redirect).toBe('error');
    expect(JSON.stringify(init.headers ?? {})).not.toContain('s3cret-value');
    const body = String(init.body);
    expect(body).toContain('s3cret-value');
    expect(body).toContain('tok');
    expect(body).toContain('203.0.113.9');
    for (const s of spies) {
      expect(s).not.toHaveBeenCalled();
      s.mockRestore();
    }
  });

  it('returns false for success:false, HTTP 500, a thrown error, a timeout and an empty token', async () => {
    const mk = (http: typeof fetch) => createTurnstileBotCheck('k', http);
    expect(await mk((async () => json({ success: false })) as typeof fetch).verify('t', '1.1.1.1')).toBe(false);
    expect(await mk((async () => json({ success: true }, 500)) as typeof fetch).verify('t', '1.1.1.1')).toBe(false);
    expect(await mk((async () => { throw new Error('boom'); }) as typeof fetch).verify('t', '1.1.1.1')).toBe(false);
    expect(await mk((async () => { throw new DOMException('timed out', 'TimeoutError'); }) as typeof fetch).verify('t', '1.1.1.1')).toBe(false);
    expect(await mk((async () => new Response('not json')) as typeof fetch).verify('t', '1.1.1.1')).toBe(false);
    const never = vi.fn();
    expect(await mk(never as unknown as typeof fetch).verify('', '1.1.1.1')).toBe(false);
    expect(await mk(never as unknown as typeof fetch).verify(undefined, '1.1.1.1')).toBe(false);
    expect(never).not.toHaveBeenCalled();
  });

  it('passes an abort signal so the call has a timeout', async () => {
    const http = vi.fn(async () => json({ success: true }));
    await createTurnstileBotCheck('k', http as unknown as typeof fetch).verify('t', '1.1.1.1');
    expect(((http.mock.calls[0] as unknown as [string, RequestInit])[1]).signal).toBeInstanceOf(AbortSignal);
  });

  it('fake returns what it is given', async () => {
    expect(await createFakeBotCheck(true).verify(undefined, 'x')).toBe(true);
    expect(await createFakeBotCheck(false).verify('t', 'x')).toBe(false);
  });
});

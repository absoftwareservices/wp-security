import { describe, expect, it, vi } from 'vitest';
import { renderHtml } from '@absoftware/wp-audit-core';
import { finding, makeReport } from './report-fixture.js';
import { makeHarness } from './helpers.js';
import { emailHash } from '../src/security/hash.js';

type H = ReturnType<typeof makeHarness>;

async function doneScan(h: H): Promise<string> {
  const res = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'example.com', consent: true, botToken: 't' } });
  const id = res.json().id as string;
  await h.queue.onIdle();
  await new Promise((r) => setTimeout(r, 0));
  return id;
}
const ask = (h: H, id: string, email: unknown, remoteAddress = '203.0.113.5') =>
  h.app.inject({ method: 'POST', url: `/scan/${id}/email`, payload: { email } as object, remoteAddress });
const tokenFrom = (text: string) => /\/report\/([A-Za-z0-9_-]{43})/.exec(text)![1]!;
const emailRows = (h: H) => h.rawDb.prepare('SELECT status, email, email_hash AS hash FROM email_requests').all() as { status: string; email: string; hash: string }[];
const scanCount = (h: H) => (h.rawDb.prepare('SELECT count(*) AS c FROM scans').get() as { c: number }).c;
const HEADERS = { 'cache-control': 'no-store', 'x-robots-tag': 'noindex', 'referrer-policy': 'no-referrer' };

describe('POST /scan/:id/email', () => {
  it('happy path: one email, one working link, raw address blanked, hash kept', async () => {
    const report = makeReport([finding('a', 'critical')]);
    const h = makeHarness({ report });
    const id = await doneScan(h);
    const res = await ask(h, id, '  Some.One@Example.ORG ');
    expect(res.statusCode).toBe(202);
    expect(res.json()).toEqual({ ok: true });
    expect(h.mailer.sent).toHaveLength(1);
    const m = h.mailer.sent[0]!;
    expect(m.to).toBe('some.one@example.org');
    expect(m.text.match(/https:\/\/audit\.example\.com\/report\//g)).toHaveLength(1);
    const got = await h.app.inject({ method: 'GET', url: `/report/${tokenFrom(m.text)}` });
    expect(got.statusCode).toBe(200);
    expect(got.json()).toEqual(report);
    const rows = emailRows(h);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ status: 'sent', email: '' });
    expect(rows[0]!.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(h.lines.join('\n')).not.toContain('example.org');
  });

  it('email text never uses banned words and has no HTML or tracking', async () => {
    const h = makeHarness();
    const id = await doneScan(h);
    await ask(h, id, 'x@example.org');
    const m = h.mailer.sent[0]!;
    expect(`${m.subject}\n${m.text}`).not.toMatch(/secure|safe|hacked|verified/i);
    expect(m.text).not.toMatch(/<\/?[a-z]/i);
    expect(m.text).toContain('reports@example.com');
  });

  it('gives identical 202 bodies for a repeat address and a new one, and emits email_captured without the address', async () => {
    const emit = vi.fn();
    const h = makeHarness({ events: { emit } });
    const id = await doneScan(h);
    const a = await ask(h, id, 'x@example.org');
    const b = await ask(h, id, 'x@example.org');
    const c = await ask(h, id, 'y@example.org');
    expect([a.body, b.body, c.body]).toEqual([a.body, a.body, a.body]);
    expect([a.statusCode, b.statusCode, c.statusCode]).toEqual([202, 202, 202]);
    const calls = emit.mock.calls.filter((x) => x[0] === 'email_captured');
    expect(calls).toHaveLength(3);
    expect(JSON.stringify(calls)).not.toContain('example.org');
  });

  it('limits one address to 3 a day with Retry-After', async () => {
    const h = makeHarness();
    const id = await doneScan(h);
    for (let i = 0; i < 3; i++) expect((await ask(h, id, 'x@example.org', `203.0.113.${10 + i}`)).statusCode).toBe(202);
    const res = await ask(h, id, 'x@example.org', '203.0.113.99');
    expect(res.statusCode).toBe(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect(res.json().retryAfterSeconds).toBe(Number(res.headers['retry-after']));
    expect(res.json().error).toBe('rate_limited');
    expect(h.mailer.sent).toHaveLength(3);
  });

  it('404s for unknown, unfinished or failed scans and sends nothing', async () => {
    const h = makeHarness({ makeRunner: () => ({ run: () => new Promise(() => {}) }) });
    const res = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'example.com', consent: true, botToken: 't' } });
    const pendingId = res.json().id as string;
    for (const id of [pendingId, 'A'.repeat(22), 'short', 'x'.repeat(500)]) {
      const r = await ask(h, id, 'x@example.org');
      expect(r.statusCode).toBe(404);
      expect(r.json()).toEqual({ error: 'not_found' });
    }
    expect(h.mailer.sent).toHaveLength(0);
    expect(emailRows(h)).toHaveLength(0);
  });

  it.each([
    'not-an-email', '', 'a@b', 'a b@example.org', 'a@example.org,b@example.org', 'a@example.org;b@example.org',
    '<a@example.org>', 'a@example.org\r\nBcc: v@example.org', `${'a'.repeat(250)}@example.org`, 'a@@example.org', 'a\u0000@example.org', 42, null, { x: 1 },
  ])('400s for a bad address %j and stores and sends nothing', async (bad) => {
    const h = makeHarness();
    const id = await doneScan(h);
    const r = await ask(h, id, bad);
    expect(r.statusCode).toBe(400);
    expect(r.json()).toEqual({ error: 'bad_request' });
    expect(h.mailer.sent).toHaveLength(0);
    expect(emailRows(h)).toHaveLength(0);
  });

  it('400s for a missing body', async () => {
    const h = makeHarness();
    const id = await doneScan(h);
    const r = await h.app.inject({ method: 'POST', url: `/scan/${id}/email`, payload: {} });
    expect(r.statusCode).toBe(400);
  });

  it('a failed send still answers 202, keeps the request pending and keeps the address', async () => {
    const h = makeHarness();
    h.mailer.failing = true;
    const id = await doneScan(h);
    const r = await ask(h, id, 'x@example.org');
    expect(r.statusCode).toBe(202);
    expect(r.json()).toEqual({ ok: true });
    expect(emailRows(h)[0]).toMatchObject({ status: 'pending', email: 'x@example.org' });
  });
});

describe('report routes', () => {
  async function withLink(h: H) {
    const id = await doneScan(h);
    await ask(h, id, 'x@example.org');
    return { id, token: tokenFrom(h.mailer.sent[0]!.text) };
  }

  it('answers guessed, truncated, malformed, expired and deleted tokens with the identical 404', async () => {
    const h = makeHarness();
    const { token } = await withLink(h);
    const del = await h.app.inject({ method: 'DELETE', url: `/report/${token}` });
    expect(del.statusCode).toBe(204);
    const h2 = makeHarness();
    const t2 = (await withLink(h2)).token;
    h2.advance(31 * 86_400_000);
    const bad = [
      'A'.repeat(43), token.slice(0, 20), `${token}x`, 'bad token', '..', `${token}.json`, `${token}.html.html`,
    ];
    const bodies = new Set<string>();
    for (const t of bad) for (const hh of [h, h2]) {
      const r = await hh.app.inject({ method: 'GET', url: `/report/${encodeURIComponent(t)}` });
      expect(r.statusCode).toBe(404);
      bodies.add(r.body);
    }
    for (const [hh, t] of [[h, token], [h2, t2]] as const) {
      for (const suffix of ['', '.html']) {
        const r = await hh.app.inject({ method: 'GET', url: `/report/${t}${suffix}` });
        expect(r.statusCode).toBe(404);
        bodies.add(r.body);
      }
    }
    expect([...bodies]).toEqual([JSON.stringify({ error: 'not_found' })]);
  });

  it('DELETE removes the data, and a following GET is 404', async () => {
    const h = makeHarness();
    const { token } = await withLink(h);
    const del = await h.app.inject({ method: 'DELETE', url: `/report/${token}` });
    expect(del.statusCode).toBe(204);
    expect(del.body).toBe('');
    expect(scanCount(h)).toBe(0);
    expect(emailRows(h)).toHaveLength(0);
    expect((await h.app.inject({ method: 'GET', url: `/report/${token}` })).statusCode).toBe(404);
    const again = await h.app.inject({ method: 'DELETE', url: `/report/${token}` });
    expect(again.statusCode).toBe(404);
    expect(again.json()).toEqual({ error: 'not_found' });
  });

  it('delete on request (by address) removes the scan, its link, request and lead; an unrelated scan stays', async () => {
    const h = makeHarness();
    const { id, token } = await withLink(h); // x@example.org
    const other = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'other.example.net', consent: true, botToken: 't' } });
    const otherId = other.json().id as string;
    await h.queue.onIdle();
    await new Promise((r) => setTimeout(r, 0));
    await ask(h, otherId, 'y@example.org');
    const otherToken = tokenFrom(h.mailer.sent[1]!.text);
    const lead = { findingId: 'f', name: 'n', email: 'e', scanUrl: 'u', scanScore: null, findingTitle: 't', findingSeverity: 'info', status: 'pending' as const };
    h.store.addLead({ ...lead, id: 'l-x', scanId: id, emailHash: emailHash(h.config.secrets.hashSecret, 'x@example.org') });
    h.store.addLead({ ...lead, id: 'l-y', scanId: otherId, emailHash: emailHash(h.config.secrets.hashSecret, 'y@example.org') });

    const r = h.store.deleteByEmailHash(emailHash(h.config.secrets.hashSecret, 'x@example.org'));
    expect(r).toEqual({ scans: 1, emailRequests: 1, leads: 1 });
    expect((await h.app.inject({ method: 'GET', url: `/report/${token}` })).statusCode).toBe(404);
    expect((await h.app.inject({ method: 'GET', url: `/report/${otherToken}` })).statusCode).toBe(200);
    expect(h.store.getScan(id)).toBeUndefined();
    expect(h.store.getScan(otherId)).toBeDefined();
    expect(h.store.pendingLeads().map((l) => l.id)).toEqual(['l-y']);
    expect(h.store.deleteByEmailHash(emailHash(h.config.secrets.hashSecret, 'x@example.org'))).toEqual({ scans: 0, emailRequests: 0, leads: 0 });
  });

  it('DELETE still works after the link expired, and 404s for an unknown token', async () => {
    const h = makeHarness();
    const { token } = await withLink(h);
    h.advance(31 * 86_400_000);
    expect((await h.app.inject({ method: 'GET', url: `/report/${token}` })).statusCode).toBe(404);
    expect((await h.app.inject({ method: 'DELETE', url: `/report/${token}` })).statusCode).toBe(204);
    expect(scanCount(h)).toBe(0);
    const r = await h.app.inject({ method: 'DELETE', url: `/report/${'B'.repeat(43)}` });
    expect(r.statusCode).toBe(404);
    expect(r.json()).toEqual({ error: 'not_found' });
  });

  it('sets the privacy headers on JSON, HTML, 404 and DELETE responses', async () => {
    const h = makeHarness();
    const { token } = await withLink(h);
    for (const url of [`/report/${token}`, `/report/${token}.html`, `/report/${'C'.repeat(43)}`]) {
      const r = await h.app.inject({ method: 'GET', url });
      for (const [k, v] of Object.entries(HEADERS)) expect(r.headers[k]).toBe(v);
    }
    const html = await h.app.inject({ method: 'GET', url: `/report/${token}.html` });
    expect(html.headers['content-type']).toMatch(/^text\/html/);
    const csp = String(html.headers['content-security-policy']);
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toMatch(/script-src|https?:/);
    const del = await h.app.inject({ method: 'DELETE', url: `/report/${token}` });
    for (const [k, v] of Object.entries(HEADERS)) expect(del.headers[k]).toBe(v);
  });

  it('serves renderHtml byte for byte and escapes hostile finding text', async () => {
    const report = makeReport([finding('x', 'critical', { title: '<script>alert(1)</script>' })]);
    const h = makeHarness({ report });
    const { token } = await withLink(h);
    const r = await h.app.inject({ method: 'GET', url: `/report/${token}.html` });
    expect(r.statusCode).toBe(200);
    expect(r.body).toBe(renderHtml(report));
    expect(r.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(r.body).not.toContain('<script>');
  });
});

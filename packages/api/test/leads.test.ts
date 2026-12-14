import { describe, expect, it } from 'vitest';
import { finding, makeReport } from './report-fixture.js';
import { makeHarness } from './helpers.js';
import { createMemoryLeadSink, createWebhookLeadSink, retryPendingLeads, toHqBody, toWebhookBody, type LeadPayload } from '../src/leads/sink.js';

type H = ReturnType<typeof makeHarness>;

const report = makeReport([finding('a', 'critical'), finding('b', 'warning')]);
const harness = (o: Parameters<typeof makeHarness>[0] = {}) => makeHarness({ report, ...o });

async function doneScan(h: H): Promise<string> {
  const res = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'example.com', consent: true, botToken: 't' } });
  const id = res.json().id as string;
  await h.queue.onIdle();
  await new Promise((r) => setTimeout(r, 0));
  return id;
}
const valid = (scanId: string, extra: object = {}) => ({ scanId, findingId: 'a', name: 'Ada Lovelace', email: 'Ada@Example.org', note: 'Please help', ...extra });
const post = (h: H, payload: unknown, remoteAddress = '203.0.113.5') => h.app.inject({ method: 'POST', url: '/lead', payload: payload as object, remoteAddress });
const rows = (h: H) => h.rawDb.prepare('SELECT * FROM leads').all() as Record<string, unknown>[];

describe('POST /lead', () => {
  it('stores, forwards once with the right payload, marks forwarded', async () => {
    const h = harness();
    const id = await doneScan(h);
    const res = await post(h, valid(id));
    expect(res.statusCode).toBe(201);
    expect(res.json()).toEqual({ ok: true });
    expect(h.leadSink.sent).toHaveLength(1);
    const p = h.leadSink.sent[0]!;
    expect(p).toMatchObject({
      name: 'Ada Lovelace',
      email: 'ada@example.org',
      note: 'Please help',
      scan: { id, url: 'https://example.com/', score: 72 },
      finding: { id: 'a', title: 'Title a', severity: 'critical' },
    });
    expect(p.leadId).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(Number.isNaN(Date.parse(p.submittedAt))).toBe(false);
    expect(rows(h)).toHaveLength(1);
    expect(rows(h)[0]).toMatchObject({ status: 'forwarded', email_hash: expect.stringMatching(/^[0-9a-f]{64}$/) });
  });

  it('a failed forward leaves it pending, still 201; retryPendingLeads forwards it once', async () => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    const h = harness({ leadSink: sink });
    const id = await doneScan(h);
    expect((await post(h, valid(id))).statusCode).toBe(201);
    expect(rows(h)[0]).toMatchObject({ status: 'pending' });
    sink.fail = false;
    expect(await retryPendingLeads(h.store, sink)).toBe(1);
    expect(rows(h)[0]).toMatchObject({ status: 'forwarded' });
    expect(sink.sent).toHaveLength(1);
    expect(sink.sent[0]).toMatchObject({ email: 'ada@example.org', scan: { url: 'https://example.com/', score: 72 }, finding: { id: 'a', title: 'Title a', severity: 'critical' } });
    expect(await retryPendingLeads(h.store, sink)).toBe(0);
  });

  it('a throwing sink leaves it pending and still 201', async () => {
    const h = harness({ leadSink: { forward: async () => { throw new Error('boom'); } } as never });
    const id = await doneScan(h);
    expect((await post(h, valid(id))).statusCode).toBe(201);
    expect(rows(h)[0]).toMatchObject({ status: 'pending' });
  });

  it('overlapping retry runs forward a lead only once', async () => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    const h = harness({ leadSink: sink });
    const id = await doneScan(h);
    await post(h, valid(id));
    let calls = 0;
    const slow = { forward: async () => { calls++; await new Promise((r) => setTimeout(r, 20)); return true; } };
    const [a, b] = await Promise.all([retryPendingLeads(h.store, slow), retryPendingLeads(h.store, slow)]);
    expect(calls).toBe(1);
    expect(a + b).toBe(1);
  });

  it('rejects bad input with 400 and stores nothing', async () => {
    const h = harness();
    const id = await doneScan(h);
    h.store.createScan({ id: 'u'.repeat(22), url: 'https://x.example/', hostKey: 'x.example', ipHash: 'h', toolVersion: 't', status: 'queued' });
    const cases: unknown[] = [
      valid(id, { findingId: 'zzz' }),
      valid('Z'.repeat(22)),
      valid('u'.repeat(22)),
      valid(id, { email: 'not-an-email' }),
      valid(id, { email: `${'a'.repeat(250)}@example.org` }),
      valid(id, { name: 'n'.repeat(101) }),
      valid(id, { name: '  \u0000 ' }),
      valid(id, { name: '   ' }),
      valid(id, { note: 'n'.repeat(1001) }),
      valid(id, { name: 5 }),
      valid(id, { note: 5 }),
      valid(id, { website: 5 }),
      { scanId: id, findingId: 'a', name: 'x' },
      { scanId: id, name: 'x', email: 'a@example.org' },
      'garbage',
      [],
    ];
    for (const c of cases) {
      const res = await post(h, c);
      expect(res.statusCode, JSON.stringify(c)).toBe(400);
      expect(res.json()).toEqual({ error: 'bad_request' });
    }
    expect(rows(h)).toHaveLength(0);
    expect(h.leadSink.sent).toHaveLength(0);
  });

  it('strips bidi and zero-width characters; a name made only of them is invalid', async () => {
    const h = harness();
    const id = await doneScan(h);
    const invisible = '\u200B\u200C\u200D\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2060\u2061\u2066\u2069\uFEFF\u2028\u2029';
    expect((await post(h, valid(id, { name: invisible }))).statusCode).toBe(400);
    expect((await post(h, valid(id, { name: ` ${invisible} ` }))).statusCode).toBe(400);
    expect(rows(h)).toHaveLength(0);
    const ok = await post(h, valid(id, { name: `Ad\u202Ea${invisible}da`, note: `he\u200Bl\u2066lo${invisible}` }));
    expect(ok.statusCode).toBe(201);
    expect(rows(h)[0]).toMatchObject({ name: 'Adada', note: 'hello' });
    // the length check runs after stripping: 100 visible characters plus invisible ones still pass
    expect((await post(h, valid(id, { name: `${'n'.repeat(100)}${invisible}` }))).statusCode).toBe(201);
    expect((await post(h, valid(id, { name: `${'n'.repeat(101)}${invisible}` }))).statusCode).toBe(400);
  });

  it('accepts a 100-character name, a 1,000-character note, and ignores extra fields', async () => {
    const h = harness();
    const id = await doneScan(h);
    const res = await post(h, valid(id, { name: 'n'.repeat(100), note: 'm'.repeat(1000), extra: 'ignored' }));
    expect(res.statusCode).toBe(201);
    expect(rows(h)).toHaveLength(1);
  });

  it('honeypot returns 201 and stores and sends nothing, even before any lookup', async () => {
    const h = harness();
    const id = await doneScan(h);
    for (const scanId of [id, 'Z'.repeat(22)]) {
      const res = await post(h, valid(scanId, { website: 'http://spam.example' }));
      expect(res.statusCode).toBe(201);
      expect(res.json()).toEqual({ ok: true });
    }
    expect(rows(h)).toHaveLength(0);
    expect(h.leadSink.sent).toHaveLength(0);
    expect((await post(h, 'garbage')).statusCode).toBe(400);
  });

  it('strips control characters; markup is stored as data and escaped in webhook text', async () => {
    const h = harness();
    const id = await doneScan(h);
    const name = '<img src=x onerror=alert(1)>';
    const res = await post(h, valid(id, { name: `\u0000${name}\u0007`, note: 'line1\u0000\nline2\r\n\u001bend' }));
    expect(res.statusCode).toBe(201);
    const row = rows(h)[0]!;
    expect(row.name).toBe(name);
    expect(row.note).toBe('line1\nline2\nend');
    // eslint-disable-next-line no-control-regex
    expect(`${row.name}${row.note}`).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f]/);
    const body = toWebhookBody(h.leadSink.sent[0]!);
    expect(body.lead.name).toBe(name);
    expect(body.text).not.toMatch(/[<>]/);
    expect(body.text).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(body.text).not.toContain('&amp;lt;');
  });

  it('refuses the 6th lead from one IP in an hour with 429 and Retry-After', async () => {
    const h = harness();
    const id = await doneScan(h);
    for (let i = 0; i < 5; i++) expect((await post(h, valid(id))).statusCode).toBe(201);
    const res = await post(h, valid(id));
    expect(res.statusCode).toBe(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect(res.json().retryAfterSeconds).toBe(Number(res.headers['retry-after']));
    expect(res.json().error).toBe('rate_limited');
    expect(rows(h)).toHaveLength(5);
    expect((await post(h, valid(id), '203.0.113.9')).statusCode).toBe(201);
  });

  it('invalid requests do not use up the limit', async () => {
    const h = harness();
    const id = await doneScan(h);
    for (let i = 0; i < 10; i++) await post(h, valid(id, { findingId: 'nope' }));
    expect((await post(h, valid(id))).statusCode).toBe(201);
  });

  it('no log line contains the address, name or note', async () => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    const h = harness({ leadSink: sink });
    const id = await doneScan(h);
    await post(h, valid(id));
    await post(h, valid(id, { email: 'bad' }));
    await retryPendingLeads(h.store, sink);
    const logs = h.lines.join('\n');
    for (const s of ['ada@example.org', 'Ada Lovelace', 'Please help']) expect(logs.toLowerCase()).not.toContain(s.toLowerCase());
  });
});

const payload: LeadPayload = {
  leadId: 'L1',
  submittedAt: '2026-12-13T10:00:00.000Z',
  name: 'A & <B>',
  email: 'a@example.org',
  note: 'hi',
  scan: { id: 'S1', url: 'https://example.com/', score: 72 },
  finding: { id: 'a', title: 'Title <a>', severity: 'critical' },
};

describe('createWebhookLeadSink', () => {
  const ok = () => new Response('ok', { status: 200 });

  it('posts JSON { text, lead } with the token header, timeout, no redirects, no credentials', async () => {
    let seen: { url: string; init: RequestInit } | undefined;
    const sink = createWebhookLeadSink({ url: 'https://hooks.example.com/api/inbound/lead', token: 'sekret-token' }, (async (url: string, init: RequestInit) => {
      seen = { url, init };
      return ok();
    }) as never);
    expect(await sink.forward(payload)).toBe(true);
    expect(seen!.url).toBe('https://hooks.example.com/api/inbound/lead');
    expect(seen!.init.method).toBe('POST');
    const headers = seen!.init.headers as Record<string, string>;
    expect(headers['x-inbound-token'] ?? headers['X-Inbound-Token']).toBe('sekret-token');
    expect(headers['content-type'] ?? headers['Content-Type']).toBe('application/json');
    expect(seen!.init.redirect).toBe('error');
    expect(seen!.init.credentials).toBe('omit');
    expect(seen!.init.signal).toBeDefined();
    const body = JSON.parse(seen!.init.body as string);
    expect(body).toEqual(toWebhookBody(payload));
    expect(body.lead).toEqual(payload);
    expect(body.text).toBe(toWebhookBody(payload).text);
    expect(body.text).not.toMatch(/[<>]/);
    expect(body.text).toContain('&amp;');
    expect(JSON.stringify(body)).not.toContain('sekret-token');
  });

  it('sends no token header when none is configured', async () => {
    let init: RequestInit | undefined;
    const sink = createWebhookLeadSink({ url: 'https://hooks.example.com/x' }, (async (_u: string, i: RequestInit) => ((init = i), ok())) as never);
    expect(await sink.forward(payload)).toBe(true);
    expect(JSON.stringify(init!.headers).toLowerCase()).not.toContain('x-inbound-token');
  });

  it('returns false on a missing url, non-2xx, thrown error; never throws; token never leaks', async () => {
    let called = 0;
    const fetchFail = (async () => { called++; throw new Error('connect sekret-token'); }) as never;
    expect(await createWebhookLeadSink({ url: undefined, token: 'sekret-token' }, fetchFail).forward(payload)).toBe(false);
    expect(called).toBe(0);
    expect(await createWebhookLeadSink({ url: 'https://h.example.com/x', token: 'sekret-token' }, fetchFail).forward(payload)).toBe(false);
    const non2xx = (async () => new Response('no', { status: 500 })) as never;
    expect(await createWebhookLeadSink({ url: 'https://h.example.com/x' }, non2xx).forward(payload)).toBe(false);
    const redirect = (async () => new Response(null, { status: 302 })) as never;
    expect(await createWebhookLeadSink({ url: 'https://h.example.com/x' }, redirect).forward(payload)).toBe(false);
  });

  it('reports the last status (a code or network) and never anything from the body', async () => {
    let answer: () => Promise<Response> = async () => new Response('SECRET-BODY', { status: 401 });
    const sink = createWebhookLeadSink({ url: 'https://h.example.com/x', token: 'sekret-token' }, (async () => answer()) as never);
    expect(sink.lastStatus?.()).toBeUndefined();
    await sink.forward(payload);
    expect(sink.lastStatus?.()).toBe(401);
    answer = async () => new Response('x', { status: 503 });
    await sink.forward(payload);
    expect(sink.lastStatus?.()).toBe(503);
    answer = async () => {
      throw new Error('connect sekret-token');
    };
    await sink.forward(payload);
    expect(sink.lastStatus?.()).toBe('network');
    answer = async () => new Response('ok', { status: 200 });
    await sink.forward(payload);
    expect(sink.lastStatus?.()).toBe(200);
    expect(JSON.stringify(sink.lastStatus?.())).not.toContain('SECRET');
  });

  it('the memory sink reports a status too', async () => {
    const m = createMemoryLeadSink();
    expect(m.lastStatus?.()).toBe(200);
    m.fail = true;
    expect(m.lastStatus?.()).toBe('network');
    m.failStatus = 401;
    expect(m.lastStatus?.()).toBe(401);
  });
});

describe('toHqBody and the hq format', () => {
  it('maps a lead to HQ\'s inbound fields', () => {
    const b = toHqBody(payload);
    expect(b.website).toBe('');
    expect(b.page).toBe('/wordpress-check');
    expect(b.hp).toBe('');
    expect(b.company).toBe('');
    expect(b.phone).toBe('');
    expect(b.name).toBe(payload.name);
    expect(b.email).toBe(payload.email);
    const lines = b.message.split('\n');
    expect(lines).toContain('Finding: Title <a>');
    expect(lines).toContain('Severity: critical');
    expect(lines).toContain('Score: 72');
    expect(lines).toContain('Scanned URL: https://example.com/');
    expect(lines).toContain('Note: hi');
  });

  it('uses n/a for a null score and omits an absent note', () => {
    const b = toHqBody({ ...payload, note: undefined, scan: { ...payload.scan, score: null } });
    expect(b.message.split('\n')).toContain('Score: n/a');
    expect(b.message).not.toContain('Note:');
  });

  it('cuts over-long fields on code points and never throws', () => {
    const b = toHqBody({
      ...payload,
      name: 'n'.repeat(300),
      note: 'x'.repeat(10_000),
      scan: { ...payload.scan, url: 'https://e.com/' + 'a'.repeat(900) },
    });
    expect(b.name.length).toBe(200);
    expect([...b.message].length).toBeLessThanOrEqual(5000);
    expect(b.website).toBe('');
    const emoji = toHqBody({ ...payload, name: '😀'.repeat(201), note: '😀'.repeat(6000) });
    expect([...emoji.name].length).toBe(200);
    expect(emoji.name).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])/);
    expect([...emoji.message].length).toBe(5000);
    expect(emoji.message).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])/);
  });

  it('format hq posts toHqBody with the token header; the default stays generic', async () => {
    let init: RequestInit | undefined;
    const http = (async (_u: string, i: RequestInit) => ((init = i), new Response('ok', { status: 200 }))) as never;
    expect(await createWebhookLeadSink({ url: 'https://h.example.com/x', token: 'tok', format: 'hq' }, http).forward(payload)).toBe(true);
    expect(JSON.parse(init!.body as string)).toEqual(toHqBody(payload));
    expect((init!.headers as Record<string, string>)['x-inbound-token']).toBe('tok');
    await createWebhookLeadSink({ url: 'https://h.example.com/x', token: 'tok' }, http).forward(payload);
    expect(JSON.parse(init!.body as string)).toEqual(toWebhookBody(payload));
  });
});

describe('POST /lead: only addresses HQ accepts', () => {
  it.each(['a@example.c1', 'a@1.2.3.4', 'a@example.x', 'a@shop.xn--p1ai'])('rejects %s with the fixed 400 and stores nothing', async (email) => {
    const h = harness();
    const id = await doneScan(h);
    const res = await post(h, valid(id, { email }));
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({ error: 'bad_request' });
    expect(rows(h)).toHaveLength(0);
    expect(h.leadSink.sent).toHaveLength(0);
  });

  it.each(['ada+shop@example.org', 'ada@mail.shop.example.co.uk', "o'brien@example.io", 'first.last@sub.example.com'])('accepts %s', async (email) => {
    const h = harness();
    const id = await doneScan(h);
    expect((await post(h, valid(id, { email }))).statusCode).toBe(201);
    expect(rows(h)).toHaveLength(1);
  });
});

describe('permanent failures', () => {
  const failing = (status: number | 'network') => {
    const sink = createMemoryLeadSink();
    sink.fail = true;
    sink.failStatus = status;
    return sink;
  };
  it.each([400, 404, 410, 413, 422])('a %i answer marks the lead failed, keeps the row, and it is no longer pending or retried', async (status) => {
    const sink = failing(status);
    const h = harness({ leadSink: sink });
    const id = await doneScan(h);
    expect((await post(h, valid(id))).statusCode).toBe(201);
    expect(rows(h)).toHaveLength(1);
    expect(rows(h)[0]).toMatchObject({ failed_status: status });
    expect(rows(h)[0]!.failed_at).toEqual(expect.any(String));
    expect(h.store.pendingLeads()).toHaveLength(0);
    let calls = 0;
    const counting = { forward: async () => (calls++, false), lastStatus: () => status } as never;
    expect(await retryPendingLeads(h.store, counting)).toBe(0);
    expect(calls).toBe(0);
    expect(h.store.failedLeadsToAlert()).toEqual([{ id: rows(h)[0]!.id, status }]);
  });

  it.each([401, 402, 403, 405, 407, 408, 409, 429, 451, 500, 502, 503, 'network'] as const)('a %s answer stays pending and retryable', async (status) => {
    const sink = failing(status);
    const h = harness({ leadSink: sink });
    const id = await doneScan(h);
    await post(h, valid(id));
    expect(rows(h)[0]).toMatchObject({ status: 'pending', failed_at: null, failed_status: null });
    expect(h.store.pendingLeads()).toHaveLength(1);
    expect(h.store.failedLeadsToAlert()).toEqual([]);
    sink.fail = false;
    expect(await retryPendingLeads(h.store, sink)).toBe(1);
  });
});

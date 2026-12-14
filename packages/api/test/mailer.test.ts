import { describe, expect, it, vi } from 'vitest';
import { createMemoryMailer, createResendMailer, retryPendingEmails, buildReportEmail } from '../src/mail/mailer.js';
import { makeHarness } from './helpers.js';

const KEY = 're_secret_key_123';
const msg = { to: 'a.person@example.org', subject: 'Subject', text: 'Body' };

describe('createResendMailer', () => {
  it('posts to the fixed URL with the key only in the authorization header', async () => {
    const http = vi.fn(async (_u: unknown, _i?: RequestInit) => new Response('{}', { status: 200 }));
    const mailer = createResendMailer({ apiKey: KEY, from: 'reports@example.com', http: http as unknown as typeof fetch });
    expect(await mailer.send(msg)).toBe('sent');
    const [url, init] = http.mock.calls[0]!;
    expect(url).toBe('https://api.resend.com/emails');
    expect(init!.method).toBe('POST');
    expect(init!.redirect).toBe('error');
    expect(init!.signal).toBeInstanceOf(AbortSignal);
    expect((init!.headers as Record<string, string>).authorization ?? (init!.headers as Record<string, string>).Authorization).toBe(`Bearer ${KEY}`);
    expect(String(init!.body)).not.toContain(KEY);
    expect(JSON.parse(String(init!.body))).toEqual({ from: 'reports@example.com', to: [msg.to], subject: msg.subject, text: msg.text });
    expect(String(url)).not.toContain(KEY);
  });

  it.each([
    ['a 4xx', async () => new Response('no', { status: 422 })],
    ['a 5xx', async () => new Response('no', { status: 503 })],
    ['a thrown error', async () => { throw new Error(`boom ${msg.to} ${KEY}`); }],
    ['a timeout', async () => { throw new DOMException('timed out', 'TimeoutError'); }],
    ['a refused redirect', async () => { throw new TypeError('redirect mode is set to error'); }],
  ])('returns failed on %s without throwing or logging', async (_n, impl) => {
    const spies = [vi.spyOn(console, 'log'), vi.spyOn(console, 'error'), vi.spyOn(console, 'warn'), vi.spyOn(console, 'info')];
    const out = vi.spyOn(process.stdout, 'write');
    const err = vi.spyOn(process.stderr, 'write');
    const mailer = createResendMailer({ apiKey: KEY, from: 'reports@example.com', http: impl as unknown as typeof fetch });
    await expect(mailer.send(msg)).resolves.toBe('failed');
    for (const s of [...spies, out, err]) {
      const text = JSON.stringify(s.mock.calls);
      expect(text).not.toContain(msg.to);
      expect(text).not.toContain(KEY);
    }
    vi.restoreAllMocks();
  });
});

describe('createMemoryMailer', () => {
  it('records messages and can be told to fail', async () => {
    const m = createMemoryMailer();
    expect(await m.send(msg)).toBe('sent');
    m.failing = true;
    expect(await m.send(msg)).toBe('failed');
    expect(m.sent).toHaveLength(1);
  });
});

describe('buildReportEmail', () => {
  it('names the report link, the explainer and the delete address, and avoids banned words', () => {
    const m = buildReportEmail({ baseUrl: 'https://audit.example.com/', token: 'TOK', mailFrom: 'reports@example.com', retentionDays: 30 });
    expect(m.text).toContain('https://audit.example.com/report/TOK');
    expect(m.text).toContain('reports@example.com');
    expect(m.text).not.toMatch(/<[a-z]/i);
    expect(`${m.subject}\n${m.text}`).not.toMatch(/secure|safe|hacked|verified/i);
  });
});

describe('buildReportEmail with reportPageUrl', () => {
  const base = { baseUrl: 'https://audit.example.com', token: 'TOK', mailFrom: 'reports@example.com', retentionDays: 30 };
  it('links to the website report page with the token in the fragment', () => {
    const m = buildReportEmail({ ...base, reportPageUrl: 'https://absoftwareservices.com/wordpress-check/report' });
    expect(m.text).toContain('https://absoftwareservices.com/wordpress-check/report#TOK');
    expect(m.text).not.toContain('/report/TOK');
    expect(m.text).not.toContain('audit.example.com');
  });
  it('keeps the API link when it is not set', () => {
    expect(buildReportEmail(base).text).toContain('https://audit.example.com/report/TOK');
  });
  it('is used by the mail sent after a scan', async () => {
    const h = makeHarness({ env: { REPORT_PAGE_URL: 'https://site.example.com/wordpress-check/report' } });
    const res = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'example.com', consent: true, botToken: 't' } });
    await h.queue.onIdle();
    await new Promise((r) => setTimeout(r, 0));
    await h.app.inject({ method: 'POST', url: `/scan/${res.json().id}/email`, payload: { email: 'a@example.org' } });
    expect(h.mailer.sent[0]!.text).toMatch(/https:\/\/site\.example\.com\/wordpress-check\/report#\S+/);
    expect(h.mailer.sent[0]!.text).not.toMatch(/\/report\/[A-Za-z0-9_-]{8,}/);
  });
});

describe('retention in the email text', () => {
  it('states the configured number of days, not a fixed 30', async () => {
    expect(buildReportEmail({ baseUrl: 'https://a.example.com', token: 'T', mailFrom: 'r@example.com', retentionDays: 14 }).text).toContain('stays available for 14 days after the scan');
    const h = makeHarness({ env: { RETENTION_DAYS: '7' } });
    const res = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'example.com', consent: true, botToken: 't' } });
    await h.queue.onIdle();
    await new Promise((r) => setTimeout(r, 0));
    await h.app.inject({ method: 'POST', url: `/scan/${res.json().id}/email`, payload: { email: 'a@example.org' } });
    expect(h.mailer.sent[0]!.text).toContain('7 days after the scan');
    expect(h.mailer.sent[0]!.text).not.toContain('30 days');
  });
});

describe('retryPendingEmails', () => {
  async function pendingHarness() {
    const h = makeHarness();
    h.mailer.failing = true;
    const { id } = await seedDoneScan(h);
    const res = await h.app.inject({ method: 'POST', url: `/scan/${id}/email`, payload: { email: 'Pending.User@Example.org' } });
    expect(res.statusCode).toBe(202);
    return { h, id };
  }
  async function seedDoneScan(h: ReturnType<typeof makeHarness>) {
    const res = await h.app.inject({ method: 'POST', url: '/scan', payload: { url: 'example.com', consent: true, botToken: 't' } });
    const id = res.json().id as string;
    await h.queue.onIdle();
    await new Promise((r) => setTimeout(r, 0));
    return { id };
  }
  const raw = (h: ReturnType<typeof makeHarness>) =>
    h.rawDb.prepare('SELECT status, email, attempts FROM email_requests').all() as { status: string; email: string; attempts: number }[];

  it('sends a pending request with a fresh working link and marks it sent', async () => {
    const { h } = await pendingHarness();
    expect(h.mailer.sent).toHaveLength(0);
    expect(raw(h)[0]).toMatchObject({ status: 'pending', attempts: 1 });
    h.mailer.failing = false;
    h.advance(3_600_000);
    await retryPendingEmails(h.deps);
    expect(h.mailer.sent).toHaveLength(1);
    expect(h.mailer.sent[0]!.to).toBe('pending.user@example.org');
    const token = /\/report\/([A-Za-z0-9_-]{43})/.exec(h.mailer.sent[0]!.text)![1]!;
    expect((await h.app.inject({ method: 'GET', url: `/report/${token}` })).statusCode).toBe(200);
    expect(raw(h)[0]).toMatchObject({ status: 'sent', email: '' });
    await retryPendingEmails(h.deps);
    expect(h.mailer.sent).toHaveLength(1);
  });

  it('gives up after 3 failed attempts and blanks the address', async () => {
    const { h } = await pendingHarness();
    h.advance(3_600_000);
    await retryPendingEmails(h.deps);
    expect(raw(h)[0]).toMatchObject({ status: 'pending', attempts: 2 });
    expect(raw(h)[0]!.email).not.toBe('');
    h.advance(3_600_000);
    await retryPendingEmails(h.deps);
    expect(raw(h)[0]).toMatchObject({ status: 'failed', attempts: 3, email: '' });
    h.mailer.failing = false;
    await retryPendingEmails(h.deps);
    expect(h.mailer.sent).toHaveLength(0);
  });

  it('gives up 24 hours after the request without sending again', async () => {
    const { h } = await pendingHarness();
    h.mailer.failing = false;
    h.advance(24 * 3_600_000);
    await retryPendingEmails(h.deps);
    expect(h.mailer.sent).toHaveLength(0);
    expect(raw(h)[0]).toMatchObject({ status: 'failed', email: '' });
  });

  it('a retry run during the route\'s first send sends nothing extra', async () => {
    const h = makeHarness();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const calls: string[] = [];
    h.mailer.send = async (m) => {
      calls.push(m.to);
      await gate;
      h.mailer.sent.push(m);
      return 'sent';
    };
    const { id } = await seedDoneScan(h);
    const inflight = h.app.inject({ method: 'POST', url: `/scan/${id}/email`, payload: { email: 'busy@example.org' } });
    for (let i = 0; i < 50 && calls.length === 0; i++) await new Promise((r) => setTimeout(r, 1));
    expect(calls).toHaveLength(1);
    h.advance(60_000);
    await retryPendingEmails(h.deps);
    expect(calls).toHaveLength(1);
    release();
    expect((await inflight).statusCode).toBe(202);
    expect(h.mailer.sent).toHaveLength(1);
    expect(raw(h)[0]).toMatchObject({ status: 'sent', email: '' });
  });

  it('two overlapping retry runs send once', async () => {
    const { h } = await pendingHarness();
    h.mailer.failing = false;
    h.advance(31 * 60_000);
    await Promise.all([retryPendingEmails(h.deps), retryPendingEmails(h.deps)]);
    expect(h.mailer.sent).toHaveLength(1);
    expect(raw(h)[0]).toMatchObject({ status: 'sent', email: '' });
  });

  it('retries no closer than 30 minutes apart and fails after 3 attempts', async () => {
    const { h } = await pendingHarness();
    const failed = () => h.mailer.failing;
    expect(failed()).toBe(true);
    let tries = 0;
    const orig = h.mailer.send.bind(h.mailer);
    h.mailer.send = async (m) => { tries++; return orig(m); };
    h.advance(10 * 60_000);
    await retryPendingEmails(h.deps);
    expect(tries).toBe(0);
    expect(raw(h)[0]).toMatchObject({ status: 'pending', attempts: 1 });
    h.advance(21 * 60_000);
    await retryPendingEmails(h.deps);
    expect(tries).toBe(1);
    expect(raw(h)[0]).toMatchObject({ status: 'pending', attempts: 2 });
    h.advance(10 * 60_000);
    await retryPendingEmails(h.deps);
    expect(tries).toBe(1);
    h.advance(21 * 60_000);
    await retryPendingEmails(h.deps);
    expect(tries).toBe(2);
    expect(raw(h)[0]).toMatchObject({ status: 'failed', attempts: 3, email: '' });
  });
});

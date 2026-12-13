import { createWpOrgClient } from '../src/data/wporg.js';
import { USER_AGENT } from '../src/constants.js';

function stub(handler: (url: URL, init?: RequestInit) => Response | Promise<Response>) {
  const calls: { url: URL; init?: RequestInit }[] = [];
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    calls.push({ url, init });
    return handler(url, init);
  }) as typeof fetch;
  return { http, calls };
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

describe('wporg client', () => {
  it('latest core version is offers[0].version, sent with the project UA and no cookies', async () => {
    const s = stub(() => json({ offers: [{ response: 'upgrade', version: '6.9.1' }, { version: '6.8.3' }] }));
    const c = createWpOrgClient({ http: s.http });
    expect(await c.latestCoreVersion()).toBe('6.9.1');
    expect(s.calls[0]!.url.href).toBe('https://api.wordpress.org/core/version-check/1.7/');
    const h = new Headers(s.calls[0]!.init?.headers);
    expect(h.get('user-agent')).toBe(USER_AGENT);
    expect(h.get('cookie')).toBeNull();
  });

  it.each([
    ['bad json', () => new Response('<html>', { status: 200 })],
    ['no offers', () => json({ offers: [] })],
    ['wrong type', () => json({ offers: [{ version: 6.9 }] })],
    ['junk version', () => json({ offers: [{ version: '<script>' }] })],
    ['500', () => json({}, 500)],
  ])('core: %s -> undefined', async (_n, h) => {
    const c = createWpOrgClient({ http: stub(h).http });
    expect(await c.latestCoreVersion()).toBeUndefined();
  });

  it('core: thrown fetch -> undefined', async () => {
    const c = createWpOrgClient({ http: (async () => { throw new Error('boom'); }) as typeof fetch });
    expect(await c.latestCoreVersion()).toBeUndefined();
  });

  it('plugin open', async () => {
    const s = stub(() => json({ slug: 'x', version: '2.3.4', last_updated: '2024-05-29 3:17pm GMT' }));
    const e = await createWpOrgClient({ http: s.http }).plugin('x');
    expect(e).toEqual({ status: 'open', slug: 'x', version: '2.3.4', lastUpdated: new Date('2024-05-29T15:17:00Z') });
    const u = s.calls[0]!.url;
    expect(u.origin + u.pathname).toBe('https://api.wordpress.org/plugins/info/1.2/');
    expect(u.searchParams.get('action')).toBe('plugin_information');
    expect(u.searchParams.get('request[slug]')).toBe('x');
  });

  it('12am / 12pm and missing or odd last_updated', async () => {
    const mk = (lu: unknown) => createWpOrgClient({ http: stub(() => json({ version: '1.0', last_updated: lu })).http }).plugin('a');
    expect(((await mk('2024-05-29 12:05am GMT')) as { lastUpdated?: Date }).lastUpdated).toEqual(new Date('2024-05-29T00:05:00Z'));
    expect(((await mk('2024-05-29 12:05pm GMT')) as { lastUpdated?: Date }).lastUpdated).toEqual(new Date('2024-05-29T12:05:00Z'));
    expect(await mk('nonsense')).toMatchObject({ status: 'open' });
    expect(((await mk('nonsense')) as { lastUpdated?: Date }).lastUpdated).toBeUndefined();
    expect(((await mk(undefined)) as { lastUpdated?: Date }).lastUpdated).toBeUndefined();
  });

  it('404 not found, with body or empty', async () => {
    expect(await createWpOrgClient({ http: stub(() => json({ error: 'Plugin not found.' }, 404)).http }).plugin('nope')).toEqual({ status: 'not-found', slug: 'nope' });
    expect(await createWpOrgClient({ http: stub(() => new Response('', { status: 404 })).http }).plugin('nope')).toEqual({ status: 'not-found', slug: 'nope' });
  });

  it('404 closed', async () => {
    const e = await createWpOrgClient({ http: stub(() => json({ error: 'closed', closed_date: '2023-01-02' }, 404)).http }).plugin('old');
    expect(e).toEqual({ status: 'closed', slug: 'old', closedDate: new Date('2023-01-02T00:00:00Z') });
    const e2 = await createWpOrgClient({ http: stub(() => json({ error: 'closed' }, 404)).http }).plugin('old');
    expect(e2).toEqual({ status: 'closed', slug: 'old' });
  });

  it('failed fetches are never verdicts', async () => {
    const st = async (status: number, body: string) =>
      (await createWpOrgClient({ http: stub(() => new Response(body, { status })).http }).plugin('a')).status;
    expect(await st(503, JSON.stringify({ error: 'Service closed for maintenance' }))).toBe('error');
    expect(await st(429, JSON.stringify({ error: 'Plugin not found.' }))).toBe('error');
    expect(await st(404, JSON.stringify({ error: 'rate limited' }))).toBe('error');
    expect(await st(404, '<html>Bad gateway</html>')).toBe('error');
    expect(await st(404, '{}')).toBe('error');
    expect(await st(404, JSON.stringify({ error: 'Plugin not found.' }))).toBe('not-found');
    expect(await st(404, JSON.stringify({ error: 'closed', closed_date: '2023-01-02' }))).toBe('closed');
    expect(await st(404, '')).toBe('not-found');
  });

  it('slugs are case-insensitive: one request', async () => {
    const s = stub(() => json({ version: '1.0' }));
    const c = createWpOrgClient({ http: s.http });
    const e = await c.plugin('Akismet');
    await c.plugin('akismet');
    expect(s.calls).toHaveLength(1);
    expect(s.calls[0]!.url.searchParams.get('request[slug]')).toBe('akismet');
    expect(e.slug).toBe('akismet');
  });

  it('200 with error body "not found" is not-found, with unknown error is error', async () => {
    expect((await createWpOrgClient({ http: stub(() => json({ error: 'Plugin not found.' })).http }).plugin('z')).status).toBe('not-found');
    expect((await createWpOrgClient({ http: stub(() => json({ error: 'weird' })).http }).plugin('z')).status).toBe('error');
  });

  it('500, timeout, junk, missing version, bad slug -> error, never a guessed version', async () => {
    expect((await createWpOrgClient({ http: stub(() => json({}, 500)).http }).plugin('a')).status).toBe('error');
    expect((await createWpOrgClient({ http: (async () => { throw new DOMException('t', 'TimeoutError'); }) as typeof fetch }).plugin('a')).status).toBe('error');
    expect((await createWpOrgClient({ http: stub(() => new Response('{not json', { status: 200 })).http }).plugin('a')).status).toBe('error');
    expect((await createWpOrgClient({ http: stub(() => json({ slug: 'a' })).http }).plugin('a')).status).toBe('error');
    expect((await createWpOrgClient({ http: stub(() => json({ version: 12 })).http }).plugin('a')).status).toBe('error');
    expect((await createWpOrgClient({ http: stub(() => json([1, 2])).http }).plugin('a')).status).toBe('error');
    const s = stub(() => json({ version: '1' }));
    expect((await createWpOrgClient({ http: s.http }).plugin('a&b=../x')).status).toBe('error');
    expect(s.calls).toHaveLength(0);
  });

  it('oversized body -> error', async () => {
    const big = 'x'.repeat(2_000_000);
    const e = await createWpOrgClient({ http: stub(() => new Response(big, { status: 200 })).http }).plugin('a');
    expect(e.status).toBe('error');
  });

  it('times out a hanging request', async () => {
    const hang = ((_u: unknown, init?: RequestInit) =>
      new Promise((_res, rej) => init?.signal?.addEventListener('abort', () => rej(init.signal!.reason)))) as typeof fetch;
    const e = await createWpOrgClient({ http: hang, timeoutMs: 20 }).plugin('a');
    expect(e.status).toBe('error');
  });

  it('caches per slug (one request for two calls, concurrent too)', async () => {
    const s = stub(() => json({ version: '1.0' }));
    const c = createWpOrgClient({ http: s.http });
    await Promise.all([c.plugin('x'), c.plugin('x')]);
    await c.plugin('x');
    expect(s.calls).toHaveLength(1);
    await c.plugin('y');
    expect(s.calls).toHaveLength(2);
    await c.latestCoreVersion();
    await c.latestCoreVersion();
    expect(s.calls).toHaveLength(3);
  });

  it('theme endpoint mirrors plugin', async () => {
    const s = stub((u) => (u.searchParams.get('request[slug]') === 'gone' ? json({ error: 'Theme not found.' }, 404) : json({ slug: 't', version: '3.1', last_updated: '2024-05-29' })));
    const c = createWpOrgClient({ http: s.http });
    const e = await c.theme('t');
    expect(e).toMatchObject({ status: 'open', version: '3.1' });
    expect((e as { lastUpdated?: Date }).lastUpdated).toEqual(new Date('2024-05-29T00:00:00Z'));
    const u = s.calls[0]!.url;
    expect(u.origin + u.pathname).toBe('https://api.wordpress.org/themes/info/1.2/');
    expect(u.searchParams.get('action')).toBe('theme_information');
    expect(await c.theme('gone')).toEqual({ status: 'not-found', slug: 'gone' });
  });

  it('plugin and theme caches are separate', async () => {
    const s = stub(() => json({ version: '1.0' }));
    const c = createWpOrgClient({ http: s.http });
    await c.plugin('same');
    await c.theme('same');
    expect(s.calls).toHaveLength(2);
  });
});

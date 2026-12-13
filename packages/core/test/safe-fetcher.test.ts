import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import { USER_AGENT } from '../src/constants.js';
import { createFetcher, FetchError } from '../src/net/safe-fetcher.js';
import { startFakeSite, type FakeRoute, type FakeSite } from './helpers/fake-site.js';
import { stubFetcher } from './helpers/stub-fetcher.js';

let site: FakeSite | undefined;
afterEach(async () => {
  await site?.close();
  site = undefined;
});

async function start(routes: Record<string, FakeRoute>): Promise<FakeSite> {
  site = await startFakeSite(routes);
  return site;
}

async function kind(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof FetchError) return e.kind;
    throw e;
  }
  return 'resolved';
}

describe('safe fetcher', () => {
  it('refuses the loopback fake site under the default config', async () => {
    const s = await start({ '/': { body: 'hi' } });
    const f = createFetcher();
    expect(await kind(f.fetch(`${s.url}/`))).toBe('forbidden-address');
    expect(s.requests).toHaveLength(0);
  });

  it('returns status, lower-cased headers and body; sends only UA, Accept, Accept-Encoding', async () => {
    const s = await start({ '/': { headers: { 'X-Thing': 'Yes', 'Content-Type': 'text/html' }, body: 'hello' } });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/`);
    expect(r.status).toBe(200);
    expect(r.headers['x-thing']).toBe('Yes');
    expect(r.contentType).toContain('text/html');
    expect(r.body).toBe('hello');
    expect(r.truncated).toBe(false);
    expect(f.requestsMade).toBe(1);
    const sent = s.requests[0]!.headers;
    expect(sent['user-agent']).toBe(USER_AGENT);
    expect(sent['cookie']).toBeUndefined();
    expect(sent['authorization']).toBeUndefined();
  });

  it('follows redirects, lists hops and never forwards cookies', async () => {
    const s2 = await start({
      '/a': { status: 302, headers: { location: '/b', 'set-cookie': 'sid=1' } },
      '/b': { status: 301, headers: { location: '/c' } },
      '/c': { body: 'end' },
    });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s2.hostPort] });
    const r = await f.fetch(`${s2.url}/a`);
    expect(r.status).toBe(200);
    expect(r.body).toBe('end');
    expect(r.finalUrl).toBe(`${s2.url}/c`);
    expect(r.redirects).toEqual([`${s2.url}/b`, `${s2.url}/c`]);
    expect(f.requestsMade).toBe(3);
    for (const q of s2.requests) {
      expect(q.headers['cookie']).toBeUndefined();
      expect(q.headers['authorization']).toBeUndefined();
    }
  });

  it('stops after maxRedirects', async () => {
    const s = await start({
      '/1': { status: 302, headers: { location: '/2' } },
      '/2': { status: 302, headers: { location: '/3' } },
      '/3': { status: 302, headers: { location: '/4' } },
      '/4': { status: 302, headers: { location: '/5' } },
      '/5': { status: 302, headers: { location: '/6' } },
      '/6': { body: 'x' },
    });
    const f = createFetcher({ delayMs: 0, maxRedirects: 4, localAllowlist: [s.hostPort] });
    expect(await kind(f.fetch(`${s.url}/1`))).toBe('too-many-redirects');
    const g = createFetcher({ delayMs: 0, maxRedirects: 5, localAllowlist: [s.hostPort] });
    expect((await g.fetch(`${s.url}/1`)).body).toBe('x');
  });

  describe('redirect and target vetting (no connection is made)', () => {
    const cases: [string, string, string][] = [
      ['metadata address', 'http://169.254.169.254/latest/meta-data/', 'forbidden-address'],
      ['private address', 'http://10.0.0.1/', 'forbidden-address'],
      ['loopback with odd port', 'http://127.0.0.1:1/', 'forbidden-address'],
      ['IPv6 loopback', 'http://[::1]/', 'forbidden-address'],
      ['IPv4-mapped IPv6 metadata', 'http://[::ffff:169.254.169.254]/', 'forbidden-address'],
      ['decimal-encoded loopback', 'http://2130706433/', 'forbidden-address'],
      ['localhost', 'http://localhost/', 'forbidden-address'],
      ['ftp scheme', 'ftp://example.com/', 'unsupported-target'],
      ['file scheme', 'file:///etc/passwd', 'unsupported-target'],
      ['non-standard port', 'http://example.com:8080/', 'unsupported-target'],
      ['credentials in URL', 'http://user:pw@example.com/', 'unsupported-target'],
    ];
    for (const [name, location, expected] of cases) {
      it(`refuses a redirect to ${name}`, async () => {
        const s = await start({ '/r': { status: 302, headers: { location } } });
        const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
        expect(await kind(f.fetch(`${s.url}/r`))).toBe(expected);
        expect(s.requests).toHaveLength(1);
        expect(f.requestsMade).toBe(1);
      });
    }

    it('refuses a redirect to a hostname that resolves to a private address', async () => {
      const s = await start({ '/r': { status: 302, headers: { location: 'http://rebind.example.com/' } } });
      const resolved: string[] = [];
      const f = createFetcher({
        delayMs: 0,
        localAllowlist: [s.hostPort],
        resolve: async (h) => {
          resolved.push(h);
          return ['10.1.2.3'];
        },
      });
      expect(await kind(f.fetch(`${s.url}/r`))).toBe('forbidden-address');
      expect(resolved).toEqual(['rebind.example.com']);
    });

    it('refuses a hostname with a mixed public/private answer', async () => {
      const f = createFetcher({ delayMs: 0, resolve: async () => ['93.184.216.34', '127.0.0.1'] });
      expect(await kind(f.fetch('http://mixed.example.com/'))).toBe('forbidden-address');
    });

    it('refuses the initial URL by the same rules', async () => {
      const f = createFetcher({ delayMs: 0 });
      expect(await kind(f.fetch('http://169.254.169.254/'))).toBe('forbidden-address');
      expect(await kind(f.fetch('http://[::1]/'))).toBe('forbidden-address');
      expect(await kind(f.fetch('gopher://example.com/'))).toBe('unsupported-target');
      expect(await kind(f.fetch('not a url'))).toBe('unsupported-target');
      expect(f.requestsMade).toBe(0);
    });

    it('reports an unresolvable hostname as dns', async () => {
      const f = createFetcher({
        delayMs: 0,
        resolve: async () => {
          throw Object.assign(new Error('nope'), { code: 'ENOTFOUND' });
        },
      });
      expect(await kind(f.fetch('http://nothere.example.com/'))).toBe('dns');
    });
  });

  it('caps the body at maxBytes', async () => {
    const s = await start({ '/big': { body: Buffer.alloc(3_000_000, 97) } });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/big`, { maxBytes: 1000 });
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(1000);
    expect(r.bytes).toBeLessThanOrEqual(1000);
  });

  it('applies the default 1 MB cap', async () => {
    const s = await start({ '/big': { body: Buffer.alloc(3_000_000, 97) } });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/big`);
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(1_000_000);
  });

  it('counts decoded bytes against the cap (gzip bomb)', async () => {
    const gz = gzipSync(Buffer.alloc(3_000_000, 97));
    expect(gz.length).toBeLessThan(10_000);
    const s = await start({ '/bomb': { headers: { 'content-encoding': 'gzip' }, body: gz } });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/bomb`, { maxBytes: 1000 });
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(1000);
    const small = await f.fetch(`${s.url}/bomb`, { maxBytes: 10_000_000 });
    expect(small.truncated).toBe(false);
    expect(small.body.length).toBe(3_000_000);
  });

  it('decodes a small gzip body', async () => {
    const s = await start({ '/g': { headers: { 'content-encoding': 'gzip' }, body: gzipSync('hello gzip') } });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
    expect((await f.fetch(`${s.url}/g`)).body).toBe('hello gzip');
  });

  it('times out slow responses', async () => {
    const s = await start({ '/slow': { delayMs: 400, body: 'late' } });
    const f = createFetcher({ delayMs: 0, timeoutMs: 100, localAllowlist: [s.hostPort] });
    expect(await kind(f.fetch(`${s.url}/slow`))).toBe('timeout');
  });

  it('reports a refused connection as connection', async () => {
    const s = await start({});
    const hostPort = s.hostPort;
    await s.close();
    site = undefined;
    const f = createFetcher({ delayMs: 0, localAllowlist: [hostPort] });
    expect(await kind(f.fetch(`http://${hostPort}/`))).toBe('connection');
  });

  it('enforces the request budget; redirect hops count', async () => {
    const s = await start({ '/': { body: 'x' }, '/r': { status: 302, headers: { location: '/' } } });
    const f = createFetcher({ delayMs: 0, maxRequests: 2, localAllowlist: [s.hostPort] });
    await f.fetch(`${s.url}/`);
    await f.fetch(`${s.url}/`);
    expect(await kind(f.fetch(`${s.url}/`))).toBe('budget-exhausted');
    expect(f.requestsMade).toBe(2);

    const g = createFetcher({ delayMs: 0, maxRequests: 2, localAllowlist: [s.hostPort] });
    await g.fetch(`${s.url}/`);
    // the redirect uses the last request; following it would be a third
    expect(await kind(g.fetch(`${s.url}/r`))).toBe('budget-exhausted');
    expect(g.requestsMade).toBe(2);
  });

  it('waits delayMs between request starts', async () => {
    const s = await start({ '/': { body: 'x' } });
    const f = createFetcher({ delayMs: 80, localAllowlist: [s.hostPort] });
    await Promise.all([f.fetch(`${s.url}/`), f.fetch(`${s.url}/`), f.fetch(`${s.url}/`)]);
    const t = s.requests.map((r) => r.at);
    expect(t[1]! - t[0]!).toBeGreaterThanOrEqual(70);
    expect(t[2]! - t[1]!).toBeGreaterThanOrEqual(70);
  });

  it('supports HEAD', async () => {
    const s = await start({ '/': { headers: { 'x-a': 'b' }, body: 'body' } });
    const f = createFetcher({ delayMs: 0, localAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/`, { method: 'HEAD' });
    expect(s.requests[0]!.method).toBe('HEAD');
    expect(r.body).toBe('');
    expect(r.headers['x-a']).toBe('b');
  });
});

describe('stubFetcher', () => {
  it('answers 404 for unknown URLs, records calls, honours budget', async () => {
    const f = stubFetcher({ 'https://a.test/': { body: 'hi' }, 'https://b.test/': new FetchError('timeout', 't') }, { budget: 3 });
    expect((await f.fetch('https://a.test/')).body).toBe('hi');
    expect((await f.fetch('https://c.test/')).status).toBe(404);
    expect(await kind(f.fetch('https://b.test/'))).toBe('timeout');
    expect(await kind(f.fetch('https://a.test/'))).toBe('budget-exhausted');
    expect(f.calls).toHaveLength(4);
  });
});

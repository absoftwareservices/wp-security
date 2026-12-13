import { createServer as createHttpServer, type Server } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { brotliCompressSync, deflateSync, gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import { USER_AGENT } from '../src/constants.js';
import { createFetcher, FetchError } from '../src/net/safe-fetcher.js';
import { startFakeSite, type FakeRoute, type FakeSite } from './helpers/fake-site.js';
import { TEST_CERT, TEST_KEY } from './helpers/test-cert.js';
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
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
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
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s2.hostPort] });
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
    const f = createFetcher({ delayMs: 0, maxRedirects: 4, unsafeTestAllowlist: [s.hostPort] });
    expect(await kind(f.fetch(`${s.url}/1`))).toBe('too-many-redirects');
    const g = createFetcher({ delayMs: 0, maxRedirects: 5, unsafeTestAllowlist: [s.hostPort] });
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
        const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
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
        unsafeTestAllowlist: [s.hostPort],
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
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/big`, { maxBytes: 1000 });
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(1000);
    expect(r.bytes).toBeLessThanOrEqual(1000);
  });

  it('applies the default 1 MB cap', async () => {
    const s = await start({ '/big': { body: Buffer.alloc(3_000_000, 97) } });
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/big`);
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(1_000_000);
  });

  it('counts decoded bytes against the cap (gzip bomb)', async () => {
    const gz = gzipSync(Buffer.alloc(3_000_000, 97));
    expect(gz.length).toBeLessThan(10_000);
    const s = await start({ '/bomb': { headers: { 'content-encoding': 'gzip' }, body: gz } });
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/bomb`, { maxBytes: 1000 });
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(1000);
    const small = await f.fetch(`${s.url}/bomb`, { maxBytes: 10_000_000 });
    expect(small.truncated).toBe(false);
    expect(small.body.length).toBe(3_000_000);
  });

  it('decodes a small gzip body', async () => {
    const s = await start({ '/g': { headers: { 'content-encoding': 'gzip' }, body: gzipSync('hello gzip') } });
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    expect((await f.fetch(`${s.url}/g`)).body).toBe('hello gzip');
  });

  it('times out slow responses', async () => {
    const s = await start({ '/slow': { delayMs: 400, body: 'late' } });
    const f = createFetcher({ delayMs: 0, timeoutMs: 100, unsafeTestAllowlist: [s.hostPort] });
    expect(await kind(f.fetch(`${s.url}/slow`))).toBe('timeout');
  });

  it('reports a refused connection as connection', async () => {
    const s = await start({});
    const hostPort = s.hostPort;
    await s.close();
    site = undefined;
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [hostPort] });
    expect(await kind(f.fetch(`http://${hostPort}/`))).toBe('connection');
  });

  it('enforces the request budget; redirect hops count', async () => {
    const s = await start({ '/': { body: 'x' }, '/r': { status: 302, headers: { location: '/' } } });
    const f = createFetcher({ delayMs: 0, maxRequests: 2, unsafeTestAllowlist: [s.hostPort] });
    await f.fetch(`${s.url}/`);
    await f.fetch(`${s.url}/`);
    expect(await kind(f.fetch(`${s.url}/`))).toBe('budget-exhausted');
    expect(f.requestsMade).toBe(2);

    const g = createFetcher({ delayMs: 0, maxRequests: 2, unsafeTestAllowlist: [s.hostPort] });
    await g.fetch(`${s.url}/`);
    // the redirect uses the last request; following it would be a third
    expect(await kind(g.fetch(`${s.url}/r`))).toBe('budget-exhausted');
    expect(g.requestsMade).toBe(2);
  });

  it('waits delayMs between request starts', async () => {
    const s = await start({ '/': { body: 'x' } });
    const f = createFetcher({ delayMs: 80, unsafeTestAllowlist: [s.hostPort] });
    await Promise.all([f.fetch(`${s.url}/`), f.fetch(`${s.url}/`), f.fetch(`${s.url}/`)]);
    const t = s.requests.map((r) => r.at);
    expect(t[1]! - t[0]!).toBeGreaterThanOrEqual(70);
    expect(t[2]! - t[1]!).toBeGreaterThanOrEqual(70);
  });

  it('supports HEAD', async () => {
    const s = await start({ '/': { headers: { 'x-a': 'b' }, body: 'body' } });
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/`, { method: 'HEAD' });
    expect(s.requests[0]!.method).toBe('HEAD');
    expect(r.body).toBe('');
    expect(r.headers['x-a']).toBe('b');
  });
});

describe('safe fetcher: hardening', () => {
  const servers: Server[] = [];
  afterEach(async () => {
    for (const sv of servers.splice(0)) {
      sv.closeAllConnections();
      await new Promise<void>((r) => sv.close(() => r()));
    }
  });
  async function listen(sv: Server): Promise<string> {
    servers.push(sv);
    await new Promise<void>((r) => sv.listen(0, '127.0.0.1', r));
    return `127.0.0.1:${(sv.address() as AddressInfo).port}`;
  }

  it('cuts off a flood of zero-output gzip members at the raw cap', async () => {
    const member = gzipSync(Buffer.alloc(0));
    let written = 0;
    const sv = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-encoding': 'gzip' });
      const pump = (): void => {
        while (!res.destroyed) {
          written += member.length;
          if (!res.write(member)) {
            res.once('drain', pump);
            return;
          }
        }
      };
      pump();
    });
    const hp = await listen(sv);
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [hp] });
    const r = await f.fetch(`http://${hp}/`, { maxBytes: 1000 });
    expect(r.truncated).toBe(true);
    expect(r.body).toBe('');
    // raw cap floor is 256 KB; socket buffers allow some slack but nothing close to a flood
    expect(written).toBeLessThan(5_000_000);
  });

  for (const [enc, pack] of [
    ['gzip', gzipSync],
    ['br', brotliCompressSync],
  ] as const) {
    for (const max of [100, 1000, 4096]) {
      it(`cuts a 3 MB ${enc} body at exactly maxBytes ${max}`, async () => {
        const s = await start({ '/z': { headers: { 'content-encoding': enc }, body: pack(Buffer.alloc(3_000_000, 97)) } });
        const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
        const r = await f.fetch(`${s.url}/z`, { maxBytes: max });
        expect(r.truncated).toBe(true);
        expect(r.body.length).toBe(max);
        expect(r.bytes).toBe(max);
      });
    }
  }

  it('decodes small deflate and brotli bodies', async () => {
    const s = await start({
      '/d': { headers: { 'content-encoding': 'deflate' }, body: deflateSync('hello deflate') },
      '/b': { headers: { 'content-encoding': 'br' }, body: brotliCompressSync('hello brotli') },
    });
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    expect((await f.fetch(`${s.url}/d`)).body).toBe('hello deflate');
    expect((await f.fetch(`${s.url}/b`)).body).toBe('hello brotli');
  });

  it('does not count queue time toward the timeout', async () => {
    const s = await start({ '/': { body: 'ok' } });
    const f = createFetcher({ delayMs: 50, timeoutMs: 300, unsafeTestAllowlist: [s.hostPort] });
    // 12 calls x 50 ms of queueing is 600 ms, longer than the 300 ms timeout
    const rs = await Promise.all(Array.from({ length: 12 }, () => f.fetch(`${s.url}/`)));
    expect(rs.every((r) => r.status === 200)).toBe(true);
  });

  it('still times out a genuinely slow server under load', async () => {
    const s = await start({ '/slow': { delayMs: 500, body: 'late' } });
    const f = createFetcher({ delayMs: 10, timeoutMs: 100, unsafeTestAllowlist: [s.hostPort] });
    const results = await Promise.all([1, 2, 3].map(() => kind(f.fetch(`${s.url}/slow`))));
    expect(results).toEqual(['timeout', 'timeout', 'timeout']);
  });

  it('aborts a body that stalls after the headers', async () => {
    const sv = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-length': '1000' });
      res.write('partial');
    });
    const hp = await listen(sv);
    const f = createFetcher({ delayMs: 0, timeoutMs: 150, unsafeTestAllowlist: [hp] });
    const t = Date.now();
    expect(await kind(f.fetch(`http://${hp}/`))).toBe('timeout');
    expect(Date.now() - t).toBeLessThan(1500);
  });

  it('returns a 3xx without Location as is', async () => {
    const s = await start({ '/x': { status: 302, body: 'moved?' } });
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [s.hostPort] });
    const r = await f.fetch(`${s.url}/x`);
    expect(r.status).toBe(302);
    expect(r.redirects).toEqual([]);
    expect(r.body).toBe('moved?');
  });

  it('follows an https to http redirect and reports it via finalUrl and redirects', async () => {
    // The downgrade is followed on purpose: security.https-redirect reads finalUrl to report it.
    const s = await start({ '/plain': { body: 'plain' } });
    let target = '';
    const sv = createHttpsServer({ key: TEST_KEY, cert: TEST_CERT }, (_req, res) => {
      res.writeHead(302, { location: `${s.url}/plain` });
      res.end();
    });
    const hp = await listen(sv as unknown as Server);
    target = `https://${hp}/`;
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [hp, s.hostPort] });
    const r = await f.fetch(target);
    expect(r.finalUrl).toBe(`${s.url}/plain`);
    expect(r.redirects).toEqual([`${s.url}/plain`]);
    expect(r.body).toBe('plain');
  });

  it('matches the allowlist on host and port exactly', async () => {
    const s = await start({ '/': { body: 'x' } });
    const port = s.hostPort.split(':')[1];
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: [`127.0.0.1:${Number(port) + 1}`] });
    expect(await kind(f.fetch(`${s.url}/`))).toBe('forbidden-address');
    expect(s.requests).toHaveLength(0);
  });

  it('keeps the DNS guard on for an allowlisted name on other ports', async () => {
    const f = createFetcher({ delayMs: 0, unsafeTestAllowlist: ['foo.example:8080'], resolve: async () => ['10.0.0.9'] });
    expect(await kind(f.fetch('http://foo.example/'))).toBe('forbidden-address');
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

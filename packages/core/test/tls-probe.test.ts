import { createServer, type Server } from 'node:tls';
import type { AddressInfo } from 'node:net';
import * as tls from 'node:tls';
import { createTlsProbe } from '../src/net/tls-probe.js';
import { createGuardedLookup } from '../src/net/address-guard.js';
import { TEST_CERT, TEST_KEY } from './helpers/test-cert.js';

const PUBLIC_IP = '93.184.216.34';
const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

async function localTls(): Promise<{ port: number; connections: () => number }> {
  let n = 0;
  const sv = createServer({ key: TEST_KEY, cert: TEST_CERT }, (s) => s.end());
  sv.on('secureConnection', () => n++);
  servers.push(sv);
  await new Promise<void>((r) => sv.listen(0, '127.0.0.1', () => r()));
  return { port: (sv.address() as AddressInfo).port, connections: () => n };
}

/** Test seam: records what the probe asked for, then really connects to the local server instead. */
function seam(port: number) {
  const seen: tls.ConnectionOptions[] = [];
  const connect = ((opts: tls.ConnectionOptions, cb?: () => void) => {
    seen.push({ ...opts });
    return tls.connect({ ...opts, host: '127.0.0.1', port }, cb);
  }) as typeof tls.connect;
  return { seen, connect };
}

describe('createTlsProbe', () => {
  it('connects to the checked IP on port 443 with SNI and reads an untrusted certificate without trusting it', async () => {
    const sv = await localTls();
    const s = seam(sv.port);
    const probe = createTlsProbe({ lookup: createGuardedLookup(async () => [PUBLIC_IP]), connect: s.connect });
    const info = await probe('example.test');
    expect(s.seen).toHaveLength(1);
    expect(s.seen[0]!.host).toBe(PUBLIC_IP);
    expect(s.seen[0]!.port).toBe(443);
    expect(s.seen[0]!.servername).toBe('example.test');
    expect(s.seen[0]!.rejectUnauthorized).toBe(false);
    expect(info.authorized).toBe(false);
    expect(info.authorizationError).toBe('self-signed');
    expect(info.validTo).toBeInstanceOf(Date);
    expect(info.validTo!.getUTCFullYear()).toBe(2126);
    expect(info.error).toBeUndefined();
  });

  it('refuses a private address from a plain injected lookup too (the probe checks the answer itself)', async () => {
    const sv = await localTls();
    const s = seam(sv.port);
    const rawLookup = ((_h: string, _o: unknown, cb: (e: Error | null, a?: unknown) => void) => cb(null, [{ address: '10.0.0.5', family: 4 }])) as unknown as import('../src/net/address-guard.js').LookupFn;
    const info = await createTlsProbe({ lookup: rawLookup, connect: s.connect })('example.test');
    expect(info.authorized).toBe(false);
    expect(info.error).toBeDefined();
    expect(s.seen).toHaveLength(0);
    expect(sv.connections()).toBe(0);
  });

  it('the timeout bounds the DNS lookup too', async () => {
    const hang = ((() => {}) as unknown) as import('../src/net/address-guard.js').LookupFn;
    const t0 = Date.now();
    const info = await createTlsProbe({ lookup: hang, timeoutMs: 80 })('example.test');
    expect(Date.now() - t0).toBeLessThan(1500);
    expect(info).toEqual({ authorized: false, error: 'timed out' });
  });

  it('refuses a host that resolves to a private address without connecting', async () => {
    const sv = await localTls();
    const s = seam(sv.port);
    const probe = createTlsProbe({ lookup: createGuardedLookup(async () => ['10.0.0.5']), connect: s.connect });
    const info = await probe('example.test');
    expect(info.error).toBeDefined();
    expect(info.authorized).toBe(false);
    expect(s.seen).toHaveLength(0);
    expect(sv.connections()).toBe(0);
  });

  it.each(['127.0.0.1', '[::1]', '169.254.169.254', 'localhost', 'intranet', 'foo.internal'])('refuses host %s before any lookup or connect', async (host) => {
    const sv = await localTls();
    const s = seam(sv.port);
    let looked = false;
    const lookup = ((..._a: unknown[]) => {
      looked = true;
    }) as unknown as ReturnType<typeof createGuardedLookup>;
    const info = await createTlsProbe({ lookup, connect: s.connect })(host);
    expect(info.error).toBeDefined();
    expect(looked).toBe(false);
    expect(s.seen).toHaveLength(0);
  });

  it('uses a public IP literal directly, without a lookup', async () => {
    const sv = await localTls();
    const s = seam(sv.port);
    let looked = false;
    const lookup = ((..._a: unknown[]) => {
      looked = true;
    }) as unknown as ReturnType<typeof createGuardedLookup>;
    const info = await createTlsProbe({ lookup, connect: s.connect })(PUBLIC_IP);
    expect(looked).toBe(false);
    expect(s.seen[0]!.host).toBe(PUBLIC_IP);
    expect(info.validTo).toBeInstanceOf(Date);
  });

  it('reports a DNS failure as an error without hostile text', async () => {
    const probe = createTlsProbe({ lookup: createGuardedLookup(async () => { throw new Error('boom <script>'); }) });
    const info = await probe('example.test');
    expect(info.authorized).toBe(false);
    expect(info.error).toBeDefined();
    expect(info.error).not.toContain('<script>');
  });

  it('times out on a server that never answers and closes the socket', async () => {
    const net = await import('node:net');
    const sockets: import('node:net').Socket[] = [];
    const sv = net.createServer((s) => sockets.push(s));
    await new Promise<void>((r) => sv.listen(0, '127.0.0.1', () => r()));
    const port = (sv.address() as AddressInfo).port;
    let created: tls.TLSSocket | undefined;
    const connect = ((opts: tls.ConnectionOptions, cb?: () => void) => (created = tls.connect({ ...opts, host: '127.0.0.1', port }, cb))) as typeof tls.connect;
    const probe = createTlsProbe({ lookup: createGuardedLookup(async () => [PUBLIC_IP]), connect, timeoutMs: 150 });
    const info = await probe('example.test');
    expect(info.error).toBe('timed out');
    expect(created!.destroyed).toBe(true);
    sockets.forEach((s) => s.destroy());
    await new Promise<void>((r) => sv.close(() => r()));
  });

  it('closes the socket after a successful read', async () => {
    const sv = await localTls();
    let created: tls.TLSSocket | undefined;
    const connect = ((opts: tls.ConnectionOptions, cb?: () => void) => (created = tls.connect({ ...opts, host: '127.0.0.1', port: sv.port }, cb))) as typeof tls.connect;
    await createTlsProbe({ lookup: createGuardedLookup(async () => [PUBLIC_IP]), connect })('example.test');
    expect(created!.destroyed).toBe(true);
  });
});

import {
  createGuardedLookup,
  ForbiddenAddressError,
  isForbiddenAddress,
  isForbiddenHostName,
} from '../src/net/address-guard.js';

const FORBIDDEN = [
  '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1',
  '172.31.255.255', '192.168.1.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '::', '::1',
  '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::7f00:1', 'fc00::1', 'fd00:ec2::254', 'fe80::1',
  'ff02::1', '2001:db8::1',
  // extra edge cases
  '::ffff:7f00:1', '::ffff:a9fe:a9fe', '0:0:0:0:0:ffff:7f00:1', '::7f00:1', '::127.0.0.1',
  '2002:7f00:1::1', '2002:a9fe:a9fe::1', '2001:0:4136:e378:8000:63bf:3fff:fdd2', 'fe80::1%eth0',
  '::ffff:0:7f00:1', '::ffff:0:a9fe:a9fe', 'fec0::1', '[::1]', '192.0.0.8', '240.0.0.1', '64:ff9b:1::1', '100::1',
];
const ALLOWED = [
  '8.8.8.8', '1.1.1.1', '93.184.216.34', '172.32.0.1', '100.63.255.255', '2606:4700:4700::1111',
  '::ffff:8.8.8.8',
];
// Not canonical IP text: fail closed.
const MALFORMED = [
  '', 'localhost', 'example.com', '2130706433', '0x7f.0.0.1', '0177.0.0.1', '127.1', '1.2.3',
  '1.2.3.4.5', '256.1.1.1', '127.0.0.1\n', ' 8.8.8.8',
];

describe('isForbiddenAddress', () => {
  it.each(FORBIDDEN)('forbids %s', (a) => expect(isForbiddenAddress(a)).toBe(true));
  it.each(ALLOWED)('allows %s', (a) =>
    expect(isForbiddenAddress(a)).toBe(false),
  );
  it.each(MALFORMED)('fails closed on non-IP %j', (a) => expect(isForbiddenAddress(a)).toBe(true));
});

describe('public IPv6 still passes', () => {
  it('allows 2606:4700:4700::1111 and 2a00:1450:4001::1', () => {
    expect(isForbiddenAddress('2606:4700:4700::1111')).toBe(false);
    expect(isForbiddenAddress('2a00:1450:4001::1')).toBe(false);
  });
});

describe('isForbiddenHostName', () => {
  it.each([
    'localhost', 'LOCALHOST', 'localhost.', 'a.localhost', 'x.local', 'x.local.', 'svc.internal',
    'intranet', 'a.b.internal', '127.0.0.1', '[::1]', '::1', '[::ffff:7f00:1]', '10.0.0.1',
    '2130706433', '0x7f.0.0.1', '0177.0.0.1', '127.1', '', '.', '169.254.169.254.',
  ])('forbids %j', (h) => expect(isForbiddenHostName(h)).toBe(true));
  it.each(['example.com', 'example.com.', 'xn--bcher-kva.example', '8.8.8.8', '[2606:4700:4700::1111]', 'localhost.example.com', 'notlocal.example', 'a.internal.example.com'])(
    'allows %j',
    (h) => expect(isForbiddenHostName(h)).toBe(false),
  );
});

function call(lookup: ReturnType<typeof createGuardedLookup>, host: string, opts: object) {
  return new Promise<{ err: Error | null; a?: unknown; f?: unknown }>((res) => {
    (lookup as unknown as (h: string, o: object, cb: (...x: unknown[]) => void) => void)(
      host,
      opts,
      (err: unknown, a: unknown, f: unknown) => res({ err: err as Error | null, a, f }),
    );
  });
}

describe('createGuardedLookup', () => {
  it('returns a public address (all: false)', async () => {
    const l = createGuardedLookup(async () => ['93.184.216.34']);
    expect(await call(l, 'example.com', { all: false })).toEqual({ err: null, a: '93.184.216.34', f: 4 });
  });
  it('returns a public address (all: true)', async () => {
    const l = createGuardedLookup(async () => ['93.184.216.34', '2606:4700:4700::1111']);
    expect(await call(l, 'example.com', { all: true })).toEqual({
      err: null,
      a: [
        { address: '93.184.216.34', family: 4 },
        { address: '2606:4700:4700::1111', family: 6 },
      ],
      f: undefined,
    });
  });
  it('accepts the options-less form', async () => {
    const l = createGuardedLookup(async () => ['93.184.216.34']);
    const r = await new Promise<unknown[]>((res) =>
      (l as unknown as (h: string, cb: (...x: unknown[]) => void) => void)('example.com', (...x) => res(x)),
    );
    expect(r).toEqual([null, '93.184.216.34', 4]);
  });
  it.each([
    [['93.184.216.34', '10.0.0.5']],
    [['127.0.0.1']],
    [['::ffff:127.0.0.1']],
    [['2606:4700:4700::1111', 'fe80::1']],
  ])('rejects %j', async (addrs) => {
    for (const all of [true, false]) {
      const l = createGuardedLookup(async () => addrs);
      const { err } = await call(l, 'evil.example', { all });
      expect(err).toBeInstanceOf(ForbiddenAddressError);
      expect(['10.0.0.5', '127.0.0.1', '::ffff:127.0.0.1', 'fe80::1']).toContain(
        (err as ForbiddenAddressError).address,
      );
    }
  });
  it('rejects an empty answer and passes resolver errors on', async () => {
    const e1 = await call(createGuardedLookup(async () => []), 'x.example', {});
    expect(e1.err).toBeInstanceOf(Error);
    const boom = new Error('ENOTFOUND');
    const e2 = await call(createGuardedLookup(async () => { throw boom; }), 'x.example', {});
    expect(e2.err).toBe(boom);
  });
  it('filters by family only after checking every address', async () => {
    const l = createGuardedLookup(async () => ['93.184.216.34', '::1']);
    const { err } = await call(l, 'x.example', { family: 4, all: false });
    expect(err).toBeInstanceOf(ForbiddenAddressError);
    const l2 = createGuardedLookup(async () => ['93.184.216.34', '2606:4700:4700::1111']);
    expect(await call(l2, 'x.example', { family: 6 })).toEqual({ err: null, a: '2606:4700:4700::1111', f: 6 });
  });
  it('refuses forbidden IP-literal hosts and forbidden names without resolving', async () => {
    let called = false;
    const l = createGuardedLookup(async () => { called = true; return ['8.8.8.8']; });
    expect((await call(l, '127.0.0.1', {})).err).toBeInstanceOf(ForbiddenAddressError);
    expect((await call(l, 'localhost', {})).err).toBeInstanceOf(ForbiddenAddressError);
    expect(called).toBe(false);
  });
  it('rejects an SIIT-translated loopback from the resolver', async () => {
    const l = createGuardedLookup(async () => ['::ffff:0:7f00:1']);
    expect((await call(l, 'x.example', { all: true })).err).toBeInstanceOf(ForbiddenAddressError);
  });
  it('does not double-call or reject when the callback throws', async () => {
    const queued: Array<() => void> = [];
    const realNextTick = process.nextTick.bind(process);
    const spy = vi.spyOn(process, 'nextTick').mockImplementation(((fn: () => void, ...args: unknown[]) => {
      if (fn.name === 'deliverLookupResult') queued.push(fn);
      else realNextTick(fn, ...args);
    }) as never);
    const unhandled: unknown[] = [];
    const onUnhandled = (r: unknown) => unhandled.push(r);
    process.on('unhandledRejection', onUnhandled);
    try {
      let calls = 0;
      const l = createGuardedLookup(async () => ['93.184.216.34']);
      (l as unknown as (h: string, o: object, cb: () => void) => void)('example.com', {}, () => {
        calls++;
        throw new Error('callback boom');
      });
      for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
      const thrown: string[] = [];
      for (const fn of [...queued]) {
        try {
          fn();
        } catch (e) {
          thrown.push((e as Error).message);
        }
      }
      expect(thrown).toEqual(['callback boom']);
      expect(calls).toBe(1);
      expect(unhandled).toEqual([]);
    } finally {
      spy.mockRestore();
      process.off('unhandledRejection', onUnhandled);
    }
  });
});

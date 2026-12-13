import { promises as dnsPromises, type lookup as dnsLookup } from 'node:dns';
import { BlockList, isIP } from 'node:net';

// SSRF guard. Everything here fails closed: anything that is not canonical IP
// text is treated as forbidden.

const IPV4_RANGES: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

const IPV6_RANGES: ReadonlyArray<readonly [string, number]> = [
  ['::', 128],
  ['::1', 128],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 32],
  ['2001:db8::', 32],
  ['fc00::', 7],
  ['fe80::', 10],
  ['ff00::', 8],
  // Beyond the plan's list: forms that embed an IPv4 address and could reach a
  // private one through a translator or tunnel. Blocked wholesale.
  ['::ffff:0:0:0', 96], // IPv4-translated (SIIT, RFC 2765 prefix ::ffff:0:0:0/96), e.g. ::ffff:0:7f00:1
  ['fec0::', 10], // deprecated site-local
  ['::', 96], // deprecated IPv4-compatible (::a.b.c.d)
  ['2002::', 16], // 6to4
];

const blockList = new BlockList();
for (const [net, prefix] of IPV4_RANGES) blockList.addSubnet(net, prefix, 'ipv4');
for (const [net, prefix] of IPV6_RANGES) blockList.addSubnet(net, prefix, 'ipv6');

function stripBrackets(s: string): string {
  return s.startsWith('[') && s.endsWith(']') ? s.slice(1, -1) : s;
}

/** True when the address is private, loopback, link-local, metadata, reserved, or not a canonical IP literal. */
export function isForbiddenAddress(address: string): boolean {
  if (typeof address !== 'string') return true;
  let a = stripBrackets(address);
  const zone = a.indexOf('%');
  if (zone !== -1) a = a.slice(0, zone);
  const family = isIP(a);
  if (family === 0) return true;
  // BlockList matches IPv4-mapped IPv6 (::ffff:a.b.c.d, ::ffff:7f00:1) against the IPv4 rules.
  return blockList.check(a, family === 4 ? 'ipv4' : 'ipv6');
}

/** Last label looks like a number (decimal, octal, hex) so some resolvers would read the name as an IPv4 address. */
function looksNumeric(host: string): boolean {
  const last = host.slice(host.lastIndexOf('.') + 1);
  return /^(0x[0-9a-f]*|\d+)$/i.test(last);
}

export function isForbiddenHostName(hostname: string): boolean {
  const h = stripBrackets(hostname.trim());
  if (h.includes(':')) return isForbiddenAddress(h);
  if (isIP(h) === 4) return isForbiddenAddress(h);
  const name = h.replace(/\.+$/, '').toLowerCase();
  if (name === '' || !name.includes('.')) return true;
  if (looksNumeric(name)) return true; // legacy IPv4 shorthand such as 2130706433, 0x7f.1, 0177.0.0.1, 127.1
  return name === 'localhost' || name.endsWith('.localhost') || name.endsWith('.local') || name.endsWith('.internal');
}

export class ForbiddenAddressError extends Error {
  readonly address: string;
  constructor(address: string, message?: string) {
    super(message ?? `Refusing to connect to a non-public address (${address})`);
    this.name = 'ForbiddenAddressError';
    this.address = address;
  }
}

export type LookupFn = typeof dnsLookup;

type Cb = (err: NodeJS.ErrnoException | null, address?: unknown, family?: number) => void;

function defaultResolve(host: string): Promise<string[]> {
  return dnsPromises.lookup(host, { all: true }).then((rs) => rs.map((r) => r.address));
}

/**
 * dns.lookup-compatible function for undici's `connect.lookup`. Rejects when ANY
 * resolved address is forbidden, so a mixed answer cannot be used for rebinding.
 *
 * NOT SUFFICIENT ON ITS OWN: Node's net layer never calls `lookup` when the host
 * is an IP literal, so this protects hostnames only. The fetcher must re-run
 * every redirect hop's Location through `normalizeTarget` / `isForbiddenHostName`
 * before connecting.
 *
 * The caller's callback runs on process.nextTick, outside the promise chain, so a
 * throwing callback is neither swallowed, nor turned into a second callback, nor
 * an unhandled rejection.
 */
export function createGuardedLookup(resolve: (host: string) => Promise<string[]> = defaultResolve): LookupFn {
  const guarded = (hostname: string, optionsOrCb: unknown, maybeCb?: unknown): void => {
    const cb = (typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb) as Cb;
    const options = (typeof optionsOrCb === 'object' && optionsOrCb !== null
      ? optionsOrCb
      : typeof optionsOrCb === 'number'
        ? { family: optionsOrCb }
        : {}) as { all?: boolean; family?: number | string };

    void (async () => {
      if (isForbiddenHostName(hostname)) throw new ForbiddenAddressError(hostname);
      const addresses = await resolve(hostname);
      if (addresses.length === 0) {
        const err: NodeJS.ErrnoException = new Error(`getaddrinfo ENOTFOUND ${hostname}`);
        err.code = 'ENOTFOUND';
        throw err;
      }
      for (const a of addresses) if (isForbiddenAddress(a)) throw new ForbiddenAddressError(a);
      const want = options.family === 4 || options.family === 'IPv4' ? 4 : options.family === 6 || options.family === 'IPv6' ? 6 : 0;
      const all = addresses.map((address) => ({ address, family: isIP(stripBrackets(address)) }));
      const usable = want ? all.filter((r) => r.family === want) : all;
      if (usable.length === 0) {
        const err: NodeJS.ErrnoException = new Error(`getaddrinfo ENOTFOUND ${hostname}`);
        err.code = 'ENOTFOUND';
        throw err;
      }
      return usable;
    })()
      .then(
        (usable) =>
          function deliverLookupResult() {
            if (options.all) cb(null, usable);
            else cb(null, usable[0]!.address, usable[0]!.family);
          },
        (err: unknown) =>
          function deliverLookupResult() {
            cb(err as NodeJS.ErrnoException);
          },
      )
      .then((deliver) => {
        process.nextTick(deliver);
      });
  };
  return guarded as unknown as LookupFn;
}

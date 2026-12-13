import { isForbiddenHostName } from './net/address-guard.js';

export interface Target {
  /** Always ends with '/', no query, no fragment. */
  url: URL;
  /** Hostname as in `url.hostname`: punycode for IDN; IPv6 literals KEEP their brackets, e.g. `[2606:4700:4700::1111]`. */
  host: string;
}

export type TargetErrorCode =
  | 'empty'
  | 'invalid-url'
  | 'unsupported-scheme'
  | 'unsupported-port'
  | 'credentials-not-allowed'
  | 'forbidden-host';

export class TargetError extends Error {
  readonly code: TargetErrorCode;
  constructor(code: TargetErrorCode, message: string) {
    super(message);
    this.name = 'TargetError';
    this.code = code;
  }
}

const HAS_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
// eslint-disable-next-line no-control-regex
const BAD_CHARS = /[\s\u0000-\u001f\u007f]/;

/**
 * Parse and vet the user's input. The same vetting must be re-applied by the
 * fetcher to every redirect hop's Location (via normalizeTarget /
 * isForbiddenHostName): the guarded DNS lookup alone is not sufficient, because
 * Node never calls `lookup` for IP-literal hosts.
 */
export function normalizeTarget(input: string, opts: { unsafeTestAllowlist?: string[] } = {}): Target {
  const trimmed = typeof input === 'string' ? input.trim() : '';
  if (trimmed === '') throw new TargetError('empty', 'Enter the address of the site to audit.');
  if (BAD_CHARS.test(trimmed)) throw new TargetError('invalid-url', 'That does not look like a web address.');

  let url: URL;
  try {
    url = new URL(HAS_SCHEME.test(trimmed) ? trimmed : `https://${trimmed}`);
  } catch {
    throw new TargetError('invalid-url', 'That does not look like a web address.');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new TargetError('unsupported-scheme', 'Only http and https addresses can be audited.');
  }
  if (url.username !== '' || url.password !== '') {
    throw new TargetError('credentials-not-allowed', 'Addresses with a username or password are not allowed.');
  }
  // TESTS ONLY: an exact host:port listed by the caller skips the port and host checks (same rule as the fetcher's allowlist).
  const hostPort = `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`.toLowerCase();
  const allowed = (opts.unsafeTestAllowlist ?? []).some((e) => e.toLowerCase() === hostPort);
  if (!allowed) {
    if (url.port !== '' && url.port !== '80' && url.port !== '443') {
      throw new TargetError('unsupported-port', 'Only the standard web ports (80 and 443) can be audited.');
    }
    if (isForbiddenHostName(url.hostname)) {
      throw new TargetError('forbidden-host', 'That address points to a private or internal host and cannot be audited.');
    }
  }

  url.hostname = url.hostname.replace(/\.+$/, '');
  url.search = '';
  url.hash = '';
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return { url, host: url.hostname };
}

/**
 * Resolve a path relative to the audited URL (so a /blog/ install probes /blog/wp-json/...). Never leaves the audited origin.
 * Leading slashes are stripped, so this cannot address the origin root: build
 * root files such as robots.txt with `new URL('/robots.txt', target.url)`.
 */
export function siteUrl(target: Target, path: string): URL {
  const relative = path.replace(/^[/\\]+/, '');
  const out = new URL(relative, target.url);
  if (out.origin !== target.url.origin) {
    throw new Error(`Path leaves the audited site: ${path}`);
  }
  return out;
}

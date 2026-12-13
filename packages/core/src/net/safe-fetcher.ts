import { lookup as dnsLookup } from 'node:dns';
import { isIP } from 'node:net';
import { createBrotliDecompress, createGunzip, createInflate, constants as zc } from 'node:zlib';
import { Agent } from 'undici';
import { USER_AGENT } from '../constants.js';
import { createGuardedLookup, ForbiddenAddressError, isForbiddenAddress, isForbiddenHostName } from './address-guard.js';

export interface FetcherConfig {
  userAgent?: string;
  maxRequests?: number; // 80
  timeoutMs?: number; // 8000
  maxBytes?: number; // 1_000_000
  maxRedirects?: number; // 4
  delayMs?: number; // 100
  /** 'host:port' entries exempt from the address and port checks. Tests only. */
  localAllowlist?: string[];
  /** Replaces the DNS resolver behind the guarded lookup. Tests only. */
  resolve?: (host: string) => Promise<string[]>;
}

export interface FetchOptions {
  method?: 'GET' | 'HEAD';
  maxBytes?: number;
  timeoutMs?: number;
  accept?: string;
}

export interface FetchResult {
  url: string;
  finalUrl: string;
  /** URLs followed after the first request, in order; the last equals `finalUrl` when any redirect happened. */
  redirects: string[];
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  contentType: string;
  bytes: number;
  elapsedMs: number;
}

export type FetchFailureKind =
  | 'timeout'
  | 'dns'
  | 'forbidden-address'
  | 'unsupported-target'
  | 'connection'
  | 'too-many-redirects'
  | 'budget-exhausted';

export class FetchError extends Error {
  readonly kind: FetchFailureKind;
  constructor(kind: FetchFailureKind, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'FetchError';
    this.kind = kind;
  }
}

export interface SafeFetcher {
  fetch(url: string, opts?: FetchOptions): Promise<FetchResult>;
  readonly requestsMade: number;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function errorChain(err: unknown): unknown[] {
  const out: unknown[] = [];
  let e: unknown = err;
  for (let i = 0; i < 6 && e; i++) {
    out.push(e);
    e = (e as { cause?: unknown }).cause;
  }
  return out;
}

function classify(err: unknown): FetchError {
  if (err instanceof FetchError) return err;
  const chain = errorChain(err);
  if (chain.some((e) => e instanceof ForbiddenAddressError)) {
    return new FetchError('forbidden-address', 'Refusing to connect to a non-public address', { cause: err });
  }
  if (chain.some((e) => ['AbortError', 'TimeoutError'].includes((e as Error).name) || ['UND_ERR_ABORTED', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_CONNECT_TIMEOUT', 'ETIMEDOUT'].includes((e as { code?: string }).code ?? ''))) {
    return new FetchError('timeout', 'The request timed out', { cause: err });
  }
  if (chain.some((e) => ['ENOTFOUND', 'EAI_AGAIN', 'EAI_NODATA', 'EAI_FAIL'].includes((e as { code?: string }).code ?? ''))) {
    return new FetchError('dns', 'The host name could not be resolved', { cause: err });
  }
  return new FetchError('connection', 'Could not connect or read the response', { cause: err });
}

function decoderFor(encoding: string) {
  const flush = { finishFlush: zc.Z_SYNC_FLUSH }; // tolerate truncated streams
  switch (encoding) {
    case 'gzip':
    case 'x-gzip':
      return createGunzip(flush);
    case 'deflate':
      return createInflate(flush);
    case 'br':
      return createBrotliDecompress({ finishFlush: zc.BROTLI_OPERATION_FLUSH });
    default:
      return undefined;
  }
}

export function createFetcher(config: FetcherConfig = {}): SafeFetcher {
  const cfg = {
    userAgent: config.userAgent ?? USER_AGENT,
    maxRequests: config.maxRequests ?? 80,
    timeoutMs: config.timeoutMs ?? 8000,
    maxBytes: config.maxBytes ?? 1_000_000,
    maxRedirects: config.maxRedirects ?? 4,
    delayMs: config.delayMs ?? 100,
  };
  const allow = new Set((config.localAllowlist ?? []).map((s) => s.toLowerCase()));
  const allowHosts = new Set([...allow].map((s) => s.slice(0, s.lastIndexOf(':'))));

  const guarded = createGuardedLookup(config.resolve);
  const lookup = ((hostname: string, a: unknown, b: unknown) =>
    allowHosts.has(hostname.toLowerCase())
      ? (dnsLookup as (...args: unknown[]) => void)(hostname, a, b)
      : (guarded as unknown as (...args: unknown[]) => void)(hostname, a, b)) as unknown as typeof dnsLookup;

  const agent = new Agent({
    connect: { lookup, rejectUnauthorized: false },
    keepAliveTimeout: 500,
    keepAliveMaxTimeout: 500,
  });

  let made = 0;
  let gate: Promise<void> = Promise.resolve();
  let lastStart = 0;

  /** Serialises request starts and spaces them by delayMs. */
  function startSlot(): Promise<void> {
    const slot = gate.then(async () => {
      const wait = lastStart + cfg.delayMs - Date.now();
      if (wait > 0) await sleep(wait);
      lastStart = Date.now();
    });
    gate = slot;
    return slot;
  }

  function vet(raw: string, base?: string): URL {
    let url: URL;
    try {
      url = new URL(raw, base);
    } catch {
      throw new FetchError('unsupported-target', 'Not a valid web address');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new FetchError('unsupported-target', 'Only http and https are allowed');
    }
    if (url.username !== '' || url.password !== '') {
      throw new FetchError('unsupported-target', 'Addresses with credentials are not allowed');
    }
    const port = url.port || (url.protocol === 'https:' ? '443' : '80');
    if (allow.has(`${url.hostname}:${port}`.toLowerCase())) return url;
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (isForbiddenHostName(url.hostname) || (isIP(host) !== 0 && isForbiddenAddress(host))) {
      throw new FetchError('forbidden-address', 'Refusing to connect to a private or internal host');
    }
    if (url.port !== '' && url.port !== '80' && url.port !== '443') {
      throw new FetchError('unsupported-target', 'Only ports 80 and 443 are allowed');
    }
    return url;
  }

  async function hop(url: URL, method: 'GET' | 'HEAD', opts: FetchOptions, maxBytes: number, signal: AbortSignal) {
    await startSlot();
    signal.throwIfAborted();
    if (made >= cfg.maxRequests) throw new FetchError('budget-exhausted', 'Request budget exhausted');
    made++;
    const res = await agent.request({
      origin: url.origin,
      path: url.pathname + url.search,
      method,
      headers: {
        'user-agent': cfg.userAgent,
        accept: opts.accept ?? '*/*',
        'accept-encoding': 'gzip, deflate, br',
      },
      signal,
    }); // undici does not follow redirects unless an interceptor is added
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(res.headers)) {
      if (v !== undefined) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
    }
    if (REDIRECT_STATUSES.has(res.statusCode) && headers['location'] !== undefined) {
      res.body.destroy();
      return { status: res.statusCode, headers, location: headers['location'], body: '', bytes: 0, truncated: false };
    }
    if (method === 'HEAD') {
      res.body.destroy();
      return { status: res.statusCode, headers, body: '', bytes: 0, truncated: false };
    }
    const encoding = (headers['content-encoding'] ?? '').trim().toLowerCase();
    const decoder = decoderFor(encoding);
    const source: AsyncIterable<Buffer> = decoder ? res.body.pipe(decoder) : (res.body as AsyncIterable<Buffer>);
    if (decoder) {
      res.body.on('error', (e: Error) => decoder.destroy(e));
    }
    const chunks: Buffer[] = [];
    let bytes = 0;
    let truncated = false;
    try {
      for await (const chunk of source) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const room = maxBytes - bytes;
        if (buf.length > room) {
          if (room > 0) chunks.push(buf.subarray(0, room));
          bytes += Math.max(room, 0);
          truncated = true;
          break;
        }
        chunks.push(buf);
        bytes += buf.length;
      }
    } catch (e) {
      // A corrupt or cut-off compressed tail after some data is returned as truncated; otherwise surface the error.
      if (signal.aborted || decoder === undefined || chunks.length === 0) throw e;
      truncated = true;
    } finally {
      decoder?.destroy();
      res.body.destroy();
    }
    return { status: res.statusCode, headers, body: Buffer.concat(chunks).toString('utf8'), bytes, truncated };
  }

  return {
    get requestsMade() {
      return made;
    },
    async fetch(rawUrl: string, opts: FetchOptions = {}): Promise<FetchResult> {
      const started = Date.now();
      const method = opts.method ?? 'GET';
      const maxBytes = opts.maxBytes ?? cfg.maxBytes;
      const signal = AbortSignal.timeout(opts.timeoutMs ?? cfg.timeoutMs);
      let current = vet(rawUrl);
      const redirects: string[] = [];
      try {
        for (;;) {
          const r = await hop(current, method, opts, maxBytes, signal);
          if ('location' in r && r.location !== undefined) {
            if (redirects.length >= cfg.maxRedirects) {
              throw new FetchError('too-many-redirects', `More than ${cfg.maxRedirects} redirects`);
            }
            current = vet(r.location, current.href);
            redirects.push(current.href);
            continue;
          }
          const contentType = r.headers['content-type'] ?? '';
          return {
            url: rawUrl,
            finalUrl: current.href,
            redirects,
            status: r.status,
            headers: r.headers,
            body: r.body,
            truncated: r.truncated,
            contentType,
            bytes: r.bytes,
            elapsedMs: Date.now() - started,
          };
        }
      } catch (e) {
        if (signal.aborted && !(e instanceof FetchError)) throw new FetchError('timeout', 'The request timed out', { cause: e });
        throw classify(e);
      }
    },
  };
}

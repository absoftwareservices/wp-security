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
  /**
   * 'host:port' entries (exact match on both) exempt from the address, port and DNS-guard checks.
   * TESTS ONLY. Server code must never populate this from request input or configuration a user can influence.
   */
  unsafeTestAllowlist?: string[];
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

/**
 * `cause` (for example a ForbiddenAddressError carrying the resolved address) is for logs and tests only.
 * It must not be shown to public users: it can reveal internal addresses.
 */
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

/**
 * Cap on bytes read from the socket, as a multiple of maxBytes. Decoded bytes are capped separately at
 * maxBytes; this stops an endless stream of compressed data that decodes to little or nothing.
 * 2x leaves room for incompressible-ish 1 MB bodies plus encoding overhead.
 */
const RAW_CAP_FACTOR = 2;
/**
 * Floor for the raw cap, so a small per-call maxBytes cannot trip it before the decoder has produced its
 * first output (which would return an empty body). The decoded-byte cap makes the cut whenever there is output.
 */
const RAW_CAP_FLOOR = 256 * 1024;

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
  const allow = new Set((config.unsafeTestAllowlist ?? []).map((s) => s.toLowerCase()));

  // Allowlisted origins (exact host:port) use an agent with the system resolver; everything else the guarded one.
  const guardedAgent = new Agent({
    connect: { lookup: createGuardedLookup(config.resolve), rejectUnauthorized: false },
    keepAliveTimeout: 500,
    keepAliveMaxTimeout: 500,
  });
  const openAgent = new Agent({
    connect: { rejectUnauthorized: false },
    keepAliveTimeout: 500,
    keepAliveMaxTimeout: 500,
  });
  const hostPortOf = (url: URL): string => `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`.toLowerCase();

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
    if (allow.has(hostPortOf(url))) return url;
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (isForbiddenHostName(url.hostname) || (isIP(host) !== 0 && isForbiddenAddress(host))) {
      throw new FetchError('forbidden-address', 'Refusing to connect to a private or internal host');
    }
    if (url.port !== '' && url.port !== '80' && url.port !== '443') {
      throw new FetchError('unsupported-target', 'Only ports 80 and 443 are allowed');
    }
    return url;
  }

  async function hop(url: URL, method: 'GET' | 'HEAD', opts: FetchOptions, maxBytes: number, call: { overall?: AbortSignal }) {
    await startSlot();
    // Deadlines start only now, so time spent queued behind other calls never counts. Each hop gets timeoutMs,
    // and the whole call is capped at timeoutMs x (maxRedirects + 1), armed at the call's first slot.
    const perHop = opts.timeoutMs ?? cfg.timeoutMs;
    call.overall ??= AbortSignal.timeout(perHop * (cfg.maxRedirects + 1));
    const signal = AbortSignal.any([AbortSignal.timeout(perHop), call.overall]);
    try {
      return await doHop(url, method, opts, maxBytes, signal);
    } catch (e) {
      if (signal.aborted && !(e instanceof FetchError)) throw new FetchError('timeout', 'The request timed out', { cause: e });
      throw e;
    }
  }

  async function doHop(url: URL, method: 'GET' | 'HEAD', opts: FetchOptions, maxBytes: number, signal: AbortSignal) {
    if (made >= cfg.maxRequests) throw new FetchError('budget-exhausted', 'Request budget exhausted');
    made++;
    const res = await (allow.has(hostPortOf(url)) ? openAgent : guardedAgent).request({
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
    let rawExceeded = false;
    if (decoder) {
      res.body.on('error', (e: Error) => decoder.destroy(e));
      let raw = 0;
      res.body.on('data', (c: Buffer) => {
        raw += c.length;
        if (raw > Math.max(maxBytes * RAW_CAP_FACTOR, RAW_CAP_FLOOR) && !rawExceeded) {
          rawExceeded = true;
          res.body.destroy();
          decoder.destroy();
        }
      });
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
      if (rawExceeded) truncated = true;
      else if (signal.aborted || decoder === undefined || chunks.length === 0) throw e;
      else truncated = true;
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
      const call: { overall?: AbortSignal } = {};
      let current = vet(rawUrl);
      const redirects: string[] = [];
      try {
        for (;;) {
          const r = await hop(current, method, opts, maxBytes, call);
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
        throw classify(e);
      }
    },
  };
}

import { Readable } from 'node:stream';
import { USER_AGENT } from '../constants.js';

export const FEED_URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';
// Named limits: the feed is large (reported ~117 MB, unverified), so the download has a time limit.
// The size and record caps live in vuln-index.ts, where the stream is read.
export const FEED_TIMEOUT_MS = 10 * 60_000;

export type FeedFailure = 'bad-key' | 'rejected-key' | 'failed' | 'timeout' | 'too-large' | 'malformed' | 'empty' | 'schema-drift';

const MESSAGES: Record<FeedFailure, string> = {
  'bad-key': 'Wordfence API key is missing or not usable',
  'rejected-key': 'Wordfence rejected the API key',
  failed: 'Wordfence feed request failed',
  timeout: 'Wordfence feed request timed out',
  'too-large': 'Wordfence feed is larger than the safety limit',
  malformed: 'Wordfence feed could not be read',
  empty: 'Wordfence feed had no usable records',
  'schema-drift': 'Wordfence feed has too many records that could not be read',
};

/** Fixed messages only: never a response body, URL, key or underlying error text, and no `cause`. */
export class FeedError extends Error {
  readonly kind: FeedFailure;
  /** `counts` may only be numbers computed here, never feed content. */
  constructor(kind: FeedFailure, counts?: string) {
    super(counts ? `${MESSAGES[kind]} (${counts})` : MESSAGES[kind]);
    this.name = 'FeedError';
    this.kind = kind;
  }
}

export class FeedRateLimitedError extends Error {
  constructor() {
    super('Wordfence feed rate limit reached');
    this.name = 'FeedRateLimitedError';
  }
}

/**
 * Starts the download of the Production feed and returns its body as a stream (never buffered here).
 * Sends the key only as an Authorization header to the fixed Wordfence URL; no redirects, no cookies.
 */
export async function fetchWordfenceFeed(apiKey: string, http: typeof fetch = fetch, timeoutMs: number = FEED_TIMEOUT_MS): Promise<NodeJS.ReadableStream> {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new TypeError('timeoutMs must be a positive finite number');
  const key = typeof apiKey === 'string' ? apiKey.trim() : '';
  // Printable ASCII only: also keeps header injection (CR/LF) out.
  if (key.length === 0 || key.length > 200 || !/^[\x21-\x7e]+$/.test(key)) throw new FeedError('bad-key');
  let res: Response;
  try {
    res = await http(FEED_URL, {
      method: 'GET',
      headers: { authorization: `Bearer ${key}`, accept: 'application/json', 'user-agent': USER_AGENT },
      redirect: 'error',
      credentials: 'omit',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    // Never forward the underlying error: its text can carry request details.
    const name = e instanceof Error ? e.name : '';
    throw new FeedError(name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'failed');
  }
  // Status before body: nothing in a non-200 body is read or trusted.
  if (res.status !== 200) {
    void res.body?.cancel().catch(() => {});
    if (res.status === 429) throw new FeedRateLimitedError();
    if (res.status === 401 || res.status === 403) throw new FeedError('rejected-key');
    throw new FeedError('failed');
  }
  if (!res.body) throw new FeedError('failed');
  return Readable.fromWeb(res.body as import('node:stream/web').ReadableStream<Uint8Array>);
}

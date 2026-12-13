import { Readable } from 'node:stream';
import { FeedError, FeedRateLimitedError, fetchWordfenceFeed, FEED_URL } from '../src/data/wordfence-feed.js';

const KEY = 'sk-test-SECRET-key-123';

function stub(status: number, body = '{"a":{}}') {
  const calls: { url: string; init: RequestInit }[] = [];
  const http = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(status === 200 ? body : 'error body mentioning ' + KEY, { status });
  }) as typeof fetch;
  return { http, calls };
}

async function read(s: NodeJS.ReadableStream): Promise<string> {
  let out = '';
  for await (const c of s) out += c.toString();
  return out;
}

describe('fetchWordfenceFeed', () => {
  it('sends the key as a bearer token to the production feed and returns a stream', async () => {
    const { http, calls } = stub(200, '{"x":1}');
    const s = await fetchWordfenceFeed(KEY, http);
    expect(await read(s)).toBe('{"x":1}');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production');
    expect(FEED_URL).toBe(calls[0]!.url);
    const h = new Headers(calls[0]!.init.headers);
    expect(h.get('authorization')).toBe(`Bearer ${KEY}`);
    expect(calls[0]!.init.redirect).toBe('error');
    expect(calls[0]!.init.credentials).toBe('omit');
    expect(s).toBeInstanceOf(Readable);
  });

  it('429 -> FeedRateLimitedError', async () => {
    await expect(fetchWordfenceFeed(KEY, stub(429).http)).rejects.toBeInstanceOf(FeedRateLimitedError);
  });

  it.each([401, 403])('%i -> message mentions "API key" and never the key', async (status) => {
    const err = await fetchWordfenceFeed(KEY, stub(status).http).catch((e) => e);
    expect(err).toBeInstanceOf(FeedError);
    expect(err.message).toContain('API key');
    expect(JSON.stringify(err, Object.getOwnPropertyNames(err))).not.toContain(KEY);
  });

  it('other statuses and network errors are fixed messages without body, URL or key', async () => {
    for (const http of [
      stub(500).http,
      stub(302).http,
      (async () => {
        throw new Error(`connect failed to https://x/?key=${KEY}`);
      }) as typeof fetch,
    ]) {
      const err = await fetchWordfenceFeed(KEY, http).catch((e) => e);
      expect(err).toBeInstanceOf(FeedError);
      const dump = JSON.stringify(err, Object.getOwnPropertyNames(err)) + String(err.stack ?? '') + String(err.cause ?? '');
      expect(dump).not.toContain(KEY);
      expect(dump).not.toContain('error body');
      expect(err.cause).toBeUndefined();
    }
  });

  it('refuses an unusable key without making a request', async () => {
    for (const bad of ['', '   ', 'a\r\nX-Evil: 1', 'k\u0000']) {
      const { http, calls } = stub(200);
      const err = await fetchWordfenceFeed(bad, http).catch((e) => e);
      expect(err).toBeInstanceOf(FeedError);
      expect(err.message).toContain('API key');
      expect(err.message).not.toContain('X-Evil');
      expect(calls).toHaveLength(0);
    }
  });

  it('a 200 with no body fails', async () => {
    const http = (async () => new Response(null, { status: 200 })) as typeof fetch;
    await expect(fetchWordfenceFeed(KEY, http)).rejects.toBeInstanceOf(FeedError);
  });

  it.each([0, -1, NaN, Infinity, '5' as unknown as number])('a bad timeoutMs (%s) is a TypeError, not a FeedError', async (t) => {
    await expect(fetchWordfenceFeed(KEY, stub(200).http, t)).rejects.toBeInstanceOf(TypeError);
  });
});

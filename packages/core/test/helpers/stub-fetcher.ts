import { FetchError, type FetchOptions, type FetchResult, type SafeFetcher } from '../../src/net/safe-fetcher.js';

export interface StubFetcher extends SafeFetcher {
  readonly calls: string[];
}

/** In-memory fetcher for check tests. Keys are absolute URLs; unknown URLs answer 404 with an empty body. */
export function stubFetcher(
  routes: Record<string, Partial<FetchResult> | FetchError>,
  opts: { budget?: number } = {},
): StubFetcher {
  const calls: string[] = [];
  let made = 0;
  return {
    calls,
    get requestsMade() {
      return made;
    },
    async fetch(url: string, _opts?: FetchOptions): Promise<FetchResult> {
      calls.push(url);
      if (opts.budget !== undefined && made >= opts.budget) {
        throw new FetchError('budget-exhausted', 'Request budget exhausted');
      }
      made++;
      const hit = routes[url];
      if (hit instanceof FetchError) throw hit;
      const partial: Partial<FetchResult> = hit ?? { status: 404 };
      const body = partial.body ?? '';
      return {
        url,
        finalUrl: url,
        redirects: [],
        status: 200,
        headers: {},
        body,
        truncated: false,
        contentType: partial.headers?.['content-type'] ?? '',
        bytes: Buffer.byteLength(body),
        elapsedMs: 0,
        ...partial,
      };
    },
  };
}

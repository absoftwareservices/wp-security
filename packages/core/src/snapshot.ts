import * as cheerio from 'cheerio';
import type { CheerioAPI } from 'cheerio';
import { FetchError, type FetchResult, type SafeFetcher } from './net/safe-fetcher.js';
import type { Target } from './target.js';

export interface SiteSnapshot {
  requestedUrl: string;
  finalUrl: string;
  redirects: string[];
  status: number;
  headers: Record<string, string>;
  html: string;
  truncated: boolean;
  $: CheerioAPI;
  notHtml: boolean;
  /** Reason text when a firewall, challenge or rate limit answered instead of the site. */
  blocked?: string;
  /** Reason text when the homepage could not be fetched or did not return a page. */
  unreachable?: string;
}

const MARKERS: { needle: string; reason: string }[] = [
  { needle: 'attention required! | cloudflare', reason: 'a Cloudflare challenge page' },
  { needle: 'sucuri website firewall', reason: 'a Sucuri firewall page' },
  { needle: 'your access to this site has been limited', reason: 'a Wordfence block page' },
  { needle: 'incapsula incident', reason: 'an Imperva (Incapsula) block page' },
  { needle: 'request unsuccessful. incapsula', reason: 'an Imperva (Incapsula) block page' },
  { needle: 'checking your browser before accessing', reason: 'a browser-check page' },
];

/** Reason text if the response looks like a firewall or rate-limit answer, else undefined. Plain substring checks only. */
export function detectBlocked(status: number, headers: Record<string, string>, body: string): string | undefined {
  const h = (name: string): string => (headers[name] ?? '').toLowerCase();
  if (h('cf-mitigated').includes('challenge')) return 'a Cloudflare challenge page';
  const head = body.slice(0, 200_000).toLowerCase();
  if (status === 403 || status === 429 || status === 503) {
    if (head.includes('<title>just a moment...</title>')) return 'a Cloudflare challenge page';
    for (const m of MARKERS) if (head.includes(m.needle)) return m.reason;
  }
  if (status === 429) return 'the site is rate-limited (HTTP 429)';
  if (status === 401 || status === 403) return `the site blocked the request (HTTP ${status})`;
  return undefined;
}

function failureReason(e: unknown): string {
  if (e instanceof FetchError) {
    switch (e.kind) {
      case 'timeout':
        return 'the homepage timed out';
      case 'dns':
        return 'the site address could not be found';
      case 'forbidden-address':
      case 'unsupported-target':
        return 'the address is not one this tool will connect to';
      case 'too-many-redirects':
        return 'the homepage redirected too many times';
      case 'budget-exhausted':
        return 'the request budget ran out';
      default:
        return 'the connection to the site failed';
    }
  }
  return 'the homepage could not be fetched';
}

/** Fetch the homepage once. Never throws: failures become `unreachable`. */
export async function buildSnapshot(fetcher: SafeFetcher, target: Target): Promise<SiteSnapshot> {
  const requestedUrl = target.url.href;
  const empty = (): CheerioAPI => cheerio.load('');
  let res: FetchResult;
  try {
    res = await fetcher.fetch(requestedUrl);
  } catch (e) {
    return {
      requestedUrl, finalUrl: requestedUrl, redirects: [], status: 0, headers: {}, html: '', truncated: false,
      $: empty(), notHtml: false, unreachable: failureReason(e),
    };
  }
  const base = {
    requestedUrl, finalUrl: res.finalUrl, redirects: res.redirects, status: res.status, headers: res.headers,
    truncated: res.truncated,
  };
  const blocked = detectBlocked(res.status, res.headers, res.body);
  if (blocked) return { ...base, html: '', $: empty(), notHtml: false, blocked };
  if (res.status < 200 || res.status > 299) {
    return { ...base, html: '', $: empty(), notHtml: false, unreachable: `the homepage returned HTTP ${res.status}` };
  }
  const type = res.contentType.toLowerCase();
  if (type !== '' && !type.includes('html')) return { ...base, html: '', $: empty(), notHtml: true };
  return { ...base, html: res.body, $: cheerio.load(res.body), notHtml: false };
}

import { normalizeTarget } from '@absoftware/wp-audit-core';
import type { Config } from '../config.js';
import type { Store } from '../db/store.js';
import { keyedHash } from './hash.js';

export type LimitResult<R extends string = string> = { ok: true } | { ok: false; reason: R; retryAfterSec: number };
export type ScanLimitReason = 'ip_hourly' | 'ip_daily' | 'domain_hourly';
export type EmailLimitReason = 'ip_hourly' | 'address_daily';
export type LeadLimitReason = 'ip_hourly';
export type EventLimitReason = 'ip_hourly';

export type ParsedTarget = { ok: true; url: string; hostKey: string } | { ok: false };

export interface Limits {
  checkScanRequest(args: { ip: string; hostKey: string }): LimitResult<ScanLimitReason>;
  checkEmailRequest(args: { ip: string; emailHash: string }): LimitResult<EmailLimitReason>;
  checkLead(args: { ip: string }): LimitResult<LeadLimitReason>;
  checkEvent(args: { ip: string }): LimitResult<EventLimitReason>;
  parseTarget(input: unknown): ParsedTarget;
}

const HOUR = 3600;
const DAY = 86_400;
const MAX_INPUT = 2048;

interface Rule<R extends string> {
  reason: R;
  key: string;
  max: number;
  windowSec: number;
}

export function createLimits(
  store: Store,
  cfg: Config,
  now: () => Date = () => new Date(),
  opts: { unsafeTestAllowlist?: string[] } = {},
): Limits {
  const h = (prefix: string, value: string) => keyedHash(cfg.secrets.hashSecret, `${prefix}${value}`);
  const deny = cfg.denyDomains.map((d) => d.toLowerCase().replace(/^\.+|\.+$/g, '').replace(/^www\./, '')).filter((d) => d !== '');

  // Read-only pass over every rule first; hits are recorded only if all rules pass,
  // so a refused request costs nothing and does not extend any block.
  function run<R extends string>(rules: Rule<R>[]): LimitResult<R> {
    let refused: { reason: R; retryAfterSec: number } | undefined;
    for (const r of rules) {
      const hits = store.hitsInWindow(r.key, r.windowSec);
      if (hits.length < r.max) continue;
      // The (count - max + 1)-th oldest hit must expire before the next request fits.
      const expiresAt = hits[hits.length - r.max]! + r.windowSec * 1000;
      const wait = Math.min(r.windowSec, Math.max(1, Math.ceil((expiresAt - now().getTime()) / 1000)));
      if (!refused || wait > refused.retryAfterSec) refused = { reason: r.reason, retryAfterSec: wait };
    }
    if (refused) return { ok: false, ...refused };
    for (const r of rules) store.hit(r.key, r.windowSec);
    return { ok: true };
  }

  return {
    checkScanRequest({ ip, hostKey }) {
      return run<ScanLimitReason>([
        { reason: 'ip_hourly', key: h('scan:ip:h:', ip), max: 5, windowSec: HOUR },
        { reason: 'ip_daily', key: h('scan:ip:d:', ip), max: 20, windowSec: DAY },
        { reason: 'domain_hourly', key: h('scan:domain:', hostKey), max: 3, windowSec: HOUR },
      ]);
    },
    checkEmailRequest({ ip, emailHash }) {
      return run<EmailLimitReason>([
        { reason: 'ip_hourly', key: h('email:ip:', ip), max: 3, windowSec: HOUR },
        { reason: 'address_daily', key: h('email:addr:', emailHash), max: 3, windowSec: DAY },
      ]);
    },
    checkLead({ ip }) {
      return run<LeadLimitReason>([{ reason: 'ip_hourly', key: h('lead:ip:', ip), max: 5, windowSec: HOUR }]);
    },
    checkEvent({ ip }) {
      return run<EventLimitReason>([{ reason: 'ip_hourly', key: h('event:ip:', ip), max: 60, windowSec: HOUR }]);
    },
    parseTarget(input) {
      try {
        if (typeof input !== 'string' || input.length > MAX_INPUT) return { ok: false };
        const t = normalizeTarget(input, { unsafeTestAllowlist: opts.unsafeTestAllowlist });
        const host = t.host.toLowerCase();
        const hostKey = host.replace(/^www\./, '');
        const hit = (h: string, d: string) => h === d || h.endsWith(`.${d}`);
        if (deny.some((d) => hit(host, d) || hit(hostKey, d))) return { ok: false };
        return { ok: true, url: t.url.href, hostKey };
      } catch {
        return { ok: false };
      }
    },
  };
}

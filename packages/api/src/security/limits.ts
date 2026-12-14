import { normalizeTarget } from '@absoftware/wp-audit-core';
import type { Config } from '../config.js';
import type { Store } from '../db/store.js';
import { keyedHash } from './hash.js';

export type LimitResult<R extends string = string> = { ok: true } | { ok: false; reason: R; retryAfterSec: number };
export type ScanLimitReason = 'ip_hourly' | 'ip_daily' | 'domain_hourly';
export type EmailLimitReason = 'ip_hourly' | 'address_daily';
export type LeadLimitReason = 'ip_hourly';

export type ParsedTarget = { ok: true; url: string; hostKey: string } | { ok: false };

export interface Limits {
  checkScanRequest(args: { ip: string; hostKey: string }): LimitResult<ScanLimitReason>;
  checkEmailRequest(args: { ip: string; emailHash: string }): LimitResult<EmailLimitReason>;
  checkLead(args: { ip: string }): LimitResult<LeadLimitReason>;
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
  _now: () => Date = () => new Date(),
  opts: { unsafeTestAllowlist?: string[] } = {},
): Limits {
  const h = (prefix: string, value: string) => keyedHash(cfg.secrets.hashSecret, `${prefix}${value}`);
  const deny = cfg.denyDomains.map((d) => d.toLowerCase().replace(/^\.+|\.+$/g, '')).filter((d) => d !== '');

  // Each allowed check records one hit per rule. Stops at the first refusal.
  function run<R extends string>(rules: Rule<R>[]): LimitResult<R> {
    for (const r of rules) {
      if (store.hit(`${r.key}`, r.windowSec) > r.max) {
        return { ok: false, reason: r.reason, retryAfterSec: r.windowSec };
      }
    }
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
    parseTarget(input) {
      try {
        if (typeof input !== 'string' || input.length > MAX_INPUT) return { ok: false };
        const t = normalizeTarget(input, { unsafeTestAllowlist: opts.unsafeTestAllowlist });
        const hostKey = t.host.toLowerCase().replace(/^www\./, '');
        if (deny.some((d) => hostKey === d || hostKey.endsWith(`.${d}`))) return { ok: false };
        return { ok: true, url: t.url.href, hostKey };
      } catch {
        return { ok: false };
      }
    },
  };
}

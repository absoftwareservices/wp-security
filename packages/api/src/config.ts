import { z } from 'zod';

export class ConfigError extends Error {
  constructor(public readonly variables: string[]) {
    super(`Invalid configuration: ${variables.join(', ')}`);
    this.name = 'ConfigError';
  }
}

export interface Config {
  port: number;
  host: string;
  publicBaseUrl: string;
  reportPageUrl?: string;
  websiteOrigin: string;
  dataDir: string;
  trustedProxyCidrs: string[];
  concurrency: number;
  maxQueue: number;
  cacheMinutes: number;
  retentionDays: number;
  mailFrom: string;
  leadWebhookUrl?: string;
  leadWebhookFormat: 'generic' | 'hq';
  alertWebhookUrl?: string;
  scannerIps: string[];
  denyDomains: string[];
  publicVulnIndex: boolean;
  secrets: {
    hashSecret: string;
    wordfenceApiKey?: string;
    pagespeedApiKey?: string;
    turnstileSecret?: string;
    resendApiKey?: string;
    leadWebhookToken?: string;
  };
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

const httpUrl = z.url({ protocol: /^https?$/ });

// A lead carries a person's details: plain http is allowed only for a local test receiver.
const httpsOrLocalUrl = httpUrl.refine((v) => {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || LOCAL_HOSTS.has(u.hostname);
  } catch {
    return false;
  }
});

const origin = z
  .string()
  .refine((v) => {
    let u: URL;
    try {
      u = new URL(v);
    } catch {
      return false;
    }
    if (v !== u.origin) return false;
    return u.protocol === 'https:' || (u.protocol === 'http:' && LOCAL_HOSTS.has(u.hostname));
  });

const int = (min: number, max: number) =>
  z
    .string()
    .regex(/^\d+$/)
    .transform(Number)
    .pipe(z.number().int().min(min).max(max));

const list = (lower: boolean) =>
  z.string().transform((v) =>
    v
      .split(',')
      .map((s) => (lower ? s.trim().toLowerCase() : s.trim()))
      .filter((s) => s.length > 0),
  );

/**
 * Host normalisation for a deny-list entry, the same the target parser applies to a scan target
 * (URL host parsing: lower case, punycode), plus the leading/trailing dots and `www.` that
 * limits.ts also ignores. Returns undefined for anything that is not a plain host name.
 */
function denyHost(entry: string): string | undefined {
  const bare = entry.trim().replace(/^\.+/, '');
  if (bare === '' || /[/\\?#@:*\s]/.test(bare)) return undefined;
  try {
    const host = new URL(`http://${bare}`).hostname.toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
    return host === '' ? undefined : host;
  } catch {
    return undefined;
  }
}

const denyList = z.string().transform((v, ctx) => {
  const out: string[] = [];
  for (const raw of v.split(',').map((s) => s.trim()).filter((s) => s !== '')) {
    const host = denyHost(raw);
    if (host === undefined) {
      ctx.addIssue({ code: 'custom', message: 'invalid' });
      return z.NEVER;
    }
    out.push(host);
  }
  return out;
});

const bool = z.enum(['true', 'false']).transform((v) => v === 'true');

type Env = Record<string, string | undefined>;

export function loadConfig(env: Env): Config {
  const bad: string[] = [];

  // Reads one variable. Failures record only the variable name, never the value.
  function read<T>(name: string, schema: z.ZodType<T>, fallback?: T): T {
    const raw = env[name];
    if (raw === undefined || raw === '') {
      if (fallback !== undefined) return fallback;
      bad.push(name);
      return undefined as T;
    }
    const r = schema.safeParse(raw);
    if (!r.success) {
      bad.push(name);
      return undefined as T;
    }
    return r.data;
  }
  function optional<T>(name: string, schema: z.ZodType<T>): T | undefined {
    const raw = env[name];
    if (raw === undefined || raw === '') return undefined;
    return read(name, schema);
  }

  const config: Config = {
    port: read('PORT', int(1, 65535), 8080),
    host: read('HOST', z.string().min(1), '0.0.0.0'),
    publicBaseUrl: read('PUBLIC_BASE_URL', httpsOrLocalUrl),
    websiteOrigin: read('WEBSITE_ORIGIN', origin),
    dataDir: read('DATA_DIR', z.string().min(1)),
    trustedProxyCidrs: read('TRUSTED_PROXY_CIDRS', list(false), []),
    concurrency: read('CONCURRENCY', int(1, 64), 2),
    maxQueue: read('MAX_QUEUE', int(0, 10_000), 20),
    cacheMinutes: read('CACHE_MINUTES', int(0, 10_080), 60),
    retentionDays: read('RETENTION_DAYS', int(1, 3650), 30),
    mailFrom: read('MAIL_FROM', z.string().min(3)),
    scannerIps: read('SCANNER_IPS', list(false), []),
    denyDomains: read('DENY_DOMAINS', denyList, []),
    publicVulnIndex: read('PUBLIC_VULN_INDEX', bool, false),
    leadWebhookFormat: read('LEAD_WEBHOOK_FORMAT', z.enum(['generic', 'hq']), 'generic'),
    secrets: {
      hashSecret: read('HASH_SECRET', z.string().min(32)),
    },
  };

  const leadWebhookUrl = optional('LEAD_WEBHOOK_URL', httpsOrLocalUrl);
  if (leadWebhookUrl !== undefined) config.leadWebhookUrl = leadWebhookUrl;
  const reportPageUrl = optional('REPORT_PAGE_URL', httpsOrLocalUrl);
  if (reportPageUrl !== undefined) config.reportPageUrl = reportPageUrl.replace(/\/+$/, '');
  const alertWebhookUrl = optional('ALERT_WEBHOOK_URL', httpUrl);
  if (alertWebhookUrl !== undefined) config.alertWebhookUrl = alertWebhookUrl;

  const secretVars = [
    ['wordfenceApiKey', 'WORDFENCE_API_KEY'],
    ['pagespeedApiKey', 'PAGESPEED_API_KEY'],
    ['turnstileSecret', 'TURNSTILE_SECRET'],
    ['resendApiKey', 'RESEND_API_KEY'],
    ['leadWebhookToken', 'LEAD_WEBHOOK_TOKEN'],
  ] as const;
  for (const [field, name] of secretVars) {
    const v = optional(name, z.string().min(1));
    if (v !== undefined) config.secrets[field] = v;
  }

  if (bad.length > 0) throw new ConfigError(bad);
  return config;
}

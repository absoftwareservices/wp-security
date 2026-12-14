import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig, type Config } from '../src/config.js';

const valid = {
  PUBLIC_BASE_URL: 'https://audit.example.com',
  WEBSITE_ORIGIN: 'https://www.example.com',
  DATA_DIR: '/data',
  MAIL_FROM: 'reports@example.com',
  HASH_SECRET: 'h'.repeat(40),
};

describe('loadConfig', () => {
  it('parses a full valid env', () => {
    const c = loadConfig({
      ...valid,
      PORT: '9000',
      HOST: '127.0.0.1',
      TRUSTED_PROXY_CIDRS: '10.0.0.0/8, 172.16.0.0/12',
      CONCURRENCY: '3',
      MAX_QUEUE: '5',
      CACHE_MINUTES: '30',
      RETENTION_DAYS: '10',
      LEAD_WEBHOOK_URL: 'https://hooks.example.com/x',
      ALERT_WEBHOOK_URL: 'https://hooks.example.com/alert',
      SCANNER_IPS: '203.0.113.1,203.0.113.2',
      DENY_DOMAINS: ' Evil.com ,,Other.ORG',
      PUBLIC_VULN_INDEX: 'true',
      WORDFENCE_API_KEY: 'wf',
      PAGESPEED_API_KEY: 'ps',
      TURNSTILE_SECRET: 'ts',
      RESEND_API_KEY: 're',
    });
    expect(c.port).toBe(9000);
    expect(c.host).toBe('127.0.0.1');
    expect(c.websiteOrigin).toBe('https://www.example.com');
    expect(c.trustedProxyCidrs).toEqual(['10.0.0.0/8', '172.16.0.0/12']);
    expect(c.concurrency).toBe(3);
    expect(c.maxQueue).toBe(5);
    expect(c.cacheMinutes).toBe(30);
    expect(c.retentionDays).toBe(10);
    expect(c.scannerIps).toEqual(['203.0.113.1', '203.0.113.2']);
    expect(c.denyDomains).toEqual(['evil.com', 'other.org']);
    expect(c.publicVulnIndex).toBe(true);
    expect(c.leadWebhookUrl).toBe('https://hooks.example.com/x');
    expect(c.alertWebhookUrl).toBe('https://hooks.example.com/alert');
    expect(c.secrets).toEqual({
      hashSecret: 'h'.repeat(40),
      wordfenceApiKey: 'wf',
      pagespeedApiKey: 'ps',
      turnstileSecret: 'ts',
      resendApiKey: 're',
    });
  });

  it('applies defaults', () => {
    const c = loadConfig(valid);
    expect(c.port).toBe(8080);
    expect(c.host).toBe('0.0.0.0');
    expect(c.concurrency).toBe(2);
    expect(c.maxQueue).toBe(20);
    expect(c.cacheMinutes).toBe(60);
    expect(c.retentionDays).toBe(30);
    expect(c.trustedProxyCidrs).toEqual([]);
    expect(c.scannerIps).toEqual([]);
    expect(c.denyDomains).toEqual([]);
    expect(c.publicVulnIndex).toBe(false);
    expect(c.leadWebhookUrl).toBeUndefined();
    expect(c.secrets.wordfenceApiKey).toBeUndefined();
  });

  it('lead webhook must be https outside localhost, and the token is an optional secret', () => {
    for (const u of ['http://hooks.example.com/x', 'http://localhost.evil.com/x', 'ftp://hooks.example.com/x']) {
      let err: unknown;
      try {
        loadConfig({ ...valid, LEAD_WEBHOOK_URL: u });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(ConfigError);
      expect((err as Error).message).toContain('LEAD_WEBHOOK_URL');
      expect((err as Error).message).not.toContain('hooks.example.com');
    }
    for (const u of ['http://localhost:8787/x', 'http://127.0.0.1/x', 'http://[::1]:9/x', 'https://hooks.example.com/x']) {
      expect(loadConfig({ ...valid, LEAD_WEBHOOK_URL: u }).leadWebhookUrl).toBe(new URL(u).href);
    }
    expect(loadConfig(valid).secrets.leadWebhookToken).toBeUndefined();
    expect(loadConfig({ ...valid, LEAD_WEBHOOK_TOKEN: 'tok-123' }).secrets.leadWebhookToken).toBe('tok-123');
  });

  it('LEAD_WEBHOOK_FORMAT is generic or hq, default generic; anything else is rejected', () => {
    expect(loadConfig(valid).leadWebhookFormat).toBe('generic');
    expect(loadConfig({ ...valid, LEAD_WEBHOOK_FORMAT: 'hq' }).leadWebhookFormat).toBe('hq');
    expect(loadConfig({ ...valid, LEAD_WEBHOOK_FORMAT: '' }).leadWebhookFormat).toBe('generic');
    expect(() => loadConfig({ ...valid, LEAD_WEBHOOK_FORMAT: 'slack' })).toThrow(/LEAD_WEBHOOK_FORMAT/);
  });

  it('DENY_DOMAINS entries get the target parser\'s host normalisation; an invalid entry names only the variable', () => {
    const c = loadConfig({ ...valid, DENY_DOMAINS: 'Bücher.de, www.Evil.COM., .dotted.org, xn--bcher-kva.de' });
    expect(c.denyDomains).toEqual(['xn--bcher-kva.de', 'evil.com', 'dotted.org', 'xn--bcher-kva.de']);
    for (const badEntry of ['not a host', 'a/b.com', 'http://x.com/path', '*.wild.com', 'bad host.com']) {
      let err: unknown;
      try {
        loadConfig({ ...valid, DENY_DOMAINS: `fine.com,${badEntry}` });
      } catch (e) {
        err = e;
      }
      expect(err, badEntry).toBeInstanceOf(ConfigError);
      expect((err as Error).message).toBe('Invalid configuration: DENY_DOMAINS');
    }
  });

  it('PUBLIC_BASE_URL must be https unless the host is localhost, 127.0.0.1 or [::1]', () => {
    for (const u of ['http://audit.example.com', 'http://localhost.evil.com', 'ftp://audit.example.com']) {
      expect(() => loadConfig({ ...valid, PUBLIC_BASE_URL: u }), u).toThrow('Invalid configuration: PUBLIC_BASE_URL');
    }
    for (const u of ['http://localhost:8080', 'http://127.0.0.1:8080', 'http://[::1]:8080', 'https://audit.example.com']) {
      expect(loadConfig({ ...valid, PUBLIC_BASE_URL: u }).publicBaseUrl, u).toBeDefined();
    }
  });

  it('REPORT_PAGE_URL is optional, follows the PUBLIC_BASE_URL rule and loses a trailing slash', () => {
    expect(loadConfig(valid).reportPageUrl).toBeUndefined();
    for (const u of ['http://absoftwareservices.com/wordpress-check/report', 'http://localhost.evil.com/r', 'ftp://example.com/r', 'not a url']) {
      expect(() => loadConfig({ ...valid, REPORT_PAGE_URL: u }), u).toThrow('Invalid configuration: REPORT_PAGE_URL');
    }
    for (const u of ['http://localhost:5173/wordpress-check/report', 'http://127.0.0.1:5173/r', 'http://[::1]:5173/r']) {
      expect(loadConfig({ ...valid, REPORT_PAGE_URL: u }).reportPageUrl, u).toBe(u);
    }
    expect(loadConfig({ ...valid, REPORT_PAGE_URL: 'https://absoftwareservices.com/wordpress-check/report/' }).reportPageUrl).toBe('https://absoftwareservices.com/wordpress-check/report');
    expect(loadConfig({ ...valid, REPORT_PAGE_URL: '' }).reportPageUrl).toBeUndefined();
  });

  it('accepts http on localhost', () => {
    expect(
      loadConfig({ ...valid, WEBSITE_ORIGIN: 'http://localhost:4321' }).websiteOrigin,
    ).toBe('http://localhost:4321');
  });

  const bad: Array<[string, Record<string, string | undefined>, string, string]> = [
    ['missing HASH_SECRET', { HASH_SECRET: undefined }, 'HASH_SECRET', ''],
    ['short HASH_SECRET', { HASH_SECRET: 'shortsecr3t' }, 'HASH_SECRET', 'shortsecr3t'],
    [
      'origin with a path',
      { WEBSITE_ORIGIN: 'https://www.example.com/path' },
      'WEBSITE_ORIGIN',
      'www.example.com/path',
    ],
    [
      'http origin on a public host',
      { WEBSITE_ORIGIN: 'http://www.example.com' },
      'WEBSITE_ORIGIN',
      'www.example.com',
    ],
    ['CONCURRENCY=0', { CONCURRENCY: '0' }, 'CONCURRENCY', ''],
  ];
  for (const [name, patch, variable, leak] of bad) {
    it(`throws ConfigError for ${name}, naming the variable and no values`, () => {
      const env = { ...valid, ...patch };
      let err: unknown;
      try {
        loadConfig(env);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(ConfigError);
      const msg = (err as Error).message;
      expect(msg).toContain(variable);
      if (leak) expect(msg).not.toContain(leak);
      for (const v of Object.values(env)) {
        if (v && v.length > 3 && v !== '0') expect(msg).not.toContain(v);
      }
    });
  }

  it('has no allowlist field', () => {
    const c = loadConfig({ ...valid, UNSAFE_TEST_ALLOWLIST: 'localhost', ALLOWLIST: 'x' });
    type HasAllow = Extract<keyof Config, `${string}llow${string}`>;
    const none: HasAllow extends never ? true : false = true;
    expect(none).toBe(true);
    expect(Object.keys(c).filter((k) => /allow/i.test(k))).toEqual([]);
    expect(Object.keys(c.secrets).filter((k) => /allow/i.test(k))).toEqual([]);
  });
});

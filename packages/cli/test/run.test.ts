import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CTA_URL, ReportSchema, TOOL_VERSION, FetchError, type FetchResult, type PageSpeedClient, type SafeFetcher, type TlsProbe, type WpOrgClient } from '@absoftware/wp-audit-core';
import { run, type CliDeps, type CliIo } from '../src/run.js';

const KEY = 'CANARY-wf-key-9f3a7c';
const PSI = 'CANARY-psi-key-4d2b81';
const ORIGIN = 'https://example.test';
const CONSENT = 'By continuing you confirm: I own this site or have permission to test it.';

const WP_HOME = `<!DOCTYPE html><html><head><title>Clean Site</title><meta name="description" content="x"><link rel="canonical" href="${ORIGIN}/">
<meta name="generator" content="WordPress 6.8"><link rel="https://api.w.org/" href="${ORIGIN}/wp-json/">
<link rel="stylesheet" href="${ORIGIN}/wp-content/themes/twentytwentyfive/style.css?ver=1.0"></head><body><h1>Hi</h1><footer>&copy; ${new Date().getUTCFullYear()}</footer></body></html>`;
const SHOPIFY = '<!DOCTYPE html><html><head><title>Shop</title><link rel="stylesheet" href="https://cdn.shopify.com/s/x.css"></head><body><h1>Shop</h1></body></html>';

type Routes = Record<string, Partial<FetchResult>>;

function fakeFetcher(routes: Routes): SafeFetcher & { calls: string[] } {
  const calls: string[] = [];
  let made = 0;
  return {
    calls,
    get requestsMade() {
      return made;
    },
    async fetch(url: string): Promise<FetchResult> {
      calls.push(url);
      made++;
      const hit = routes[url] ?? { status: 404, body: 'not found' };
      const body = hit.body ?? '';
      return { url, finalUrl: url, redirects: [], status: 200, headers: { 'content-type': 'text/html' }, body, truncated: false, contentType: 'text/html', bytes: body.length, elapsedMs: 1, ...hit };
    },
  };
}

const wp: Routes = { [`${ORIGIN}/`]: { body: WP_HOME } };
const wporg: WpOrgClient = {
  latestCoreVersion: async () => '6.8',
  plugin: async (slug) => ({ status: 'open', slug, version: '1.0', lastUpdated: new Date() }),
  theme: async (slug) => ({ status: 'open', slug, version: '1.0', lastUpdated: new Date() }),
};
const tls: TlsProbe = async () => ({ authorized: true, validTo: new Date(Date.now() + 200 * 86400_000) });

interface Harness {
  io: CliIo;
  out: () => string;
  err: () => string;
  files: Map<string, string>;
}

function harness(env: Record<string, string | undefined> = {}, extra: Partial<CliIo> = {}): Harness {
  let out = '';
  let err = '';
  const files = new Map<string, string>();
  const io: CliIo = {
    stdout: (s) => void (out += s),
    stderr: (s) => void (err += s),
    env: { HOME: '/nonexistent-home', ...env },
    cwd: '/work',
    writeFile: async (p, d) => void files.set(p, d),
    ...extra,
  };
  return { io, out: () => out, err: () => err, files };
}

const okPsi: PageSpeedClient & { calls: number } = {
  calls: 0,
  async run() {
    this.calls++;
    return { score: 95, lab: { lcpMs: 1200, cls: 0, tbtMs: 50, ttfbMs: 200, totalBytes: 500_000 }, field: { lcpMs: 1200, cls: 0, inpMs: 100 }, opportunities: [] };
  },
};
const deps = (routes: Routes, more: Partial<CliDeps> = {}): CliDeps => ({ fetcher: fakeFetcher(routes), wporg, tls, pageSpeed: okPsi, ...more });

describe('run: a WordPress site', () => {
  it('exits 0, prints the text report to stdout, the consent notice and progress to stderr, and the CTA footer', async () => {
    const h = harness();
    const code = await run([ORIGIN], h.io, deps(wp));
    expect(code).toBe(0);
    expect(h.out()).toContain('WordPress audit report');
    expect(h.out()).toContain('Want these fixed for you?');
    expect(h.out()).toContain(CTA_URL);
    expect(h.err()).toContain(`Scanning ${ORIGIN}/. ${CONSENT}`);
    expect(h.err().indexOf('Scanning')).toBe(0);
    expect(h.err().split('\n').length).toBeGreaterThan(4); // one progress line per stage
    expect(h.out()).not.toContain('Scanning');
  });
  it('accepts an address without a scheme', async () => {
    const h = harness();
    expect(await run(['example.test'], h.io, deps(wp))).toBe(0);
    expect(h.err()).toContain(`Scanning ${ORIGIN}/.`);
  });
  it('no colour codes when stdout is not a terminal, --no-color, or NO_COLOR; colour on a terminal', async () => {
    const plain = harness();
    await run([ORIGIN], plain.io, deps(wp));
    expect(plain.out()).not.toContain('\u001b[');
    const tty = harness({}, { stdoutIsTTY: true });
    await run([ORIGIN], tty.io, deps(wp));
    expect(tty.out()).toContain('\u001b[');
    const off = harness({}, { stdoutIsTTY: true });
    await run([ORIGIN, '--no-color'], off.io, deps(wp));
    expect(off.out()).not.toContain('\u001b[');
    const env = harness({ NO_COLOR: '1' }, { stdoutIsTTY: true });
    await run([ORIGIN], env.io, deps(wp));
    expect(env.out()).not.toContain('\u001b[');
  });
  it('--json - writes only valid Report JSON to stdout (consent still on stderr)', async () => {
    const h = harness();
    const code = await run([ORIGIN, '--json', '-'], h.io, deps(wp));
    expect(code).toBe(0);
    const report = ReportSchema.parse(JSON.parse(h.out()));
    expect(report.tool.version).toBe(TOOL_VERSION);
    expect(h.out()).not.toContain('WordPress audit report');
    expect(h.err()).toContain(CONSENT);
  });
  it('--md file.md and --html writes the same Report as the terminal; terminal still printed', async () => {
    const h = harness();
    const code = await run([ORIGIN, '--md', 'file.md', '--html', 'out/r.html', '--json', 'r.json'], h.io, deps(wp));
    expect(code).toBe(0);
    expect([...h.files.keys()].sort()).toEqual(['/work/file.md', '/work/out/r.html', '/work/r.json']);
    expect(h.files.get('/work/file.md')).toContain('Want these fixed for you?');
    expect(h.files.get('/work/out/r.html')).toContain('<html');
    const fromFile = ReportSchema.parse(JSON.parse(h.files.get('/work/r.json')!));
    expect(h.out()).toContain(fromFile.scannedAt);
    expect(h.out()).toContain('WordPress audit report');
  });
  it('--md - sends Markdown to stdout and suppresses the terminal report', async () => {
    const h = harness();
    expect(await run([ORIGIN, '--md', '-'], h.io, deps(wp))).toBe(0);
    expect(h.out()).not.toContain('\nScore\n-----'); // the terminal layout
    expect(h.out().trimStart().startsWith('#')).toBe(true);
  });
  it('a failing file write is exit 2 with a plain message, no stack', async () => {
    const h = harness({}, {
      writeFile: async () => {
        throw Object.assign(new Error('EACCES: permission denied, open /secret/path'), { code: 'EACCES' });
      },
    });
    const code = await run([ORIGIN, '--json', 'r.json'], h.io, deps(wp));
    expect(code).toBe(2);
    expect(h.err()).toContain('Could not write');
    expect(h.err()).not.toMatch(/\bat .*:\d+/);
    expect(h.err()).not.toContain('/secret/path');
  });
});

describe('run: not auditable', () => {
  it('a Shopify-like page exits 3, prints the report saying it is not WordPress, and runs no WordPress checks', async () => {
    const fetcher = fakeFetcher({ [`${ORIGIN}/`]: { body: SHOPIFY } });
    const h = harness();
    const code = await run([ORIGIN], h.io, { fetcher, wporg, tls, pageSpeed: okPsi });
    expect(code).toBe(3);
    expect(h.out()).toContain("doesn't look like WordPress");
    expect(fetcher.calls).toEqual([`${ORIGIN}/`]);
  });
  it('--force runs the checks on it (exit 0) and the report says so', async () => {
    const h = harness();
    const code = await run([ORIGIN, '--force', '--json', '-'], h.io, deps({ [`${ORIGIN}/`]: { body: SHOPIFY } }));
    expect(code).toBe(0);
    const report = ReportSchema.parse(JSON.parse(h.out()));
    expect(report.wordpress.detected).toBe(false);
    expect(report.score.value).toBeNull();
    expect(report.couldntTell.map((c) => c.reason).join(' ')).toMatch(/checks were forced/);
    expect(h.err()).not.toMatch(/did not run/);
    expect(report.findings.length + report.couldntTell.length).toBeGreaterThan(1);
  });
  it('a scan that ran out of time before it could check anything exits 3 with no score', async () => {
    const inner = fakeFetcher(wp);
    const hanging: SafeFetcher = { get requestsMade() { return inner.requestsMade; }, fetch: (url, o) => (url === `${ORIGIN}/` ? inner.fetch(url, o) : new Promise<never>(() => {})) };
    const h = harness();
    const code = await run([ORIGIN, '--json', '-'], h.io, deps(wp, { fetcher: hanging, timeouts: { overallMs: 300 } }));
    expect(code).toBe(3);
    const report = ReportSchema.parse(JSON.parse(h.out()));
    expect(report.score.value).toBeNull();
  });
  it('a request budget that runs out mid-scan leaves no score and exits 3', async () => {
    const inner = fakeFetcher(wp);
    let n = 0;
    const limited: SafeFetcher = {
      get requestsMade() { return inner.requestsMade; },
      fetch: (url, o) => (++n > 12 ? Promise.reject(new FetchError('budget-exhausted', 'budget')) : inner.fetch(url, o)),
    };
    const h = harness();
    const code = await run([ORIGIN, '--json', '-'], h.io, deps(wp, { fetcher: limited }));
    expect(code).toBe(3);
    const report = ReportSchema.parse(JSON.parse(h.out()));
    expect(report.score.value).toBeNull();
    expect(report.couldntTell.some((c) => c.checkId === 'scan.incomplete')).toBe(true);
  });
  it('a scan with a deliberately excluded group is still scored and exits 0', async () => {
    const h = harness();
    expect(await run([ORIGIN, '--no-speed'], h.io, deps(wp))).toBe(0);
  });
  it('a firewall challenge exits 3 and names the block', async () => {
    const h = harness();
    const code = await run([ORIGIN], h.io, deps({ [`${ORIGIN}/`]: { status: 403, body: '<html><title>Attention Required! | Cloudflare</title></html>', headers: { 'content-type': 'text/html' } } }));
    expect(code).toBe(3);
    expect(h.out()).toMatch(/did not show its pages/);
    expect(h.out()).toMatch(/Cloudflare/);
  });
  it('an unreachable site exits 3', async () => {
    const fetcher: SafeFetcher = {
      requestsMade: 0,
      async fetch() {
        throw new FetchError('dns', 'x');
      },
    };
    const h = harness();
    expect(await run([ORIGIN], h.io, { fetcher, wporg, tls })).toBe(3);
    expect(h.out()).toContain('could not be found');
  });
  it('a redirect to another site exits 3', async () => {
    const h = harness();
    const code = await run([ORIGIN], h.io, deps({ [`${ORIGIN}/`]: { finalUrl: 'https://other.example/', body: WP_HOME } }));
    expect(code).toBe(3);
  });
});

describe('run: usage and input errors (exit 2)', () => {
  it.each([['not a url'], ['http://localhost'], ['ftp://example.com'], ['http://127.0.0.1'], ['https://user:pw@example.com']])('%s', async (input) => {
    const h = harness();
    const fetcher = fakeFetcher(wp);
    expect(await run([input], h.io, { fetcher, wporg, tls })).toBe(2);
    expect(fetcher.calls).toEqual([]);
    expect(h.out()).toBe('');
    expect(h.err()).toMatch(/web address|http|private|password/i);
    expect(h.err()).not.toContain(CONSENT); // nothing is scanned
  });
  it('unknown flag, no URL, two URLs, two stdout targets', async () => {
    for (const argv of [[ORIGIN, '--nope'], [], [ORIGIN, 'b.example'], [ORIGIN, '--json', '-', '--html', '-']]) {
      const h = harness();
      expect(await run(argv, h.io, deps(wp))).toBe(2);
      expect(h.out()).toBe('');
      expect(h.err()).toContain('wp-audit:');
      expect(h.err()).toContain('--help');
    }
  });
  it('control characters in the argument never reach the terminal', async () => {
    const h = harness();
    expect(await run(['https://exa\u001b[31mmple.com/'], h.io, deps(wp))).toBe(2);
    expect(h.err()).not.toContain('\u001b');
  });
  it('a bad --vuln-index is exit 2 before the site is touched', async () => {
    const fetcher = fakeFetcher(wp);
    const h = harness();
    expect(await run([ORIGIN, '--vuln-index', 'http://insecure.example/i.json'], h.io, { fetcher, wporg, tls })).toBe(2);
    expect(h.err()).toMatch(/https/);
    expect(fetcher.calls).toEqual([]);
  });
});

describe('run: --help and --version', () => {
  it('--version prints the tool version and exits 0', async () => {
    const h = harness();
    expect(await run(['--version'], h.io)).toBe(0);
    expect(h.out().trim()).toBe(TOOL_VERSION);
    expect(h.err()).toBe('');
  });
  it('--help lists the flags and exit codes on stdout', async () => {
    const h = harness();
    expect(await run(['--help'], h.io)).toBe(0);
    for (const w of ['--json', '--md', '--html', '--no-color', '--no-speed', '--psi-key', '--vuln-index', '--force', 'PAGESPEED_API_KEY', 'WORDFENCE_API_KEY', 'Exit codes']) expect(h.out()).toContain(w);
  });
});

describe('run: PageSpeed and vulnerability data notes', () => {
  it('without a key: a "no PageSpeed key" note on stderr; the PageSpeed client is still used', async () => {
    okPsi.calls = 0;
    const h = harness();
    await run([ORIGIN], h.io, deps(wp, { pageSpeed: undefined, http: (async () => new Response('x', { status: 500 })) as typeof fetch }));
    expect(h.err()).toContain('no PageSpeed key');
  });
  it('--no-speed: PageSpeed is never called and there is no key note', async () => {
    okPsi.calls = 0;
    const h = harness();
    await run([ORIGIN, '--no-speed', '--json', '-'], h.io, deps(wp));
    expect(okPsi.calls).toBe(0);
    expect(h.err()).not.toContain('no PageSpeed key');
    expect(h.err()).toMatch(/speed checks skipped/i);
    const report = ReportSchema.parse(JSON.parse(h.out()));
    expect(report.findings.some((f) => f.group === 'speed')).toBe(false);
  });
  it('with a key (flag or env) there is no key note', async () => {
    const a = harness();
    await run([ORIGIN, '--psi-key', PSI], a.io, deps(wp));
    expect(a.err()).not.toContain('no PageSpeed key');
    const b = harness({ PAGESPEED_API_KEY: PSI });
    await run([ORIGIN], b.io, deps(wp));
    expect(b.err()).not.toContain('no PageSpeed key');
  });
  it('no vulnerability data configured: a stderr note', async () => {
    const h = harness();
    await run([ORIGIN], h.io, deps(wp));
    expect(h.err()).toMatch(/vulnerability data/i);
  });
  it('a Wordfence 429 prints a note and the audit continues (exit 0)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wpa-run-'));
    try {
      const h = harness({ WORDFENCE_API_KEY: KEY, XDG_CACHE_HOME: dir });
      const http = (async () => new Response('slow down', { status: 429 })) as typeof fetch;
      expect(await run([ORIGIN], h.io, deps(wp, { http }))).toBe(0);
      expect(h.err()).toMatch(/rate limit/i);
      expect(h.out()).toContain('WordPress audit report');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('run: secrets never appear anywhere', () => {
  it('canary Wordfence and PageSpeed keys are absent from stdout, stderr, files, the Report and the cache', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wpa-run-'));
    try {
      for (const status of [200, 429, 401, 500]) {
        const seen: string[] = [];
        const http = (async (url: string | URL | Request) => {
          seen.push(String(url));
          if (String(url).includes('wordfence.com')) return status === 200 ? new Response('{"a":{"id":"a"}}', { status }) : new Response(`body with ${KEY}`, { status });
          return new Response(`body with ${PSI}`, { status: 500 });
        }) as typeof fetch;
        const h = harness({ WORDFENCE_API_KEY: KEY, XDG_CACHE_HOME: dir });
        const code = await run([ORIGIN, '--psi-key', PSI, '--json', 'r.json', '--md', 'r.md', '--html', 'r.html'], h.io, deps(wp, { pageSpeed: undefined, http }));
        expect(code).toBe(0);
        expect(seen.some((u) => u.includes('wordfence.com'))).toBe(true);
        const all = [h.out(), h.err(), ...h.files.values()].join('\n');
        expect(all).not.toContain(KEY);
        expect(all).not.toContain(PSI);
      }
      const cacheFiles = await readdir(join(dir, 'wp-audit')).catch(() => [] as string[]);
      for (const f of cacheFiles) expect(await readFile(join(dir, 'wp-audit', f), 'utf8')).not.toContain(KEY);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
  it('a usage error with --psi-key on the line does not echo the key', async () => {
    const h = harness();
    await run([ORIGIN, '--psi-key', PSI, '--bogus'], h.io, deps(wp));
    expect(h.err()).not.toContain(PSI);
  });
});

describe('run: unexpected failure', () => {
  it('prints one fixed message, exit 1, no stack and none of the underlying text', async () => {
    let n = 0;
    const h = harness({}, {
      stdout: () => {
        if (n++ === 0) throw new Error('internal detail SECRET-DETAIL');
      },
    });
    const code = await run([ORIGIN], h.io, deps(wp));
    expect(code).toBe(1);
    expect(h.err()).toContain('unexpected error');
    expect(h.err()).not.toContain('SECRET-DETAIL');
    expect(h.err()).not.toMatch(/\bat .*:\d+/);
  });
});

describe('run: the test-only address seam', () => {
  it('without it a loopback address with a test port is refused with exit 2', async () => {
    const h = harness();
    const fetcher = fakeFetcher({});
    expect(await run(['http://127.0.0.1:45678/'], h.io, { fetcher, wporg, tls })).toBe(2);
    expect(fetcher.calls).toEqual([]);
  });
  it('ordinary flags cannot open it', async () => {
    const h = harness();
    expect(await run(['http://127.0.0.1:45678/', '--unsafe-test-allowlist', '127.0.0.1:45678'], h.io, deps({}))).toBe(2);
  });
  it('the TEST_ONLY environment variable opens exactly the listed host:port', async () => {
    const routes: Routes = { 'http://127.0.0.1:45678/': { body: WP_HOME } };
    const h = harness({ WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT: '127.0.0.1:45678' });
    expect(await run(['http://127.0.0.1:45678/', '--no-speed'], h.io, deps(routes))).toBe(0);
    const other = harness({ WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT: '127.0.0.1:45678' });
    expect(await run(['http://127.0.0.1:45679/'], other.io, deps(routes))).toBe(2);
  });
  it('the OFFLINE variable prints a stderr note, like the allowlist does, saying it is for tests only', async () => {
    const h = harness({ WP_AUDIT_TEST_ONLY_OFFLINE: '1' });
    await run([ORIGIN, '--no-speed'], h.io, deps(wp));
    expect(h.err()).toMatch(/Note: WP_AUDIT_TEST_ONLY_OFFLINE is set: .*tests only/);
    const plain = harness();
    await run([ORIGIN, '--no-speed'], plain.io, deps(wp));
    expect(plain.err()).not.toContain('WP_AUDIT_TEST_ONLY_OFFLINE');
  });
  it('a malformed value is exit 2', async () => {
    const h = harness({ WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT: '*' });
    expect(await run([ORIGIN], h.io, deps(wp))).toBe(2);
  });
});

import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { ReportSchema, TOOL_VERSION } from '@absoftware/wp-audit-core';

// Spawns the BUILT command line (packages/cli/dist/main.js) against a loopback server. The only way past the address
// guard is the unsupported TEST_ONLY environment variable; the same run without it is refused.
const MAIN = fileURLToPath(new URL('../dist/main.js', import.meta.url));
const KEY = 'CANARY-e2e-wf-key-77aa';

let server: Server;
let origin: string;
let hostPort: string;
let home: string;
let hits = 0;

function page(wp: boolean): string {
  return wp
    ? `<!DOCTYPE html><html><head><title>Fixture</title><meta name="generator" content="WordPress 6.8"><link rel="https://api.w.org/" href="${origin}/wp-json/"><link rel="stylesheet" href="${origin}/wp-content/themes/twentytwentyfive/style.css?ver=1.0"></head><body><h1>Fixture</h1></body></html>`
    : '<!DOCTYPE html><html><head><title>Not WP</title></head><body><h1>Static</h1></body></html>';
}

beforeAll(async () => {
  if (!existsSync(MAIN)) throw new Error('packages/cli/dist/main.js is missing: build first (pnpm build at the repository root)');
  home = await mkdtemp(join(tmpdir(), 'wpa-e2e-'));
  server = createServer((req, res) => {
    hits++;
    const path = (req.url ?? '/').split('?')[0];
    if (path === '/' ) res.writeHead(200, { 'content-type': 'text/html' }).end(page(true));
    else if (path === '/static/') res.writeHead(200, { 'content-type': 'text/html' }).end(page(false));
    else res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  hostPort = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  origin = `http://${hostPort}`;
});
afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
  await rm(home, { recursive: true, force: true });
});

function cli(args: string[], env: Record<string, string> = {}): Promise<{ code: number; out: string; err: string }> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [MAIN, ...args],
      { env: { PATH: process.env.PATH ?? '', HOME: home, XDG_CACHE_HOME: join(home, 'cache'), ...env }, timeout: 60_000, maxBuffer: 10_000_000 },
      (error, out, err) => resolve({ code: error ? ((error as { code?: number }).code ?? 1) : 0, out, err }),
    );
  });
}

const allowed = () => ({ WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT: hostPort, WP_AUDIT_TEST_ONLY_OFFLINE: '1' });

describe('built CLI, end to end (loopback fixture only)', () => {
  it('--version', async () => {
    const r = await cli(['--version']);
    expect(r).toMatchObject({ code: 0, out: `${TOOL_VERSION}\n`, err: '' });
  });

  it('scans a WordPress fixture: exit 0, consent on stderr, text report on stdout', async () => {
    const r = await cli([origin, '--no-speed'], { ...allowed(), WORDFENCE_API_KEY: KEY });
    expect(r.code).toBe(0);
    expect(r.err).toContain(`Scanning ${origin}/. By continuing you confirm: I own this site or have permission to test it.`);
    expect(r.out).toContain('WordPress audit report');
    expect(r.out).toContain('Want these fixed for you?');
    expect(r.out).not.toContain('\u001b[');
    expect(r.out + r.err).not.toContain(KEY);
  });

  it('--json - prints a valid Report and nothing else on stdout', async () => {
    const r = await cli([origin, '--no-speed', '--json', '-'], allowed());
    expect(r.code).toBe(0);
    const report = ReportSchema.parse(JSON.parse(r.out));
    expect(report.wordpress.detected).toBe(true);
    expect(report.detected.some((d) => d.type === 'core' && d.version === '6.8')).toBe(true);
  });

  it('a page that is not WordPress: exit 3 and the report says so', async () => {
    const r = await cli([`${origin}/static/`, '--no-speed'], allowed());
    expect(r.code).toBe(3);
    expect(r.out).toContain("doesn't look like WordPress");
  });

  it('without the TEST_ONLY_ALLOW_HOSTPORT variable the loopback address is refused (exit 2) and the server sees no request', async () => {
    const hitsBefore = hits;
    const before = await cli([origin, '--no-speed'], { WP_AUDIT_TEST_ONLY_OFFLINE: '1' });
    expect(hits).toBe(hitsBefore);
    expect(before.code).toBe(2);
    expect(before.err).toContain('wp-audit:');
    expect(before.out).toBe('');
  });

  it('a bad flag is exit 2 with no stack trace', async () => {
    const r = await cli([origin, '--nope']);
    expect(r.code).toBe(2);
    expect(r.err).not.toMatch(/\bat .*:\d+/);
  });
});

// Live run against a real site: opt-in (WP_AUDIT_LIVE=1) and never part of the default test run.
describe.skipIf(!process.env.WP_AUDIT_LIVE)('built CLI against a real site (live)', () => {
  it('example.com is not WordPress: exit 3', async () => {
    const r = await cli(['https://example.com', '--no-speed']);
    expect(r.code).toBe(3);
    expect(r.out).toContain("doesn't look like WordPress");
  });
});

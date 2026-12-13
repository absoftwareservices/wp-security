import { check as exposedFiles } from '../../src/checks/security/exposed-files.js';
import { check as userEnumeration } from '../../src/checks/security/user-enumeration.js';
import { check as xmlrpc } from '../../src/checks/security/xmlrpc.js';
import { LEFTOVER_PROBES } from '../../src/probes.js';
import { FetchError } from '../../src/net/safe-fetcher.js';
import { makeContext } from '../helpers/context.js';
import { stubFetcher } from '../helpers/stub-fetcher.js';
import { normalizeTarget } from '../../src/target.js';
import type { CheckContext } from '../../src/checks/types.js';

const O = 'https://example.test';
const text = (body: string, type = 'text/plain') => ({ status: 200, headers: { 'content-type': type }, body });

const PHPINFO =
  '<!DOCTYPE html><html><head><title>phpinfo()</title></head><body><div class="center"><table><tr class="h"><td><h1 class="p">PHP Version 8.3.1</h1></td></tr></table>' +
  '<table><tr><td class="e">Loaded Configuration File </td><td class="v">/etc/php/php.ini</td></tr></table></div></body></html>';
const MATCHING: Record<string, { body: string; type: string; severity: 'critical' | 'warning' }> = {
  'wp-config.php.bak': { body: "<?php\ndefine('DB_PASSWORD', 'pw-secret-1');", type: 'text/plain', severity: 'critical' },
  'wp-config.php~': { body: "<?php\ndefine('DB_NAME', 'wp');", type: 'text/plain', severity: 'critical' },
  'wp-config.old': { body: "<?php\ndefine('DB_NAME', 'wp');", type: 'application/octet-stream', severity: 'critical' },
  'wp-config.txt': { body: "<?php\ndefine('DB_NAME', 'wp');", type: 'text/plain', severity: 'critical' },
  '.env': { body: 'APP_KEY=base64secret\nDB_PASSWORD=x\n', type: 'text/plain', severity: 'critical' },
  '.git/HEAD': { body: 'ref: refs/heads/main\n', type: 'text/plain', severity: 'critical' },
  'wp-content/debug.log': { body: '[12-Dec-2026 10:00:00 UTC] PHP Warning: x\n', type: 'text/plain', severity: 'warning' },
  'backup.zip': { body: 'PK\u0003\u0004rest', type: 'application/zip', severity: 'critical' },
  'backup.sql': { body: '-- MySQL dump 10.13\n', type: 'application/sql', severity: 'critical' },
  'db.sql': { body: 'CREATE TABLE wp_users (id int);', type: 'text/plain', severity: 'critical' },
  'phpinfo.php': { body: PHPINFO, type: 'text/html', severity: 'warning' },
  'info.php': { body: PHPINFO, type: 'text/html', severity: 'warning' },
  'wp-content/uploads/': {
    body: '<html><head><title>Index of /wp-content/uploads</title></head><body><a href="/wp-content/">Parent Directory</a></body></html>',
    type: 'text/html',
    severity: 'warning',
  },
};

describe('LEFTOVER_PROBES', () => {
  it('has the 13 fixed probes in order', () => {
    expect(LEFTOVER_PROBES.map((p) => p.path)).toEqual(Object.keys(MATCHING));
  });
});

describe('security.exposed-files', () => {
  it.each(LEFTOVER_PROBES.map((p) => [p.path, p] as const))('%s: matching body gives a finding naming the path', async (path) => {
    const m = MATCHING[path]!;
    const ctx = await makeContext({ routes: { [`${O}/${path}`]: text(m.body, m.type) } });
    const out = await exposedFiles.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual([m.severity]);
    expect(out.findings[0]!.evidence.join(' ')).toContain(`/${path}`);
    expect(out.findings[0]!.evidence.every((e) => e.length <= 300)).toBe(true);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('does not report a soft-404 site that answers every path with its homepage', async () => {
    const home = await makeContext();
    const html = home.snapshot.html;
    const routes = Object.fromEntries(LEFTOVER_PROBES.map((p) => [`${O}/${p.path}`, text(html, 'text/html; charset=UTF-8')]));
    const out = await exposedFiles.run(await makeContext({ routes }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('does not report a .env-shaped body served as HTML', async () => {
    const ctx = await makeContext({ routes: { [`${O}/.env`]: text('APP=1\n<html></html>', 'text/html') } });
    expect((await exposedFiles.run(ctx)).findings).toEqual([]);
  });

  it.each([404, 403])('does not report HTTP %i', async (status) => {
    const routes = Object.fromEntries(LEFTOVER_PROBES.map((p) => [`${O}/${p.path}`, { status, body: 'DB_PASSWORD=x' }]));
    const out = await exposedFiles.run(await makeContext({ routes }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('collapses a 429 into one couldn\'t-tell', async () => {
    const ctx = await makeContext({
      routes: { [`${O}/.env`]: { status: 429 }, [`${O}/db.sql`]: { status: 429 } },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
    expect(out.couldntTell![0]).toContain('some probes could not be checked');
  });

  it('treats a fetch error as couldn\'t tell and still reports other matches', async () => {
    const ctx = await makeContext({
      routes: {
        [`${O}/backup.sql`]: new FetchError('timeout', 'x'),
        [`${O}/.env`]: text('A=b\nC=d\n'),
      },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['critical']);
    expect(out.couldntTell).toHaveLength(1);
  });

  it('treats a redirect to another host as couldn\'t tell', async () => {
    const ctx = await makeContext({
      routes: { [`${O}/.env`]: { status: 200, body: 'A=b\nC=d\n', finalUrl: 'https://other.test/.env', redirects: ['https://other.test/.env'] } },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });

  it('skips the remaining probes with couldn\'t-tell when the budget runs out', async () => {
    const ctx = await makeContext({ budget: 6 }); // homepage + detection use some
    const used = ctx.fetcher.requestsMade;
    const limited = await makeContext({ budget: used + 3 });
    const out = await exposedFiles.run(limited);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
    expect(out.couldntTell![0]).toMatch(/budget/);
  });

  it('is couldn\'t tell without probing when the homepage was blocked', async () => {
    const ctx = await makeContext();
    const blocked = { ...ctx, snapshot: { ...ctx.snapshot, blocked: 'a Cloudflare challenge page' } };
    const before = ctx.fetcher.requestsMade;
    const out = await exposedFiles.run(blocked);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
    expect(ctx.fetcher.requestsMade).toBe(before);
  });

  it('reports an exposed .env without keeping its contents', async () => {
    const ctx = await makeContext({
      routes: { [`${O}/.env`]: { status: 200, headers: { 'content-type': 'text/plain' }, body: 'DB_PASSWORD=hunter2\n' } },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['critical']);
    expect(JSON.stringify(out)).not.toContain('hunter2');
    expect(out.findings[0]!.evidence).toEqual(['found at /.env (HTTP 200, 20 bytes)']);
  });

  it('reports a wp-config backup without keeping its contents', async () => {
    const ctx = await makeContext({
      routes: { [`${O}/wp-config.php.bak`]: text("<?php\ndefine('DB_PASSWORD', 'correct-horse-battery');") },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings).toHaveLength(1);
    const dump = JSON.stringify(out);
    expect(dump).not.toContain('correct-horse');
    expect(dump).not.toContain('define(');
  });
});

describe('security.exposed-files soft-404 and redirects', () => {
  const MENTIONS =
    '<!DOCTYPE html><html><head><title>Tutorial</title></head><body><h2>PHP Version 8</h2><p>define DB_NAME in wp-config; CREATE TABLE x; INSERT INTO y; ref: refs/heads/main; DB_PASSWORD=x</p></body></html>';
  const everyPath = (r: object) => Object.fromEntries(LEFTOVER_PROBES.map((p) => [`${O}/${p.path}`, r]));

  it.each([
    ['HTML mentioning every signature', text(MENTIONS, 'text/html; charset=UTF-8')],
    ['HTML served as text/plain', text(MENTIONS, 'text/plain')],
    ['JSON', text('{"DB_NAME":"x","message":"CREATE TABLE"}', 'application/json')],
    ['an empty body', text('', 'text/html')],
  ])('reports nothing when every path answers 200 with %s', async (_n, res) => {
    const out = await exposedFiles.run(await makeContext({ routes: everyPath(res) }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('reports nothing for a same-origin redirect to a login page that mentions DB_NAME', async () => {
    const res = { ...text('<html><body>DB_NAME CREATE TABLE PHP Version 8</body></html>', 'text/html'), finalUrl: `${O}/wp-login.php`, redirects: [`${O}/wp-login.php`] };
    const out = await exposedFiles.run(await makeContext({ routes: everyPath(res) }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('does not take a tutorial page with a PHP Version heading for phpinfo', async () => {
    const page = '<html><body><h1>PHP Version 8.3 released</h1><table><tr><td>Loaded Configuration File</td></tr></table></body></html>';
    const ctx = await makeContext({ routes: { [`${O}/info.php`]: text(page, 'text/html') } });
    expect((await exposedFiles.run(ctx)).findings).toEqual([]);
  });

  it('accepts a bare 40-hex .git/HEAD', async () => {
    const ctx = await makeContext({ routes: { [`${O}/.git/HEAD`]: text('a'.repeat(40) + '\n') } });
    expect((await exposedFiles.run(ctx)).findings.map((f) => f.severity)).toEqual(['critical']);
  });
});

describe('subdirectory installs name the real path', () => {
  async function blogContext(routes: Record<string, object>): Promise<{ ctx: CheckContext; fetcher: ReturnType<typeof stubFetcher> }> {
    const base = await makeContext();
    const fetcher = stubFetcher(routes);
    return { ctx: { ...base, target: normalizeTarget(`${O}/blog/`), fetcher }, fetcher };
  }

  it('exposed-files', async () => {
    const { ctx, fetcher } = await blogContext({ [`${O}/blog/.env`]: text('A=b\nC=d\n') });
    const out = await exposedFiles.run(ctx);
    expect(out.findings[0]!.evidence).toEqual(['found at /blog/.env (HTTP 200, 8 bytes)']);
    expect(out.findings[0]!.title).toContain('/blog/.env');
    expect(fetcher.calls.every((u) => u.startsWith(`${O}/blog/`))).toBe(true);
  });

  it('user-enumeration', async () => {
    const { ctx, fetcher } = await blogContext({ [`${O}/blog/wp-json/wp/v2/users`]: text('[{"slug":"a"}]', 'application/json') });
    const out = await userEnumeration.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('/blog/wp-json/wp/v2/users');
    expect(fetcher.calls.every((u) => u.startsWith(`${O}/blog/`))).toBe(true);
  });

  it('xmlrpc', async () => {
    const { ctx, fetcher } = await blogContext({ [`${O}/blog/xmlrpc.php`]: { status: 405, body: 'XML-RPC server accepts POST requests only.' } });
    const out = await xmlrpc.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('/blog/xmlrpc.php');
    expect(fetcher.calls).toEqual([`${O}/blog/xmlrpc.php`]);
  });
});

describe('matcher variants', () => {
  const run = async (path: string, body: string, type = 'text/plain') =>
    (await exposedFiles.run(await makeContext({ routes: { [`${O}/${path}`]: text(body, type) } }))).findings.length;
  const PAGE = (inner: string) => `<!DOCTYPE html><html><body><pre>${inner}</pre></body></html>`;

  it.each([
    ['WordPress-only debug log', 'wp-content/debug.log', '[12-Dec-2026 10:00:00 UTC] WordPress database error Table x for query y\n'],
    ['Fatal error debug log', 'wp-content/debug.log', '[12-Dec-2026 10:00:00 UTC] Fatal error: boom\n'],
    ['export-style env', '.env', 'export db_host = localhost\nexport db_user = root\n'],
    ['single secret env line', '.env', 'Secret_Key = abc\n'],
    ['/*!40101 SQL dump', 'db.sql', '/*!40101 SET NAMES utf8 */;\n'],
    ['Adminer dump', 'backup.sql', '-- Adminer 4.8 MySQL dump\n'],
    ['phpMyAdmin dump', 'db.sql', '-- phpMyAdmin SQL Dump\n-- version 5\n'],
    ['DROP TABLE dump', 'backup.sql', 'DROP TABLE IF EXISTS `wp_users`;\n'],
    ['INSERT INTO dump', 'db.sql', 'INSERT INTO wp_users VALUES (1);\n'],
  ])('finds %s', async (_n, path, body) => {
    expect(await run(path, body)).toBe(1);
  });

  it.each([
    ['debug log line inside an HTML page', 'wp-content/debug.log', PAGE('[12-Dec-2026 10:00:00 UTC] WordPress database error x')],
    ['two env-like lines inside an HTML page', '.env', PAGE('a=1\nb=2')],
    ['SQL inside an HTML page', 'db.sql', PAGE('CREATE TABLE x;\n-- phpMyAdmin SQL Dump')],
  ])('ignores %s', async (_n, path, body) => {
    expect(await run(path, body, 'text/html')).toBe(0);
  });

  it('ignores a single non-secret env-like line of prose', async () => {
    expect(await run('.env', 'x = 5\n')).toBe(0);
  });

  it('finds a Caddy-style uploads listing', async () => {
    const body = '<html><head><title>/wp-content/uploads/</title></head><body><table><thead><tr><th>Name</th><th>Size</th><th>Modified</th></tr></thead></table></body></html>';
    expect(await run('wp-content/uploads/', body, 'text/html')).toBe(1);
  });

  it('ignores a page that only mentions the uploads folder, or an Index of title with no listing structure', async () => {
    expect(await run('wp-content/uploads/', '<html><head><title>Fix /wp-content/uploads permissions</title></head><body><p>Name, Size</p></body></html>', 'text/html')).toBe(0);
    expect(await run('wp-content/uploads/', '<html><head><title>Index of /wp-content/uploads</title></head><body>nothing</body></html>', 'text/html')).toBe(0);
  });
});

describe('security.user-enumeration', () => {
  const users = (body: string) => ({ [`${O}/wp-json/wp/v2/users`]: text(body, 'application/json') });

  it('warns on REST users without naming them', async () => {
    const ctx = await makeContext({ routes: users('[{"id":1,"name":"Alice Admin","slug":"alice"}]') });
    const out = await userEnumeration.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['warning']);
    expect(out.findings[0]!.evidence.join(' ')).toContain('1 username');
    const dump = JSON.stringify(out);
    expect(dump).not.toContain('alice');
    expect(dump).not.toContain('Alice');
  });

  it('counts several usernames', async () => {
    const ctx = await makeContext({ routes: users('[{"slug":"a"},{"slug":"b"}]') });
    const out = await userEnumeration.run(ctx);
    expect(out.findings[0]!.evidence.join(' ')).toContain('2 usernames');
  });

  it('warns when /?author=1 redirects to /author/<name>/ without naming it', async () => {
    const ctx = await makeContext({
      routes: {
        [`${O}/?author=1`]: { status: 200, body: '<html></html>', finalUrl: `${O}/author/bob/`, redirects: [`${O}/author/bob/`] },
      },
    });
    const out = await userEnumeration.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['warning']);
    expect(JSON.stringify(out)).not.toContain('bob');
  });

  it('finds nothing for an empty array and no redirect', async () => {
    const out = await userEnumeration.run(await makeContext());
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('is couldn\'t tell when the REST probe fails', async () => {
    const ctx = await makeContext({ routes: { [`${O}/wp-json/wp/v2/users`]: new FetchError('timeout', 'x') } });
    const out = await userEnumeration.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
});

describe('security.xmlrpc', () => {
  it('reports info for the POST-only banner', async () => {
    const ctx = await makeContext({ routes: { [`${O}/xmlrpc.php`]: { status: 405, body: 'XML-RPC server accepts POST requests only.' } } });
    const out = await xmlrpc.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['info']);
  });

  it('reports nothing for 404', async () => {
    const out = await xmlrpc.run(await makeContext());
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('is couldn\'t tell on a fetch error', async () => {
    const ctx = await makeContext({ routes: { [`${O}/xmlrpc.php`]: new FetchError('connection', 'x') } });
    const out = await xmlrpc.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
});

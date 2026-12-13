import { check as exposedFiles } from '../../src/checks/security/exposed-files.js';
import { check as userEnumeration } from '../../src/checks/security/user-enumeration.js';
import { check as xmlrpc } from '../../src/checks/security/xmlrpc.js';
import { LEFTOVER_PROBES } from '../../src/probes.js';
import { FetchError } from '../../src/net/safe-fetcher.js';
import { makeContext } from '../helpers/context.js';

const O = 'https://example.test';
const text = (body: string, type = 'text/plain') => ({ status: 200, headers: { 'content-type': type }, body });

const MATCHING: Record<string, { body: string; type: string; severity: 'critical' | 'warning' }> = {
  'wp-config.php.bak': { body: "define('DB_PASSWORD', 'pw-secret-1');", type: 'text/plain', severity: 'critical' },
  'wp-config.php~': { body: "define('DB_NAME', 'wp');", type: 'text/plain', severity: 'critical' },
  'wp-config.old': { body: "define('DB_NAME', 'wp');", type: 'application/octet-stream', severity: 'critical' },
  'wp-config.txt': { body: "define('DB_NAME', 'wp');", type: 'text/plain', severity: 'critical' },
  '.env': { body: 'APP_KEY=base64secret\nDB_PASSWORD=x\n', type: 'text/plain', severity: 'critical' },
  '.git/HEAD': { body: 'ref: refs/heads/main\n', type: 'text/plain', severity: 'critical' },
  'wp-content/debug.log': { body: '[12-Dec-2026 10:00:00 UTC] PHP Warning: x\n', type: 'text/plain', severity: 'warning' },
  'backup.zip': { body: 'PK\u0003\u0004rest', type: 'application/zip', severity: 'critical' },
  'backup.sql': { body: '-- MySQL dump 10.13\n', type: 'application/sql', severity: 'critical' },
  'db.sql': { body: 'CREATE TABLE wp_users (id int);', type: 'text/plain', severity: 'critical' },
  'phpinfo.php': { body: '<html><h1>PHP Version 8.3.1</h1></html>', type: 'text/html', severity: 'warning' },
  'info.php': { body: '<html><h1>PHP Version 8.3.1</h1></html>', type: 'text/html', severity: 'warning' },
  'wp-content/uploads/': {
    body: '<html><head><title>Index of /wp-content/uploads</title></head></html>',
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
        [`${O}/.env`]: text('A=b\n'),
      },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(['critical']);
    expect(out.couldntTell).toHaveLength(1);
  });

  it('treats a redirect to another host as couldn\'t tell', async () => {
    const ctx = await makeContext({
      routes: { [`${O}/.env`]: { status: 200, body: 'A=b\n', finalUrl: 'https://other.test/.env', redirects: ['https://other.test/.env'] } },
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
      routes: { [`${O}/wp-config.php.bak`]: text("define('DB_PASSWORD', 'correct-horse-battery');") },
    });
    const out = await exposedFiles.run(ctx);
    expect(out.findings).toHaveLength(1);
    const dump = JSON.stringify(out);
    expect(dump).not.toContain('correct-horse');
    expect(dump).not.toContain('define(');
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

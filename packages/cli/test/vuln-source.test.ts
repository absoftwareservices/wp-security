import { mkdtemp, readFile, writeFile, stat, readdir, rm, mkdir, symlink, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { UsageError } from '../src/options.js';
import { resolveVulnIndex } from '../src/vuln-source.js';

const KEY = 'CANARY-wf-key-9f3a7c';
const NOW = new Date('2026-12-12T10:00:00Z');

const copyright = {
  defiant: { notice: 'Copyright 2012-2026 Defiant Inc.', license: 'Wordfence Intelligence Terms and Conditions license text', license_url: 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/' },
  mitre: { notice: 'Copyright (c) MITRE', license: 'CVE terms of use', license_url: 'https://www.cve.org/Legal/TermsOfUse' },
};
function feed(n = 1): string {
  const out: Record<string, unknown> = {};
  for (let i = 0; i < n; i++) {
    const id = `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`;
    out[id] = {
      id,
      title: 'Example plugin <= 1.2.3 - Cross-Site Scripting',
      software: [{ type: 'plugin', name: 'Example', slug: 'example', affected_versions: { '* - 1.2.3': { from_version: '*', from_inclusive: true, to_version: '1.2.3', to_inclusive: true } }, patched_versions: ['1.2.4'] }],
      cve: 'CVE-2026-0001',
      cvss: { score: 6.1, rating: 'Medium' },
      references: [`https://www.wordfence.com/threat-intel/vulnerabilities/id/${id}`],
      published: '2026-01-01T00:00:00Z',
      copyrights: copyright,
    };
  }
  return JSON.stringify(out);
}

function stubHttp(status: number, body: string = feed()) {
  const calls: { url: string; init: RequestInit }[] = [];
  const http = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(status === 200 ? body : `denied for ${KEY}`, { status });
  }) as typeof fetch;
  return { http, calls };
}

let dir: string;
let cacheDir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'wpa-vuln-'));
  cacheDir = join(dir, 'cache', 'wp-audit');
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

const base = () => ({ cacheDir, now: NOW });

describe('resolveVulnIndex: --vuln-index', () => {
  it('loads and validates a local file', async () => {
    const built = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200).http });
    const file = join(dir, 'index.json');
    await writeFile(file, await readFile(join(cacheDir, 'vuln-index.json'), 'utf8'));
    const { http, calls } = stubHttp(200);
    const r = await resolveVulnIndex({ ...base(), vulnIndex: file, env: { WORDFENCE_API_KEY: KEY }, http });
    expect(built.index).toBeDefined();
    expect(r.index?.schemaVersion).toBe(1);
    expect(calls).toHaveLength(0); // the file wins; the key is not used
  });
  it('a missing, corrupt or wrong-shape file is a UsageError (never "clean")', async () => {
    await expect(resolveVulnIndex({ ...base(), vulnIndex: join(dir, 'nope.json'), env: {} })).rejects.toBeInstanceOf(UsageError);
    const bad = join(dir, 'bad.json');
    await writeFile(bad, '{"schemaVersion":1}');
    await expect(resolveVulnIndex({ ...base(), vulnIndex: bad, env: {} })).rejects.toBeInstanceOf(UsageError);
    await writeFile(bad, 'not json');
    await expect(resolveVulnIndex({ ...base(), vulnIndex: bad, env: {} })).rejects.toBeInstanceOf(UsageError);
  });
  it('a file over the size cap is refused', async () => {
    const big = join(dir, 'big.json');
    await writeFile(big, 'x'.repeat(2048));
    await expect(resolveVulnIndex({ ...base(), vulnIndex: big, env: {}, maxIndexBytes: 1024 })).rejects.toBeInstanceOf(UsageError);
  });
  it('only https URLs are accepted', async () => {
    for (const u of ['http://example.com/i.json', 'file:///etc/passwd', 'ftp://x.example/i.json']) {
      await expect(resolveVulnIndex({ ...base(), vulnIndex: u, env: {}, http: stubHttp(200).http })).rejects.toBeInstanceOf(UsageError);
    }
  });
  it('an https URL is fetched without any credentials, redirects stay https, and the Wordfence key is never sent', async () => {
    await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200).http });
    const json = await readFile(join(cacheDir, 'vuln-index.json'), 'utf8');
    const calls: { url: string; init: RequestInit }[] = [];
    const http = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      if (String(url) === 'https://idx.example/a.json') return new Response(null, { status: 302, headers: { location: 'https://cdn.example/b.json' } });
      return new Response(json, { status: 200 });
    }) as typeof fetch;
    const r = await resolveVulnIndex({ ...base(), vulnIndex: 'https://idx.example/a.json', env: { WORDFENCE_API_KEY: KEY }, http });
    expect(r.index).toBeDefined();
    expect(calls.map((c) => c.url)).toEqual(['https://idx.example/a.json', 'https://cdn.example/b.json']);
    for (const c of calls) {
      expect(JSON.stringify(c)).not.toContain(KEY);
      expect(c.init.redirect).toBe('manual');
      expect(c.init.credentials).toBe('omit');
    }
  });
  it('a redirect to http (or too many redirects, or a bad status) is refused', async () => {
    const mk = (res: () => Response) => (async () => res()) as unknown as typeof fetch;
    await expect(resolveVulnIndex({ ...base(), vulnIndex: 'https://idx.example/a.json', env: {}, http: mk(() => new Response(null, { status: 302, headers: { location: 'http://evil.example/x' } })) })).rejects.toBeInstanceOf(UsageError);
    await expect(resolveVulnIndex({ ...base(), vulnIndex: 'https://idx.example/a.json', env: {}, http: mk(() => new Response(null, { status: 302, headers: { location: 'https://idx.example/a.json' } })) })).rejects.toBeInstanceOf(UsageError);
    await expect(resolveVulnIndex({ ...base(), vulnIndex: 'https://idx.example/a.json', env: {}, http: mk(() => new Response('no', { status: 404 })) })).rejects.toBeInstanceOf(UsageError);
  });
  it('a response over the size cap is refused', async () => {
    const http = (async () => new Response('x'.repeat(5000), { status: 200 })) as unknown as typeof fetch;
    await expect(resolveVulnIndex({ ...base(), vulnIndex: 'https://idx.example/a.json', env: {}, http, maxIndexBytes: 1000 })).rejects.toBeInstanceOf(UsageError);
  });
});

describe('resolveVulnIndex: WORDFENCE_API_KEY and the cache', () => {
  it('no cache: one feed request, an index, and a private cache file', async () => {
    const { http, calls } = stubHttp(200);
    const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toContain('wordfence.com');
    expect(r.index?.generatedAt).toBe(NOW.toISOString());
    const file = join(cacheDir, 'vuln-index.json');
    expect((await stat(file)).mode & 0o777).toBe(0o600);
    expect((await stat(cacheDir)).mode & 0o777).toBe(0o700);
    expect(await readdir(cacheDir)).toEqual(['vuln-index.json']); // no temp file left
    expect(await readFile(file, 'utf8')).not.toContain(KEY);
  });
  it('a cache under 24 h old makes no request', async () => {
    await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200).http });
    const { http, calls } = stubHttp(200);
    const later = new Date(NOW.getTime() + 23 * 3600_000);
    const r = await resolveVulnIndex({ cacheDir, now: later, env: { WORDFENCE_API_KEY: KEY }, http });
    expect(calls).toHaveLength(0);
    expect(r.index).toBeDefined();
  });
  it('an older cache is refetched', async () => {
    await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200).http });
    const { http, calls } = stubHttp(200);
    const later = new Date(NOW.getTime() + 25 * 3600_000);
    const r = await resolveVulnIndex({ cacheDir, now: later, env: { WORDFENCE_API_KEY: KEY }, http });
    expect(calls).toHaveLength(1);
    expect(r.index?.generatedAt).toBe(later.toISOString());
  });
  it('a cache from the future, a corrupt cache and an old-schema cache are ignored and rebuilt', async () => {
    await mkdir(cacheDir, { recursive: true });
    const file = join(cacheDir, 'vuln-index.json');
    for (const content of ['{ not json', '{"schemaVersion":0,"generatedAt":"2026-12-12T09:00:00Z","notices":[],"records":{}}', JSON.stringify({ schemaVersion: 1, generatedAt: '2030-01-01T00:00:00Z', notices: [], records: {} })]) {
      await writeFile(file, content);
      const { http, calls } = stubHttp(200);
      const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http });
      expect(calls).toHaveLength(1);
      expect(r.index).toBeDefined();
    }
  });
  it('a cache over the size cap is ignored', async () => {
    await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200).http });
    const { http, calls } = stubHttp(200);
    await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http, maxIndexBytes: 100 });
    expect(calls).toHaveLength(1);
  });
  it('a cache that is a symbolic link is not trusted', async () => {
    await mkdir(cacheDir, { recursive: true });
    const real = join(dir, 'real.json');
    await writeFile(real, JSON.stringify({ schemaVersion: 1, generatedAt: NOW.toISOString(), notices: [], records: {} }));
    await symlink(real, join(cacheDir, 'vuln-index.json'));
    const { http, calls } = stubHttp(200);
    await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http });
    expect(calls).toHaveLength(1);
  });
  it('429 -> no index and a note, no cache file', async () => {
    const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(429).http });
    expect(r.index).toBeUndefined();
    expect(r.note).toMatch(/rate limit/i);
    expect(r.note).not.toContain(KEY);
    await expect(stat(join(cacheDir, 'vuln-index.json'))).rejects.toThrow();
  });
  it.each([401, 500])('status %i -> no index and a plain note without the key', async (status) => {
    const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(status).http });
    expect(r.index).toBeUndefined();
    expect(r.note).toMatch(/vulnerability data/i);
    expect(r.note).not.toContain(KEY);
  });
  it('a network error whose message carries the key never reaches the note', async () => {
    const http = (async () => {
      throw new TypeError(`fetch failed for Bearer ${KEY}`);
    }) as unknown as typeof fetch;
    const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http });
    expect(r.index).toBeUndefined();
    expect(r.note).not.toContain(KEY);
  });
  it('a feed that is not a feed (schema drift / malformed / empty) -> a plain note, never an index', async () => {
    for (const body of ['<html>nope</html>', '{}', JSON.stringify({ a: { id: 'x' }, b: { id: 'y' } })]) {
      const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200, body).http });
      expect(r.index).toBeUndefined();
      expect(r.note).toMatch(/without vulnerability data/i);
    }
  });
  it('skipped records are surfaced as a note, with an index', async () => {
    const good = JSON.parse(feed(300)) as Record<string, unknown>;
    (good['bad-one'] as unknown) = { id: 'bad-one' };
    const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200, JSON.stringify(good)).http });
    expect(r.index).toBeDefined();
    expect(r.note).toMatch(/skipped/i);
  });
  it('a blank key counts as no key', async () => {
    const { http, calls } = stubHttp(200);
    const r = await resolveVulnIndex({ ...base(), env: { WORDFENCE_API_KEY: '   ' }, http });
    expect(calls).toHaveLength(0);
    expect(r.index).toBeUndefined();
  });
  it('nothing configured -> no index and a note', async () => {
    const { http, calls } = stubHttp(200);
    const r = await resolveVulnIndex({ ...base(), env: {}, http });
    expect(calls).toHaveLength(0);
    expect(r.index).toBeUndefined();
    expect(r.note).toMatch(/--vuln-index/);
    expect(r.note).toMatch(/WORDFENCE_API_KEY/);
  });
  it('an unwritable cache directory only costs the cache, with a note', async () => {
    const blocker = join(dir, 'blocker');
    await writeFile(blocker, 'a file where the cache directory should be');
    const r = await resolveVulnIndex({ cacheDir: join(blocker, 'wp-audit'), now: NOW, env: { WORDFENCE_API_KEY: KEY }, http: stubHttp(200).http });
    expect(r.index).toBeDefined();
    expect(r.note).toMatch(/cache/i);
    expect(r.note).not.toContain(KEY);
  });
});

describe.skipIf(process.platform === 'win32')('resolveVulnIndex: cache permissions', () => {
  const env = { WORDFENCE_API_KEY: KEY };
  const file = () => join(cacheDir, 'vuln-index.json');

  it('tightens an existing group-writable cache directory that is ours to 0700', async () => {
    await mkdir(cacheDir, { recursive: true });
    await chmod(cacheDir, 0o775);
    const r = await resolveVulnIndex({ ...base(), env, http: stubHttp(200).http });
    expect(r.index).toBeDefined();
    expect((await stat(cacheDir)).mode & 0o777).toBe(0o700);
    expect((await stat(file())).mode & 0o777).toBe(0o600);
  });

  it('ignores a group/world-writable cache file and rebuilds it', async () => {
    await resolveVulnIndex({ ...base(), env, http: stubHttp(200).http });
    await chmod(file(), 0o666);
    const { http, calls } = stubHttp(200);
    const r = await resolveVulnIndex({ ...base(), env, http });
    expect(calls).toHaveLength(1);
    expect(r.index).toBeDefined();
    expect((await stat(file())).mode & 0o022).toBe(0);
  });

  it('ignores a cache in a group/world-writable directory (and then tightens it)', async () => {
    await resolveVulnIndex({ ...base(), env, http: stubHttp(200).http });
    await chmod(cacheDir, 0o777);
    const { http, calls } = stubHttp(200);
    await resolveVulnIndex({ ...base(), env, http });
    expect(calls).toHaveLength(1);
    expect((await stat(cacheDir)).mode & 0o777).toBe(0o700);
  });

  it('a symbolic-link cache directory is never used or written: a note, and the audit continues', async () => {
    const real = join(dir, 'real');
    await mkdir(real, { recursive: true });
    await mkdir(join(dir, 'cache'), { recursive: true });
    await symlink(real, cacheDir);
    const r = await resolveVulnIndex({ ...base(), env, http: stubHttp(200).http });
    expect(r.index).toBeDefined();
    expect(r.note).toMatch(/cache/i);
    expect(await readdir(real)).toEqual([]);
  });
});

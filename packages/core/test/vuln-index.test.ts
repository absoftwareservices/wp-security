import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import {
  buildIndex,
  parseIndex,
  matchVulnerabilities,
  matchVulnerabilitiesDetailed,
  noticesFor,
  type BuildStats,
  type VulnIndex,
} from '../src/data/vuln-index.js';
import { FeedError } from '../src/data/wordfence-feed.js';

const SAMPLE = readFileSync(new URL('./fixtures/wordfence-feed.sample.json', import.meta.url), 'utf8');
const sampleFeed = () => JSON.parse(SAMPLE) as Record<string, Record<string, any>>;
const stream = (s: string) => Readable.from([s]);
const NOW = new Date('2026-12-12T10:00:00.000Z');
const DEFIANT = 'Copyright 2012-2024 Defiant Inc.';

async function build(feed: unknown, stats?: BuildStats, limits?: Parameters<typeof buildIndex>[3]) {
  return buildIndex(stream(JSON.stringify(feed)), NOW, stats, limits);
}

describe('buildIndex on the sample feed', () => {
  let index: VulnIndex;
  const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
  beforeAll(async () => {
    index = await buildIndex(stream(SAMPLE), NOW, stats);
  });

  it('keeps published, non-informational records only, under type:slug keys', () => {
    expect(Object.keys(index.records).sort()).toEqual(['core:wordpress', 'plugin:a', 'plugin:b', 'plugin:example', 'theme:exampletheme']);
    expect(index.schemaVersion).toBe(1);
    expect(index.generatedAt).toBe(NOW.toISOString());
    expect(stats.recordsSeen).toBe(6);
    expect(stats.recordsIndexed).toBe(4);
    expect(stats.skipped).toMatchObject({ informational: 1, unpublished: 1 });
  });

  it('keeps the Defiant notice once and the MITRE notice once', () => {
    expect(index.notices.filter((n) => n.holder === 'defiant')).toHaveLength(1);
    expect(index.notices.filter((n) => n.holder === 'mitre')).toHaveLength(1);
    expect(index.notices.find((n) => n.holder === 'defiant')!.notice).toBe(DEFIANT);
    expect(index.notices.find((n) => n.holder === 'defiant')!.licenseUrl).toMatch(/^https:\/\//);
  });

  it('maps fields', () => {
    const r = index.records['plugin:example']![0]!;
    expect(r).toMatchObject({
      id: '00000000-0000-4000-8000-000000000001',
      rating: 'High',
      score: 6.4,
      cve: 'CVE-1998-1000',
      patchedVersions: ['1.2.4'],
      remediation: 'Update to version 1.2.4, or a newer patched version.',
    });
    expect(r.ranges).toEqual([{ from: '1.0.0', fromInclusive: true, to: '1.2.3', toInclusive: true }]);
    const t = index.records['theme:exampletheme']![0]!;
    expect(t.cve).toBeUndefined();
    expect(t.ranges).toEqual([{ from: '*', fromInclusive: true, to: '2.0', toInclusive: false }]);
    expect(t.patchedVersions).toEqual([]);
  });

  it('record link: first wordfence reference, else the id link', () => {
    expect(index.records['plugin:example']![0]!.recordLink).toBe(
      'https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000001?source=api-prod',
    );
    expect(index.records['theme:exampletheme']![0]!.recordLink).toBe(
      'https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000002',
    );
  });

  it('keeps nothing beyond the listed fields (no description, references, researchers)', () => {
    const text = JSON.stringify(index);
    expect(text).not.toContain('Long free text');
    expect(text).not.toContain('Someone');
    expect(text).not.toContain('example.org');
    expect(text).not.toContain('"description"');
    expect(Object.keys(index).sort()).toEqual(['generatedAt', 'notices', 'records', 'schemaVersion']);
    expect(Object.keys(index.records['plugin:example']![0]!).sort()).toEqual(
      ['cve', 'id', 'noticeRefs', 'patchedVersions', 'rating', 'ranges', 'recordLink', 'remediation', 'score', 'title'].sort(),
    );
  });

  it('round-trips through parseIndex', () => {
    expect(parseIndex(JSON.parse(JSON.stringify(index)))).toEqual(index);
  });
});

describe('matchVulnerabilities', () => {
  let index: VulnIndex;
  beforeAll(async () => {
    index = await buildIndex(stream(SAMPLE), NOW);
  });
  const m = (type: 'core' | 'plugin' | 'theme', slug: string, version: string) => matchVulnerabilities(index, { type, slug, version });

  it('plugin range and fixedIn', () => {
    const hit = m('plugin', 'example', '1.2.3');
    expect(hit).toHaveLength(1);
    expect(hit[0]!.fixedIn).toBe('1.2.4');
    expect(m('plugin', 'example', '1.2.4')).toEqual([]);
    expect(m('plugin', 'example', '0.9')).toEqual([]);
  });
  it('unpatched theme has a match and no fixedIn', () => {
    const hit = m('theme', 'exampletheme', '1.0');
    expect(hit).toHaveLength(1);
    expect(hit[0]!.fixedIn).toBeUndefined();
    expect(m('theme', 'exampletheme', '2.0')).toEqual([]);
  });
  it('core', () => {
    expect(m('core', 'wordpress', '6.4.1')).toHaveLength(1);
    expect(m('core', 'wordpress', '6.4.2')).toEqual([]);
    expect(m('core', 'anything', '6.4.1')).toHaveLength(1); // core is always core:wordpress
  });
  it('fixedIn is the lowest patched version above the item', () => {
    expect(m('plugin', 'b', '1.2')[0]!.fixedIn).toBe('1.6');
  });
  it('slug case is normalised; unknown component has no matches', () => {
    expect(m('plugin', 'EXAMPLE', '1.0.0')).toHaveLength(1);
    expect(m('plugin', 'nope', '1.0.0')).toEqual([]);
    expect(m('plugin', '__proto__', '1.0.0')).toEqual([]);
  });
  it('an unreadable item version is reported as such, never as not affected', () => {
    const d = matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: 'trunk' });
    expect(d.versionUnreadable).toBe(true);
    expect(d.matches).toEqual([]);
  });
});

describe('noticesFor', () => {
  it('Defiant always, MITRE only for CVE records', async () => {
    const index = await buildIndex(stream(SAMPLE), NOW);
    const cveRec = index.records['plugin:example']![0]!;
    const plain = index.records['theme:exampletheme']![0]!;
    expect(noticesFor(index, cveRec).map((n) => n.holder)).toEqual(['defiant', 'mitre']);
    expect(noticesFor(index, plain).map((n) => n.holder)).toEqual(['defiant']);
  });
});

describe('parseIndex', () => {
  it('throws on a wrong shape', () => {
    expect(() => parseIndex({})).toThrow();
    expect(() => parseIndex(null)).toThrow();
    expect(() => parseIndex('x')).toThrow();
  });
  it('rejects extra fields (no smuggled key) and dangling notice refs', async () => {
    const index = await buildIndex(stream(SAMPLE), NOW);
    const j = JSON.parse(JSON.stringify(index));
    expect(() => parseIndex({ ...j, apiKey: 'secret' })).toThrow();
    const bad = JSON.parse(JSON.stringify(index));
    bad.records['plugin:example'][0].noticeRefs = [99];
    expect(() => parseIndex(bad)).toThrow();
    const bad2 = JSON.parse(JSON.stringify(index));
    bad2.records['plugin:example'][0].recordLink = 'https://evil.example/x';
    expect(() => parseIndex(bad2)).toThrow();
    const bad3 = JSON.parse(JSON.stringify(index));
    bad3.records['plugin:example'][0].extra = 1;
    expect(() => parseIndex(bad3)).toThrow();
  });
});

describe('untrusted feed content', () => {
  it('odd records are skipped and counted, never crash, and good records survive', async () => {
    const feed = sampleFeed();
    feed['bad-1'] = null as any;
    feed['bad-2'] = 'string' as any;
    feed['bad-3'] = { id: 5, title: {}, software: 'x' };
    feed['bad-4'] = { ...feed['00000000-0000-4000-8000-000000000001'], id: '../../etc/passwd' };
    feed['bad-5'] = { ...feed['00000000-0000-4000-8000-000000000001'], title: 12 };
    feed['bad-6'] = { ...feed['00000000-0000-4000-8000-000000000001'], software: [{ type: 'plugin', slug: '../x', affected_versions: {}, patched_versions: [] }] };
    feed['bad-7'] = { ...feed['00000000-0000-4000-8000-000000000001'], software: [{ type: 'mu-plugin', slug: 'x', affected_versions: {}, patched_versions: [] }] };
    feed['bad-8'] = { ...feed['00000000-0000-4000-8000-000000000001'], copyrights: {} };
    const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
    const index = await build(feed, stats, { maxInvalidFraction: 1 });
    expect(Object.keys(index.records).sort()).toEqual(['core:wordpress', 'plugin:a', 'plugin:b', 'plugin:example', 'theme:exampletheme']);
    expect(stats.recordsSeen).toBe(14);
    const skipped = Object.values(stats.skipped).reduce((a, b) => a + b, 0);
    expect(skipped).toBe(2 + 8); // informational + unpublished + 8 bad
  });

  it('hostile title text is cleaned and capped; hostile link falls back to the id link', async () => {
    const feed = sampleFeed();
    const r = feed['00000000-0000-4000-8000-000000000001']!;
    r.title = 'x\u001b[31m' + 'y'.repeat(2000);
    r.references = ['javascript:alert(1) wordfence.com/threat-intel/vulnerabilities', 'https://evil.example/?u=wordfence.com/threat-intel/vulnerabilities'];
    const rec = (await build(feed)).records['plugin:example']![0]!;
    expect(rec.title).not.toMatch(/[\u0000-\u001f]/);
    expect(rec.title.length).toBeLessThanOrEqual(300);
    expect(rec.recordLink).toBe('https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000001');
  });

  it('an unparseable range bound keeps the record and makes the match "uncertain", never "not affected"', async () => {
    const feed = sampleFeed();
    feed['00000000-0000-4000-8000-000000000001']!.software[0].affected_versions = {
      weird: { from_version: '1.0.0', from_inclusive: true, to_version: 'trunk <b>', to_inclusive: true },
    };
    const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
    const index = await build(feed, stats);
    expect(index.records['plugin:example']![0]!.ranges).toEqual([{ from: '1.0.0', fromInclusive: true, to: '?', toInclusive: true }]);
    expect(stats.unparseableRanges).toBe(1);
    const inside = matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: '1.1.0' });
    expect(inside.matches).toEqual([]);
    expect(inside.uncertain).toHaveLength(1);
    // Below the readable lower bound it is definitely outside.
    expect(matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: '0.5' }).uncertain).toEqual([]);
  });

  it('a CVE without a MITRE notice is not published as CVE data', async () => {
    const feed = sampleFeed();
    delete feed['00000000-0000-4000-8000-000000000001']!.copyrights.mitre;
    const index = await build(feed);
    expect(index.records['plugin:example']![0]!.cve).toBeUndefined();
  });

  it('rating and score are validated', async () => {
    const feed = sampleFeed();
    feed['00000000-0000-4000-8000-000000000001']!.cvss = { score: 99, rating: 'Spicy' };
    const rec = (await build(feed)).records['plugin:example']![0]!;
    expect(rec.rating).toBeUndefined();
    expect(rec.score).toBeUndefined();
  });

  it('a non-object top level, broken JSON, or an empty feed rejects with a fixed FeedError', async () => {
    for (const body of ['[1,2]', '{"a":', 'not json', '{}', '"str"']) {
      await expect(buildIndex(stream(body), NOW)).rejects.toBeInstanceOf(FeedError);
    }
  });

  it('enforces the byte and record caps by failing, not by truncating', async () => {
    await expect(build(sampleFeed(), undefined, { maxFeedBytes: 500 })).rejects.toMatchObject({ kind: 'too-large' });
    await expect(build(sampleFeed(), undefined, { maxRecords: 3 })).rejects.toMatchObject({ kind: 'too-large' });
  });

  it('streams a large feed without holding it', async () => {
    const N = 20_000;
    const base = sampleFeed()['00000000-0000-4000-8000-000000000002']!;
    async function* gen() {
      yield '{';
      for (let i = 0; i < N; i++) {
        const rec = { ...base, id: `id-${i}`, software: [{ ...base.software[0], slug: `p${i}`, type: 'plugin' }] };
        yield `${i ? ',' : ''}"k${i}":${JSON.stringify(rec)}`;
      }
      yield '}';
    }
    const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
    const index = await buildIndex(Readable.from(gen()), NOW, stats);
    expect(Object.keys(index.records)).toHaveLength(N);
    expect(index.notices).toHaveLength(1);
  });
});

describe('fix round 1: caps never drop data silently', () => {
  const ID = '00000000-0000-4000-8000-000000000001';
  const rng = (from: string, to: string) => ({ from_version: from, from_inclusive: true, to_version: to, to_inclusive: true });

  it('60 ranges: a version inside range 56 is uncertain, not "not affected"', async () => {
    const feed = sampleFeed();
    const av: Record<string, unknown> = {};
    for (let i = 0; i < 60; i++) av[`r${i}`] = rng(`${i}.0`, `${i}.9`);
    feed[ID]!.software[0].affected_versions = av;
    const index = await build(feed);
    const recs = index.records['plugin:example']![0]!;
    expect(recs.ranges).toHaveLength(50);
    expect(() => parseIndex(JSON.parse(JSON.stringify(index)))).not.toThrow();
    const d = matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: '55.1' });
    expect(d.matches.length + d.uncertain.length).toBeGreaterThan(0);
    expect(d.uncertain).toHaveLength(1);
  });

  it('an invalid range entry makes the component uncertain', async () => {
    const feed = sampleFeed();
    feed[ID]!.software[0].affected_versions = { a: 'garbage', b: rng('1.0.0', '1.2.3') };
    const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
    const index = await build(feed, stats);
    const d = matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: '9.9' });
    expect(d.uncertain).toHaveLength(1);
    expect(matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: '1.1' }).matches).toHaveLength(1);
  });

  it('software with no readable ranges at all is uncertain, not dropped', async () => {
    const feed = sampleFeed();
    feed[ID]!.software[0].affected_versions = {};
    const index = await build(feed);
    expect(matchVulnerabilitiesDetailed(index, { type: 'plugin', slug: 'example', version: '1.0' }).uncertain).toHaveLength(1);
  });

  it('a record with more software entries than the cap fails the build', async () => {
    const feed = sampleFeed();
    const sw = feed[ID]!.software[0];
    feed[ID]!.software = Array.from({ length: 5001 }, (_, i) => ({ ...sw, slug: `p${i}` }));
    await expect(build(feed)).rejects.toMatchObject({ kind: 'too-large' });
  });
});

describe('fix round 1: parseIndex enforces attribution', () => {
  const make = async () => JSON.parse(JSON.stringify(await buildIndex(stream(SAMPLE), NOW)));
  it('rejects empty noticeRefs', async () => {
    const j = await make();
    j.records['theme:exampletheme'][0].noticeRefs = [];
    expect(() => parseIndex(j)).toThrow();
  });
  it('rejects a CVE record without a MITRE ref', async () => {
    const j = await make();
    const defiant = j.notices.findIndex((n: any) => n.holder === 'defiant');
    j.records['plugin:example'][0].noticeRefs = [defiant];
    expect(() => parseIndex(j)).toThrow();
  });
  it('rejects a record with only a MITRE ref', async () => {
    const j = await make();
    const mitre = j.notices.findIndex((n: any) => n.holder === 'mitre');
    j.records['plugin:example'][0].noticeRefs = [mitre];
    expect(() => parseIndex(j)).toThrow();
  });
});

describe('fix round 1: timeout mapping', () => {
  it('a stalled feed body with a short timeout is reported as timeout, not malformed', async () => {
    const http = (async (_u: unknown, init?: RequestInit) => {
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new TextEncoder().encode('{"a":'));
          init?.signal?.addEventListener('abort', () => c.error(init.signal!.reason));
        },
      });
      return new Response(body, { status: 200 });
    }) as typeof fetch;
    const { fetchWordfenceFeed } = await import('../src/data/wordfence-feed.js');
    const s = await fetchWordfenceFeed('k', http, 50);
    await expect(buildIndex(s, NOW)).rejects.toMatchObject({ kind: 'timeout' });
  });
});

describe('fix round 2: schema drift is loud', () => {
  const ID = '00000000-0000-4000-8000-000000000002';
  const manyFeed = (n: number, mutate?: (i: number, rec: any) => void) => {
    const base = sampleFeed()[ID]!;
    const feed: Record<string, any> = {};
    for (let i = 0; i < n; i++) {
      const rec = { ...base, id: `id-${i}`, software: [{ ...base.software[0], slug: `p${i}`, type: 'plugin' }] };
      mutate?.(i, rec);
      feed[`k${i}`] = rec;
    }
    return feed;
  };

  it('2% unreadable records -> FeedError schema-drift with counts only', async () => {
    const err = await build(manyFeed(1000, (i, r) => i % 50 === 0 && (r.title = 5))).catch((e) => e);
    expect(err).toBeInstanceOf(FeedError);
    expect(err.kind).toBe('schema-drift');
    expect(err.message).toMatch(/20 of 1000/);
  });
  it('0.5% unreadable records build, and the count is in stats', async () => {
    const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
    const index = await build(manyFeed(1000, (i, r) => i % 200 === 0 && (r.title = 5)), stats);
    expect(stats.skipped['invalid-record']).toBe(5);
    expect(Object.keys(index.records)).toHaveLength(995);
  });
  it('drifted software type on 40% fails', async () => {
    await expect(build(manyFeed(100, (i, r) => i % 5 < 2 && (r.software[0].type = 'kind')))).rejects.toMatchObject({ kind: 'schema-drift' });
  });
  it('informational and unpublished records never trigger it', async () => {
    const index = await build(manyFeed(100, (i, r) => (i % 2 ? (r.informational = true) : i % 4 === 0 ? (r.published = null) : undefined)));
    expect(Object.keys(index.records).length).toBeGreaterThan(0);
  });
  it("'Plugin' case drift is still indexed", async () => {
    const index = await build(manyFeed(10, (_i, r) => (r.software[0].type = 'Plugin')));
    expect(Object.keys(index.records)).toHaveLength(10);
  });
  it('25 distinct notices -> every record indexed', async () => {
    const index = await build(manyFeed(25, (i, r) => (r.copyrights = { defiant: { ...r.copyrights.defiant, notice: `Copyright 20${10 + i} Defiant Inc.` } })));
    expect(Object.keys(index.records)).toHaveLength(25);
    expect(index.notices).toHaveLength(25);
    expect(() => parseIndex(JSON.parse(JSON.stringify(index)))).not.toThrow();
  });
  it('more than MAX_NOTICES distinct notices fails too-large', async () => {
    await expect(build(manyFeed(201, (i, r) => (r.copyrights = { defiant: { ...r.copyrights.defiant, notice: `Copyright ${i} Defiant Inc.` } })))).rejects.toMatchObject({ kind: 'too-large' });
  });
  it('more than 10k records under one key fails too-large', async () => {
    await expect(build(manyFeed(10_001, (_i, r) => (r.software[0].slug = 'same')))).rejects.toMatchObject({ kind: 'too-large' });
  }, 30_000);
});

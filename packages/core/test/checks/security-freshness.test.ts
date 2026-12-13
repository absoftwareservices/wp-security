import { check as coreOutdated } from '../../src/checks/security/core-outdated.js';
import { check as pluginOutdated } from '../../src/checks/security/plugin-outdated.js';
import { check as pluginClosed } from '../../src/checks/security/plugin-closed.js';
import { check as pluginAbandoned } from '../../src/checks/security/plugin-abandoned.js';
import { check as vulnerableComponent } from '../../src/checks/security/vulnerable-component.js';
import { makeContext } from '../helpers/context.js';
import type { CheckContext } from '../../src/checks/types.js';
import type { DirectoryEntry, WpOrgClient } from '../../src/data/wporg.js';
import { parseIndex, type VulnIndex, type VulnRecord } from '../../src/data/vuln-index.js';
import type { DetectedExtension } from '../../src/detect/extensions.js';

const DEFIANT = 'Copyright 2012-2024 Defiant Inc.';
const MITRE = 'Copyright 1999-2024 The MITRE Corporation';

function record(over: Partial<VulnRecord> & { id: string }): VulnRecord {
  return {
    title: 'Some Flaw',
    ranges: [{ from: '*', fromInclusive: true, to: '2.0', toInclusive: false }],
    patchedVersions: ['2.0'],
    rating: 'High',
    recordLink: `https://www.wordfence.com/threat-intel/vulnerabilities/id/${over.id}`,
    noticeRefs: [0],
    ...over,
  };
}
function makeIndex(records: Record<string, VulnRecord[]>): VulnIndex {
  return parseIndex({
    schemaVersion: 1,
    generatedAt: '2026-12-11T00:00:00.000Z',
    notices: [
      { holder: 'defiant', notice: DEFIANT, license: 'Defiant grants a licence.', licenseUrl: 'https://www.wordfence.com/terms/' },
      { holder: 'mitre', notice: MITRE, license: 'MITRE licence.', licenseUrl: 'https://www.cve.org/Legal/TermsOfUse' },
    ],
    records,
  });
}

function withWporg(ctx: CheckContext, over: Partial<WpOrgClient>): CheckContext {
  return { ...ctx, data: { ...ctx.data, wporg: { ...ctx.data.wporg, ...over } } };
}
const entries = (map: Record<string, DirectoryEntry>) => async (slug: string): Promise<DirectoryEntry> =>
  map[slug] ?? { status: 'not-found', slug };
const ext = (over: Partial<DetectedExtension> & { slug: string }): DetectedExtension => ({
  type: 'plugin', assetUrls: [], ...over,
});
const withPlugins = (ctx: CheckContext, plugins: DetectedExtension[], themes?: DetectedExtension[]): CheckContext => ({
  ...ctx, detected: { ...ctx.detected, plugins, themes: themes ?? ctx.detected.themes },
});
const withCore = (ctx: CheckContext, core: CheckContext['detected']['core']): CheckContext => ({
  ...ctx, detected: { ...ctx.detected, core },
});

describe('security.core-outdated', () => {
  it.each([
    ['older than latest', '6.7', '6.8', 'warning'],
    ['one patch behind', '6.8', '6.8.1', 'warning'],
    ['equal to latest', '6.8', '6.8', undefined],
    ['newer than latest', '6.9', '6.8', undefined],
  ])('%s', async (_n, installed, latest, expected) => {
    const ctx = withWporg(await makeContext({ site: { coreVersion: installed } }), { latestCoreVersion: async () => latest });
    const out = await coreOutdated.run(ctx);
    expect(out.findings.map((f) => f.severity)).toEqual(expected ? [expected] : []);
    expect(out.couldntTell ?? []).toEqual([]);
    if (expected) expect(out.findings[0]!.evidence.join(' ')).toContain(installed);
  });

  it('says couldn\'t tell when the version is hidden', async () => {
    const ctx = withCore(await makeContext(), { tried: ['generator'] });
    const out = await coreOutdated.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.join(' ')).toMatch(/version is hidden/);
  });

  it('says couldn\'t tell when the latest release is unknown', async () => {
    const ctx = withWporg(await makeContext(), { latestCoreVersion: async () => undefined });
    const out = await coreOutdated.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell?.join(' ')).toMatch(/wordpress\.org could not be reached/);
  });

  it('says couldn\'t tell, never outdated, for an unparseable version', async () => {
    const ctx = withCore(await makeContext(), { version: '1.0-foo', versionSource: 'asset', confidence: 'inferred', tried: [] });
    const out = await coreOutdated.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
  });
});

describe('security.plugin-outdated', () => {
  const site = { plugins: [{ slug: 'alpha', ver: '1.0', stableTag: '1.0' }, { slug: 'beta', ver: '2.0', stableTag: '2.0' }] };

  it.each([
    ['older', '1.0', '1.1', 1],
    ['equal', '1.0', '1.0', 0],
    ['newer than directory', '1.0', '0.9', 0],
  ])('%s', async (_n, installed, dir, count) => {
    const base = await makeContext({ site: { plugins: [{ slug: 'alpha', ver: installed, stableTag: installed }] } });
    const ctx = withWporg(base, {
      plugin: async (slug) => ({ status: 'open', slug, version: dir, lastUpdated: new Date('2026-11-01') }),
    });
    const out = await pluginOutdated.run(ctx);
    expect(out.findings).toHaveLength(count ? 1 : 0);
    if (count) {
      expect(out.findings[0]!.severity).toBe('warning');
      expect(out.findings[0]!.evidence.join('\n')).toContain('alpha');
    }
  });

  it('lists all outdated plugins in one finding', async () => {
    const ctx = withWporg(await makeContext({ site }), {
      plugin: async (slug) => ({ status: 'open', slug, version: '9.9', lastUpdated: new Date('2026-11-01') }),
    });
    const out = await pluginOutdated.run(ctx);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.evidence.join('\n')).toMatch(/alpha[\s\S]*beta/);
  });

  it('reports plugins not on wordpress.org once as couldn\'t tell', async () => {
    const ctx = withWporg(await makeContext({ site }), { plugin: async (slug) => ({ status: 'not-found', slug }) });
    const out = await pluginOutdated.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toHaveLength(1);
    expect(out.couldntTell![0]).toContain('2 plugins');
    expect(out.couldntTell![0]).toContain('premium or custom');
  });

  it('reports a failed lookup as couldn\'t tell', async () => {
    const ctx = withWporg(await makeContext({ site }), { plugin: async (slug) => ({ status: 'error', slug, reason: 'timed out' }) });
    const out = await pluginOutdated.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell!.join(' ')).toContain('wordpress.org could not be reached');
  });

  it('never calls an unknown version up to date', async () => {
    const base = await makeContext({ site });
    const ctx = withPlugins(base, [ext({ slug: 'alpha' }), ext({ slug: 'beta', version: 'trunk', confidence: 'exact', versionSource: 'readme' })]);
    const out = await pluginOutdated.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell!.join(' ')).toContain('2 plugins');
    expect(out.couldntTell!.join(' ')).toMatch(/version/);
  });

  it('counts placeholders as unchecked and never looks them up', async () => {
    const base = await makeContext({ site });
    const looked: string[] = [];
    const ctx = withWporg(
      withPlugins(base, [
        ext({ slug: '(unsafe name)', unresolvedReason: '3 plugin folders with unsafe names' }),
        ext({ slug: '(more plugins)', unresolvedReason: '5 more plugins not checked (limit 100)' }),
      ]),
      { plugin: async (slug) => { looked.push(slug); return { status: 'open', slug, version: '1.0' }; } },
    );
    const out = await pluginOutdated.run(ctx);
    expect(looked).toEqual([]);
    expect(out.findings).toEqual([]);
    const text = out.couldntTell!.join(' ');
    expect(text).toContain('8 plugins could not be checked');
    expect(text).toContain('3 plugin folders with unsafe names');
  });
});

describe('security.plugin-closed', () => {
  it('flags a closed plugin and not an open one', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'old', ver: '1.0' }, { slug: 'fine', ver: '1.0' }] } });
    const ctx = withWporg(base, {
      plugin: entries({ old: { status: 'closed', slug: 'old' }, fine: { status: 'open', slug: 'fine', version: '1.0', lastUpdated: new Date('2026-11-01') } }),
    });
    const out = await pluginClosed.run(ctx);
    expect(out.findings.map((f) => [f.subject, f.severity])).toEqual([['old', 'warning']]);
  });

  it('a failed lookup is couldn\'t tell, not clean', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'x', ver: '1.0' }] } });
    const out = await pluginClosed.run(withWporg(base, { plugin: async (slug) => ({ status: 'error', slug, reason: 'HTTP 500' }) }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell!.join(' ')).toContain('wordpress.org could not be reached');
  });
});

describe('security.plugin-abandoned', () => {
  it.each([
    ['2 years and a day', '2024-12-10', 1],
    ['exactly 2 years', '2024-12-12', 0],
    ['1 year', '2025-12-12', 0],
  ])('%s', async (_n, updated, count) => {
    const base = await makeContext({ site: { plugins: [{ slug: 'x', ver: '1.0' }] } });
    const ctx = withWporg(base, {
      plugin: async (slug) => ({ status: 'open', slug, version: '1.0', lastUpdated: new Date(`${updated}T00:00:00Z`) }),
    });
    const out = await pluginAbandoned.run(ctx);
    expect(out.findings).toHaveLength(count);
    if (count) expect(out.findings[0]).toMatchObject({ severity: 'warning', subject: 'x' });
  });

  it('closed and unreachable lookups are not "abandoned"', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'x', ver: '1.0' }] } });
    const out = await pluginAbandoned.run(withWporg(base, { plugin: async (slug) => ({ status: 'error', slug, reason: 'x' }) }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell!.join(' ')).toContain('wordpress.org could not be reached');
  });
});

describe('security.vulnerable-component', () => {
  const site = {
    plugins: [{ slug: 'example', ver: '2.3.1', stableTag: '2.3.1' }],
    theme: { slug: 'exampletheme', ver: '1.5' },
    coreVersion: '6.0',
  };

  it('gives a finding per vulnerable component with link and notices', async () => {
    const idx = makeIndex({
      'core:wordpress': [record({ id: 'core-1', rating: 'Medium', cve: 'CVE-2026-1000', noticeRefs: [0, 1], ranges: [{ from: '*', fromInclusive: true, to: '6.1', toInclusive: false }], patchedVersions: ['6.1'] })],
      'plugin:example': [record({ id: 'plug-1', rating: 'High', ranges: [{ from: '*', fromInclusive: true, to: '2.3.4', toInclusive: false }], patchedVersions: ['2.3.4'] })],
      'theme:exampletheme': [record({ id: 'theme-1', rating: 'Low', patchedVersions: [] })],
    });
    // theme version from style.css is exact in the fixture
    const ctx = await makeContext({ site, data: { vulnIndex: idx } });
    const out = await vulnerableComponent.run(ctx);
    expect(out.findings.map((f) => [f.subject, f.severity])).toEqual([
      ['core', 'warning'],
      ['plugin:example', 'critical'],
      ['theme:exampletheme', 'info'],
    ]);
    const plugin = out.findings[1]!;
    expect(plugin.title).toBe('Plugin "example" 2.3.1 has a known security hole (fixed in 2.3.4)');
    expect(plugin.references![0]!.url).toBe('https://www.wordfence.com/threat-intel/vulnerabilities/id/plug-1');
    expect(plugin.references![0]!.notices).toContain(DEFIANT);
    expect(plugin.references![0]!.notices.join(' ')).not.toContain(MITRE);
    expect(out.findings[0]!.references![0]!.notices).toEqual(expect.arrayContaining([DEFIANT, MITRE]));
    expect(out.findings[2]!.title).toContain('(no fix available yet)');
    for (const f of out.findings) for (const e of f.evidence) expect(e.length).toBeLessThanOrEqual(300);
  });

  it('couldn\'t tell without a vulnerability index', async () => {
    const out = await vulnerableComponent.run(await makeContext({ site }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell).toEqual(['vulnerability data not available']);
  });

  it('a clean match against a loaded index is no finding', async () => {
    const ctx = await makeContext({ site, data: { vulnIndex: makeIndex({}) } });
    const out = await vulnerableComponent.run(ctx);
    expect(out.findings).toEqual([]);
    expect(out.couldntTell ?? []).toEqual([]);
  });

  it('caps a vulnerability found on an inferred version at warning', async () => {
    const indexWithHighRatedExample = makeIndex({
      'plugin:example': [record({ id: 'plug-1', rating: 'Critical', ranges: [{ from: '1.0', fromInclusive: true, to: '1.2.3', toInclusive: true }], patchedVersions: ['1.2.4'] })],
    });
    // 'example' has no readme.txt in the fixture, so its version comes from ?ver= and is inferred
    const ctx = await makeContext({ site: { plugins: [{ slug: 'example', ver: '1.2.3' }] }, data: { vulnIndex: indexWithHighRatedExample } });
    expect((await vulnerableComponent.run(ctx)).findings.map((f) => f.severity)).toEqual(['warning']);
  });

  it('two plugins with no readable version are unchecked, not clean', async () => {
    const base = await makeContext({ site, data: { vulnIndex: makeIndex({}) } });
    const ctx = withPlugins(base, [ext({ slug: 'a' }), ext({ slug: 'b', version: 'dev-trunk' })]);
    const out = await vulnerableComponent.run(ctx);
    expect(out.findings).toEqual([]);
    const text = out.couldntTell!.join(' ');
    expect(text).toContain('2 plugins');
    expect(text).toMatch(/not checked|could not be checked/);
    expect(text).not.toMatch(/nothing found|no known|clean/i);
  });

  it('maps an undecidable range to couldn\'t tell', async () => {
    const idx = makeIndex({
      'plugin:example': [record({ id: 'u-1', ranges: [{ from: '?', fromInclusive: true, to: '?', toInclusive: true }] })],
    });
    const out = await vulnerableComponent.run(await makeContext({ site, data: { vulnIndex: idx } }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell!.join(' ')).toContain('example');
  });

  it('counts placeholders as unchecked and never matches them', async () => {
    const base = await makeContext({ site, data: { vulnIndex: makeIndex({}) } });
    const ctx = withPlugins(
      base,
      [ext({ slug: '(unsafe name)', unresolvedReason: '2 plugin folders with unsafe names' })],
      [ext({ type: 'theme', slug: '(more themes)', unresolvedReason: '4 more themes not checked (limit 100)' })],
    );
    const out = await vulnerableComponent.run(ctx);
    const text = out.couldntTell!.join(' ');
    expect(text).toContain('2 plugins could not be checked');
    expect(text).toContain('4 themes could not be checked');
    expect(text).toContain('2 plugin folders with unsafe names');
  });

  it('hidden core version is couldn\'t tell', async () => {
    const ctx = withCore(await makeContext({ site, data: { vulnIndex: makeIndex({}) } }), { tried: [] });
    const out = await vulnerableComponent.run(ctx);
    expect(out.couldntTell!.join(' ')).toMatch(/WordPress version is hidden/);
  });

  it('hostile text stays out of titles as markup-capable raw text beyond safe characters', async () => {
    const idx = makeIndex({
      'plugin:example': [record({ id: 'h-1', ranges: [{ from: '*', fromInclusive: true, to: '3.0', toInclusive: false }], title: '<img src=x onerror=alert(1)>\u001b[31m' + 'A'.repeat(250) })],
    });
    const ctx = await makeContext({ site, data: { vulnIndex: idx } });
    const out = await vulnerableComponent.run(ctx);
    for (const e of out.findings[0]!.evidence) {
      expect(e.length).toBeLessThanOrEqual(300);
      expect(e).not.toMatch(/[\u0000-\u001f]/);
    }
  });
});

describe('version source labels in evidence (final fix wave I-4)', () => {
  it.each([
    ['generator', 'generator tag'],
    ['feed', 'site feed'],
    ['asset', 'inferred from page asset versions'],
  ] as const)('core-outdated names the %s source', async (versionSource, label) => {
    const base = await makeContext();
    const ctx = withWporg(
      withCore(base, { version: '6.0', versionSource, confidence: versionSource === 'asset' ? 'inferred' : 'exact', tried: [] }),
      { latestCoreVersion: async () => '6.8' },
    );
    const out = await coreOutdated.run(ctx);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.evidence.join('\n')).toContain(label);
    expect(out.findings[0]!.evidence.join('\n')).not.toContain('(detected)');
  });

  it('plugin-outdated names the readme.txt stable tag source', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'alpha', ver: '1.0', stableTag: '1.0' }] } });
    const ctx = withWporg(base, { plugin: async (slug) => ({ status: 'open', slug, version: '1.1', lastUpdated: new Date('2026-11-01') }) });
    const out = await pluginOutdated.run(ctx);
    expect(out.findings[0]!.evidence.join('\n')).toContain('readme.txt stable tag');
  });

  it('vulnerable-component names the core and plugin sources', async () => {
    const idx = makeIndex({
      'core:wordpress': [record({ id: 'c1', ranges: [{ from: '*', fromInclusive: true, to: '6.1', toInclusive: false }], patchedVersions: ['6.1'] })],
      'plugin:example': [record({ id: 'p1', ranges: [{ from: '*', fromInclusive: true, to: '3.0', toInclusive: false }], patchedVersions: ['3.0'] })],
    });
    const base = await makeContext({ site: { plugins: [{ slug: 'example', ver: '2.3.1', stableTag: '2.3.1' }], coreVersion: '6.0' }, data: { vulnIndex: idx } });
    const out = await vulnerableComponent.run(base);
    const core = out.findings.find((f) => f.subject === 'core')!;
    const plugin = out.findings.find((f) => f.subject === 'plugin:example')!;
    expect(core.evidence[0]).toContain('generator tag');
    expect(plugin.evidence[0]).toContain('readme.txt stable tag');
    const inferred = withCore(base, { version: '6.0', versionSource: 'asset', confidence: 'inferred', tried: [] });
    const out2 = await vulnerableComponent.run(inferred);
    expect(out2.findings.find((f) => f.subject === 'core')!.evidence[0]).toContain('inferred from page asset versions; low confidence');
  });
});

describe('inferred versions are only "may be out of date" (final fix wave R7)', () => {
  it('core-outdated: an inferred version gives info with low-confidence wording', async () => {
    const ctx = withWporg(
      withCore(await makeContext(), { version: '6.0', versionSource: 'asset', confidence: 'inferred', tried: [] }),
      { latestCoreVersion: async () => '6.8' },
    );
    const out = await coreOutdated.run(ctx);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.severity).toBe('info');
    expect(out.findings[0]!.title).toMatch(/may be out of date/);
    expect(out.findings[0]!.evidence.join('\n')).toMatch(/low confidence/);
  });

  it('core-outdated: an exact version stays a warning', async () => {
    const ctx = withWporg(await makeContext({ site: { coreVersion: '6.0' } }), { latestCoreVersion: async () => '6.8' });
    const out = await coreOutdated.run(ctx);
    expect(out.findings[0]!.severity).toBe('warning');
    expect(out.findings[0]!.title).not.toMatch(/may be out of date/);
    expect(out.findings[0]!.evidence.join('\n')).toContain('generator tag'); // from real detection, not an injected field
  });

  const dir = (v: string) => async (slug: string): Promise<DirectoryEntry> => ({ status: 'open', slug, version: v, lastUpdated: new Date('2026-11-01') });

  it('plugin-outdated: only inferred versions give info', async () => {
    // no readme.txt for these plugins: versions come from ?ver= and are inferred
    const base = await makeContext({ site: { plugins: [{ slug: 'alpha', ver: '1.0' }, { slug: 'beta', ver: '2.0' }] } });
    const ctx = withWporg(base, { plugin: dir('9.9') });
    expect(ctx.detected.plugins.every((p) => p.confidence === 'inferred')).toBe(true);
    const out = await pluginOutdated.run(ctx);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.severity).toBe('info');
    expect(out.findings[0]!.title).toMatch(/may be out of date/);
    expect(out.findings[0]!.evidence.join('\n')).toMatch(/low confidence/);
  });

  it('plugin-outdated: one exact version keeps warning and lists the inferred one as low confidence', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'alpha', ver: '1.0', stableTag: '1.0' }, { slug: 'beta', ver: '2.0' }] } });
    const out = await pluginOutdated.run(withWporg(base, { plugin: dir('9.9') }));
    expect(out.findings[0]!.severity).toBe('warning');
    const text = out.findings[0]!.evidence.join('\n');
    expect(text).toMatch(/alpha[^\n]*readme\.txt stable tag/);
    expect(text).toMatch(/beta[^\n]*low confidence/);
  });
});

describe('ledger leftovers (final fix wave M-13)', () => {
  it('plugin-outdated: a plugin with no readable version whose lookup failed is counted once', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'alpha', ver: '1.0', stableTag: '1.0' }] } });
    const ctx = withWporg(withPlugins(base, [ext({ slug: 'a', version: 'trunk', confidence: 'exact', versionSource: 'readme' })]), { plugin: async (slug) => ({ status: 'error', slug, reason: 'timed out' }) });
    const out = await pluginOutdated.run(ctx);
    const text = out.couldntTell!.join(' | ');
    expect(text).toContain('1 plugin detected without a readable version');
    expect(text).not.toContain('could not be reached');
  });

  it('plugin-abandoned: an open entry without a last-updated date is couldn\'t tell, not clean', async () => {
    const base = await makeContext({ site: { plugins: [{ slug: 'x', ver: '1.0' }] } });
    const out = await pluginAbandoned.run(withWporg(base, { plugin: async (slug) => ({ status: 'open', slug, version: '1.0' }) }));
    expect(out.findings).toEqual([]);
    expect(out.couldntTell!.join(' ')).toMatch(/last-updated date/);
  });

  it('core-outdated: the fix steps say Dashboard, not Dashboards', () => {
    expect(coreOutdated.meta.fix.join(' ')).toContain('open Dashboard, then Updates');
  });
});

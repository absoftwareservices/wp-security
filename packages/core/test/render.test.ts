import { readFileSync } from 'node:fs';
import { load } from 'cheerio';
import { renderText, renderMarkdown, renderHtml, sanitizeText, escapeHtml, OUTSIDE_LIMITS, runAudit, ReportSchema, SCORE_DOC_URL, type Report, type Finding } from '../src/index.js';
import { stubFetcher } from './helpers/stub-fetcher.js';
import { wpSiteRoutes } from './helpers/wp-fixture.js';
import { FIXTURE_NOW } from './helpers/context.js';
import { parseIndex } from '../src/data/vuln-index.js';

const sample: Report = ReportSchema.parse(JSON.parse(readFileSync(new URL('./fixtures/report.sample.json', import.meta.url), 'utf8')));
const cta = { text: 'Want these fixed for you?', url: 'https://example.com/wp-audit' };

const withFinding = (over: Partial<Finding>): Report => ({ ...sample, findings: [{ ...sample.findings[0]!, ...over }, ...sample.findings.slice(1)] });
const withEvidence = (evidence: string[]): Report => withFinding({ evidence });

describe('golden renders', () => {
  it('text matches the golden file', async () => {
    await expect(renderText(sample, { color: false, cta })).toMatchFileSnapshot('./golden/report.txt');
  });
  it('markdown matches the golden file', async () => {
    await expect(renderMarkdown(sample, { cta })).toMatchFileSnapshot('./golden/report.md');
  });
  it('html matches the golden file', async () => {
    await expect(renderHtml(sample, { cta })).toMatchFileSnapshot('./golden/report.html');
  });
  it('is byte-identical on repeat', () => {
    expect(renderHtml(sample, { cta })).toBe(renderHtml(structuredClone(sample), { cta }));
    expect(renderText(sample)).toBe(renderText(structuredClone(sample)));
    expect(renderMarkdown(sample)).toBe(renderMarkdown(structuredClone(sample)));
  });
});

describe('shared content', () => {
  const outputs = (r: Report) => ({ text: renderText(r, { color: false, cta }), md: renderMarkdown(r, { cta }), html: load(renderHtml(r, { cta })).text() });

  it('shows score, counts, version, scan time, limits, freshness, score doc and the cta last', () => {
    for (const [k, o] of Object.entries(outputs(sample))) {
      expect(o, k).toContain('58/100');
      expect(o, k).toContain('1 critical, 2 warning, 0 info');
      expect(o, k).toContain('wp-audit 0.1.0');
      expect(o, k).toContain('2026-12-12T09:30:00.000Z');
      expect(o, k).toContain('Made 23 requests');
      expect(o, k).toContain('Vulnerability data last updated 2026-12-11T00:00:00Z');
      expect(o, k).toContain('who has admin access');
      expect(o, k).toContain("Couldn't tell");
      expect(o.trimEnd().split('\n').pop(), k).toContain('Want these fixed for you?');
    }
    expect(OUTSIDE_LIMITS).toContain('backups');
    expect(renderText(sample)).toContain(SCORE_DOC_URL);
  });

  it('points the score link at the real repository', () => {
    expect(SCORE_DOC_URL).toBe('https://github.com/absoftwareservices/wp-security#how-the-score-works');
  });

  it('prints a notice shared by two findings once', () => {
    const t = renderText(sample, { color: false });
    expect(t.split('Copyright 2012-2026 Defiant Inc.').length - 1).toBe(1);
    expect(t.split('Copyright 1999-2026 The MITRE Corporation').length - 1).toBe(1);
    expect(renderMarkdown(sample).split('Defiant Inc.').length - 1).toBe(1);
    expect(load(renderHtml(sample)).text().split('Defiant Inc.').length - 1).toBe(1);
  });

  it('groups findings under their headings in a fixed order', () => {
    const t = renderText(sample, { color: false });
    expect(t.indexOf('Security (2)')).toBeLessThan(t.indexOf('Search visibility (1)'));
    expect(t).not.toContain('Speed (');
    expect(t).toContain('[CRITICAL] A WordPress component');
  });

  it('color: true adds ANSI, false does not', () => {
    expect(renderText(sample, { color: true })).toContain('\u001b[');
    expect(renderText(sample, { color: false })).not.toContain('\u001b[');
  });

  it('renders a null score as Not scored with the reason, never 0 or 100', () => {
    const r: Report = { ...sample, score: { value: null, counts: { critical: 0, warning: 0, info: 0 } }, findings: [], wordpress: { detected: false, signals: [] }, couldntTell: [{ checkId: 'detect.wordpress', group: 'general', reason: 'this does not look like WordPress' }] };
    for (const [k, o] of Object.entries(outputs(r))) {
      expect(o, k).toContain('Not scored: this does not look like WordPress');
      expect(o, k).not.toMatch(/\b(0|100)\/100/);
      expect(o, k).not.toContain('found nothing');
    }
  });

  it('labels a forced non-WordPress score', () => {
    const r: Report = { ...sample, wordpress: { detected: false, signals: [] } };
    for (const [k, o] of Object.entries(outputs(r))) {
      expect(o, k).toContain('58/100');
      expect(o, k).toMatch(/Forced scan: this address doesn't look like WordPress/);
    }
  });

  it('never implies all-clear when things were not checked', () => {
    const r: Report = { ...sample, findings: [], score: { value: 100, counts: { critical: 0, warning: 0, info: 0 } } };
    const t = renderText(r, { color: false });
    expect(t).toContain('Items listed under "Couldn\'t tell" were not checked');
    expect(t).not.toMatch(/all clear|\bsafe\b|secure|hacked/i);
  });

  it('shows the couldn\'t-tell list as a labelled table in html', () => {
    const $ = load(renderHtml(sample));
    expect($('html').attr('lang')).toBe('en');
    expect($('title').text()).toContain('example.test');
    expect($('table th[scope="col"]').length).toBe(3);
    expect($('table th[scope="row"]').length).toBe(2);
    expect($('h1').length).toBe(1);
    expect($('article .sev').first().text()).toBe('Critical');
  });

  it('links a reference with rel and without target; no link for the cta if its url is invalid', () => {
    const $ = load(renderHtml(sample, { cta }));
    const link = $('a[href^="https://www.wordfence.com/threat-intel"]').first();
    expect(link.attr('rel')).toBe('noopener noreferrer nofollow');
    expect(link.attr('target')).toBeUndefined();
    const $2 = load(renderHtml(sample, { cta: { text: 'Want these fixed for you?', url: 'javascript:alert(1)' } }));
    expect($2('a[href^="javascript"]').length).toBe(0);
    expect($2.text()).toContain('Want these fixed for you?');
  });
});

describe('sanitizeText', () => {
  it('strips escapes, controls, bidi and zero-width but keeps \\n and \\t', () => {
    expect(sanitizeText('a\u001b[31mred\u001b[0mb')).toBe('aredb');
    expect(sanitizeText('\u001b]8;;http://evil\u0007click\u001b]8;;\u0007')).toBe('click');
    expect(sanitizeText('\u001b]0;title\u001b\\x')).toBe('x');
    expect(sanitizeText('a\u009b31mb\u0085c\u0008d\re')).toBe('ab\nccd\ne'.replace('cc', 'c'));
    expect(sanitizeText('a\u202eb\u2066c\u200bd\ufeffe')).toBe('abcde');
    expect(sanitizeText('x\ty\nz')).toBe('x\ty\nz');
    expect(sanitizeText('a\ud800b')).toBe('a\ufffdb');
  });
  it('escapeHtml escapes the six dangerous characters', () => {
    expect(escapeHtml(`&<>"'\``)).toBe('&amp;&lt;&gt;&quot;&#39;&#96;');
  });
});

const HOSTILE = [
  '<img src=x onerror=alert(1)>',
  '"><script>alert(1)</script>',
  '[x](javascript:alert(1))',
  '![i](http://evil/x.png)',
  '\u001b]8;;http://evil\u0007click\u001b]8;;\u0007',
  '\u001b[2J',
  '\u202eevil',
  'a | b |',
  '`` ` ``` `',
  'line\n## Fake heading\n- [CRITICAL] fake finding',
  '# heading',
  '1. list',
  '> quote',
  'http://evil.test/ www.evil.test me@evil.test',
  'x'.repeat(100_000),
  'lone\ud800surrogate',
  '\u0008\u009b31m\r',
];
const joined = (s: string) => HOSTILE.map((h) => h + s).join(' ~ ');

function hostileReport(): Report {
  const h = (s = '') => joined(s);
  const finding = (group: Finding['group'], severity: Finding['severity']): Finding => ({
    id: 'x.' + group, group, severity, title: h('T'), evidence: HOSTILE.map((x) => x + 'E'), why: h('W'), fix: HOSTILE.map((x) => x + 'F'), effort: h('F'), canFix: true,
    references: [
      { label: h('L'), url: 'javascript:alert(1)', notices: HOSTILE },
      { label: '[x](javascript:alert(1))', url: 'data:text/html,<script>alert(1)</script>', notices: ['vbscript:msgbox(1)'] },
      { label: 'ok', url: 'https://user:pw@evil.test/x', notices: [] },
      { label: 'ok2', url: 'http://evil.test/a(b)<d>', notices: [] },
      { label: 'ok3', url: 'https://evil.test/p?q=1&r="x"', notices: [] },
    ],
  });
  return {
    schemaVersion: 1,
    tool: { name: h('N'), version: h('V') },
    target: { url: h('U'), finalUrl: h('FU') },
    scannedAt: h('D'),
    wordpress: { detected: true, signals: HOSTILE },
    score: { value: 58, counts: { critical: 1, warning: 1, info: 1 } },
    findings: [finding('security', 'critical'), finding('speed', 'warning'), finding('search', 'info'), finding('upkeep', 'info')],
    couldntTell: [{ checkId: h('C'), group: 'security', reason: h('R') }, { checkId: 'x', group: 'general', reason: h('G') }],
    detected: [],
    caching: HOSTILE,
    notes: HOSTILE,
    dataFreshness: { vulnerabilityIndexUpdatedAt: h('Z') },
  };
}

describe('hostile report', () => {
  const r = hostileReport();
  const badCta = { text: h2('CTA'), url: 'javascript:alert(1)' };
  function h2(s: string) { return joined(s); }

  it('html: no scripts, handlers, dangerous urls, remote resources or unexpected elements', () => {
    const html = renderHtml(r, { cta: badCta });
    const $ = load(html);
    expect($('script, iframe, object, embed, img, svg, form, input, link, base, video, audio, source, style[src]').length).toBe(0);
    expect($('style').length).toBe(1);
    const allowed = new Set(['html', 'head', 'meta', 'title', 'style', 'body', 'main', 'h1', 'h2', 'h3', 'dl', 'dt', 'dd', 'section', 'article', 'p', 'strong', 'span', 'ul', 'ol', 'li', 'code', 'a', 'table', 'thead', 'tbody', 'tr', 'th', 'td']);
    $('*').each((_, el) => {
      const tag = (el as { tagName: string }).tagName;
      expect(allowed.has(tag), tag).toBe(true);
      for (const attr of Object.keys((el as { attribs: Record<string, string> }).attribs)) {
        expect(attr.startsWith('on'), `${tag}@${attr}`).toBe(false);
        expect(['lang', 'charset', 'http-equiv', 'content', 'name', 'class', 'id', 'aria-labelledby', 'scope', 'href', 'rel']).toContain(attr);
      }
    });
    $('a').each((_, el) => {
      const href = $(el).attr('href')!;
      expect(href).toMatch(/^https?:\/\//);
      expect(href).not.toMatch(/\s|"|<|>/);
      expect(href).not.toContain('@');
      expect($(el).attr('rel')).toBe('noopener noreferrer nofollow');
    });
    expect($('meta[http-equiv="Content-Security-Policy"]').attr('content')).toContain("default-src 'none'");
    expect(html).not.toMatch(/<(img|script)\b/i);
    expect(html).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u200b-\u200f]/);
    expect(html).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])/);
    // structure: exactly 4 findings, one h1
    expect($('article').length).toBe(4);
    expect($('h1').length).toBe(1);
  });

  it('markdown: hostile text cannot form links, images, html, headings, list items or fake findings', () => {
    const md = renderMarkdown(r, { cta: badCta });
    const lines = md.split('\n');
    expect(md).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u200b-\u200f]/);
    expect(md).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])/);
    const headings = lines.filter((l) => /^#{1,6} /.test(l));
    expect(headings.length).toBe(1 + 1 /*score*/ + 4 /*groups*/ + 4 /*findings*/ + 3 /*couldnt, limits, licences*/);
    expect(lines.some((l) => /^\\?#+ *\\?#* *Fake/.test(l) || l.startsWith('Fake heading') || /^[-*+] \\?\[CRITICAL/.test(l))).toBe(false);
    for (const l of lines) {
      // outside code spans, no unescaped markdown/HTML openers
      const noCode = l
        .replace(/(`+)(?!`).*?(?<!`)\1(?!`)/g, '')
        .replace(/(?<!\\)\*\*/g, '')
        .replace(/(?<![\\!])\[((?:\\.|[^\]\\])*)\]\(<https?:\/\/[^\s<>()]*>\)/g, '$1');
      expect(noCode, l.slice(0, 120)).not.toMatch(/(^|[^\\])[<>]/);
      expect(noCode, l.slice(0, 120)).not.toMatch(/(^|[^\\])\]\(/);
      expect(noCode, l.slice(0, 120)).not.toMatch(/(^|[^\\])!\[/);
      expect(noCode, l.slice(0, 120)).not.toMatch(/(^|[^\\])(\*|_)/);
    }
    // only real links: [..](<https://...>) with encoded specials
    const prose = lines.map((l) => l.replace(/(`+)(?!`).*?(?<!`)\1(?!`)/g, '')).join('\n');
    for (const m of prose.matchAll(/(?<!\\)\]\(([^\n]{0,12})/g)) expect(m[1]).toMatch(/^<https?:\/\//);
    expect(md).not.toContain('user:pw');
    expect(md).toContain('<http://evil.test/a%28b%29%3Cd%3E>');
    // list items and block markers only where renderer placed them
    for (const l of lines) {
      if (/^(\s*)([-+*]|\d+[.)]) /.test(l)) expect(l).toMatch(/^(- |\d+\. )/);
    }
  });

  it('markdown: code spans use a fence longer than any backtick run inside', () => {
    const md = renderMarkdown(withEvidence(['a ``` b ` c ``', '`start', 'end`']));
    expect(md).toContain('- ```` a ``` b ` c `` ````');
    expect(md).toContain('- `` `start ``');
    expect(md).toContain('- `` end` ``');
  });

  it('text: no escape or control characters, no structure faking, other than \\n', () => {
    for (const color of [false]) {
      const t = renderText(r, { color, cta: badCta });
      expect(t).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
      expect(t).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/);
      expect(t).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])/);
      expect(t).toContain('click');
      const lines = t.split('\n');
      expect(lines.filter((l) => l.startsWith('[CRITICAL]')).length).toBe(1);
      expect(lines.some((l) => l.startsWith('## Fake') || l.startsWith('- [CRITICAL] fake'))).toBe(false);
      expect(t).not.toContain('data:text/html');
      expect(t).not.toContain('user:pw');
      expect(t).not.toMatch(/Reference: .*: javascript:/);
    }
  });

  it('text: color mode emits only our own sgr codes', () => {
    const t = renderText(r, { color: true });
    const esc = t.match(/\u001b[^m]*m/g) ?? [];
    for (const e of esc) expect(e).toMatch(/^\u001b\[(0|1|2|31;1|33;1|36)m$/);
    expect(t.replace(/\u001b\[[0-9;]*m/g, '')).not.toContain('\u001b');
  });

  it('renders big hostile fields in bounded size', () => {
    expect(renderHtml(r).length).toBeLessThan(400_000);
  });
});

describe('tall input', () => {
  it('500 findings with long text render in under a second and html stays well-formed', () => {
    const f = (i: number): Finding => ({ ...sample.findings[0]!, title: `T${i} ` + 'z'.repeat(500), evidence: Array.from({ length: 10 }, () => 'e'.repeat(300)), references: sample.findings[0]!.references });
    const big: Report = { ...sample, findings: Array.from({ length: 500 }, (_, i) => f(i)) };
    const t0 = performance.now();
    const html = renderHtml(big, { cta });
    renderMarkdown(big, { cta });
    renderText(big, { cta });
    expect(performance.now() - t0).toBeLessThan(1000);
    const $ = load(html);
    expect($('article').length).toBe(500);
    expect(html.match(/<article/g)!.length).toBe(html.match(/<\/article>/g)!.length);
    expect(renderText(big).split('Defiant Inc.').length - 1).toBe(1);
  });
});

describe('a report produced by runAudit', () => {
  it('renders without surprises', async () => {
    const wporg = { latestCoreVersion: async () => '6.8', plugin: async (slug: string) => ({ status: 'open' as const, slug, version: '1.0', lastUpdated: new Date(Date.UTC(2026, 10, 1)) }), theme: async (slug: string) => ({ status: 'open' as const, slug, version: '1.0', lastUpdated: new Date(Date.UTC(2026, 10, 1)) }) };
    const pageSpeed = { async run() { return { score: 95, lab: { lcpMs: 1200, cls: 0, tbtMs: 50, ttfbMs: 200, totalBytes: 500_000 }, field: { lcpMs: 1200, cls: 0, inpMs: 100 }, opportunities: [] }; } };
    const vulnIndex = parseIndex({ schemaVersion: 1, generatedAt: '2026-12-11T00:00:00Z', notices: [], records: {} });
    const report = await runAudit('https://example.test', { fetcher: stubFetcher(wpSiteRoutes('https://example.test')), data: { wporg, pageSpeed, vulnIndex }, tls: async () => ({ authorized: true, validTo: new Date(FIXTURE_NOW.getTime() + 90 * 86_400_000) }), now: FIXTURE_NOW });
    const t = renderText(report, { color: false, cta });
    expect(t).toContain('100/100');
    expect(t).toContain('Made ');
    expect(t).toContain("Couldn't tell");
    expect(load(renderHtml(report))("h1").length).toBe(1);
  });
});

describe('final fix wave: score caveat (I-3) and hostile severity (M-1)', () => {
  const outputs = (r: Report) => ({ text: renderText(r, { color: false, cta }), md: renderMarkdown(r, { cta }).replace(/\\/g, ''), html: load(renderHtml(r, { cta })).text() });
  const ct = (n: number, id = 'speed.lcp') => Array.from({ length: n }, (_, i) => ({ checkId: `${id}${i}`, group: 'speed' as const, reason: 'no data' }));

  it('a score with findings and unchecked items says the items are not counted, in every format', () => {
    const r: Report = { ...sample, score: { value: 97, counts: { critical: 0, warning: 1, info: 0 } }, couldntTell: ct(3) };
    for (const [k, o] of Object.entries(outputs(r))) {
      expect(o, k).toContain('97/100');
      expect(o, k).toContain('3 items could not be checked and are not counted in this score');
      expect(o, k).not.toContain('incomplete');
    }
  });

  it('uses singular wording for one item', () => {
    const r: Report = { ...sample, couldntTell: ct(1) };
    for (const [k, o] of Object.entries(outputs(r))) expect(o, k).toContain('1 item could not be checked and is not counted in this score');
  });

  it('names deliberately excluded groups on their own line, apart from checks that could not be run', () => {
    const r: Report = { ...sample, coverage: { checksRun: 25, checksNotRun: 0, checksSkipped: 11 }, couldntTell: [{ checkId: 'speed.*', group: 'speed', reason: 'speed checks were not run in this scan' }] };
    for (const [k, o] of Object.entries(outputs(r))) {
      expect(o, k).toContain('11 checks were not run (speed checks excluded)');
      expect(o, k).not.toContain('could not be run');
    }
    const both: Report = { ...r, coverage: { checksRun: 22, checksNotRun: 3, checksSkipped: 11 } };
    for (const [k, o] of Object.entries(outputs(both))) {
      expect(o, k).toContain('11 checks were not run (speed checks excluded)');
      expect(o, k).toContain('3 of 25 checks could not be run and are not counted in this score');
    }
  });

  it('says the scan was incomplete when the request budget ran out', () => {
    const r: Report = { ...sample, couldntTell: [...ct(1), { checkId: 'scan.budget', group: 'general', reason: 'the request budget for this scan was used up, so some checks could not be completed' }] };
    for (const [k, o] of Object.entries(outputs(r))) expect(o, k).toContain('This scan was incomplete: 2 items could not be checked and are not counted in this score');
  });

  it('adds no caveat when nothing was left unchecked, and none to a null score', () => {
    const clean: Report = { ...sample, couldntTell: [] };
    for (const [k, o] of Object.entries(outputs(clean))) expect(o, k).not.toContain('not counted in this score');
    const unscored: Report = { ...sample, score: { value: null, counts: sample.score.counts }, couldntTell: ct(2) };
    for (const [k, o] of Object.entries(outputs(unscored))) expect(o, k).not.toContain('not counted in this score');
  });

  it('renders "Not scored: <reason>" for a forced non-WordPress scan', () => {
    const r: Report = { ...sample, wordpress: { detected: false, signals: [] }, score: { value: null, counts: sample.score.counts }, couldntTell: [{ checkId: 'detect.forced', group: 'general', reason: "doesn't look like WordPress; checks were forced" }] };
    for (const [k, o] of Object.entries(outputs(r))) {
      expect(o, k).toContain("Not scored: doesn't look like WordPress; checks were forced");
      expect(o, k).not.toMatch(/\b\d+\/100/);
    }
  });

  const hostile = 'info" onmouseover="alert(1)';
  const hostileReport = (): Report => withFinding({ severity: hostile as unknown as Finding['severity'] });

  it('an unknown severity never throws and never reaches a class attribute', () => {
    const r = hostileReport();
    expect(() => renderText(r)).not.toThrow();
    expect(() => renderMarkdown(r)).not.toThrow();
    const html = renderHtml(r);
    expect(html).not.toContain('onmouseover');
    const $ = load(html);
    expect($('[onmouseover]').length).toBe(0);
    expect($('article').first().attr('class')).toBe('info');
    expect(renderText(r)).toContain('[INFO]');
  });

  it('a prototype-key severity also falls back to info', () => {
    const r = withFinding({ severity: '__proto__' as unknown as Finding['severity'] });
    expect(renderText(r)).toContain('[INFO]');
    expect(load(renderHtml(r))('article').first().attr('class')).toBe('info');
  });
});


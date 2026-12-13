import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { ReportSchema } from '../src/index.js';

const finding = {
  id: 'security.xmlrpc',
  group: 'security',
  severity: 'info',
  title: 'XML-RPC is enabled',
  evidence: ['/xmlrpc.php answered "XML-RPC server accepts POST requests only"'],
  why: 'Attackers use it to guess passwords at scale.',
  fix: ['Disable XML-RPC if you do not use it.'],
  effort: 'about 30 minutes',
  canFix: true,
  references: [{ label: 'Record', url: 'https://example.com/x', notices: ['notice'] }],
};

const report = {
  schemaVersion: 1,
  tool: { name: 'wp-audit', version: '0.1.0' },
  target: { url: 'https://example.com', finalUrl: 'https://example.com/' },
  scannedAt: '2026-12-12T10:00:00.000Z',
  wordpress: { detected: true, signals: ['generator meta'] },
  score: { value: 97, counts: { critical: 0, warning: 0, info: 1 } },
  findings: [finding],
  couldntTell: [{ checkId: 'security.hsts', group: 'security', reason: 'no data' }],
  detected: [{ type: 'core', slug: 'wordpress', version: '6.5', versionSource: 'generator', confidence: 'exact' }],
  caching: [],
  notes: [],
  dataFreshness: {},
};

describe('ReportSchema', () => {
  it('accepts a valid report', () => {
    expect(() => ReportSchema.parse(report)).not.toThrow();
  });

  it('accepts a null score', () => {
    expect(() => ReportSchema.parse({ ...report, score: { ...report.score, value: null } })).not.toThrow();
  });

  it('rejects a finding without evidence', () => {
    const { evidence: _evidence, ...bad } = finding;
    expect(() => ReportSchema.parse({ ...report, findings: [bad] })).toThrow();
  });

  it('matches the committed report.schema.json', () => {
    const committed = JSON.parse(readFileSync(new URL('../report.schema.json', import.meta.url), 'utf8'));
    expect(committed).toEqual(z.toJSONSchema(ReportSchema));
  });
});

import { compareVersions, compareVersionsSafe, inRange, rangeContains, type VersionRange } from '../src/data/version.js';

describe('compareVersions (PHP version_compare semantics)', () => {
  it.each([
    ['1.0', '1.0.0', -1],
    ['1.0.0', '1.0', 1],
    ['1.2.10', '1.2.9', 1],
    ['5.9.3', '5.10', -1],
    ['5.10', '5.9.3', 1],
    ['1.0.0-beta', '1.0.0-RC1', -1],
    ['1.0.0-rc1', '1.0.0', -1],
    ['1.0.0', '1.0.0-pl1', -1],
    ['1.2.3-beta1', '1.2.3', -1],
    ['2.0RC1', '2.0', -1],
    ['2.0RC1', '2.0rc1', 0],
    ['1.0.0-alpha', '1.0.0-a', 0],
    ['1.0.0-dev', '1.0.0-alpha', -1],
    ['1.0_1', '1.0.1', 0],
    ['1.0+1', '1.0.1', 0],
    ['6.4.2', '6.4.2', 0],
  ] as const)('%s vs %s -> %i', (a, b, want) => {
    expect(compareVersions(a, b)).toBe(want);
    expect(compareVersionsSafe(a, b)).toBe(want);
  });

  it('is antisymmetric on a mixed list', () => {
    const vs = ['1', '1.0', '1.0.0', '1.0.0-dev', '1.0.0-beta2', '1.0.0-RC1', '1.0.0-pl1', '1.0.1', '1.10', '1.9', '2.0RC1'];
    for (const a of vs) for (const b of vs) expect(compareVersions(a, b)).toBe(-compareVersions(b, a) || 0);
  });

  it.each(['', ' ', 'trunk', 'latest', 'v1.0', '1.0 beta', '1.0.0-<script>', 'x'.repeat(100), '1..', '.', '1234567890123.1'])(
    'unparseable %j: safe says unknown, raw throws',
    (bad) => {
      expect(compareVersionsSafe(bad, '1.0.0')).toBe('unknown');
      expect(compareVersionsSafe('1.0.0', bad)).toBe('unknown');
      expect(() => compareVersions(bad, '1.0.0')).toThrow(TypeError);
    },
  );

  it('an unknown word in an otherwise numeric version: PHP order for raw, unknown for safe', () => {
    expect(compareVersions('1.0.0-foo', '1.0.0-dev')).toBe(-1);
    expect(compareVersionsSafe('1.0.0-foo', '1.0.0')).toBe('unknown');
  });

  it('non-string input is unknown, never equal', () => {
    expect(compareVersionsSafe(undefined as unknown as string, '1.0')).toBe('unknown');
    expect(compareVersionsSafe(null as unknown as string, null as unknown as string)).toBe('unknown');
  });
});

describe('inRange', () => {
  const r: VersionRange = { from: '1.0.0', fromInclusive: true, to: '1.2.3', toInclusive: true };
  it('inclusive bounds', () => {
    expect(inRange('1.0.0', r)).toBe(true);
    expect(inRange('1.2.3', r)).toBe(true);
    expect(inRange('1.2.4', r)).toBe(false);
    expect(inRange('0.9.9', r)).toBe(false);
  });
  it('exclusive bounds', () => {
    expect(inRange('1.0.0', { ...r, fromInclusive: false })).toBe(false);
    expect(inRange('1.2.3', { ...r, toInclusive: false })).toBe(false);
  });
  it('* is unbounded', () => {
    const u: VersionRange = { from: '*', fromInclusive: true, to: '2.0', toInclusive: false };
    expect(inRange('1.9.9', u)).toBe(true);
    expect(inRange('2.0', u)).toBe(false);
    expect(inRange('0.0.1', u)).toBe(true);
    expect(inRange('99', { from: '3', fromInclusive: true, to: '*', toInclusive: true })).toBe(true);
  });
  it('1.0 and 1.0.0 are distinct under PHP rules (1.0 < 1.0.0)', () => {
    expect(inRange('1.0', { from: '1.0.0', fromInclusive: true, to: '*', toInclusive: true })).toBe(false);
  });
});

describe('rangeContains: unknown is never "not affected"', () => {
  const r: VersionRange = { from: '1.0.0', fromInclusive: true, to: '1.2.3', toInclusive: true };
  it('unparseable version -> unknown; inRange is false only as a boolean view', () => {
    expect(rangeContains('trunk', r)).toBe('unknown');
    expect(rangeContains('', r)).toBe('unknown');
    expect(inRange('trunk', r)).toBe(false);
  });
  it('unparseable bound -> unknown unless the other bound already excludes', () => {
    expect(rangeContains('1.1.0', { ...r, to: '?' })).toBe('unknown');
    expect(rangeContains('0.5', { ...r, to: '?' })).toBe(false);
    expect(rangeContains('1.1.0', { ...r, from: 'weird', to: '*' })).toBe('unknown');
  });
});

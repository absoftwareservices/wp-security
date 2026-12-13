import { cleanText, evidenceLine } from '../../src/checks/shared.js';

describe('cleanText (final fix wave M-7)', () => {
  it('strips bidi overrides, isolates and zero-width characters', () => {
    const hostile = 'a\u202Eb\u2066c\u2069d\u200Be\u200Cf\u200Dg\u2060h\uFEFFi\u202Aj\u202Dk';
    expect(cleanText(hostile, 100)).toBe('abcdefghijk');
    expect(evidenceLine(hostile)).toBe('abcdefghijk');
  });

  it('does not throw on a null-prototype object or a throwing toString', () => {
    expect(() => cleanText(Object.create(null))).not.toThrow();
    expect(cleanText(Object.create(null))).toBe('');
    expect(cleanText({ toString() { throw new Error('x'); } })).toBe('');
    expect(cleanText(Symbol('s'))).toBeTypeOf('string');
  });

  it('is idempotent and keeps the code-point-safe cap', () => {
    const s = 'x\u202E\u{1F600}'.repeat(50) + 'tail';
    const once = cleanText(s, 41);
    expect(cleanText(once, 41)).toBe(once);
    expect(once).not.toMatch(/[\ud800-\udbff]$/);
    expect(once).not.toContain('\u202E');
  });
});

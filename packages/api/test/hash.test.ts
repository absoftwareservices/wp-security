import { describe, expect, it } from 'vitest';
import { hashToken, keyedHash, randomId, randomToken } from '../src/security/hash.js';

describe('hash', () => {
  it('randomToken gives two different 43-character URL-safe values', () => {
    const a = randomToken();
    const b = randomToken();
    expect(a).toHaveLength(43);
    expect(b).toHaveLength(43);
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it('randomId defaults to 16 bytes and honours the size', () => {
    expect(randomId()).toHaveLength(22);
    expect(randomId(8)).toHaveLength(11);
  });

  it('hashToken is stable and differs from the token', () => {
    const t = randomToken();
    expect(hashToken(t)).toBe(hashToken(t));
    expect(hashToken(t)).not.toBe(t);
    expect(hashToken(t)).toMatch(/^[0-9a-f]{64}$/);
    expect(hashToken(t)).not.toBe(hashToken(randomToken()));
  });

  it('keyedHash differs by secret and is stable for one secret', () => {
    expect(keyedHash('s1', 'a@example.com')).toBe(keyedHash('s1', 'a@example.com'));
    expect(keyedHash('s1', 'a@example.com')).not.toBe(keyedHash('s2', 'a@example.com'));
    expect(keyedHash('s1', 'a@example.com')).not.toBe(keyedHash('s1', 'b@example.com'));
    expect(keyedHash('s1', 'x')).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('emailHash', () => {
  it('trims and lowercases, and is the keyed hash of "email:<address>"', async () => {
    const { emailHash, keyedHash } = await import('../src/security/hash.js');
    expect(emailHash('s'.repeat(32), '  Ada@Example.ORG ')).toBe(keyedHash('s'.repeat(32), 'email:ada@example.org'));
  });
});

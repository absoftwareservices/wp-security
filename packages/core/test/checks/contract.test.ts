import { allChecks } from '../../src/checks/registry.js';
import { CATALOGUE_IDS } from '../helpers/catalogue-ids.js';

describe('check contract', () => {
  it('has the hand-typed catalogue of 36 ids', () => {
    expect(new Set(CATALOGUE_IDS).size).toBe(36);
  });

  it('registers exactly the catalogue ids', () => {
    expect(allChecks.map((c) => c.meta.id).sort()).toEqual([...CATALOGUE_IDS].sort());
  });

  it('has unique ids', () => {
    const ids = allChecks.map((c) => c.meta.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.length).toBeGreaterThan(0);
  });

  it.each(allChecks.map((c) => [c.meta.id, c] as const))('%s follows the contract', (_id, check) => {
    const { meta } = check;
    expect(meta.id).toMatch(/^(security|speed|search|upkeep)\.[a-z0-9-]+$/);
    expect(CATALOGUE_IDS).toContain(meta.id);
    expect(meta.id.startsWith(`${meta.group}.`)).toBe(true);
    const sentences = meta.why.split(/[.!?]+(?:\s+|$)/).filter((s) => s.trim() !== '');
    expect(sentences.length).toBeGreaterThanOrEqual(1);
    expect(sentences.length).toBeLessThanOrEqual(2);
    expect(meta.fix.length).toBeGreaterThanOrEqual(1);
    expect(meta.effort.startsWith('about')).toBe(true);
    expect(meta.canFix).toBe(true);
    const text = [meta.title, meta.why, meta.effort, ...meta.fix].join('\n');
    expect(text).not.toMatch(/\b(hacked|compromised|is secure|is safe|all clear)\b/i);
  });
});

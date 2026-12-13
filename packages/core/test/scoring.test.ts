import { computeScore, WEIGHTS, type Severity } from '../src/index.js';

function make(critical: number, warning: number, info: number) {
  const out: { severity: Severity }[] = [];
  for (let i = 0; i < critical; i++) out.push({ severity: 'critical' });
  for (let i = 0; i < warning; i++) out.push({ severity: 'warning' });
  for (let i = 0; i < info; i++) out.push({ severity: 'info' });
  return out;
}

describe('computeScore', () => {
  it('uses the plan weights', () => {
    expect(WEIGHTS).toEqual({ critical: 8, warning: 3, info: 0 });
  });

  it.each([
    [0, 0, 0, 100],
    [3, 6, 5, 58],
    [0, 0, 9, 100],
    [13, 0, 0, 0],
  ])('critical %i, warning %i, info %i -> %i', (c, w, i, value) => {
    expect(computeScore(make(c, w, i)).value).toBe(value);
  });

  it('counts findings by severity', () => {
    expect(computeScore(make(3, 6, 5)).counts).toEqual({ critical: 3, warning: 6, info: 5 });
  });
});

import { describe, expect, it } from 'vitest';
import { summarize } from '../src/scans/summary.js';
import { finding, makeReport } from './report-fixture.js';

describe('summarize', () => {
  it('counts, orders by severity then report order, and keeps full finding objects', () => {
    const fs = [
      finding('w1', 'warning'),
      finding('i1', 'info'),
      finding('c1', 'critical'),
      finding('w2', 'warning'),
      finding('c2', 'critical'),
      finding('w3', 'warning'),
      finding('w4', 'warning'),
    ];
    const report = makeReport(fs, { couldntTell: [{ checkId: 'x', group: 'general', reason: 'r' }] });
    const s = summarize(report);
    expect(s.counts).toEqual({ critical: 2, warning: 4, info: 1 });
    expect(s.totalFindings).toBe(7);
    expect(s.top.map((f) => f.id)).toEqual(['c1', 'c2', 'w1']);
    expect(s.top[0]).toEqual(fs[2]);
    expect(s.couldntTellCount).toBe(1);
    expect(s.score).toBe(72);
    expect(s.wordpress).toEqual({ detected: true });
    expect(s.dataFreshness).toEqual(report.dataFreshness);
  });

  it('returns fewer than three when there are fewer findings', () => {
    expect(summarize(makeReport([finding('a', 'info'), finding('b', 'warning')])).top.map((f) => f.id)).toEqual(['b', 'a']);
    expect(summarize(makeReport([])).top).toEqual([]);
  });

  it('keeps a null score and the notes', () => {
    const s = summarize(makeReport([], { score: { value: null, counts: { critical: 0, warning: 0, info: 0 } }, notes: ['not scored because x'] }));
    expect(s.score).toBeNull();
    expect(s.notes).toEqual(['not scored because x']);
  });

  it('passes coverage through only when present', () => {
    expect('coverage' in summarize(makeReport([]))).toBe(false);
    const cov = { checksRun: 5, checksNotRun: 1, checksSkipped: 0 };
    expect(summarize(makeReport([], { coverage: cov })).coverage).toEqual(cov);
  });
});

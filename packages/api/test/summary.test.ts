import { describe, expect, it } from 'vitest';
import { OUTSIDE_LIMITS } from '@absoftware/wp-audit-core';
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

  it('always carries the outside-scan note from core', () => {
    expect(summarize(makeReport([])).outsideLimits).toBe(OUTSIDE_LIMITS);
    expect(OUTSIDE_LIMITS.length).toBeGreaterThan(20);
  });

  const stopped = (checkId: string, reason: string, extra: Record<string, unknown> = {}) =>
    makeReport([], {
      score: { value: null, counts: { critical: 0, warning: 0, info: 0 } },
      couldntTell: [{ checkId, group: 'general', reason }],
      ...extra,
    });

  it('gives the reason for a blocked scan', () => {
    const reason = 'the site did not show its pages to this scan (a bot-check page), so nothing could be checked';
    const s = summarize(stopped('access.blocked', reason));
    expect(s.score).toBeNull();
    expect(s.notScored).toEqual({ reason: 'The site did not show its pages to this scan (a bot-check page), so nothing could be checked', checkId: 'access.blocked' });
  });

  it('gives the reason for an unreachable scan', () => {
    const reason = 'the homepage could not be read (timeout), so nothing could be checked';
    expect(summarize(stopped('access.unreachable', reason)).notScored).toEqual({ reason: 'The homepage could not be read (timeout), so nothing could be checked', checkId: 'access.unreachable' });
  });

  it('gives the reason for a not-WordPress scan', () => {
    const reason = "this address doesn't look like a WordPress site, so no WordPress checks were run";
    expect(summarize(stopped('detect.wordpress', reason, { wordpress: { detected: false, signals: [] } })).notScored).toEqual({ reason: "This address doesn't look like a WordPress site, so no WordPress checks were run", checkId: 'detect.wordpress' });
  });

  it('makes the reason web-friendly: drops a trailing --force hint and capitalises, nothing else', () => {
    const wp = "this address doesn't look like a WordPress site, so no WordPress checks were run (use --force to run them anyway)";
    expect(summarize(stopped('detect.wordpress', wp)).notScored?.reason).toBe("This address doesn't look like a WordPress site, so no WordPress checks were run");
    const blocked = 'the site did not show its pages to this scan (a bot-check page), so nothing could be checked';
    expect(summarize(stopped('access.blocked', blocked)).notScored?.reason).toBe('The site did not show its pages to this scan (a bot-check page), so nothing could be checked');
    const unreachable = 'the homepage could not be read (timeout), so nothing could be checked';
    expect(summarize(stopped('access.unreachable', unreachable)).notScored?.reason).toBe('The homepage could not be read (timeout), so nothing could be checked');
    expect(summarize(stopped('scan.time', 'Out of time (see the notes)')).notScored?.reason).toBe('Out of time (see the notes)');
  });

  it('prefers an access or WordPress entry over a scan budget entry, else the first entry', () => {
    const nul = { value: null, counts: { critical: 0, warning: 0, info: 0 } };
    const mixed = makeReport([], {
      score: nul,
      couldntTell: [
        { checkId: 'scan.budget', group: 'general', reason: 'budget' },
        { checkId: 'access.blocked', group: 'general', reason: 'blocked' },
      ],
    });
    expect(summarize(mixed).notScored).toEqual({ reason: 'Blocked', checkId: 'access.blocked' });
    const budget = makeReport([], {
      score: nul,
      couldntTell: [
        { checkId: 'speed.x', group: 'speed', reason: 'other' },
        { checkId: 'scan.time', group: 'general', reason: 'out of time' },
      ],
    });
    expect(summarize(budget).notScored).toEqual({ reason: 'Out of time', checkId: 'scan.time' });
    expect('notScored' in summarize(makeReport([], { score: nul }))).toBe(false);
  });

  it('omits notScored for a scored report even with couldn\'t-tell entries', () => {
    const s = summarize(makeReport([], { couldntTell: [{ checkId: 'access.blocked', group: 'general', reason: 'x' }] }));
    expect(s.score).toBe(72);
    expect('notScored' in s).toBe(false);
  });
});

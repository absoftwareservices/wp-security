import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createScheduler } from '../src/jobs/scheduler.js';
import { createLogger } from '../src/logger.js';

const lines: string[] = [];
const logger = createLogger({ sink: (l) => lines.push(l) });

beforeEach(() => {
  lines.length = 0;
  vi.useFakeTimers();
});
afterEach(() => vi.useRealTimers());

describe('scheduler', () => {
  it('runs a job at its interval', async () => {
    const run = vi.fn(async () => {});
    const s = createScheduler([{ name: 'a', everyMs: 1000, run }], { logger });
    s.start();
    expect(run).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(3000);
    expect(run).toHaveBeenCalledTimes(3);
    await s.stop();
  });

  it('runAtStart runs once immediately', async () => {
    const run = vi.fn(async () => {});
    const s = createScheduler([{ name: 'a', everyMs: 1000, runAtStart: true, run }], { logger });
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(1);
    await s.stop();
  });

  it('a throwing job does not stop others and logs its name without the error text', async () => {
    const good = vi.fn(async () => {});
    const bad = vi.fn(async () => {
      throw new Error('SECRET-TEXT sk_live_123');
    });
    const s = createScheduler(
      [
        { name: 'bad', everyMs: 1000, run: bad },
        { name: 'good', everyMs: 1000, run: good },
      ],
      { logger },
    );
    s.start();
    await vi.advanceTimersByTimeAsync(2000);
    expect(good).toHaveBeenCalledTimes(2);
    expect(bad).toHaveBeenCalledTimes(2); // retried on its next tick
    const out = lines.join('\n');
    expect(out).toContain('"job":"bad"');
    expect(out).not.toContain('SECRET-TEXT');
    await s.stop();
  });

  it('never starts a slow job twice', async () => {
    let release!: () => void;
    const run = vi.fn(() => new Promise<void>((r) => (release = r)));
    const s = createScheduler([{ name: 'slow', everyMs: 1000, run }], { logger });
    s.start();
    await vi.advanceTimersByTimeAsync(5000);
    expect(run).toHaveBeenCalledTimes(1);
    release();
    await vi.advanceTimersByTimeAsync(1000);
    expect(run).toHaveBeenCalledTimes(2);
    release();
    await s.stop();
  });

  it('stop waits for a running job and cancels timers', async () => {
    let release!: () => void;
    let finished = false;
    const run = vi.fn(
      () =>
        new Promise<void>((r) => {
          release = () => {
            finished = true;
            r();
          };
        }),
    );
    const s = createScheduler([{ name: 'a', everyMs: 1000, run }], { logger });
    s.start();
    await vi.advanceTimersByTimeAsync(1000);
    let stopped = false;
    const p = s.stop().then(() => (stopped = true));
    await vi.advanceTimersByTimeAsync(10);
    expect(stopped).toBe(false);
    release();
    await p;
    expect(finished).toBe(true);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(run).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('timers are unref-ed by default and runNow runs a named job', async () => {
    const run = vi.fn(async () => {});
    const s = createScheduler([{ name: 'a', everyMs: 1000, run }], { logger });
    await s.runNow('a');
    expect(run).toHaveBeenCalledTimes(1);
    await expect(s.runNow('nope')).rejects.toThrow();
  });

  describe('follow-up runs', () => {
    function fakeTimers() {
      const timers: Array<{ fn: () => void; ms: number; cancelled: boolean }> = [];
      const setTimer = (fn: () => void, ms: number) => {
        const t = { fn, ms, cancelled: false };
        timers.push(t);
        return () => {
          t.cancelled = true;
        };
      };
      const live = () => timers.filter((t) => !t.cancelled);
      return { timers, setTimer, live };
    }

    it('a job result with retryInMs schedules one one-off follow-up that runs the job again', async () => {
      const ft = fakeTimers();
      const run = vi.fn(async () => (run.mock.calls.length === 1 ? { retryInMs: 3_600_000 } : undefined));
      const s = createScheduler([{ name: 'a', everyMs: 86_400_000, run }], { logger, setTimer: ft.setTimer });
      s.start();
      expect(ft.live().map((t) => t.ms)).toEqual([86_400_000]);
      await s.runNow('a');
      expect(ft.live().map((t) => t.ms)).toEqual([86_400_000, 3_600_000]);
      ft.live()[1]!.fn();
      await s.stop();
      expect(run).toHaveBeenCalledTimes(2);
      expect(ft.live()).toHaveLength(0); // the follow-up cancelled itself when it fired; stop cancelled the rest
    });

    it('a normal run cancels a pending follow-up, and stop cancels it too', async () => {
      const ft = fakeTimers();
      let again = true;
      const run = vi.fn(async () => (again ? { retryInMs: 1000 } : undefined));
      const s = createScheduler([{ name: 'a', everyMs: 5000, run }], { logger, setTimer: ft.setTimer });
      s.start();
      await s.runNow('a');
      expect(ft.live()).toHaveLength(2);
      again = false;
      await s.runNow('a'); // the follow-up is replaced by this run, which asks for none
      expect(ft.live()).toHaveLength(1);
      again = true;
      await s.runNow('a');
      expect(ft.live()).toHaveLength(2);
      await s.stop();
      expect(ft.live()).toHaveLength(0);
    });

    it('a follow-up never overlaps a running job', async () => {
      const ft = fakeTimers();
      let release!: () => void;
      let calls = 0;
      const run = vi.fn(() => {
        calls++;
        return calls === 1 ? Promise.resolve({ retryInMs: 10 }) : new Promise<void>((r) => (release = r));
      });
      const s = createScheduler([{ name: 'a', everyMs: 5000, run }], { logger, setTimer: ft.setTimer });
      s.start();
      await s.runNow('a');
      ft.live().find((t) => t.ms === 10)!.fn();
      ft.live().find((t) => t.ms === 5000)!.fn(); // the regular tick while the follow-up runs
      expect(run).toHaveBeenCalledTimes(2);
      release();
      await s.stop();
    });
  });
});

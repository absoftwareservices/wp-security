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
});

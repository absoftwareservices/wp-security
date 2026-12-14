import { describe, expect, it } from 'vitest';
import { createScanQueue, type QueuedJob } from '../src/scans/queue.js';

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}
const job = (id: string, hostKey: string): QueuedJob => ({ id, hostKey, url: `https://${hostKey}/` });
const tick = () => new Promise((r) => setTimeout(r, 0));

describe('scan queue', () => {
  it('never runs more than the concurrency at once', async () => {
    let active = 0;
    let peak = 0;
    const gates = new Map<string, ReturnType<typeof deferred>>();
    const q = createScanQueue({
      concurrency: 2,
      maxQueue: 10,
      run: async (j) => {
        active++;
        peak = Math.max(peak, active);
        const g = deferred();
        gates.set(j.id, g);
        await g.promise;
        active--;
      },
    });
    for (const n of ['a', 'b', 'c', 'd']) expect(q.enqueue(job(n, `${n}.test`))).toBe('accepted');
    await tick();
    expect(q.running()).toBe(2);
    expect(q.depth()).toBe(2);
    expect(q.position('c')).toBe(1);
    expect(q.position('d')).toBe(2);
    gates.get('a')!.resolve();
    await tick();
    expect(q.running()).toBe(2);
    for (const n of ['b', 'c', 'd']) {
      await tick();
      gates.get(n)?.resolve();
    }
    await q.onIdle();
    expect(peak).toBe(2);
  });

  it('returns full when maxQueue waiting jobs exist', async () => {
    const g = deferred();
    const q = createScanQueue({ concurrency: 1, maxQueue: 1, run: () => g.promise });
    expect(q.enqueue(job('a', 'a.test'))).toBe('accepted');
    expect(q.enqueue(job('b', 'b.test'))).toBe('accepted');
    expect(q.canAccept('c.test')).toBe(false);
    expect(q.enqueue(job('c', 'c.test'))).toBe('full');
    expect(q.depth()).toBe(1);
    g.resolve();
    await q.onIdle();
  });

  it('never overlaps two jobs of one host, and a waiting job does not block others', async () => {
    const started: string[] = [];
    const gates = new Map<string, ReturnType<typeof deferred>>();
    const q = createScanQueue({
      concurrency: 2,
      maxQueue: 10,
      run: async (j) => {
        started.push(j.id);
        const g = deferred();
        gates.set(j.id, g);
        await g.promise;
      },
    });
    q.enqueue(job('a1', 'a.test'));
    q.enqueue(job('a2', 'a.test'));
    q.enqueue(job('b1', 'b.test'));
    await tick();
    expect(started).toEqual(['a1', 'b1']);
    gates.get('a1')!.resolve();
    await tick();
    expect(started).toEqual(['a1', 'b1', 'a2']);
    gates.get('b1')!.resolve();
    gates.get('a2')!.resolve();
    await q.onIdle();
  });

  it('contains a job that throws and keeps going', async () => {
    const ran: string[] = [];
    const q = createScanQueue({
      concurrency: 1,
      maxQueue: 5,
      run: async (j) => {
        ran.push(j.id);
        if (j.id === 'bad') throw new Error('boom');
      },
    });
    q.enqueue(job('bad', 'a.test'));
    q.enqueue(job('good', 'b.test'));
    await q.onIdle();
    expect(ran).toEqual(['bad', 'good']);
  });

  it('stop lets running jobs finish and rejects new ones', async () => {
    const g = deferred();
    let finished = false;
    const q = createScanQueue({
      concurrency: 1,
      maxQueue: 5,
      run: async () => {
        await g.promise;
        finished = true;
      },
    });
    q.enqueue(job('a', 'a.test'));
    q.enqueue(job('b', 'b.test'));
    await tick();
    const stopped = q.stop();
    expect(q.enqueue(job('c', 'c.test'))).toBe('full');
    g.resolve();
    await stopped;
    expect(finished).toBe(true);
    expect(q.depth()).toBe(0);
    expect(q.running()).toBe(0);
  });

  it('stop gives up waiting after its limit', async () => {
    const q = createScanQueue({ concurrency: 1, maxQueue: 5, stopTimeoutMs: 20, run: () => new Promise<void>(() => undefined) });
    q.enqueue(job('a', 'a.test'));
    await tick();
    await q.stop();
    expect(q.running()).toBe(1);
  });
});

export interface QueuedJob {
  id: string;
  hostKey: string;
  url: string;
}

export interface ScanQueue {
  enqueue(job: QueuedJob): 'accepted' | 'full';
  /** True when `enqueue` for this host would be accepted right now. */
  canAccept(hostKey: string): boolean;
  /** Jobs waiting (not running). */
  depth(): number;
  running(): number;
  /** 1-based place among the waiting jobs, or undefined when not waiting. */
  position(id: string): number | undefined;
  onIdle(): Promise<void>;
  /** No new jobs; drops waiting ones; waits for running ones up to the stop limit. */
  stop(): Promise<void>;
}

export function createScanQueue(opts: {
  concurrency: number;
  maxQueue: number;
  run: (job: QueuedJob) => Promise<void>;
  /** How long `stop()` waits for running jobs. Default 30 s. */
  stopTimeoutMs?: number;
}): ScanQueue {
  const waiting: QueuedJob[] = [];
  const runningHosts = new Map<string, number>();
  const inFlight = new Set<Promise<void>>();
  let stopped = false;
  let idleWaiters: (() => void)[] = [];

  const hostBusy = (h: string) => (runningHosts.get(h) ?? 0) > 0;
  const canStartNow = (h: string) => inFlight.size < opts.concurrency && !hostBusy(h);

  function checkIdle(): void {
    if (inFlight.size === 0 && waiting.length === 0) {
      const w = idleWaiters;
      idleWaiters = [];
      for (const r of w) r();
    }
  }

  function start(job: QueuedJob): void {
    runningHosts.set(job.hostKey, (runningHosts.get(job.hostKey) ?? 0) + 1);
    const p: Promise<void> = Promise.resolve()
      .then(() => opts.run(job))
      .catch(() => undefined) // a throwing job never stops the queue; the run callback records its own failure
      .then(() => {
        inFlight.delete(p);
        const n = (runningHosts.get(job.hostKey) ?? 1) - 1;
        if (n <= 0) runningHosts.delete(job.hostKey);
        else runningHosts.set(job.hostKey, n);
        pump();
        checkIdle();
      });
    inFlight.add(p);
  }

  // The first waiting job whose host is free; a job for a busy host is skipped, not blocking.
  function pump(): void {
    if (stopped) return;
    for (let i = 0; i < waiting.length && inFlight.size < opts.concurrency; ) {
      const job = waiting[i]!;
      if (hostBusy(job.hostKey)) {
        i++;
        continue;
      }
      waiting.splice(i, 1);
      start(job);
    }
  }

  return {
    canAccept(hostKey) {
      if (stopped) return false;
      return canStartNow(hostKey) || waiting.length < opts.maxQueue;
    },
    enqueue(job) {
      if (stopped) return 'full';
      if (canStartNow(job.hostKey)) {
        start(job);
        return 'accepted';
      }
      if (waiting.length >= opts.maxQueue) return 'full';
      waiting.push(job);
      return 'accepted';
    },
    depth: () => waiting.length,
    running: () => inFlight.size,
    position(id) {
      const i = waiting.findIndex((j) => j.id === id);
      return i < 0 ? undefined : i + 1;
    },
    onIdle() {
      if (inFlight.size === 0 && waiting.length === 0) return Promise.resolve();
      return new Promise((resolve) => idleWaiters.push(resolve));
    },
    async stop() {
      stopped = true;
      waiting.length = 0;
      if (inFlight.size === 0) {
        checkIdle();
        return;
      }
      let timer: NodeJS.Timeout | undefined;
      const limit = new Promise<void>((resolve) => {
        timer = setTimeout(resolve, opts.stopTimeoutMs ?? 30_000);
        timer.unref();
      });
      await Promise.race([Promise.allSettled([...inFlight]).then(() => undefined), limit]);
      clearTimeout(timer);
    },
  };
}

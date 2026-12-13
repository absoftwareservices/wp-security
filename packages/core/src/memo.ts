export type Memo = <T>(key: string, produce: () => Promise<T>) => Promise<T>;

/** One run per key: every caller with the same key shares the first call's promise (including a rejection). */
export function createMemo(): Memo {
  const cache = new Map<string, Promise<unknown>>();
  return <T>(key: string, produce: () => Promise<T>): Promise<T> => {
    const hit = cache.get(key);
    if (hit) return hit as Promise<T>;
    const p = produce();
    cache.set(key, p);
    return p;
  };
}

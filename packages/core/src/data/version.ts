/**
 * WordPress-style version comparison, PHP `version_compare` semantics.
 *
 * Two entry points:
 *  - compareVersions: the raw PHP ordering. Throws TypeError on something that is not a version at all
 *    (empty, not starting with a digit such as 'trunk', odd characters, too long), so a caller can never
 *    get an "equal" or "older" guess out of garbage.
 *  - compareVersionsSafe: the same ordering, but returns 'unknown' for anything unparseable on either
 *    side, including a word PHP does not know (e.g. '1.0-foo'). Everything that makes a verdict uses this.
 */

export type Comparison = -1 | 0 | 1;

export interface VersionRange {
  from: string;
  fromInclusive: boolean;
  to: string;
  toInclusive: boolean;
} // '*' = unbounded

export const MAX_VERSION_LENGTH = 64;
const MAX_PARTS = 20;
const MAX_NUMBER_DIGITS = 9; // stays exact in a double

type Part = { kind: 'num'; n: number } | { kind: 'word'; rank: number; known: boolean };

// PHP's special forms: dev < alpha = a < beta = b < RC = rc < (a number) < pl = p; unknown words below dev.
const WORD_RANK: Record<string, number> = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, '#': 4, pl: 5, p: 5 };
const NUMBER_RANK = 4;
const UNKNOWN_WORD_RANK = -6;

/** undefined = not a version. `strict` also rejects words PHP does not know. */
function parse(v: unknown, strict: boolean): Part[] | undefined {
  if (typeof v !== 'string' || v.length === 0 || v.length > MAX_VERSION_LENGTH) return undefined;
  if (!/^[0-9][0-9A-Za-z._+-]*$/.test(v)) return undefined;
  const canon = v
    .replace(/[_+-]/g, '.')
    .replace(/(\d)([A-Za-z])/g, '$1.$2')
    .replace(/([A-Za-z])(\d)/g, '$1.$2');
  const raw = canon.split('.');
  if (raw.length > MAX_PARTS || raw.some((p) => p === '')) return undefined;
  const parts: Part[] = [];
  for (const p of raw) {
    if (/^\d+$/.test(p)) {
      if (p.length > MAX_NUMBER_DIGITS) return undefined;
      parts.push({ kind: 'num', n: Number(p) });
    } else {
      const rank = WORD_RANK[p.toLowerCase()];
      if (rank === undefined) {
        if (strict) return undefined;
        parts.push({ kind: 'word', rank: UNKNOWN_WORD_RANK, known: false });
      } else parts.push({ kind: 'word', rank, known: true });
    }
  }
  return parts;
}

const sign = (n: number): Comparison => (n < 0 ? -1 : n > 0 ? 1 : 0);
const rankOf = (p: Part): number => (p.kind === 'num' ? NUMBER_RANK : p.rank);

function comparePart(a: Part, b: Part): Comparison {
  if (a.kind === 'num' && b.kind === 'num') return sign(a.n - b.n);
  return sign(rankOf(a) - rankOf(b));
}

function compareParts(a: Part[], b: Part[]): Comparison {
  const common = Math.min(a.length, b.length);
  for (let i = 0; i < common; i++) {
    const c = comparePart(a[i]!, b[i]!);
    if (c !== 0) return c;
  }
  if (a.length === b.length) return 0;
  // The longer one continues: a number makes it greater, a special form is compared with "#" (a number).
  const longer = a.length > b.length ? a : b;
  const next = longer[common]!;
  const c: Comparison = next.kind === 'num' ? 1 : sign(next.rank - NUMBER_RANK);
  return a.length > b.length ? c : (-c as Comparison);
}

/**
 * WARNING: throws TypeError on non-versions. Never call with site-derived strings: use
 * compareVersionsSafe, which returns 'unknown' instead.
 */
export function compareVersions(a: string, b: string): Comparison {
  const pa = parse(a, false);
  const pb = parse(b, false);
  if (!pa || !pb) throw new TypeError('Unparseable version');
  return compareParts(pa, pb);
}

export function compareVersionsSafe(a: string, b: string): Comparison | 'unknown' {
  const pa = parse(a, true);
  const pb = parse(b, true);
  if (!pa || !pb) return 'unknown';
  return compareParts(pa, pb);
}

/** Bound text the index may hold: '*' (unbounded), a version-looking string, or '?' (unreadable in the feed). */
export const RANGE_BOUND_RE = /^(?:\*|\?|[0-9A-Za-z._+-]{1,64})$/;

/** true/false when decidable; 'unknown' when the version or a bound that matters cannot be parsed. */
export function rangeContains(version: string, range: VersionRange): boolean | 'unknown' {
  const lower = range.from === '*' ? true : bound(compareVersionsSafe(version, range.from), range.fromInclusive, 'lower');
  const upper = range.to === '*' ? true : bound(compareVersionsSafe(version, range.to), range.toInclusive, 'upper');
  // A definite "outside" on either side beats an unknown on the other.
  if (lower === false || upper === false) return false;
  if (lower === 'unknown' || upper === 'unknown') return 'unknown';
  return true;
}

function bound(c: Comparison | 'unknown', inclusive: boolean, side: 'lower' | 'upper'): boolean | 'unknown' {
  if (c === 'unknown') return 'unknown';
  if (c === 0) return inclusive;
  return side === 'lower' ? c > 0 : c < 0;
}

/**
 * WARNING: returns false when the answer is unknown. Checks MUST use rangeContains and map 'unknown'
 * to "couldn't tell"; false here does not mean "not affected".
 */
export function inRange(version: string, range: VersionRange): boolean {
  return rangeContains(version, range) === true;
}

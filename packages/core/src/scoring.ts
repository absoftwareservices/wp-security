import type { Severity } from './types.js';

export const WEIGHTS: Record<Severity, number> = { critical: 8, warning: 3, info: 0 };

export function computeScore(findings: ReadonlyArray<{ severity: Severity }>): {
  value: number;
  counts: Record<Severity, number>;
} {
  const counts: Record<Severity, number> = { critical: 0, warning: 0, info: 0 };
  let penalty = 0;
  for (const f of findings) {
    counts[f.severity] += 1;
    penalty += WEIGHTS[f.severity];
  }
  return { value: Math.min(100, Math.max(0, 100 - penalty)), counts };
}

import type { DetectedExtension } from '../detect/extensions.js';
import type { DirectoryEntry } from '../data/wporg.js';
import { mapLimit } from '../util/map-limit.js';
import type { CheckContext } from './types.js';

/** Text that came from the scanned site or a feed is data: control characters become spaces and the length is capped. */
export function cleanText(s: unknown, max = 100): string {
  return String(s)
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

export const MAX_EVIDENCE = 300;
/** One evidence line: cleaned and capped at 300 characters. */
export const evidenceLine = (s: unknown): string => cleanText(s, MAX_EVIDENCE);

export const noun = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`;

/** Placeholder entries (slug starts with "(") stand for extensions seen but never looked up. */
export const isPlaceholder = (e: DetectedExtension): boolean => e.slug.startsWith('(');

/** How many extensions a placeholder stands for: its reason starts with a count ("3 plugin folders ...", "5 more plugins ..."), else 1. */
function placeholderCount(e: DetectedExtension): number {
  const m = /^(\d{1,6})\s/.exec(e.unresolvedReason ?? '');
  return m ? Number(m[1]) : 1;
}

/** "couldn't tell" text for placeholder entries of one type, or undefined when there are none. Never looks anything up. */
export function placeholderNote(list: DetectedExtension[], type: 'plugin' | 'theme'): string | undefined {
  const ph = list.filter((e) => e.type === type && isPlaceholder(e));
  if (ph.length === 0) return undefined;
  const n = ph.reduce((sum, e) => sum + placeholderCount(e), 0);
  const reasons = [...new Set(ph.map((e) => cleanText(e.unresolvedReason ?? 'not checked', 80)))];
  return evidenceLine(`${noun(n, type)} could not be checked (${reasons.join('; ')})`);
}

export function describeVersionSource(item: { versionSource?: string; confidence?: string }): string {
  const how =
    item.versionSource === 'readme'
      ? "readme.txt stable tag, the author's stable tag"
      : item.versionSource === 'style'
        ? 'style.css header'
        : item.versionSource === 'asset'
          ? 'inferred from page asset versions'
          : item.versionSource === 'generator'
            ? 'generator tag'
            : item.versionSource === 'feed'
              ? 'site feed'
              : item.versionSource === 'opml'
                ? 'links file'
                : 'detected';
  return item.confidence === 'inferred' ? `${how}; low confidence` : how;
}

export interface PluginLookup {
  ext: DetectedExtension;
  entry: DirectoryEntry;
}

/** One wordpress.org directory lookup per real plugin (never placeholders), shared between checks through the memo. */
export function lookupPlugins(ctx: CheckContext): Promise<PluginLookup[]> {
  return ctx.memo('wporg:plugins', async () => {
    const real = ctx.detected.plugins.filter((p) => !isPlaceholder(p));
    return mapLimit(real, 5, async (ext) => ({ ext, entry: await ctx.data.wporg.plugin(ext.slug) }));
  });
}

/** "couldn't tell" text for directory lookups that failed, or undefined when none did. */
export function lookupFailureNote(lookups: PluginLookup[]): string | undefined {
  const failed = lookups.flatMap((l) => (l.entry.status === 'error' ? [l.entry.reason] : []));
  if (failed.length === 0) return undefined;
  const reasons = [...new Set(failed.map((r) => cleanText(r, 60)))].slice(0, 3);
  return evidenceLine(`wordpress.org could not be reached for ${noun(failed.length, 'plugin')} (${reasons.join('; ')})`);
}

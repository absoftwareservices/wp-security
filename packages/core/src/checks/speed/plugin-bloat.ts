import { cleanText, evidenceLine, isPlaceholder, placeholderNote, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

const BUILDERS: { name: string; test: (type: string, slug: string, urls: string[]) => boolean }[] = [
  { name: 'Elementor', test: (t, s, u) => s.startsWith('elementor') || u.some((x) => /\/plugins\/elementor(-pro)?\//i.test(x)) },
  { name: 'Divi', test: (t, s, u) => s === 'divi' || s === 'divi-builder' || u.some((x) => /\/themes\/divi\//i.test(x)) },
  { name: 'WPBakery', test: (t, s) => s === 'js_composer' || s === 'js-composer' },
  { name: 'Beaver Builder', test: (t, s) => s === 'bb-plugin' || s.startsWith('beaver-builder') },
];

/** The file's address without query or fragment, lower-cased, when it is a .css or .js file. */
function assetKey(u: string): string | undefined {
  const path = u.split(/[?#]/, 1)[0] ?? '';
  return /\.(css|js)$/i.test(path) ? path.toLowerCase() : undefined;
}

export const check: Check = {
  meta: {
    id: 'speed.plugin-bloat',
    group: 'speed',
    title: 'Plugins load many script and style files on the homepage',
    why: 'Each plugin file is another request the browser must make, so many of them add up to a slower page.',
    fix: [
      'Deactivate and delete plugins you do not use, and look for lighter alternatives for the heaviest ones.',
      'A performance plugin can combine or delay files; test the site carefully afterwards.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const files = new Set<string>();
    for (const p of ctx.detected.plugins) {
      if (isPlaceholder(p)) continue;
      for (const u of p.assetUrls) {
        const k = typeof u === 'string' ? assetKey(u) : undefined;
        if (k) files.add(k);
      }
    }
    const all = [...ctx.detected.plugins, ...ctx.detected.themes].filter((e) => !isPlaceholder(e));
    const builders = BUILDERS.filter((b) => all.some((e) => b.test(e.type, cleanText(e.slug, 64).toLowerCase(), e.assetUrls))).map((b) => b.name);
    const n = files.size;
    const severity = n >= 25 ? 'warning' : n >= 15 || builders.length > 0 ? 'info' : undefined;
    if (!severity) {
      const note = placeholderNote(ctx.detected.plugins, 'plugin');
      return note ? { findings: [], couldntTell: [evidenceLine(`${note}, so the number of plugin files may be higher than counted`)] } : { findings: [] };
    }
    const evidence: string[] = [];
    const unchecked = placeholderNote(ctx.detected.plugins, 'plugin');
    if (n >= 15) evidence.push(evidenceLine(`${n} separate plugin script and style files load on the homepage${unchecked ? ' (at least; some plugins could not be checked)' : ''}`));
    if (builders.length > 0) {
      evidence.push(evidenceLine(`a page builder (${builders.join(', ')}) is in use; page builders load their own scripts and styles, which can add to page weight`));
    }
    return { findings: [{ severity, evidence }] };
  },
};

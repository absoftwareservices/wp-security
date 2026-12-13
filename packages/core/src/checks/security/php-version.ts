import { phpSupport } from '../../data/php-support.js';
import { evidenceLine, snapshotBlockNote, snapshotHeader } from '../shared.js';
import type { Check } from '../types.js';

const YEAR_MS = 365 * 86_400_000;
/** Only digits are kept from the header, so nothing hostile can pass through. */
const PHP_RE = /\bPHP\/(\d{1,3})\.(\d{1,3})/i;

export const check: Check = {
  meta: {
    id: 'security.php-version',
    group: 'security',
    title: 'The site runs on a PHP version that no longer gets fixes',
    why: 'PHP versions past their end of life stop receiving security fixes, so any newly found problem stays open. The version is visible to anyone in the response headers.',
    fix: [
      'In your hosting control panel, switch the site to a current PHP version (check the plugins and theme support it first).',
      'Take a backup before switching, then check the site and the dashboard afterwards.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    let source: string | undefined;
    let m: RegExpExecArray | null = null;
    for (const [name, label] of [['x-powered-by', 'X-Powered-By'], ['server', 'Server']] as const) {
      const hit = PHP_RE.exec(snapshotHeader(ctx, name) ?? '');
      if (hit) {
        m = hit;
        source = label;
        break;
      }
    }
    if (!m) return { findings: [], couldntTell: ['the PHP version is not visible from outside (no PHP version in the response headers)'] };

    const branch = `${m[1]}.${m[2]}`;
    const st = phpSupport(branch, ctx.now);
    if (st.status === 'unknown') return { findings: [], couldntTell: [evidenceLine(`PHP ${branch} is not in the support table, so it could not be judged`)] };
    if (st.status !== 'eol') return { findings: [] };
    if (st.eolDate === undefined) {
      return { findings: [{ severity: 'critical', evidence: [evidenceLine(`${source} shows PHP ${branch}, which ended support long ago`)] }] };
    }
    const ended = new Date(`${st.eolDate}T00:00:00Z`);
    const over = ctx.now.getTime() - ended.getTime() >= YEAR_MS;
    return { findings: [{ severity: over ? 'critical' : 'warning', evidence: [evidenceLine(`${source} shows PHP ${branch}, whose security support ended on ${st.eolDate}`)] }] };
  },
};

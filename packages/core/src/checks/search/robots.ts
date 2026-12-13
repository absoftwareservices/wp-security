import { evidenceLine, getRobots, snapshotBlockNote } from '../shared.js';
import { classifyRobots } from './robots-rules.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'search.robots',
    group: 'search',
    title: 'The site has no robots.txt file',
    why: 'A robots.txt file tells search engines which parts of the site to skip and where the sitemap is. Without one, crawlers use their own defaults.',
    fix: [
      'In WordPress, open Settings, then Reading, and check that the search engine visibility box is not ticked.',
      'WordPress normally serves a virtual robots.txt on its own; if yours is missing, ask your host or check for a plugin or server rule that blocks it.',
      'Open yoursite.com/robots.txt in a browser to confirm it shows plain text.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const url = new URL('/robots.txt', ctx.target.url).href;
    const answer = await getRobots(ctx);
    const { state } = classifyRobots(answer);
    if (state === 'file') return { findings: [] };
    if (state === 'unknown') {
      const why = answer.status === 0 ? 'the request failed or was not answered normally' : `it answered HTTP ${answer.status}`;
      return { findings: [], couldntTell: [evidenceLine(`${url} could not be read (${why})`)] };
    }
    const what = answer.status === 200 ? 'answered with something that is not a robots file' : `answered HTTP ${answer.status}`;
    return { findings: [{ severity: 'info', evidence: [evidenceLine(`${url} ${what}`)] }] };
  },
};

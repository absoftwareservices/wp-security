import { siteUrl } from '../../target.js';
import { cleanText, evidenceLine, getNotFound, NOT_FOUND_PATH, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'search.not-found-status',
    group: 'search',
    title: 'Pages that do not exist answer as if they do',
    why: 'When a made-up address returns "200 OK" instead of "404 Not Found", search engines can treat error pages as real pages. That wastes their attention on pages that are not there.',
    fix: [
      'Check whether a plugin or rule redirects or rewrites every unknown address to a normal page.',
      'Make sure your theme has a 404 template that sends a real 404 status.',
      'Open an address that cannot exist and check that the page says so and the status is 404 (browser developer tools show this).',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const { status } = await getNotFound(ctx);
    if (status === 404 || status === 410) return { findings: [] };
    const path = cleanText(siteUrl(ctx.target, NOT_FOUND_PATH).pathname, 120);
    if (status === 200) {
      return { findings: [{ severity: 'warning', evidence: [evidenceLine(`${path} does not exist but answered HTTP 200 instead of 404`)] }] };
    }
    const why =
      status === 0
        ? 'the request failed, was rate-limited or redirected, or the request budget ran out'
        : `it answered HTTP ${status}, which may be a firewall or login wall rather than the site's own not-found page`;
    return { findings: [], couldntTell: [evidenceLine(`a made-up page address (${path}) could not be tested (${why})`)] };
  },
};

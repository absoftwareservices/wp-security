import { siteUrl } from '../../target.js';
import { evidenceLine, noun, probeUrl, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

/** Counts entries with a string `slug`; never returns the names. Falls back to counting on a cut-off body. */
function countUsernames(body: string, truncated: boolean): number {
  if (!truncated) {
    try {
      const parsed: unknown = JSON.parse(body);
      if (Array.isArray(parsed)) {
        return parsed.filter((u) => typeof u === 'object' && u !== null && typeof (u as { slug?: unknown }).slug === 'string').length;
      }
      return 0;
    } catch {
      return 0;
    }
  }
  return (body.match(/"slug"\s*:\s*"/g) ?? []).length;
}

export const check: Check = {
  meta: {
    id: 'security.user-enumeration',
    group: 'security',
    title: 'Usernames can be listed by anyone',
    why: 'Visitors can see the login names of your users. That gives password-guessing bots half of what they need.',
    fix: [
      'Restrict the public users list in the REST API (a security plugin setting, or a short snippet from your developer).',
      'Make sure no account uses its username as its public display name.',
      'Use strong, unique passwords and two-step login for every account.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const evidence: string[] = [];
    let failed = false;

    const restUrl = siteUrl(ctx.target, 'wp-json/wp/v2/users');
    const rest = await probeUrl(ctx, restUrl.href, 200_000);
    if (rest.kind === 'unknown') failed = true;
    else if (rest.kind === 'answer' && rest.res.status === 200) {
      const n = countUsernames(rest.res.body, rest.res.truncated);
      if (n > 0) evidence.push(evidenceLine(`${restUrl.pathname} lists ${noun(n, 'username')}`));
    }

    const authorUrl = siteUrl(ctx.target, '?author=1');
    const author = await probeUrl(ctx, authorUrl.href, 4096, { allowRedirect: true });
    if (author.kind === 'unknown') failed = true;
    else if (author.kind === 'answer') {
      const path = new URL(author.res.finalUrl).pathname;
      if (author.res.redirects.length > 0 && /\/author\/[^/]+\/?$/.test(path)) {
        evidence.push(evidenceLine(`${authorUrl.pathname}?author=1 redirects to an author page named after a username`));
      }
    }

    if (evidence.length > 0) return { findings: [{ severity: 'warning', evidence }] };
    return failed ? { findings: [], couldntTell: ['usernames could not be checked: a request to the site failed'] } : { findings: [] };
  },
};

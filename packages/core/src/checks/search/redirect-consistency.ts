import { isIP } from 'node:net';
import { FetchError } from '../../net/safe-fetcher.js';
import { cleanText, evidenceLine, finalUrlOf, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

export const check: Check = {
  meta: {
    id: 'search.redirect-consistency',
    group: 'search',
    title: 'The site answers on both www and non-www addresses',
    why: 'When both example.com and www.example.com show the site without one redirecting to the other, search engines may see two copies of every page. Choosing one and redirecting the other keeps the listing in one place.',
    fix: [
      'Decide whether the site address should have www or not.',
      'In WordPress, open Settings, then General, and set both addresses to your choice.',
      'Add a permanent (301) redirect from the other version at your host or with a redirect plugin.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const final = finalUrlOf(ctx);
    if (!final) return { findings: [], couldntTell: ['the final address of the home page could not be read'] };

    const host = ctx.target.url.hostname;
    const ipLike = isIP(host.replace(/^\[|\]$/g, '')) !== 0;
    const labels = host.split('.');
    const isWww = host.startsWith('www.');
    // Only the plain shapes are compared: example.com <-> www.example.com. Other shapes (subdomains, co.uk, IPs) are not guessed.
    if (ipLike || host === 'localhost' || (!isWww && labels.length !== 2) || (isWww && labels.length < 3)) {
      return { findings: [], couldntTell: [evidenceLine(`the host ${cleanText(host, 80)} is not a plain example.com or www.example.com shape, so www and non-www were not compared`)] };
    }
    // The requested host already redirected somewhere else: there is a redirect, nothing to compare.
    if (final.hostname !== host) return { findings: [] };

    const other = isWww ? host.slice(4) : `www.${host}`;
    const url = `${ctx.target.url.protocol}//${other}${ctx.target.url.pathname}`;
    let res;
    try {
      res = await ctx.fetcher.fetch(url, { maxBytes: 4096 });
    } catch (e) {
      // A name that does not exist is not a second copy of the site; any other failure proves nothing.
      if (e instanceof FetchError && e.kind === 'dns') return { findings: [] };
      return { findings: [], couldntTell: [evidenceLine(`${cleanText(other, 80)} could not be reached to compare it with ${cleanText(host, 80)}`)] };
    }
    if (res.status === 200) {
      let landedOn: string | undefined;
      try {
        landedOn = new URL(res.finalUrl).hostname;
      } catch {
        return { findings: [], couldntTell: [evidenceLine(`the answer from ${cleanText(other, 80)} could not be read`)] };
      }
      // Where each host LANDED is what matters: a same-host hop (http to https, trailing slash) does not make them one site.
      if (landedOn === other) {
        return {
          findings: [{ severity: 'warning', evidence: [evidenceLine(`both ${cleanText(host, 80)} and ${cleanText(other, 80)} answer HTTP 200 with no redirect between them`)] }],
        };
      }
      return { findings: [] };
    }
    if (res.status === 403 || res.status === 429 || res.status >= 500 || res.status === 401) {
      return { findings: [], couldntTell: [evidenceLine(`${cleanText(other, 80)} answered HTTP ${res.status}, so it could not be compared with ${cleanText(host, 80)}`)] };
    }
    return { findings: [] };
  },
};

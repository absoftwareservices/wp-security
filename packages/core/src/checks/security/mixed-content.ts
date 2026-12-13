import { cleanText, evidenceLine, finalUrlOf, snapshotBlockNote } from '../shared.js';
import type { Check } from '../types.js';

/** Subresource attributes that load content into the page (links and anchors are not loads). */
const SELECTORS: [string, string][] = [
  ['script[src]', 'src'],
  ['link[rel~="stylesheet"][href]', 'href'],
  ['img[src]', 'src'],
  ['iframe[src]', 'src'],
  ['frame[src]', 'src'],
  ['video[src]', 'src'],
  ['audio[src]', 'src'],
  ['source[src]', 'src'],
  ['video[poster]', 'poster'],
  ['embed[src]', 'src'],
  ['object[data]', 'data'],
];
const MAX_HOSTS_SHOWN = 5;

export const check: Check = {
  meta: {
    id: 'security.mixed-content',
    group: 'security',
    title: 'Some page content still loads over plain http',
    why: 'An https page that pulls in scripts, styles or images over http lets anyone on the network alter them. Browsers may block those parts or show a warning.',
    fix: [
      'In WordPress, open Settings, then General, and make sure both addresses start with https://.',
      'Update old links in posts, widgets and theme settings from http:// to https:// (a search-and-replace plugin can do this).',
      'Reload the home page and check the browser console for remaining mixed-content messages.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const final = finalUrlOf(ctx);
    if (!final) return { findings: [], couldntTell: ['the final address of the homepage could not be read'] };
    if (final.protocol !== 'https:') return { findings: [] };
    if (ctx.snapshot.notHtml) return { findings: [], couldntTell: ['the homepage is not an HTML page, so its content could not be read'] };

    const $ = ctx.snapshot.$;
    let count = 0;
    const hosts: string[] = [];
    for (const [selector, attr] of SELECTORS) {
      $(selector).each((_i, el) => {
        const v = $(el).attr(attr);
        if (typeof v !== 'string' || !/^\s*http:\/\//i.test(v)) return;
        count++;
        try {
          const h = cleanText(new URL(v.trim()).hostname, 80);
          if (h !== '' && !hosts.includes(h)) hosts.push(h);
        } catch {
          // unparseable: still counted, no host to show
        }
      });
    }
    if (count === 0) {
      if (ctx.snapshot.truncated) return { findings: [], couldntTell: ['only the first part of the homepage was read, so later content was not checked'] };
      return { findings: [] };
    }
    const shown = hosts.slice(0, MAX_HOSTS_SHOWN).join(', ');
    const more = hosts.length > MAX_HOSTS_SHOWN ? `, and ${hosts.length - MAX_HOSTS_SHOWN} more` : '';
    const noun = count === 1 ? 'resource loads' : 'resources load';
    return { findings: [{ severity: 'warning', evidence: [evidenceLine(`${count} ${noun} over http:// (from ${shown}${more})`)] }] };
  },
};

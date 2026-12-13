import { lighthouseOpportunityCheck } from './lighthouse-opportunity.js';

export const check = lighthouseOpportunityCheck({
  id: 'speed.render-blocking',
  match: /render-blocking/,
  unit: 'ms',
  warningAt: 500,
  infoAt: 200,
  meta: {
    title: 'Scripts and styles delay the first paint',
    why: 'Files the browser must load before it can show anything hold the page back, so visitors wait longer for the first view.',
    fix: [
      'Load non-essential scripts with defer or async, and inline only the small amount of CSS the top of the page needs.',
      'A caching or performance plugin can often do this for you; test the site afterwards.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
});

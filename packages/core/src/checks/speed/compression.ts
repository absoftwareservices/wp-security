import { lighthouseOpportunityCheck } from './lighthouse-opportunity.js';

export const check = lighthouseOpportunityCheck({
  id: 'speed.compression',
  match: /compress/,
  unit: 'bytes',
  warningAt: 50 * 1024,
  meta: {
    title: 'Text files are sent without compression',
    why: 'Pages, scripts and styles can be sent compressed, which makes them much smaller to download; this site sends some of them uncompressed.',
    fix: ['Turn on gzip or Brotli compression at your host or web server, or with a caching plugin.', 'Ask your host if you are unsure; it is usually a setting rather than a code change.'],
    effort: 'about 30 minutes',
    canFix: true,
  },
});

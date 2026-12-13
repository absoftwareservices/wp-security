import { lighthouseOpportunityCheck } from './lighthouse-opportunity.js';

export const check = lighthouseOpportunityCheck({
  id: 'speed.images',
  match: /image/,
  unit: 'bytes',
  warningAt: 200 * 1024,
  infoAt: 50 * 1024,
  meta: {
    title: 'Images could be much smaller',
    why: 'Large or unoptimised images are often the biggest part of a page, and they make it slower to load, especially on a phone.',
    fix: [
      'Compress images and serve modern formats such as WebP or AVIF, with an image optimisation plugin or your host.',
      'Resize images to the size they are shown at, and lazy-load those below the first screen.',
    ],
    effort: 'about 1 hour',
    canFix: true,
  },
});

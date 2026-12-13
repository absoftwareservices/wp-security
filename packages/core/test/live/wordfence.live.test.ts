import { buildIndex, type BuildStats } from '../../src/data/vuln-index.js';
import { fetchWordfenceFeed } from '../../src/data/wordfence-feed.js';

// Opt-in: WP_AUDIT_LIVE=1 and WORDFENCE_API_KEY (a free personal key is enough for development).
// Downloads the real Production feed. The field names in the sample fixture are UNVERIFIED until this has run once.
describe.skipIf(!process.env.WP_AUDIT_LIVE || !process.env.WORDFENCE_API_KEY)('Wordfence Intelligence feed (live)', () => {
  it('builds a slim index from the real feed within the memory budget', async () => {
    const stream = await fetchWordfenceFeed(process.env.WORDFENCE_API_KEY!);
    let peak = 0;
    const timer = setInterval(() => {
      peak = Math.max(peak, process.memoryUsage().rss);
    }, 200);
    const stats: BuildStats = { recordsSeen: 0, recordsIndexed: 0, skipped: {} };
    let index;
    try {
      index = await buildIndex(stream, new Date(), stats);
    } finally {
      clearInterval(timer);
    }
    peak = Math.max(peak, process.memoryUsage().rss);
    // Skip counts are printed so a field-name drift shows up as a wall of 'invalid-record' / 'no-notice'.
    console.log('feed stats', JSON.stringify(stats));
    const all = Object.values(index.records).flat();
    expect(all.length).toBeGreaterThan(1000);
    for (const r of all) {
      expect(r.ranges.length).toBeGreaterThan(0);
      expect(r.recordLink).toMatch(/^https:\/\/www\.wordfence\.com\/threat-intel\/vulnerabilities\//);
      expect(r.noticeRefs.length).toBeGreaterThan(0);
    }
    expect(index.notices.some((n) => n.holder === 'defiant')).toBe(true);
    expect(JSON.stringify(index)).not.toContain(process.env.WORDFENCE_API_KEY!);
    expect(peak).toBeLessThan(300 * 1024 * 1024);
  }, 15 * 60_000);
});

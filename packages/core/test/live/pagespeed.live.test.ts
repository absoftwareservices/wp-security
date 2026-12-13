import { createPageSpeedClient } from '../../src/data/pagespeed.js';

// Opt-in: WP_AUDIT_LIVE=1. Calls the real PageSpeed Insights API (slow: ~10-30 s).
// Optional: PAGESPEED_API_KEY (your own key) if the keyless quota is exhausted.
// WP_AUDIT_LIVE_PSI_URL: a site you own (default https://wordpress.org/).
describe.skipIf(!process.env.WP_AUDIT_LIVE)('PageSpeed Insights (live)', () => {
  it('returns a plausible summary', async () => {
    const c = createPageSpeedClient({ apiKey: process.env.PAGESPEED_API_KEY });
    const s = await c.run(process.env.WP_AUDIT_LIVE_PSI_URL ?? 'https://wordpress.org/');
    expect(s.score).toBeGreaterThanOrEqual(0);
    expect(s.score).toBeLessThanOrEqual(100);
    expect(s.lab.lcpMs).toBeGreaterThan(0);
  }, 90_000);
});

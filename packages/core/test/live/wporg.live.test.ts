import { createWpOrgClient } from '../../src/data/wporg.js';

// Opt-in: WP_AUDIT_LIVE=1. Talks to the real api.wordpress.org.
describe.skipIf(!process.env.WP_AUDIT_LIVE)('wordpress.org (live)', () => {
  const c = createWpOrgClient();
  it('akismet is open', async () => {
    expect((await c.plugin('akismet')).status).toBe('open');
  });
  it('an invented slug is not-found', async () => {
    expect((await c.plugin('wp-audit-no-such-plugin-xyzzy-123')).status).toBe('not-found');
  });
  it('core version looks like a version', async () => {
    expect(await c.latestCoreVersion()).toMatch(/^\d+\.\d+/);
  });
  // Set WP_AUDIT_LIVE_CLOSED_SLUG to a currently closed plugin to check the closed mapping against reality.
  it.skipIf(!process.env.WP_AUDIT_LIVE_CLOSED_SLUG)('a closed plugin maps to closed', async () => {
    expect((await c.plugin(process.env.WP_AUDIT_LIVE_CLOSED_SLUG!)).status).toBe('closed');
  });
});
